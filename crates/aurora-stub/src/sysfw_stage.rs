// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! `sysfw stage`: offline and fixture staging prototype for raising an Apple
//! silicon Mac's system firmware from Linux as step 1 of the upgrade flow.
//!
//! Architecture (100% ADT- and BuildManifest-driven; zero chip/board gates):
//! 1. Preflight checks current system firmware (`SFR/current` + `/chosen`),
//!    refuses inconsistent/pending `SFR/proposed` states, checks downgrade and
//!    same-version rules, and reads the ADT-selected boot-firmware backend
//!    (`spi-nor` vs `pcie-nand` ANS `0x0e`) and EAN (`0x0d`) metadata.
//! 2. Resolves the unique `RestoreBehavior == "Update"` BuildIdentity from the
//!    supplied IPSW or SFR OTA archive matching the target Mac's `(ApBoardID,
//!    ApChipID)` (or explicit offline selector), classifies components purely
//!    by BuildManifest `Info` flags, and verifies every required payload member
//!    exists and matches its manifest SHA-384 digest.
//! 3. When a personalized `IM4M` (`--apticket`) is provided, verifies its
//!    hardware identity (`ECID`/`BORD`/`CHIP`/`SDOM`/`CPRO`/`CSEC`) and every
//!    present component digest, stitches personalized `IMG4` blobs, and builds:
//!    - EAN `ifw` A/B inner bundle + `nefw` inner bundle (with boot-hash-aware
//!      inactive-slot selection so the running slot stays untouched as fallback)
//!    - PCIe NAND (`0x0e`) 16 KiB-aligned payload + 272-byte v1 host snapshot
//!      descriptor (4 KiB padded) when ADT selects `pcie-nand`
//!    - SPI NOR region check against validated disjoint ADT `spinor/firmware`
//!      extents when ADT selects `spi-nor`
//!    - `SFR/proposed/` files (`SystemVersion.plist`, `RestoreVersion.plist`,
//!      `apticket.der`, `sep-firmware.img4`, optional `sep-patches.img4`)
//! 4. In `--output <dir>` mode, writes all staged artifacts + `stage-plan.json`
//!    and reads back every file to verify SHA-256 receipts.
//! 5. In fixture mode (`--stage-isc-image <file>`, `--stage-ean-image <file>`),
//!    stages `SFR/proposed/` into a regular-file APFS iSCPreboot image and/or
//!    stages the inactive EAN slot + atomic `ifw1`<->`ifw2` swap into a
//!    regular-file EAN image, then reads back and verifies both active and
//!    preserved fallback copies.
//!
//! Safety boundary: live hardware writes (block devices, character devices,
//! MTD devices, live SEP nonce mutations, live NVRAM) are unconditionally
//! refused until the open kernel/protocol gates (ANS `0x0e` `0xe1` ioctl,
//! SPI NOR candidate-header commit, AP/SEP nonce slot acquisition, post-reboot
//! SFR/SEP commit proof, and per-Mac DFU revive verification) are closed.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use apfuse_core::gpt::crc32;
use apfuse_core::volume::VolumeRole;
use apfuse_fs::{Container, Volume};

use crate::edit::{self, Content, Op, ROOT_WHEEL};
use crate::error::{Result, refuse};
use crate::firmware::{parse_version_parts, version_gt};
use crate::hash::{hex, hex_upper, sha256, sha384};
use crate::image4::{self, Im4p, Img4, Manifest, stitch_img4};
use crate::json::Value as JsonValue;
use crate::plist::{self, Value as PlistValue};
use crate::source;
use crate::stub::{self, Role};
use crate::sysfw::{
    self, ANS_NS_EAN, BootBackend, DEFAULT_TARGET, EAN_CRC_OFFSET, EAN_DIR_OFFSET, EAN_ENTRY_LEN,
    EAN_HEADER_LEN, EAN_MAGIC, EAN_MAX_ENTRIES, EanEntry, EanSummary, Facts, NorRegion,
    RecoveryContainer, Verdict,
};
use crate::tss::parse_u64;
use crate::zip::Archive;

/// Outer EAN bundle generation ceiling (never invoke the destructive reset path).
const EAN_BUNDLE_GEN_MAX: u32 = 0x00ff_fffd;
/// EAN v1 inner bundle header length in bytes.
pub const EAN_INNER_HEADER_LEN: usize = 32;
/// PCIe NAND (`0x0e`) per-image alignment in bytes (16 KiB).
pub const NAND_IMAGE_ALIGN: usize = 16 * 1024;
/// PCIe NAND (`0x0e`) logical block size in bytes (4 KiB).
pub const NAND_BLOCK_BYTES: usize = 4096;
/// PCIe NAND (`0x0e`) v1 host snapshot descriptor maximum entries.
pub const NAND_DESC_MAX_IMAGES: usize = 32;
/// PCIe NAND (`0x0e`) v1 host snapshot descriptor wire transfer size (4 KiB).
pub const NAND_DESC_LEN: usize = 4096;

/// Remaining gates that keep live hardware flashing refused.
pub const OPEN_LIVE_COMMIT_GATES: [&str; 5] = [
    "M2a-storage: kernel ANS 0x0e opcode 0xe1/0xe2 ioctl and SPI NOR candidate-header A/B commit",
    "M2b-nonces: Linux AP (BNCH) and SEP (snon) nonce slot acquisition without state corruption",
    "M2c-promotion: post-reboot SFR/SEP commit and peripheral Stage-2 proof without boot-command=upgrade",
    "M3-kernel: opt-in kernel interfaces for firmware storage and nonce query/commit",
    "M5-recovery: proven per-Mac DFU revive and physical A/B fallback before live writes",
];

#[derive(Clone, Debug)]
pub struct StageArgs {
    pub isc: Option<PathBuf>,
    pub disk: Option<PathBuf>,
    pub adt: Option<PathBuf>,
    pub ean: Option<PathBuf>,
    pub target: Option<String>,
    pub ipsw: String,
    pub device_class: Option<String>,
    pub board_id: Option<String>,
    pub chip_id: Option<String>,
    pub apticket: Option<PathBuf>,
    pub allow_same_version: bool,
    pub output: Option<PathBuf>,
    pub stage_isc_image: Option<PathBuf>,
    pub stage_ean_image: Option<PathBuf>,
    pub swap_ean: bool,
}

/// Logical destination bucket for a BuildManifest component, derived purely
/// from BuildManifest `Info` flags and component roles (no chip/board gates).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ComponentRole {
    PrimaryBoot,
    SecondaryBoot,
    EanFirmware,
    EanNonEssential,
    SepFirmware,
    SepPatches,
    SystemRecovery,
    PeripheralFtab,
    Other,
}

impl ComponentRole {
    pub fn as_str(self) -> &'static str {
        match self {
            ComponentRole::PrimaryBoot => "primary-boot",
            ComponentRole::SecondaryBoot => "secondary-boot",
            ComponentRole::EanFirmware => "ean-ifw",
            ComponentRole::EanNonEssential => "ean-nefw",
            ComponentRole::SepFirmware => "sep-firmware",
            ComponentRole::SepPatches => "sep-patches",
            ComponentRole::SystemRecovery => "system-recovery",
            ComponentRole::PeripheralFtab => "peripheral-ftab",
            ComponentRole::Other => "other",
        }
    }

    fn requires_im4p_payload(self) -> bool {
        matches!(
            self,
            ComponentRole::PrimaryBoot
                | ComponentRole::SecondaryBoot
                | ComponentRole::EanFirmware
                | ComponentRole::EanNonEssential
                | ComponentRole::SepFirmware
                | ComponentRole::SepPatches
        )
    }
}

/// One classified and verified firmware component from the IPSW/OTA archive.
#[derive(Clone, Debug)]
pub struct VerifiedComponent {
    pub manifest_key: String,
    pub role: ComponentRole,
    pub archive_path: String,
    pub tag: Option<[u8; 4]>,
    pub raw_bytes: Vec<u8>,
    pub stitched_img4: Option<Vec<u8>>,
    pub sha384_hex: String,
    pub manifest_digest_checked: bool,
    pub ticket_digest_checked: bool,
}

/// Decoded EAN v1 inner bundle header (`ifw1`/`ifw2`/`nefw`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EanInnerHeader {
    pub version: u32,
    pub generation: u32,
    pub payload_offset: u32,
    pub hash_offset: u32,
    pub hash_len: u32,
    pub boot_manifest_hash: Vec<u8>,
}

/// Result of boot-hash-aware EAN A/B slot planning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EanSlotPlan {
    /// Key to stage the new `ifw` bundle into (`"ifw2"` normally, or `"ifw1"` if
    /// `ifw2` already holds the currently booted SFR boot-manifest hash).
    pub stage_key: String,
    /// Key that retains the currently booted firmware as A/B fallback.
    pub preserve_key: String,
    /// Whether an atomic `ifw1` <-> `ifw2` directory key swap promotes the staged bundle.
    pub swap_to_activate: bool,
    /// Monotonic inner-bundle generation (`max(existing) + 1`).
    pub next_ifw_generation: u32,
    /// Monotonic inner-bundle generation for `nefw`.
    pub next_nefw_generation: u32,
    /// Human-readable reason for slot selection.
    pub reason: String,
}

/// One extent entry inside the PCIe NAND (`0x0e`) v1 host snapshot descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NandSnapEntry {
    pub snapshot_id: u8,
    pub start_block_4k: u16,
    pub block_count_4k: u16,
}

/// Built PCIe NAND (`0x0e`) payload image + v1 host snapshot descriptor.
#[derive(Clone, Debug)]
pub struct NandSnapshotBundle {
    pub payload: Vec<u8>,
    pub descriptor: [u8; NAND_DESC_LEN],
    pub total_blocks_4k: u16,
    pub entries: Vec<NandSnapEntry>,
}

/// Complete, verified offline staging plan produced by `prepare_stage()`.
pub struct PreparedStage {
    pub facts: Facts,
    pub verdict: Verdict,
    pub target_floor: String,
    pub ipsw_version: String,
    pub ipsw_build: String,
    pub restore_long_version: Option<String>,
    pub device_class: String,
    pub board_id: u64,
    pub chip_id: u64,
    pub security_domain: u64,
    pub variant: String,
    pub personalized: bool,
    pub boot_manifest_hash: Option<[u8; 48]>,
    pub apticket_bytes: Option<Vec<u8>>,
    pub components: Vec<VerifiedComponent>,
    pub ean_slot_plan: EanSlotPlan,
    pub ean_ifw_bundle: Option<Vec<u8>>,
    pub ean_nefw_bundle: Option<Vec<u8>>,
    pub nand_snapshot: Option<NandSnapshotBundle>,
    pub nor_regions: Vec<NorRegion>,
}

/// Reject block devices, character devices, FIFOs, sockets, directories, and
/// symlinks so fixture writers can never mutate live `/dev/*` storage.
pub fn require_regular_file(path: &Path, flag: &str) -> Result<()> {
    let lmeta = fs::symlink_metadata(path).map_err(|e| {
        crate::Error::Refused(format!("{flag} ({}): cannot stat: {e}", path.display()))
    })?;
    if lmeta.file_type().is_symlink() {
        refuse!(
            "{flag} ({}) is a symlink; pass a regular fixture file (live devices are refused)",
            path.display()
        );
    }
    if !lmeta.file_type().is_file() {
        refuse!(
            "{flag} ({}) is not a regular file; live hardware writes to block/char/MTD devices are refused",
            path.display()
        );
    }
    Ok(())
}

/// Parse an EAN v1 inner bundle header (`ifw1`/`ifw2`/`nefw`).
pub fn parse_ean_inner_header(bytes: &[u8]) -> Option<EanInnerHeader> {
    if bytes.len() < EAN_INNER_HEADER_LEN {
        return None;
    }
    let u32_le = |off: usize| -> u32 { u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) };
    let version = u32_le(0);
    let generation = u32_le(4);
    let payload_offset = u32_le(8);
    let hash_offset = u32_le(12);
    let hash_len = u32_le(16);
    if version != 1 || generation == 0 {
        return None;
    }
    let hash_start = usize::try_from(hash_offset).ok()?;
    let hash_end = hash_start.checked_add(usize::try_from(hash_len).ok()?)?;
    let payload_start = usize::try_from(payload_offset).ok()?;
    if hash_start < EAN_INNER_HEADER_LEN || hash_end > payload_start || payload_start > bytes.len()
    {
        return None;
    }
    Some(EanInnerHeader {
        version,
        generation,
        payload_offset,
        hash_offset,
        hash_len,
        boot_manifest_hash: bytes[hash_start..hash_end].to_vec(),
    })
}

/// Build an EAN v1 inner bundle (`ifw1`/`ifw2` or `nefw`):
/// 32-byte header + boot-manifest hash + concatenated IMG4 payloads, zero-padded
/// to a 4 KiB boundary.
pub fn build_ean_inner_bundle(
    generation: u32,
    boot_manifest_hash: &[u8],
    img4_objects: &[&[u8]],
) -> Result<Vec<u8>> {
    if generation == 0 || generation > EAN_BUNDLE_GEN_MAX {
        refuse!(
            "EAN inner bundle generation {generation} out of safe range 1..={EAN_BUNDLE_GEN_MAX}"
        );
    }
    if boot_manifest_hash.is_empty() || boot_manifest_hash.len() > 64 {
        refuse!(
            "invalid boot-manifest hash length {} for EAN inner bundle",
            boot_manifest_hash.len()
        );
    }
    if img4_objects.is_empty() {
        refuse!("cannot build an empty EAN inner bundle");
    }
    let hash_offset = EAN_INNER_HEADER_LEN as u32;
    let hash_len = boot_manifest_hash.len() as u32;
    let payload_offset = hash_offset + hash_len;
    let total_payload: usize = img4_objects.iter().map(|b| b.len()).sum();
    let raw_len = (payload_offset as usize)
        .checked_add(total_payload)
        .ok_or_else(|| crate::Error::Refused("EAN bundle size overflow".into()))?;
    let padded_len = raw_len.div_ceil(EAN_HEADER_LEN) * EAN_HEADER_LEN;
    let mut out = vec![0u8; padded_len];
    out[0..4].copy_from_slice(&1u32.to_le_bytes());
    out[4..8].copy_from_slice(&generation.to_le_bytes());
    out[8..12].copy_from_slice(&payload_offset.to_le_bytes());
    out[12..16].copy_from_slice(&hash_offset.to_le_bytes());
    out[16..20].copy_from_slice(&hash_len.to_le_bytes());
    out[EAN_INNER_HEADER_LEN..EAN_INNER_HEADER_LEN + boot_manifest_hash.len()]
        .copy_from_slice(boot_manifest_hash);
    let mut cursor = payload_offset as usize;
    for obj in img4_objects {
        out[cursor..cursor + obj.len()].copy_from_slice(obj);
        cursor += obj.len();
    }
    Ok(out)
}

/// Build the PCIe NAND (`0x0e`) combined image stream (each image padded to
/// 16 KiB) and the 4 KiB-padded v1 host snapshot descriptor (272-byte structure).
pub fn build_nand_snapshot(
    images: &[(u8, &[u8])],
    namespace_bytes: Option<u64>,
) -> Result<NandSnapshotBundle> {
    if images.is_empty() {
        refuse!("cannot build a PCIe NAND snapshot with zero firmware images");
    }
    if images.len() > NAND_DESC_MAX_IMAGES {
        refuse!(
            "PCIe NAND snapshot has {} images, exceeding the {NAND_DESC_MAX_IMAGES}-entry descriptor limit",
            images.len()
        );
    }
    let mut payload = Vec::new();
    let mut entries = Vec::with_capacity(images.len());
    for &(snap_id, bytes) in images {
        if bytes.is_empty() {
            refuse!("empty firmware image for PCIe NAND snapshot id {snap_id}");
        }
        let start_block = payload.len() / NAND_BLOCK_BYTES;
        let padded_len = bytes.len().div_ceil(NAND_IMAGE_ALIGN) * NAND_IMAGE_ALIGN;
        let block_count = padded_len / NAND_BLOCK_BYTES;
        let start_u16 = u16::try_from(start_block)
            .map_err(|_| crate::Error::Refused("NAND snapshot start block exceeds u16".into()))?;
        let count_u16 = u16::try_from(block_count)
            .map_err(|_| crate::Error::Refused("NAND snapshot block count exceeds u16".into()))?;
        payload.extend_from_slice(bytes);
        payload.resize(payload.len() + (padded_len - bytes.len()), 0);
        entries.push(NandSnapEntry {
            snapshot_id: snap_id,
            start_block_4k: start_u16,
            block_count_4k: count_u16,
        });
    }
    let total_blocks = payload.len() / NAND_BLOCK_BYTES;
    let total_u16 = u16::try_from(total_blocks)
        .map_err(|_| crate::Error::Refused("NAND snapshot total blocks exceed u16".into()))?;
    if let Some(limit) = namespace_bytes
        && (payload.len() as u64) > limit
    {
        refuse!(
            "PCIe NAND snapshot payload ({} bytes) exceeds ADT 0x0e namespace size ({limit} bytes)",
            payload.len()
        );
    }
    let mut desc = [0u8; NAND_DESC_LEN];
    desc[0..4].copy_from_slice(&1u32.to_le_bytes()); // version = 1
    desc[4..6].copy_from_slice(&total_u16.to_le_bytes());
    desc[8] = entries.len() as u8;
    desc[12..16].copy_from_slice(&0u32.to_le_bytes()); // control = 0
    for (idx, e) in entries.iter().enumerate() {
        let off = 16 + idx * 8;
        desc[off] = e.snapshot_id;
        desc[off + 4..off + 6].copy_from_slice(&e.start_block_4k.to_le_bytes());
        desc[off + 6..off + 8].copy_from_slice(&e.block_count_4k.to_le_bytes());
    }
    Ok(NandSnapshotBundle {
        payload,
        descriptor: desc,
        total_blocks_4k: total_u16,
        entries,
    })
}

/// Inspect an EAN fixture image (if supplied) to choose the inactive `ifw` slot
/// and next monotonic bundle generations without overwriting the booted slot.
fn plan_ean_slots(
    ean_path: Option<&Path>,
    ean_summary: Option<&EanSummary>,
    booted_hash: Option<&[u8; 48]>,
) -> Result<EanSlotPlan> {
    let mut ifw1_hdr = None;
    let mut ifw2_hdr = None;
    let mut nefw_hdr = None;

    if let (Some(path), Some(summary)) = (ean_path, ean_summary) {
        if summary.header_crc_valid == Some(false) {
            refuse!(
                "{}: EAN directory header CRC-32 mismatch; refusing to plan writes over a corrupt directory",
                path.display()
            );
        }
        let mut f = File::open(path)?;
        let read_inner = |f: &mut File, key: &str| -> Option<EanInnerHeader> {
            let entry = summary.entries.iter().find(|e| e.key == key)?;
            if entry.size < EAN_INNER_HEADER_LEN as u32 {
                return None;
            }
            let take = (entry.size as usize).min(256);
            let mut buf = vec![0u8; take];
            f.seek(SeekFrom::Start(u64::from(entry.offset))).ok()?;
            f.read_exact(&mut buf).ok()?;
            parse_ean_inner_header(&buf)
        };
        ifw1_hdr = read_inner(&mut f, "ifw1");
        ifw2_hdr = read_inner(&mut f, "ifw2");
        nefw_hdr = read_inner(&mut f, "nefw");
    }

    let max_ifw_gen = ifw1_hdr
        .as_ref()
        .map(|h| h.generation)
        .into_iter()
        .chain(ifw2_hdr.as_ref().map(|h| h.generation))
        .max()
        .unwrap_or(0);
    let next_ifw_generation = max_ifw_gen
        .checked_add(1)
        .filter(|&g| g <= EAN_BUNDLE_GEN_MAX)
        .ok_or_else(|| {
            crate::Error::Refused(
                "EAN ifw bundle generation reached ceiling; refusing destructive reset".into(),
            )
        })?;
    let next_nefw_generation = nefw_hdr
        .as_ref()
        .map(|h| h.generation)
        .unwrap_or(0)
        .checked_add(1)
        .filter(|&g| g <= EAN_BUNDLE_GEN_MAX)
        .ok_or_else(|| {
            crate::Error::Refused(
                "EAN nefw bundle generation reached ceiling; refusing destructive reset".into(),
            )
        })?;

    // Boot-hash-aware A/B selection: if ifw2 matches the currently booted SFR
    // boot-manifest hash (e.g. after a fallback boot), stage into ifw1 instead
    // of overwriting the running ifw2 slot.
    let ifw2_is_booted = match (booted_hash, &ifw2_hdr) {
        (Some(booted), Some(h2)) => h2.boot_manifest_hash.as_slice() == booted.as_slice(),
        _ => false,
    };
    if ifw2_is_booted {
        Ok(EanSlotPlan {
            stage_key: "ifw1".into(),
            preserve_key: "ifw2".into(),
            swap_to_activate: false,
            next_ifw_generation,
            next_nefw_generation,
            reason: "ifw2 matches booted SFR manifest hash; staging into inactive ifw1 to preserve booted fallback".into(),
        })
    } else {
        Ok(EanSlotPlan {
            stage_key: "ifw2".into(),
            preserve_key: "ifw1".into(),
            swap_to_activate: true,
            next_ifw_generation,
            next_nefw_generation,
            reason: "staging into inactive ifw2 and preserving active ifw1 for A/B swap".into(),
        })
    }
}

/// Classify a BuildManifest `Manifest` dictionary entry by its `Info` flags and
/// role name (zero per-chip/board tables).
pub fn classify_component(key: &str, entry: &PlistValue) -> ComponentRole {
    let info_bool = |flag: &str| {
        entry
            .get("Info")
            .and_then(|i| i.get(flag))
            .and_then(PlistValue::as_bool)
            .unwrap_or(false)
    };
    if info_bool("IsFTAB") {
        return ComponentRole::PeripheralFtab;
    }
    if info_bool("IsiBootEANFirmware") {
        return ComponentRole::EanFirmware;
    }
    if info_bool("IsiBootNonEssentialFirmware") {
        return ComponentRole::EanNonEssential;
    }
    if key == "SEP" || key == "RestoreSEP" {
        return ComponentRole::SepFirmware;
    }
    if key == "SEPPatches" || key == "RestoreSEPPatches" {
        return ComponentRole::SepPatches;
    }
    if info_bool("IsFirmwarePayload") || matches!(key, "LLB" | "iBoot" | "iBootData") {
        return ComponentRole::PrimaryBoot;
    }
    if info_bool("IsSecondaryFirmwarePayload") {
        return ComponentRole::SecondaryBoot;
    }
    if matches!(
        key,
        "BaseSystem"
            | "BaseSystemVolume"
            | "Ap,BaseSystemTrustCache"
            | "RestoreTrustCache"
            | "KernelCache"
            | "DeviceTree"
    ) {
        return ComponentRole::SystemRecovery;
    }
    ComponentRole::Other
}

/// Locate the BuildManifest inside either a full IPSW (`BuildManifest.plist`)
/// or an SFR OTA ZIP (`AssetData/boot/BuildManifest.plist`), returning
/// `(parsed_manifest, member_path_prefix)`.
fn open_manifest(zip: &Archive) -> Result<(PlistValue, String)> {
    if let Some(e) = zip.entry("BuildManifest.plist") {
        return Ok((plist::parse(&zip.read(e)?)?, String::new()));
    }
    if let Some(e) = zip.entry("AssetData/boot/BuildManifest.plist") {
        return Ok((plist::parse(&zip.read(e)?)?, "AssetData/boot/".to_string()));
    }
    refuse!("archive has neither BuildManifest.plist nor AssetData/boot/BuildManifest.plist")
}

/// Select the unique `RestoreBehavior == "Update"` BuildIdentity matching either
/// `(board_id, chip_id)` or `device_class`.
fn select_update_identity<'a>(
    manifest: &'a PlistValue,
    board_chip: Option<(u64, u64)>,
    device_class: Option<&str>,
) -> Result<&'a PlistValue> {
    let Some(ids) = manifest
        .get("BuildIdentities")
        .and_then(PlistValue::as_array)
    else {
        refuse!("BuildManifest has no BuildIdentities");
    };
    let num = |id: &PlistValue, k: &str| id.string_at(&[k]).and_then(|s| parse_u64(s, k).ok());
    let matches: Vec<&PlistValue> = ids
        .iter()
        .filter(|id| id.string_at(&["Info", "RestoreBehavior"]) == Some("Update"))
        .filter(|id| {
            let hw_ok = match board_chip {
                Some((b, c)) => num(id, "ApBoardID") == Some(b) && num(id, "ApChipID") == Some(c),
                None => true,
            };
            let class_ok = match device_class {
                Some(dc) => id
                    .string_at(&["Info", "DeviceClass"])
                    .is_some_and(|c| c.eq_ignore_ascii_case(dc)),
                None => true,
            };
            hw_ok && class_ok
        })
        .collect();
    match matches.as_slice() {
        [one] => Ok(one),
        [] => refuse!(
            "archive has no matching Update BuildIdentity for the target hardware (give --isc or --board-id/--chip-id/--device-class)"
        ),
        _ => refuse!(
            "archive has {} matching Update BuildIdentities; narrow with --isc or --board-id/--chip-id/--device-class",
            matches.len()
        ),
    }
}

/// Verify and prepare all system firmware staging artifacts without mutating
/// any live hardware.
pub fn prepare_stage(args: &StageArgs) -> Result<PreparedStage> {
    let target_floor = args.target.as_deref().unwrap_or(DEFAULT_TARGET).to_string();
    if parse_version_parts(&target_floor).is_none() {
        refuse!("--target {target_floor:?} is not a version such as 27.2");
    }

    if let Some(p) = args.stage_isc_image.as_deref() {
        require_regular_file(p, "--stage-isc-image")?;
    }
    if let Some(p) = args.stage_ean_image.as_deref() {
        require_regular_file(p, "--stage-ean-image")?;
    }
    if let Some(p) = args.ean.as_deref() {
        require_regular_file(p, "--ean")?;
    }

    let facts = sysfw::collect_facts(
        args.isc.as_deref(),
        args.adt.as_deref(),
        args.disk.as_deref(),
        args.ean.as_deref(),
    );
    let verdict = facts.verdict(&target_floor);

    if facts.has_pending_sfr_proposed() {
        refuse!(
            "iSCPreboot already has {} pending entries in SFR/proposed ({}); resolve or archive the interrupted staging before starting another",
            facts.sfr_proposed.len(),
            facts.sfr_proposed.join(", ")
        );
    }
    if verdict == Verdict::Inconsistent {
        refuse!(
            "system firmware state is INCONSISTENT (iSCPreboot SFR/current and running /chosen disagree); resolve before staging"
        );
    }
    if let Some(err) = &facts.adt_error {
        refuse!("cannot stage with an unreadable ADT: {err}");
    }
    if let Some(RecoveryContainer::Absent) = facts.recovery_container {
        refuse!(
            "the target disk has no RecoveryOSContainer (Apple_APFS_Recovery); system recoveryOS cannot be staged without one"
        );
    }

    let explicit_board = args
        .board_id
        .as_deref()
        .map(|s| parse_u64(s, "--board-id"))
        .transpose()?;
    let explicit_chip = args
        .chip_id
        .as_deref()
        .map(|s| parse_u64(s, "--chip-id"))
        .transpose()?;
    if explicit_board.is_some() != explicit_chip.is_some() {
        refuse!("--board-id and --chip-id must be given together");
    }
    let board_chip = match (facts.identity, explicit_board, explicit_chip) {
        (Some((ib, ic)), Some(eb), Some(ec)) => {
            if (ib, ic) != (eb, ec) {
                refuse!(
                    "--board-id/--chip-id ({eb:#x}/{ec:#x}) disagree with iSCPreboot SFR/current ({ib:#x}/{ic:#x})"
                );
            }
            Some((ib, ic))
        }
        (Some(pair), None, None) => Some(pair),
        (None, Some(b), Some(c)) => Some((b, c)),
        (None, None, None) => None,
        _ => unreachable!(),
    };
    if board_chip.is_none() && args.device_class.is_none() {
        refuse!(
            "cannot identify target Mac: give --isc <iSCPreboot> or --board-id/--chip-id (or --device-class)"
        );
    }

    let src = source::open(&args.ipsw)?;
    let zip = Archive::open(src)?;
    let (manifest, prefix) = open_manifest(&zip)?;
    let ipsw_version = manifest
        .string_at(&["ProductVersion"])
        .unwrap_or("?")
        .to_string();
    let ipsw_build = manifest
        .string_at(&["ProductBuildVersion"])
        .unwrap_or("?")
        .to_string();
    if parse_version_parts(&ipsw_version).is_none() {
        refuse!("archive ProductVersion {ipsw_version:?} is not a valid version");
    }
    if version_gt(&target_floor, &ipsw_version) {
        refuse!(
            "archive macOS {ipsw_version} ({ipsw_build}) is older than --target {target_floor}"
        );
    }
    if let Some(current) = facts.system_firmware() {
        if version_gt(current, &ipsw_version) {
            refuse!(
                "refusing system firmware downgrade: installed {current} > archive {ipsw_version} ({ipsw_build})"
            );
        }
        if !version_gt(&ipsw_version, current) && !args.allow_same_version {
            refuse!(
                "installed system firmware {current} already meets archive {ipsw_version} ({ipsw_build}); pass --allow-same-version for same-version rehearsal"
            );
        }
    }

    let id = select_update_identity(&manifest, board_chip, args.device_class.as_deref())?;
    let board_id = parse_u64(
        id.string_at(&["ApBoardID"])
            .ok_or_else(|| crate::Error::Refused("Update identity lacks ApBoardID".into()))?,
        "ApBoardID",
    )?;
    let chip_id = parse_u64(
        id.string_at(&["ApChipID"])
            .ok_or_else(|| crate::Error::Refused("Update identity lacks ApChipID".into()))?,
        "ApChipID",
    )?;
    let security_domain = id
        .string_at(&["ApSecurityDomain"])
        .map(|s| parse_u64(s, "ApSecurityDomain"))
        .transpose()?
        .unwrap_or(1);
    let device_class = id
        .string_at(&["Info", "DeviceClass"])
        .unwrap_or("?")
        .to_string();
    let variant = id
        .string_at(&["Info", "Variant"])
        .unwrap_or("?")
        .to_string();
    let restore_long_version = id
        .string_at(&["Ap,OSLongVersion"])
        .or_else(|| manifest.string_at(&["RestoreVersion"]))
        .map(str::to_string);

    // Optional pre-fetched personalized SFR IM4M ticket verification.
    let (apticket_bytes, parsed_ticket, boot_manifest_hash) = match &args.apticket {
        Some(path) => {
            let bytes = fs::read(path)?;
            let ticket = Manifest::parse(&bytes)?;
            let req_int = |k: &str| -> Result<u64> {
                ticket
                    .property(k)
                    .and_then(image4::Value::int)
                    .ok_or_else(|| {
                        crate::Error::Refused(format!("--apticket IM4M lacks {k} property"))
                    })
            };
            let t_board = req_int("BORD")?;
            let t_chip = req_int("CHIP")?;
            let t_sdom = ticket
                .property("SDOM")
                .and_then(image4::Value::int)
                .unwrap_or(1);
            if t_board != board_id || t_chip != chip_id || t_sdom != security_domain {
                refuse!(
                    "--apticket identity (board {t_board:#x}, chip {t_chip:#x}, sdom {t_sdom:#x}) does not match Update identity (board {board_id:#x}, chip {chip_id:#x}, sdom {security_domain:#x})"
                );
            }
            if let Some(isc_id) = &facts.isc_identity {
                let t_ecid = req_int("ECID")?;
                if t_ecid != isc_id.ecid {
                    refuse!("--apticket ECID does not match iSCPreboot SFR/current/apticket.der");
                }
            }
            let hash = sha384(&bytes);
            (Some(bytes), Some(ticket), Some(hash))
        }
        None => (None, None, None),
    };

    let Some(comp_dict) = id.get("Manifest").and_then(PlistValue::as_dict) else {
        refuse!("Update BuildIdentity has no Manifest dictionary");
    };

    let mut components = Vec::new();
    for (key, entry) in comp_dict {
        let role = classify_component(key, entry);
        if !role.requires_im4p_payload() {
            continue;
        }
        let Some(rel_path) = entry.string_at(&["Info", "Path"]) else {
            refuse!("BuildManifest component {key:?} ({}) lacks Info.Path", role.as_str());
        };
        let archive_path = format!("{prefix}{rel_path}");
        let Some(zentry) = zip.entry(&archive_path) else {
            refuse!(
                "archive is missing required {} member {archive_path:?} (manifest role {key:?})",
                role.as_str()
            );
        };
        let raw_bytes = zip.read(zentry)?;
        let im4p = Im4p::parse(&raw_bytes).map_err(|e| {
            crate::Error::Refused(format!(
                "member {archive_path:?} ({key}) is not a valid IM4P: {e}"
            ))
        })?;
        let actual_digest = sha384(im4p.raw);
        let mut manifest_digest_checked = false;
        if let Some(expected) = entry.get("Digest").and_then(PlistValue::as_data) {
            if expected != actual_digest.as_slice() {
                refuse!(
                    "SHA-384 digest mismatch for {key:?} ({archive_path}): archive payload does not match BuildManifest"
                );
            }
            manifest_digest_checked = true;
        }

        let tag_str = std::str::from_utf8(&im4p.kind).unwrap_or("????");
        let mut ticket_digest_checked = false;
        let mut stitched_img4 = None;
        if let (Some(ticket), Some(ticket_raw)) = (&parsed_ticket, &apticket_bytes) {
            if let Some(t_dgst) = ticket.digest(tag_str) {
                if t_dgst != actual_digest.as_slice() {
                    refuse!(
                        "--apticket digest mismatch for {key:?} (tag {tag_str:?}): IM4P does not match personalized ticket"
                    );
                }
                ticket_digest_checked = true;
            }
            let stitched = stitch_img4(im4p.raw, ticket_raw)?;
            // Round-trip verify stitched IMG4 structure.
            let parsed_img4 = Img4::parse(&stitched)?;
            if parsed_img4.im4p.kind != im4p.kind {
                refuse!("stitched IMG4 tag verification failed for {key:?}");
            }
            stitched_img4 = Some(stitched);
        }

        components.push(VerifiedComponent {
            manifest_key: key.clone(),
            role,
            archive_path,
            tag: Some(im4p.kind),
            raw_bytes,
            stitched_img4,
            sha384_hex: hex(&actual_digest),
            manifest_digest_checked,
            ticket_digest_checked,
        });
    }

    if components.is_empty() {
        refuse!("Update BuildIdentity yielded zero verifiable firmware payloads");
    }

    // Plan EAN A/B slot selection using the booted SFR ticket hash and optional EAN image.
    let ean_slot_plan = plan_ean_slots(
        args.ean.as_deref(),
        facts.ean_summary.as_ref(),
        facts.sfr_ticket_sha384.as_ref(),
    )?;

    // Build personalized EAN and backend-specific payloads when a ticket is present.
    let mut ean_ifw_bundle = None;
    let mut ean_nefw_bundle = None;
    let mut nand_snapshot = None;
    let mut nor_regions = Vec::new();

    if let Some(bmh) = &boot_manifest_hash {
        let ifw_objs: Vec<&[u8]> = components
            .iter()
            .filter(|c| c.role == ComponentRole::EanFirmware)
            .filter_map(|c| c.stitched_img4.as_deref())
            .collect();
        if !ifw_objs.is_empty() {
            ean_ifw_bundle = Some(build_ean_inner_bundle(
                ean_slot_plan.next_ifw_generation,
                bmh,
                &ifw_objs,
            )?);
        }
        let nefw_objs: Vec<&[u8]> = components
            .iter()
            .filter(|c| c.role == ComponentRole::EanNonEssential)
            .filter_map(|c| c.stitched_img4.as_deref())
            .collect();
        if !nefw_objs.is_empty() {
            ean_nefw_bundle = Some(build_ean_inner_bundle(
                ean_slot_plan.next_nefw_generation,
                bmh,
                &nefw_objs,
            )?);
        }
    }

    if let Some(adt) = &facts.adt_storage {
        match adt.boot_backend() {
            BootBackend::PcieNand { fw_bytes, .. } => {
                let primary: Vec<(u8, &[u8])> = components
                    .iter()
                    .filter(|c| {
                        matches!(
                            c.role,
                            ComponentRole::PrimaryBoot | ComponentRole::SecondaryBoot
                        )
                    })
                    .enumerate()
                    .filter_map(|(i, c)| {
                        let bytes = c.stitched_img4.as_deref()?;
                        Some(((i + 1) as u8, bytes))
                    })
                    .collect();
                if !primary.is_empty() {
                    nand_snapshot = Some(build_nand_snapshot(&primary, fw_bytes)?);
                }
            }
            BootBackend::SpiNor(_) => {
                nor_regions = adt.nor_regions.clone();
            }
            BootBackend::Unknown => {}
        }
    }

    Ok(PreparedStage {
        facts,
        verdict,
        target_floor,
        ipsw_version,
        ipsw_build,
        restore_long_version,
        device_class,
        board_id,
        chip_id,
        security_domain,
        variant,
        personalized: apticket_bytes.is_some(),
        boot_manifest_hash,
        apticket_bytes,
        components,
        ean_slot_plan,
        ean_ifw_bundle,
        ean_nefw_bundle,
        nand_snapshot,
        nor_regions,
    })
}

/// Build `SystemVersion.plist` XML bytes for `SFR/proposed/`.
fn build_system_version_plist(version: &str, build: &str) -> Vec<u8> {
    plist::to_xml(&PlistValue::Dict(vec![
        ("ProductBuildVersion".into(), PlistValue::String(build.into())),
        ("ProductName".into(), PlistValue::String("macOS".into())),
        ("ProductVersion".into(), PlistValue::String(version.into())),
    ]))
}

/// Build `RestoreVersion.plist` XML bytes for `SFR/proposed/`.
fn build_restore_version_plist(
    version: &str,
    build: &str,
    long_version: Option<&str>,
) -> Vec<u8> {
    let mut dict = vec![
        ("ProductBuildVersion".into(), PlistValue::String(build.into())),
        ("ProductVersion".into(), PlistValue::String(version.into())),
    ];
    if let Some(long) = long_version {
        dict.push(("RestoreLongVersion".into(), PlistValue::String(long.into())));
    }
    plist::to_xml(&PlistValue::Dict(dict))
}

/// Collect the exact file set destined for `iSCPreboot/SFR/proposed/`.
pub fn sfr_proposed_files(prep: &PreparedStage) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![
        (
            "SystemVersion.plist".into(),
            build_system_version_plist(&prep.ipsw_version, &prep.ipsw_build),
        ),
        (
            "RestoreVersion.plist".into(),
            build_restore_version_plist(
                &prep.ipsw_version,
                &prep.ipsw_build,
                prep.restore_long_version.as_deref(),
            ),
        ),
    ];
    if let Some(ticket) = &prep.apticket_bytes {
        out.push(("apticket.der".into(), ticket.clone()));
    }
    if let Some(sep) = prep
        .components
        .iter()
        .find(|c| c.role == ComponentRole::SepFirmware)
    {
        let bytes = sep
            .stitched_img4
            .as_ref()
            .unwrap_or(&sep.raw_bytes)
            .clone();
        out.push(("sep-firmware.img4".into(), bytes));
    }
    if let Some(patches) = prep
        .components
        .iter()
        .find(|c| c.role == ComponentRole::SepPatches)
    {
        let bytes = patches
            .stitched_img4
            .as_ref()
            .unwrap_or(&patches.raw_bytes)
            .clone();
        out.push(("sep-patches.img4".into(), bytes));
    }
    out
}

/// Stage `SFR/proposed/` atomically into a regular-file iSCPreboot APFS image
/// fixture, leaving `SFR/current/` and all LocalPolicy directories untouched,
/// then re-open and verify every written byte.
pub fn stage_isc_image_fixture(isc_image: &Path, prep: &PreparedStage) -> Result<Vec<(String, String)>> {
    require_regular_file(isc_image, "--stage-isc-image")?;
    let files = sfr_proposed_files(prep);
    let dev = stub::open_device(isc_image, true)?;
    let cx = Arc::new(Container::open(Arc::clone(&dev))?);
    let mut preboot_oid = None;
    for (_, oid) in cx.volume_slots() {
        let sb = Volume::superblock_of(&cx, oid, cx.xid())?;
        if sb.role() == VolumeRole::PREBOOT && sb.name() == b"iSCPreboot" {
            preboot_oid = Some(oid);
            break;
        }
    }
    let Some(oid) = preboot_oid else {
        refuse!(
            "{}: not an iSCPreboot APFS fixture image (no iSCPreboot volume)",
            isc_image.display()
        );
    };
    let vol = Volume::open(&cx, oid)?;
    if stub::find(&vol, "SFR")?.is_none() {
        refuse!("{}: iSCPreboot fixture has no SFR directory", isc_image.display());
    }
    if stub::find(&vol, "SFR/proposed")?.is_some() {
        refuse!(
            "{}: iSCPreboot fixture already has SFR/proposed; refusing to overwrite",
            isc_image.display()
        );
    }
    drop(vol);

    let mut ops = vec![Op::Mkdir {
        path: "SFR/proposed".into(),
    }];
    let mut expected_hashes = Vec::with_capacity(files.len());
    for (name, bytes) in &files {
        let rel = format!("SFR/proposed/{name}");
        expected_hashes.push((rel.clone(), hex(&sha256(bytes))));
        ops.push(Op::Write {
            path: rel,
            content: Content::Bytes(bytes.clone()),
            mode: 0o644,
        });
    }
    let (_, cx_after, _) =
        edit::apply_volume_as(&dev, &cx, Role::Preboot, oid, &ops, ROOT_WHEEL)?;
    drop(cx_after);
    drop(cx);
    drop(dev);

    // Independent read-back verification.
    let verify_dev = stub::open_device(isc_image, false)?;
    let verify_cx = Arc::new(Container::open(verify_dev)?);
    let verify_vol = Volume::open(&verify_cx, oid)?;
    for (rel, want_sha) in &expected_hashes {
        let Some(node) = stub::find(&verify_vol, rel)? else {
            refuse!("read-back verification failed: {rel} missing after APFS commit");
        };
        let got = stub::read(&verify_vol, &node, 64 << 20)?;
        let got_sha = hex(&sha256(&got));
        if &got_sha != want_sha {
            refuse!("read-back SHA-256 mismatch for {rel}: expected {want_sha}, got {got_sha}");
        }
    }
    Ok(expected_hashes)
}

/// Encode an EAN v1 4 KiB directory header with fresh CRC-32/ISO-HDLC at `0xffc`.
pub fn encode_ean_header(
    total_bytes: u32,
    used_bytes: u32,
    entries: &[EanEntry],
) -> Result<[u8; EAN_HEADER_LEN]> {
    if entries.len() > EAN_MAX_ENTRIES {
        refuse!("EAN directory exceeds {EAN_MAX_ENTRIES} entries");
    }
    let mut hdr = [0u8; EAN_HEADER_LEN];
    hdr[0..4].copy_from_slice(&1u32.to_le_bytes());
    hdr[4..8].copy_from_slice(&EAN_MAGIC.to_le_bytes());
    hdr[8..12].copy_from_slice(&(entries.len() as u32).to_le_bytes());
    hdr[12..16].copy_from_slice(&total_bytes.to_le_bytes());
    hdr[16..20].copy_from_slice(&used_bytes.to_le_bytes());
    for (i, e) in entries.iter().enumerate() {
        let kb = e.key.as_bytes();
        if kb.len() != 4 || !kb.iter().all(|b| b.is_ascii_graphic()) {
            refuse!("invalid 4-character EAN key {:?}", e.key);
        }
        let off = EAN_DIR_OFFSET + i * EAN_ENTRY_LEN;
        hdr[off..off + 4].copy_from_slice(&[kb[3], kb[2], kb[1], kb[0]]);
        hdr[off + 4..off + 8].copy_from_slice(&e.offset.to_le_bytes());
        hdr[off + 8..off + 12].copy_from_slice(&e.size.to_le_bytes());
        hdr[off + 12..off + 16].copy_from_slice(&e.generation.to_le_bytes());
        hdr[off + 16..off + 20].copy_from_slice(&e.payload_crc.to_le_bytes());
    }
    let header_crc = crc32(0, &hdr[..EAN_CRC_OFFSET]);
    hdr[EAN_CRC_OFFSET..EAN_CRC_OFFSET + 4].copy_from_slice(&header_crc.to_le_bytes());
    Ok(hdr)
}

/// Stage the new `ifw` (and optional `nefw`) bundle into the inactive slot of a
/// regular-file EAN (`0x0d`) fixture image, optionally executing the atomic
/// `ifw1` <-> `ifw2` directory key swap, then read back and verify both header
/// CRC and preserved fallback bytes.
pub fn stage_ean_image_fixture(
    ean_image: &Path,
    prep: &PreparedStage,
    swap_keys: bool,
) -> Result<EanSummary> {
    require_regular_file(ean_image, "--stage-ean-image")?;
    let Some(ifw_bundle) = &prep.ean_ifw_bundle else {
        refuse!(
            "--stage-ean-image requires a personalized --apticket and at least one IsiBootEANFirmware payload"
        );
    };
    let mut file = OpenOptions::new().read(true).write(true).open(ean_image)?;
    let file_len = file.metadata()?.len();
    let mut hdr_buf = [0u8; EAN_HEADER_LEN];
    file.read_exact(&mut hdr_buf)?;
    let Some(summary) = sysfw::parse_ean_header(&hdr_buf) else {
        refuse!("{}: unrecognized EAN directory header", ean_image.display());
    };
    if summary.header_crc_valid != Some(true) {
        refuse!(
            "{}: EAN directory header CRC-32 is invalid; refusing to modify",
            ean_image.display()
        );
    }
    if u64::from(summary.total_bytes) > file_len {
        refuse!(
            "{}: EAN image file ({file_len} bytes) is smaller than header total_bytes ({})",
            ean_image.display(),
            summary.total_bytes
        );
    }

    // Snapshot preserved slot bytes BEFORE any write so we can prove zero damage.
    let preserved_before: Option<(EanEntry, [u8; 32])> = summary
        .entries
        .iter()
        .find(|e| e.key == prep.ean_slot_plan.preserve_key)
        .map(|e| -> Result<(EanEntry, [u8; 32])> {
            let mut buf = vec![0u8; e.size as usize];
            file.seek(SeekFrom::Start(u64::from(e.offset)))?;
            file.read_exact(&mut buf)?;
            Ok((e.clone(), sha256(&buf)))
        })
        .transpose()?;

    let mut entries = summary.entries.clone();
    let mut write_key = |key: &str, payload: &[u8]| -> Result<()> {
        let payload_len = u32::try_from(payload.len())
            .map_err(|_| crate::Error::Refused("EAN payload exceeds u32".into()))?;
        let payload_crc = crc32(0, payload);
        if let Some(idx) = entries.iter().position(|e| e.key == key) {
            if entries[idx].size == payload_len {
                let offset = entries[idx].offset;
                file.seek(SeekFrom::Start(u64::from(offset)))?;
                file.write_all(payload)?;
                entries[idx].generation = entries[idx].generation.saturating_add(1);
                entries[idx].payload_crc = payload_crc;
                return Ok(());
            }
            // Allocate after highest existing extent so no active slot is overlapped.
            let next_off = entries
                .iter()
                .map(|e| e.offset.saturating_add(e.size))
                .max()
                .unwrap_or(EAN_HEADER_LEN as u32)
                .div_ceil(EAN_HEADER_LEN as u32)
                * EAN_HEADER_LEN as u32;
            if u64::from(next_off) + u64::from(payload_len) > u64::from(summary.total_bytes) {
                refuse!(
                    "EAN fixture has insufficient free space for key {key:?} ({payload_len} bytes at {next_off:#x})"
                );
            }
            file.seek(SeekFrom::Start(u64::from(next_off)))?;
            file.write_all(payload)?;
            entries[idx].offset = next_off;
            entries[idx].size = payload_len;
            entries[idx].generation = entries[idx].generation.saturating_add(1);
            entries[idx].payload_crc = payload_crc;
            return Ok(());
        }
        let next_off = entries
            .iter()
            .map(|e| e.offset.saturating_add(e.size))
            .max()
            .unwrap_or(EAN_HEADER_LEN as u32)
            .div_ceil(EAN_HEADER_LEN as u32)
            * EAN_HEADER_LEN as u32;
        if u64::from(next_off) + u64::from(payload_len) > u64::from(summary.total_bytes) {
            refuse!(
                "EAN fixture has insufficient free space for new key {key:?} ({payload_len} bytes at {next_off:#x})"
            );
        }
        file.seek(SeekFrom::Start(u64::from(next_off)))?;
        file.write_all(payload)?;
        entries.push(EanEntry {
            key: key.to_string(),
            offset: next_off,
            size: payload_len,
            generation: 1,
            payload_crc,
        });
        Ok(())
    };

    write_key(&prep.ean_slot_plan.stage_key, ifw_bundle)?;
    if let Some(nefw) = &prep.ean_nefw_bundle {
        write_key("nefw", nefw)?;
    }

    // Flush payload writes BEFORE updating the directory header (crash-safe A/B ordering).
    file.sync_all()?;

    if swap_keys && prep.ean_slot_plan.swap_to_activate {
        let i1 = entries.iter().position(|e| e.key == "ifw1");
        let i2 = entries.iter().position(|e| e.key == "ifw2");
        if let (Some(a), Some(b)) = (i1, i2) {
            let tmp_key = entries[a].key.clone();
            entries[a].key = entries[b].key.clone();
            entries[b].key = tmp_key;
        }
    }

    let used_bytes = entries
        .iter()
        .map(|e| e.offset.saturating_add(e.size))
        .max()
        .unwrap_or(EAN_HEADER_LEN as u32);
    let new_hdr = encode_ean_header(summary.total_bytes, used_bytes, &entries)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&new_hdr)?;
    file.sync_all()?;

    // Read-back verification of the directory header, staged payload, and preserved fallback.
    let verify_summary = sysfw::read_ean_summary(ean_image)?;
    if verify_summary.header_crc_valid != Some(true) {
        refuse!("EAN fixture read-back failed header CRC-32 check");
    }
    let active_after_key = if swap_keys && prep.ean_slot_plan.swap_to_activate {
        "ifw1"
    } else {
        prep.ean_slot_plan.stage_key.as_str()
    };
    let Some(staged_entry) = verify_summary
        .entries
        .iter()
        .find(|e| e.key == active_after_key)
    else {
        refuse!("EAN fixture read-back missing staged key {active_after_key:?}");
    };
    let mut got_ifw = vec![0u8; staged_entry.size as usize];
    file.seek(SeekFrom::Start(u64::from(staged_entry.offset)))?;
    file.read_exact(&mut got_ifw)?;
    if crc32(0, &got_ifw) != staged_entry.payload_crc || got_ifw != *ifw_bundle {
        refuse!("EAN fixture read-back payload verification failed for {active_after_key:?}");
    }

    if let Some((orig_entry, orig_sha)) = preserved_before {
        let fallback_key_after = if swap_keys && prep.ean_slot_plan.swap_to_activate {
            "ifw2"
        } else {
            prep.ean_slot_plan.preserve_key.as_str()
        };
        let Some(fb) = verify_summary
            .entries
            .iter()
            .find(|e| e.key == fallback_key_after)
        else {
            refuse!("EAN fixture read-back lost preserved fallback key {fallback_key_after:?}");
        };
        let mut fb_bytes = vec![0u8; fb.size as usize];
        file.seek(SeekFrom::Start(u64::from(fb.offset)))?;
        file.read_exact(&mut fb_bytes)?;
        if sha256(&fb_bytes) != orig_sha
            || fb.offset != orig_entry.offset
            || fb.payload_crc != orig_entry.payload_crc
        {
            refuse!(
                "EAN fixture read-back detected modification of preserved fallback key {fallback_key_after:?}"
            );
        }
    }

    Ok(verify_summary)
}

/// Write staged artifacts + `stage-plan.json` into `out_dir` and read back
/// every written file to verify SHA-256 receipts.
pub fn write_staging_bundle(out_dir: &Path, prep: &PreparedStage) -> Result<PathBuf> {
    fs::create_dir_all(out_dir)?;
    let mut receipts: Vec<(String, String, usize)> = Vec::new();
    let mut write_verified = |rel: &str, bytes: &[u8]| -> Result<()> {
        let full = out_dir.join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&full, bytes)?;
        let readback = fs::read(&full)?;
        let want = hex(&sha256(bytes));
        let got = hex(&sha256(&readback));
        if want != got {
            refuse!("staging bundle read-back SHA-256 mismatch for {rel}");
        }
        receipts.push((rel.to_string(), want, bytes.len()));
        Ok(())
    };

    for (name, bytes) in sfr_proposed_files(prep) {
        write_verified(&format!("sfr-proposed/{name}"), &bytes)?;
    }
    if let Some(ifw) = &prep.ean_ifw_bundle {
        write_verified("ean/ifw-bundle.bin", ifw)?;
    }
    if let Some(nefw) = &prep.ean_nefw_bundle {
        write_verified("ean/nefw-bundle.bin", nefw)?;
    }
    if let Some(nand) = &prep.nand_snapshot {
        write_verified("nand/fw-payload.bin", &nand.payload)?;
        write_verified("nand/snap-desc.bin", &nand.descriptor)?;
    }
    if !prep.nor_regions.is_empty() {
        for c in prep
            .components
            .iter()
            .filter(|c| c.role == ComponentRole::PrimaryBoot)
        {
            let bytes = c.stitched_img4.as_deref().unwrap_or(&c.raw_bytes);
            let fname = format!("nor/{}.img4", c.manifest_key);
            write_verified(&fname, bytes)?;
        }
    }

    let plan_json = build_plan_json(prep, &receipts);
    let plan_path = out_dir.join("stage-plan.json");
    fs::write(&plan_path, plan_json.to_pretty_string())?;
    Ok(plan_path)
}

fn build_plan_json(prep: &PreparedStage, receipts: &[(String, String, usize)]) -> JsonValue {
    let mut root = BTreeMap::new();
    root.insert("schema_version".into(), JsonValue::Int(1));
    root.insert("live_commit_ready".into(), JsonValue::Bool(false));
    root.insert("target_floor".into(), JsonValue::Str(prep.target_floor.clone()));
    root.insert("ipsw_version".into(), JsonValue::Str(prep.ipsw_version.clone()));
    root.insert("ipsw_build".into(), JsonValue::Str(prep.ipsw_build.clone()));
    root.insert("device_class".into(), JsonValue::Str(prep.device_class.clone()));
    root.insert("variant".into(), JsonValue::Str(prep.variant.clone()));
    root.insert(
        "board_id".into(),
        JsonValue::Str(format!("{:#x}", prep.board_id)),
    );
    root.insert(
        "chip_id".into(),
        JsonValue::Str(format!("{:#x}", prep.chip_id)),
    );
    root.insert(
        "security_domain".into(),
        JsonValue::Str(format!("{:#x}", prep.security_domain)),
    );
    root.insert("personalized".into(), JsonValue::Bool(prep.personalized));
    if let Some(bmh) = &prep.boot_manifest_hash {
        root.insert("boot_manifest_hash".into(), JsonValue::Str(hex_upper(bmh)));
    }

    let backend_str = match prep.facts.adt_storage.as_ref().map(|a| a.boot_backend()) {
        Some(BootBackend::PcieNand { .. }) => "pcie-nand",
        Some(BootBackend::SpiNor(_)) => "spi-nor",
        _ => "unknown",
    };
    root.insert("boot_backend".into(), JsonValue::Str(backend_str.into()));

    let mut ean_obj = BTreeMap::new();
    ean_obj.insert(
        "stage_key".into(),
        JsonValue::Str(prep.ean_slot_plan.stage_key.clone()),
    );
    ean_obj.insert(
        "preserve_key".into(),
        JsonValue::Str(prep.ean_slot_plan.preserve_key.clone()),
    );
    ean_obj.insert(
        "swap_to_activate".into(),
        JsonValue::Bool(prep.ean_slot_plan.swap_to_activate),
    );
    ean_obj.insert(
        "next_ifw_generation".into(),
        JsonValue::Int(i64::from(prep.ean_slot_plan.next_ifw_generation)),
    );
    ean_obj.insert(
        "next_nefw_generation".into(),
        JsonValue::Int(i64::from(prep.ean_slot_plan.next_nefw_generation)),
    );
    if let Some(adt) = &prep.facts.adt_storage
        && let Some(ns) = adt.namespace_by_kind(ANS_NS_EAN)
    {
        ean_obj.insert("adt_nsid".into(), JsonValue::Int(i64::from(ns.nsid)));
    }
    root.insert("ean_plan".into(), JsonValue::Object(ean_obj));

    if let Some(nand) = &prep.nand_snapshot {
        let mut nand_obj = BTreeMap::new();
        nand_obj.insert(
            "total_blocks_4k".into(),
            JsonValue::Int(i64::from(nand.total_blocks_4k)),
        );
        nand_obj.insert(
            "payload_bytes".into(),
            JsonValue::Int(nand.payload.len() as i64),
        );
        nand_obj.insert(
            "image_count".into(),
            JsonValue::Int(nand.entries.len() as i64),
        );
        root.insert("nand_snapshot".into(), JsonValue::Object(nand_obj));
    }

    if !prep.nor_regions.is_empty() {
        let regs: Vec<JsonValue> = prep
            .nor_regions
            .iter()
            .map(|r| {
                let mut m = BTreeMap::new();
                m.insert("start".into(), JsonValue::Str(format!("{:#x}", r.start)));
                m.insert("size".into(), JsonValue::Int(i64::from(r.size)));
                JsonValue::Object(m)
            })
            .collect();
        root.insert("nor_regions".into(), JsonValue::Array(regs));
    }

    let comp_arr: Vec<JsonValue> = prep
        .components
        .iter()
        .map(|c| {
            let mut m = BTreeMap::new();
            m.insert("key".into(), JsonValue::Str(c.manifest_key.clone()));
            m.insert("role".into(), JsonValue::Str(c.role.as_str().into()));
            m.insert("archive_path".into(), JsonValue::Str(c.archive_path.clone()));
            if let Some(tag) = c.tag {
                m.insert(
                    "im4p_tag".into(),
                    JsonValue::Str(String::from_utf8_lossy(&tag).into_owned()),
                );
            }
            m.insert("raw_bytes".into(), JsonValue::Int(c.raw_bytes.len() as i64));
            m.insert(
                "manifest_digest_ok".into(),
                JsonValue::Bool(c.manifest_digest_checked),
            );
            m.insert(
                "ticket_digest_ok".into(),
                JsonValue::Bool(c.ticket_digest_checked),
            );
            m.insert("sha384".into(), JsonValue::Str(c.sha384_hex.clone()));
            JsonValue::Object(m)
        })
        .collect();
    root.insert("components".into(), JsonValue::Array(comp_arr));

    let art_arr: Vec<JsonValue> = receipts
        .iter()
        .map(|(rel, hash, len)| {
            let mut m = BTreeMap::new();
            m.insert("path".into(), JsonValue::Str(rel.clone()));
            m.insert("bytes".into(), JsonValue::Int(*len as i64));
            m.insert("sha256".into(), JsonValue::Str(hash.clone()));
            JsonValue::Object(m)
        })
        .collect();
    root.insert("artifacts".into(), JsonValue::Array(art_arr));

    let gates: Vec<JsonValue> = OPEN_LIVE_COMMIT_GATES
        .iter()
        .map(|g| JsonValue::Str((*g).to_string()))
        .collect();
    root.insert("open_live_commit_gates".into(), JsonValue::Array(gates));

    JsonValue::Object(root)
}

pub fn print_stage_summary(prep: &PreparedStage) {
    println!("sysfw stage (prototype; live hardware writes refused)");
    println!(
        "  target IPSW: macOS {} ({})  class {}  variant {:?}",
        prep.ipsw_version, prep.ipsw_build, prep.device_class, prep.variant
    );
    println!(
        "  hardware identity: board {:#x}  chip {:#x}  sdom {:#x}",
        prep.board_id, prep.chip_id, prep.security_domain
    );
    match prep.facts.adt_storage.as_ref().map(|a| a.boot_backend()) {
        Some(BootBackend::PcieNand {
            fw_nsid,
            fw_bytes,
            combined_images,
        }) => {
            println!(
                "  boot backend (ADT): pcie-nand (nsid {:?}, {:?} bytes, combined_images={combined_images})",
                fw_nsid, fw_bytes
            );
        }
        Some(BootBackend::SpiNor(fw)) => {
            println!(
                "  boot backend (ADT): spi-nor ({} disjoint firmware regions, {} bytes; syscfg={}, anvram={})",
                fw.regions, fw.bytes, fw.has_syscfg, fw.has_anvram
            );
        }
        _ => println!("  boot backend (ADT): not provided (--adt)"),
    }
    println!(
        "  EAN A/B plan: stage -> {} (preserve {}, swap_to_activate={}, next ifw gen={}, next nefw gen={})",
        prep.ean_slot_plan.stage_key,
        prep.ean_slot_plan.preserve_key,
        prep.ean_slot_plan.swap_to_activate,
        prep.ean_slot_plan.next_ifw_generation,
        prep.ean_slot_plan.next_nefw_generation
    );
    println!("  EAN A/B reason: {}", prep.ean_slot_plan.reason);
    println!(
        "  personalization: {}",
        if prep.personalized {
            "IM4M verified and IMG4s stitched"
        } else {
            "offline dry-run (no --apticket; IM4Ps verified against BuildManifest only)"
        }
    );
    println!("  verified firmware payloads ({}):", prep.components.len());
    for c in &prep.components {
        let tag = c
            .tag
            .as_ref()
            .map(|t| String::from_utf8_lossy(t).into_owned())
            .unwrap_or_else(|| "?".into());
        println!(
            "    - {:16} [{}] tag={} {} bytes manifest_dgst={} ticket_dgst={}",
            c.manifest_key,
            c.role.as_str(),
            tag,
            c.raw_bytes.len(),
            c.manifest_digest_checked,
            c.ticket_digest_checked
        );
    }
    if let Some(ifw) = &prep.ean_ifw_bundle {
        println!(
            "  staged EAN ifw bundle: {} bytes (4 KiB aligned)",
            ifw.len()
        );
    }
    if let Some(nefw) = &prep.ean_nefw_bundle {
        println!(
            "  staged EAN nefw bundle: {} bytes (4 KiB aligned)",
            nefw.len()
        );
    }
    if let Some(nand) = &prep.nand_snapshot {
        println!(
            "  staged PCIe NAND 0x0e snapshot: {} images, {} 4 KiB blocks ({} bytes) + 4 KiB v1 descriptor",
            nand.entries.len(),
            nand.total_blocks_4k,
            nand.payload.len()
        );
    }
    println!("  open gates before live Mac writes:");
    for gate in OPEN_LIVE_COMMIT_GATES {
        println!("    - {gate}");
    }
}

pub fn run(args: &StageArgs) -> Result<Verdict> {
    let prep = prepare_stage(args)?;
    let _ = sysfw::print_status(&prep.facts, &prep.target_floor);
    print_stage_summary(&prep);

    if let Some(out_dir) = args.output.as_deref() {
        let plan_path = write_staging_bundle(out_dir, &prep)?;
        println!(
            "  staging bundle written and read-back verified: {}",
            plan_path.display()
        );
    }
    if let Some(isc_img) = args.stage_isc_image.as_deref() {
        let written = stage_isc_image_fixture(isc_img, &prep)?;
        println!(
            "  iSCPreboot fixture staged ({} files under SFR/proposed, read-back verified): {}",
            written.len(),
            isc_img.display()
        );
    }
    if let Some(ean_img) = args.stage_ean_image.as_deref() {
        let after = stage_ean_image_fixture(ean_img, &prep, args.swap_ean)?;
        let keys: Vec<&str> = after.entries.iter().map(|e| e.key.as_str()).collect();
        println!(
            "  EAN fixture staged (header CRC ok, swap={}, keys: {}): {}",
            args.swap_ean,
            keys.join(", "),
            ean_img.display()
        );
    }
    Ok(prep.verdict)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::image4::tests::{boolean, im4m, im4p, int_u64};
    use crate::zip::tests::archive as build_zip;

    fn tmp_dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "aurora-stub-sysfw-stage-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn build_adt_node(name: &str, props: &[(&str, &[u8])], children: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        let nprops = (props.len() + 1) as u32;
        out.extend_from_slice(&nprops.to_le_bytes());
        out.extend_from_slice(&(children.len() as u32).to_le_bytes());
        let push_prop = |buf: &mut Vec<u8>, k: &str, v: &[u8]| {
            let mut key = [0u8; 32];
            key[..k.len()].copy_from_slice(k.as_bytes());
            buf.extend_from_slice(&key);
            buf.extend_from_slice(&(v.len() as u32).to_le_bytes());
            buf.extend_from_slice(v);
            let pad = (4 - (v.len() & 3)) & 3;
            buf.extend_from_slice(&vec![0u8; pad]);
        };
        let mut nval = name.as_bytes().to_vec();
        nval.push(0);
        push_prop(&mut out, "name", &nval);
        for (k, v) in props {
            push_prop(&mut out, k, v);
        }
        for c in children {
            out.extend_from_slice(c);
        }
        out
    }

    fn ns_bytes(entries: &[(u32, u32, u32)]) -> Vec<u8> {
        entries
            .iter()
            .flat_map(|&(nsid, kind, blocks)| {
                nsid.to_le_bytes()
                    .into_iter()
                    .chain(kind.to_le_bytes())
                    .chain(blocks.to_le_bytes())
            })
            .collect()
    }

    fn nor_regs(ranges: &[(u32, u32)]) -> Vec<u8> {
        ranges
            .iter()
            .flat_map(|&(s, n)| s.to_le_bytes().into_iter().chain(n.to_le_bytes()))
            .collect()
    }

    fn synthetic_nand_adt() -> Vec<u8> {
        let ns = ns_bytes(&[
            (1, 0x01, 0),
            (2, sysfw::ANS_NS_FW_BOOT, 0x800),
            (3, 0x08, 0x300),
            (4, sysfw::ANS_NS_EAN, 0x8000),
        ]);
        build_adt_node(
            "device-tree",
            &[],
            &[
                build_adt_node(
                    "defaults",
                    &[
                        ("pcie-nand-boot-supported", &[]),
                        ("snap-has-combined-images", &[]),
                        ("ean-storage-present", &[]),
                    ],
                    &[],
                ),
                build_adt_node(
                    "arm-io",
                    &[],
                    &[build_adt_node("ans", &[("namespaces", &ns)], &[])],
                ),
            ],
        )
    }

    fn synthetic_nor_adt() -> Vec<u8> {
        let ns = ns_bytes(&[(1, 0x01, 0), (2, 0x08, 0x300), (3, sysfw::ANS_NS_EAN, 0x8000)]);
        let fw = nor_regs(&[(0, 0x20000), (0x20000, 0x2c0000), (0x2e0000, 0x2c0000)]);
        let syscfg = nor_regs(&[(0x5a0000, 0x40000)]);
        let anvram = nor_regs(&[(0x600000, 0x100000)]);
        build_adt_node(
            "device-tree",
            &[],
            &[
                build_adt_node("defaults", &[("ean-storage-present", &[])], &[]),
                build_adt_node(
                    "arm-io",
                    &[],
                    &[
                        build_adt_node("ans", &[("namespaces", &ns)], &[]),
                        build_adt_node(
                            "spi0",
                            &[],
                            &[build_adt_node(
                                "spinor",
                                &[],
                                &[
                                    build_adt_node("firmware", &[("reg", &fw)], &[]),
                                    build_adt_node("syscfg", &[("reg", &syscfg)], &[]),
                                    build_adt_node("anvram", &[("reg", &anvram)], &[]),
                                ],
                            )],
                        ),
                    ],
                ),
            ],
        )
    }

    struct FixtureSet {
        ipsw_path: PathBuf,
        ticket_path: PathBuf,
        ticket_bytes: Vec<u8>,
        isc_path: PathBuf,
        ean_path: PathBuf,
        old_sfr_ticket_sha384: [u8; 48],
    }

    fn make_isc_fixture(path: &Path, version: &str, build: &str, ticket: &[u8]) {
        use apfuse_core::nx::NX_DEFAULT_BLOCK_SIZE;
        use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

        let size: u64 = 16 * 1024 * 1024;
        {
            let f = File::create(path).unwrap();
            f.set_len(size).unwrap();
        }
        let dev = stub::open_device(path, true).unwrap();
        let mut preboot = VolumeOptions::new("iSCPreboot");
        preboot.role = VolumeRole::PREBOOT;
        let cx = format_container(
            Arc::clone(&dev),
            FormatOptions {
                block_size: NX_DEFAULT_BLOCK_SIZE,
                block_count: None,
                uuid: None,
                max_file_systems: Some(4),
                initial_volume: Some(preboot),
            },
        )
        .unwrap();
        let mut xart = VolumeOptions::new("xART");
        xart.role = VolumeRole::XART;
        let (_, cx) = create_volume(&cx, xart).unwrap();
        let oid = cx.volume_slots()[0].1;
        let ops = vec![
            Op::Mkdir { path: "SFR".into() },
            Op::Mkdir {
                path: "SFR/current".into(),
            },
            Op::Write {
                path: "SFR/current/SystemVersion.plist".into(),
                content: Content::Bytes(build_system_version_plist(version, build)),
                mode: 0o644,
            },
            Op::Write {
                path: "SFR/current/apticket.der".into(),
                content: Content::Bytes(ticket.to_vec()),
                mode: 0o644,
            },
        ];
        edit::apply_volume_as(&dev, &cx, Role::Preboot, oid, &ops, ROOT_WHEEL).unwrap();
    }

    fn make_ean_fixture(
        path: &Path,
        ifw1_hash: &[u8],
        ifw1_gen: u32,
        ifw2_hash: &[u8],
        ifw2_gen: u32,
    ) {
        let total_bytes: u32 = 1024 * 1024; // 1 MiB fixture image
        let mut img = vec![0u8; total_bytes as usize];
        let b1 = build_ean_inner_bundle(ifw1_gen, ifw1_hash, &[b"OLD-IFW1-IMG4"]).unwrap();
        let b2 = build_ean_inner_bundle(ifw2_gen, ifw2_hash, &[b"OLD-IFW2-IMG4"]).unwrap();
        let off1 = EAN_HEADER_LEN as u32;
        let off2 = off1 + b1.len() as u32;
        img[off1 as usize..off1 as usize + b1.len()].copy_from_slice(&b1);
        img[off2 as usize..off2 as usize + b2.len()].copy_from_slice(&b2);
        let entries = vec![
            EanEntry {
                key: "ifw1".into(),
                offset: off1,
                size: b1.len() as u32,
                generation: 3,
                payload_crc: crc32(0, &b1),
            },
            EanEntry {
                key: "ifw2".into(),
                offset: off2,
                size: b2.len() as u32,
                generation: 2,
                payload_crc: crc32(0, &b2),
            },
        ];
        let hdr = encode_ean_header(total_bytes, off2 + b2.len() as u32, &entries).unwrap();
        img[..EAN_HEADER_LEN].copy_from_slice(&hdr);
        fs::write(path, img).unwrap();
    }

    fn build_full_fixture(dir: &Path, version: &str, build: &str, ota_layout: bool) -> FixtureSet {
        let llb = im4p(b"illb", b"new-llb-boot-payload");
        let ean_fw = im4p(b"ibot", b"new-ean-iboot-payload");
        let nefw = im4p(b"logo", b"new-nonessential-logo");
        let sep = im4p(b"sepi", b"new-sep-os-firmware");

        let d_llb = sha384(&llb);
        let d_ean = sha384(&ean_fw);
        let d_nefw = sha384(&nefw);
        let d_sep = sha384(&sep);

        let entry = |path: &str, digest: &[u8; 48], flag: Option<&str>| -> PlistValue {
            let mut info = vec![("Path".into(), PlistValue::String(path.into()))];
            if let Some(f) = flag {
                info.push((f.into(), PlistValue::Bool(true)));
            }
            PlistValue::Dict(vec![
                ("Digest".into(), PlistValue::Data(digest.to_vec())),
                ("Trusted".into(), PlistValue::Bool(true)),
                ("Info".into(), PlistValue::Dict(info)),
            ])
        };

        let manifest_plist = PlistValue::Dict(vec![
            ("ProductVersion".into(), PlistValue::String(version.into())),
            (
                "ProductBuildVersion".into(),
                PlistValue::String(build.into()),
            ),
            (
                "BuildIdentities".into(),
                PlistValue::Array(vec![PlistValue::Dict(vec![
                    ("ApBoardID".into(), PlistValue::String("0x0A".into())),
                    ("ApChipID".into(), PlistValue::String("0x8140".into())),
                    ("ApSecurityDomain".into(), PlistValue::String("0x01".into())),
                    (
                        "Ap,OSLongVersion".into(),
                        PlistValue::String("27.2.1.0.0,0".into()),
                    ),
                    (
                        "Info".into(),
                        PlistValue::Dict(vec![
                            ("RestoreBehavior".into(), PlistValue::String("Update".into())),
                            (
                                "Variant".into(),
                                PlistValue::String("Customer Upgrade Install (IPSW)".into()),
                            ),
                            ("DeviceClass".into(), PlistValue::String("j700ap".into())),
                        ]),
                    ),
                    (
                        "Manifest".into(),
                        PlistValue::Dict(vec![
                            (
                                "LLB".into(),
                                entry(
                                    "Firmware/all_flash/LLB.j700.RELEASE.im4p",
                                    &d_llb,
                                    Some("IsFirmwarePayload"),
                                ),
                            ),
                            (
                                "iBoot".into(),
                                entry(
                                    "Firmware/all_flash/iBoot.j700.RELEASE.im4p",
                                    &d_ean,
                                    Some("IsiBootEANFirmware"),
                                ),
                            ),
                            (
                                "AppleLogo".into(),
                                entry(
                                    "Firmware/all_flash/applelogo.im4p",
                                    &d_nefw,
                                    Some("IsiBootNonEssentialFirmware"),
                                ),
                            ),
                            (
                                "SEP".into(),
                                entry("Firmware/all_flash/sep-firmware.j700.RELEASE.im4p", &d_sep, None),
                            ),
                        ]),
                    ),
                ])]),
            ),
        ]);
        let manifest_bytes = plist::to_xml(&manifest_plist);
        let pfx = if ota_layout { "AssetData/boot/" } else { "" };
        let bm_path = format!("{pfx}BuildManifest.plist");
        let p_llb = format!("{pfx}Firmware/all_flash/LLB.j700.RELEASE.im4p");
        let p_ean = format!("{pfx}Firmware/all_flash/iBoot.j700.RELEASE.im4p");
        let p_nefw = format!("{pfx}Firmware/all_flash/applelogo.im4p");
        let p_sep = format!("{pfx}Firmware/all_flash/sep-firmware.j700.RELEASE.im4p");
        let zip_bytes = build_zip(&[
            (bm_path.as_str(), &manifest_bytes, 0),
            (p_llb.as_str(), &llb, 0),
            (p_ean.as_str(), &ean_fw, 0),
            (p_nefw.as_str(), &nefw, 0),
            (p_sep.as_str(), &sep, 0),
        ]);
        let ipsw_path = dir.join("test.ipsw");
        fs::write(&ipsw_path, zip_bytes).unwrap();

        let ecid = 0x0012_3456_789a_bcde_u64;
        let old_ticket = im4m(
            &[
                (b"ECID", int_u64(ecid)),
                (b"BORD", int_u64(0x0a)),
                (b"CHIP", int_u64(0x8140)),
                (b"SDOM", int_u64(1)),
                (b"CPRO", boolean(true)),
                (b"CSEC", boolean(true)),
            ],
            &[],
        );
        let old_sfr_ticket_sha384 = sha384(&old_ticket);
        let isc_path = dir.join("isc.img");
        make_isc_fixture(&isc_path, "26.6.2", "25F50", &old_ticket);

        let new_ticket = im4m(
            &[
                (b"ECID", int_u64(ecid)),
                (b"BORD", int_u64(0x0a)),
                (b"CHIP", int_u64(0x8140)),
                (b"SDOM", int_u64(1)),
                (b"CPRO", boolean(true)),
                (b"CSEC", boolean(true)),
            ],
            &[
                (b"illb", d_llb),
                (b"ibot", d_ean),
                (b"logo", d_nefw),
                (b"sepi", d_sep),
            ],
        );
        let ticket_path = dir.join("new.im4m");
        fs::write(&ticket_path, &new_ticket).unwrap();

        let ean_path = dir.join("ean.img");
        make_ean_fixture(&ean_path, &old_sfr_ticket_sha384, 5, &[0x99; 48], 4);

        FixtureSet {
            ipsw_path,
            ticket_path,
            ticket_bytes: new_ticket,
            isc_path,
            ean_path,
            old_sfr_ticket_sha384,
        }
    }

    #[test]
    fn nand_full_stage_bundle_isc_and_ean_swap_round_trip() {
        let dir = tmp_dir("nand-full");
        let fx = build_full_fixture(&dir, "27.2.1", "26B131", false);
        let adt_path = dir.join("neo.adt");
        fs::write(&adt_path, synthetic_nand_adt()).unwrap();
        let out_dir = dir.join("staged-bundle");

        let args = StageArgs {
            isc: Some(fx.isc_path.clone()),
            disk: None,
            adt: Some(adt_path),
            ean: Some(fx.ean_path.clone()),
            target: Some("27.2".into()),
            ipsw: fx.ipsw_path.to_str().unwrap().into(),
            device_class: None,
            board_id: None,
            chip_id: None,
            apticket: Some(fx.ticket_path.clone()),
            allow_same_version: false,
            output: Some(out_dir.clone()),
            stage_isc_image: Some(fx.isc_path.clone()),
            stage_ean_image: Some(fx.ean_path.clone()),
            swap_ean: true,
        };

        let verdict = run(&args).unwrap();
        assert_eq!(verdict, Verdict::Below);

        // Verify stage-plan.json receipts and open gates.
        let plan_text = fs::read_to_string(out_dir.join("stage-plan.json")).unwrap();
        let parsed = crate::json::parse(&plan_text).unwrap();
        assert_eq!(parsed.get("live_commit_ready").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(parsed.str_field("boot_backend"), Some("pcie-nand"));
        assert_eq!(parsed.str_field("ipsw_version"), Some("27.2.1"));
        assert_eq!(
            parsed.get("ean_plan").and_then(|v| v.str_field("stage_key")),
            Some("ifw2")
        );
        assert_eq!(
            parsed
                .get("ean_plan")
                .and_then(|v| v.get("next_ifw_generation"))
                .and_then(JsonValue::as_u64),
            Some(6)
        );
        // Verify NAND 0x0e snapshot descriptor wire layout.
        let desc = fs::read(out_dir.join("nand/snap-desc.bin")).unwrap();
        assert_eq!(desc.len(), NAND_DESC_LEN);
        assert_eq!(u32::from_le_bytes(desc[0..4].try_into().unwrap()), 1);
        assert_eq!(desc[8], 1); // 1 primary boot image (LLB)
        assert_eq!(u16::from_le_bytes(desc[4..6].try_into().unwrap()), 4); // 16 KiB = 4 * 4 KiB

        // Verify iSCPreboot fixture now reports pending SFR/proposed -> Inconsistent.
        let mut after_facts = Facts::default();
        sysfw::read_isc(&mut after_facts, &fx.isc_path).unwrap();
        assert_eq!(after_facts.sfr.as_ref().unwrap().version, "26.6.2");
        assert!(after_facts.has_pending_sfr_proposed());
        assert_eq!(after_facts.verdict("27.2"), Verdict::Inconsistent);
        assert!(after_facts.sfr_proposed.contains(&"sep-firmware.img4".to_string()));
        assert!(after_facts.sfr_proposed.contains(&"apticket.der".to_string()));

        // A second stage run against the same iSCPreboot must refuse the pending SFR/proposed.
        assert!(prepare_stage(&args).is_err());

        // Verify EAN A/B swap: new bundle is now in ifw1, original booted bundle preserved in ifw2.
        let ean_after = sysfw::read_ean_summary(&fx.ean_path).unwrap();
        assert_eq!(ean_after.header_crc_valid, Some(true));
        let e1 = ean_after.entries.iter().find(|e| e.key == "ifw1").unwrap();
        let e2 = ean_after.entries.iter().find(|e| e.key == "ifw2").unwrap();
        let ean_bytes = fs::read(&fx.ean_path).unwrap();
        let h1 = parse_ean_inner_header(&ean_bytes[e1.offset as usize..(e1.offset + e1.size) as usize]).unwrap();
        let h2 = parse_ean_inner_header(&ean_bytes[e2.offset as usize..(e2.offset + e2.size) as usize]).unwrap();
        assert_eq!(h1.generation, 6);
        assert_eq!(h1.boot_manifest_hash, sha384(&fx.ticket_bytes).to_vec());
        assert_eq!(h2.generation, 5);
        assert_eq!(h2.boot_manifest_hash, fx.old_sfr_ticket_sha384.to_vec());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fallback_boot_targets_ifw1_instead_of_overwriting_booted_ifw2() {
        let dir = tmp_dir("ean-fallback");
        let fx = build_full_fixture(&dir, "27.2.1", "26B131", true); // Also exercises SFR OTA layout
        // Simulate a fallback boot: ifw2 holds the currently booted SFR hash!
        make_ean_fixture(&fx.ean_path, &[0x11; 48], 6, &fx.old_sfr_ticket_sha384, 5);
        let adt_path = dir.join("nor.adt");
        fs::write(&adt_path, synthetic_nor_adt()).unwrap();

        let args = StageArgs {
            isc: Some(fx.isc_path.clone()),
            disk: None,
            adt: Some(adt_path),
            ean: Some(fx.ean_path.clone()),
            target: Some("27.2".into()),
            ipsw: fx.ipsw_path.to_str().unwrap().into(),
            device_class: None,
            board_id: None,
            chip_id: None,
            apticket: Some(fx.ticket_path.clone()),
            allow_same_version: false,
            output: None,
            stage_isc_image: None,
            stage_ean_image: Some(fx.ean_path.clone()),
            swap_ean: true,
        };
        let prep = prepare_stage(&args).unwrap();
        assert_eq!(prep.ean_slot_plan.stage_key, "ifw1");
        assert_eq!(prep.ean_slot_plan.preserve_key, "ifw2");
        assert!(!prep.ean_slot_plan.swap_to_activate);
        assert_eq!(prep.ean_slot_plan.next_ifw_generation, 7);
        assert_eq!(prep.nor_regions.len(), 3);
        assert!(prep.nand_snapshot.is_none());

        // Staging preserves booted ifw2 intact and writes new generation 7 into ifw1.
        stage_ean_image_fixture(&fx.ean_path, &prep, true).unwrap();
        let after = sysfw::read_ean_summary(&fx.ean_path).unwrap();
        let e1 = after.entries.iter().find(|e| e.key == "ifw1").unwrap();
        let e2 = after.entries.iter().find(|e| e.key == "ifw2").unwrap();
        let bytes = fs::read(&fx.ean_path).unwrap();
        let h1 = parse_ean_inner_header(&bytes[e1.offset as usize..(e1.offset + e1.size) as usize]).unwrap();
        let h2 = parse_ean_inner_header(&bytes[e2.offset as usize..(e2.offset + e2.size) as usize]).unwrap();
        assert_eq!(h1.generation, 7);
        assert_eq!(h2.generation, 5);
        assert_eq!(h2.boot_manifest_hash, fx.old_sfr_ticket_sha384.to_vec());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refuses_downgrade_same_version_bad_digest_and_non_regular_files() {
        let dir = tmp_dir("refusals");
        let fx = build_full_fixture(&dir, "26.6.2", "25F50", false);
        let base = StageArgs {
            isc: Some(fx.isc_path.clone()),
            disk: None,
            adt: None,
            ean: None,
            target: Some("26.6".into()),
            ipsw: fx.ipsw_path.to_str().unwrap().into(),
            device_class: None,
            board_id: None,
            chip_id: None,
            apticket: None,
            allow_same_version: false,
            output: None,
            stage_isc_image: None,
            stage_ean_image: None,
            swap_ean: false,
        };
        // Same-version refused without --allow-same-version.
        assert!(prepare_stage(&base).is_err());
        let mut reapply = base.clone();
        reapply.allow_same_version = true;
        assert!(prepare_stage(&reapply).is_ok());

        // Downgrade refused even with --allow-same-version.
        let old_dir = dir.join("old");
        fs::create_dir_all(&old_dir).unwrap();
        let older = build_full_fixture(&old_dir, "26.2", "25C56", false);
        let mut downgrade = reapply.clone();
        downgrade.ipsw = older.ipsw_path.to_str().unwrap().into();
        downgrade.target = Some("26.0".into());
        assert!(prepare_stage(&downgrade).is_err());

        // Non-regular files (directories, symlinks, /dev/null) refused for fixture writers.
        assert!(require_regular_file(&dir, "--stage-ean-image").is_err());
        assert!(require_regular_file(Path::new("/dev/null"), "--stage-ean-image").is_err());
        let link = dir.join("ean.link");
        std::os::unix::fs::symlink(&fx.ean_path, &link).unwrap();
        assert!(require_regular_file(&link, "--stage-ean-image").is_err());

        // Tampered ticket ECID refused.
        let wrong_ecid = im4m(
            &[
                (b"ECID", int_u64(0xdead_beef)),
                (b"BORD", int_u64(0x0a)),
                (b"CHIP", int_u64(0x8140)),
                (b"SDOM", int_u64(1)),
                (b"CPRO", boolean(true)),
                (b"CSEC", boolean(true)),
            ],
            &[],
        );
        let bad_ticket = dir.join("wrong-ecid.im4m");
        fs::write(&bad_ticket, wrong_ecid).unwrap();
        let mut bad_t = reapply.clone();
        bad_t.apticket = Some(bad_ticket);
        assert!(prepare_stage(&bad_t).is_err());

        // Tampered ticket component DGST refused.
        let wrong_dgst = im4m(
            &[
                (b"ECID", int_u64(0x0012_3456_789a_bcde)),
                (b"BORD", int_u64(0x0a)),
                (b"CHIP", int_u64(0x8140)),
                (b"SDOM", int_u64(1)),
                (b"CPRO", boolean(true)),
                (b"CSEC", boolean(true)),
            ],
            &[(b"illb", [0xaa; 48])],
        );
        let bad_dgst_path = dir.join("wrong-dgst.im4m");
        fs::write(&bad_dgst_path, wrong_dgst).unwrap();
        let mut bad_d = reapply.clone();
        bad_d.apticket = Some(bad_dgst_path);
        assert!(prepare_stage(&bad_d).is_err());

        // Tampered archive member payload failing BuildManifest Digest refused.
        let bad_zip = build_zip(&[
            (
                "BuildManifest.plist",
                &plist::to_xml(&PlistValue::Dict(vec![
                    ("ProductVersion".into(), PlistValue::String("27.2.1".into())),
                    (
                        "ProductBuildVersion".into(),
                        PlistValue::String("26B131".into()),
                    ),
                    (
                        "BuildIdentities".into(),
                        PlistValue::Array(vec![PlistValue::Dict(vec![
                            ("ApBoardID".into(), PlistValue::String("0x0A".into())),
                            ("ApChipID".into(), PlistValue::String("0x8140".into())),
                            (
                                "Info".into(),
                                PlistValue::Dict(vec![
                                    (
                                        "RestoreBehavior".into(),
                                        PlistValue::String("Update".into()),
                                    ),
                                    ("DeviceClass".into(), PlistValue::String("j700ap".into())),
                                ]),
                            ),
                            (
                                "Manifest".into(),
                                PlistValue::Dict(vec![(
                                    "LLB".into(),
                                    PlistValue::Dict(vec![
                                        ("Digest".into(), PlistValue::Data(vec![0x42; 48])),
                                        (
                                            "Info".into(),
                                            PlistValue::Dict(vec![
                                                (
                                                    "Path".into(),
                                                    PlistValue::String("LLB.im4p".into()),
                                                ),
                                                (
                                                    "IsFirmwarePayload".into(),
                                                    PlistValue::Bool(true),
                                                ),
                                            ]),
                                        ),
                                    ]),
                                )]),
                            ),
                        ])]),
                    ),
                ])),
                0,
            ),
            ("LLB.im4p", &im4p(b"illb", b"tampered-llb"), 0),
        ]);
        let bad_ipsw = dir.join("tampered.ipsw");
        fs::write(&bad_ipsw, bad_zip).unwrap();
        let mut bad_m = reapply;
        bad_m.ipsw = bad_ipsw.to_str().unwrap().into();
        assert!(prepare_stage(&bad_m).is_err());

        // Corrupt EAN directory CRC-32 refused before staging.
        let mut corrupt_ean = fs::read(&fx.ean_path).unwrap();
        corrupt_ean[EAN_CRC_OFFSET] ^= 0xff;
        let corrupt_ean_path = dir.join("corrupt-ean.img");
        fs::write(&corrupt_ean_path, corrupt_ean).unwrap();
        let mut bad_e = base;
        bad_e.allow_same_version = true;
        bad_e.ean = Some(corrupt_ean_path);
        assert!(prepare_stage(&bad_e).is_err());

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn nand_snapshot_alignment_and_capacity_bounds() {
        let img1 = vec![0xa5u8; 5000]; // rounds up to 16 KiB = 4 blocks
        let img2 = vec![0x5au8; 20_000]; // rounds up to 32 KiB = 8 blocks
        let snap = build_nand_snapshot(&[(1, &img1), (2, &img2)], Some(8 * 1024 * 1024)).unwrap();
        assert_eq!(snap.total_blocks_4k, 12);
        assert_eq!(snap.payload.len(), 12 * 4096);
        assert_eq!(snap.entries.len(), 2);
        assert_eq!(
            snap.entries[0],
            NandSnapEntry {
                snapshot_id: 1,
                start_block_4k: 0,
                block_count_4k: 4,
            }
        );
        assert_eq!(
            snap.entries[1],
            NandSnapEntry {
                snapshot_id: 2,
                start_block_4k: 4,
                block_count_4k: 8,
            }
        );
        // Oversized payload vs namespace capacity refused.
        assert!(build_nand_snapshot(&[(1, &img1), (2, &img2)], Some(8 * 4096)).is_err());
        // Empty image list refused.
        assert!(build_nand_snapshot(&[], Some(8 * 1024 * 1024)).is_err());
    }
}
