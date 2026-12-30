// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! `sysfw status` and `sysfw plan`: what system firmware a Mac runs, whether
//! it is new enough for a stub of a given macOS, and the steps that would
//! raise it. Both only read; this module has no write path.
//!
//! System firmware is what the Mac boots before any OS: LLB and the system
//! iBoot (iBoot1) on SPI NOR or PCIe NAND (ANS namespace type `0x0e`),
//! auxiliary boot/FDR firmware in ANS EAN (namespace type `0x0d`), plus the
//! records iSCPreboot keeps about the release that wrote them (`SFR/current`)
//! and about the system recoveryOS (`SystemRecovery/<nsih>`). A stub's macOS
//! must not be newer than it (`create` and `policy` refuse that). Only Apple's
//! restore/update flow writes it today; `plan` lays out the routes we know and
//! which of them are proven.
//!
//! Sources, most trusted first: iSCPreboot `SFR/current/SystemVersion.plist`
//! (what the last firmware update recorded), then the running system's
//! `system-fw-version` properties in `/proc/device-tree/chosen` (from
//! the ADT at this boot). A disagreement is reported, never resolved
//! silently.

use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use apfuse_fs::{Container, Volume};

use crate::error::{Result, refuse};
use crate::firmware::{parse_iboot_version, parse_version_parts, version_gt};
use crate::plist::{self, Value};
use crate::stub;

/// The macOS release every fleet stub is pinned to; the default `--target`.
/// A version policy, not a hardware gate: any Mac below it gets the same plan.
pub const DEFAULT_TARGET: &str = "27.2";

/// Exit status of `sysfw status` when the firmware is below the target.
pub const EXIT_BELOW: u8 = 3;
/// Exit status when no source names the system firmware version.
pub const EXIT_UNKNOWN: u8 = 4;
/// Exit status when iSCPreboot and the running system disagree.
pub const EXIT_INCONSISTENT: u8 = 5;

pub struct Args {
    pub action: String,
    pub isc: Option<PathBuf>,
    pub target: Option<String>,
    pub route: Option<String>,
    pub ipsw: Option<String>,
    /// Whole disk (block device) or GPT disk image, read only.
    pub disk: Option<PathBuf>,
    /// Apple Device Tree binary (defaults to `/sys/firmware/apple/adt`).
    pub adt: Option<PathBuf>,
}

/// Default read-only ADT path exported by `drivers/soc/apple/adt-sysfs.c`.
pub const DEFAULT_ADT_PATH: &str = "/sys/firmware/apple/adt";

/// ANS NVMe namespace kind from ADT `/arm-io/ans/namespaces`.
pub const ANS_NS_EAN: u32 = 0x0d;
pub const ANS_NS_FW_BOOT: u32 = 0x0e;

/// One entry from ADT `/arm-io/ans/namespaces` (12-byte LE tuple).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnsNamespace {
    pub nsid: u32,
    pub kind: u32,
    /// Namespace size in 4 KiB blocks (0 for the main storage namespace).
    pub blocks_4k: u32,
}

impl AnsNamespace {
    pub fn bytes(self) -> u64 {
        u64::from(self.blocks_4k) * 4096
    }
}

/// Boot-firmware storage backend selected purely from ADT properties.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootBackend {
    /// `/defaults/pcie-nand-boot-supported` is present; iBoot1/LLB lives in
    /// the ANS `0x0e` namespace rather than SPI NOR.
    PcieNand {
        fw_nsid: Option<u32>,
        fw_bytes: Option<u64>,
        combined_images: bool,
    },
    /// `/defaults/pcie-nand-boot-supported` is absent and `spinor/firmware`
    /// defines one or more firmware regions. No active slot is implied.
    SpiNor(NorFirmware),
    /// ADT did not expose enough properties to classify the backend.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NorFirmware {
    regions: usize,
    bytes: u64,
    has_syscfg: bool,
    has_anvram: bool,
}

/// Boot-firmware storage facts parsed from a binary Apple Device Tree.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AdtStorage {
    pub pcie_nand_boot: bool,
    pub snap_has_combined_images: bool,
    pub ean_storage_present: bool,
    pub nor_firmware: Option<NorFirmware>,
    pub ans_namespaces: Vec<AnsNamespace>,
}

impl AdtStorage {
    pub fn boot_backend(&self) -> BootBackend {
        if self.pcie_nand_boot {
            let fw = self.namespace_by_kind(ANS_NS_FW_BOOT);
            BootBackend::PcieNand {
                fw_nsid: fw.map(|n| n.nsid),
                fw_bytes: fw.map(|n| n.bytes()),
                combined_images: self.snap_has_combined_images,
            }
        } else if let Some(fw) = self.nor_firmware {
            BootBackend::SpiNor(fw)
        } else {
            BootBackend::Unknown
        }
    }

    pub fn namespace_by_kind(&self, kind: u32) -> Option<AnsNamespace> {
        self.ans_namespaces.iter().copied().find(|n| n.kind == kind)
    }
}

/// One key directory entry from an ANS EAN (`0x0d`) namespace header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EanEntry {
    pub key: String,
    pub offset: u32,
    pub size: u32,
    pub generation: u32,
}

/// Read-only summary of an ANS EAN (`0x0d`) superblock and key directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EanSummary {
    pub version: u32,
    pub total_bytes: u32,
    pub used_bytes: u32,
    pub entries: Vec<EanEntry>,
}

/// A release record: `ProductVersion` and `ProductBuildVersion`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub build: String,
}

/// One MTD partition of the SPI NOR, from sysfs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mtd {
    pub dev: String,
    pub name: String,
    pub size: u64,
    pub writable: bool,
}

/// Everything `status` reports.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub chosen_error: Option<String>,
    pub chosen_system_fw: Option<String>,
    pub chosen_iboot1: Option<String>,
    pub chosen_os_fw: Option<String>,
    pub chosen_iboot2: Option<String>,
    pub sfr: Option<Release>,
    pub system_recovery: Vec<Release>,
    /// `(board, chip)` from `SFR/current/apticket.der`.
    pub identity: Option<(u64, u64)>,
    pub nor: Vec<Mtd>,
    /// Why iSCPreboot could not be read, when it was named but failed.
    pub isc_error: Option<String>,
    /// The system recoveryOS container, when a disk was named (`--disk`).
    pub recovery_container: Option<RecoveryContainer>,
    /// Why the disk's GPT could not be read, when it was named but failed.
    pub disk_error: Option<String>,
    /// Boot-firmware storage backend and ANS namespaces from the ADT.
    pub adt_storage: Option<AdtStorage>,
    /// Why an explicitly named `--adt` could not be read or parsed.
    pub adt_error: Option<String>,
    /// Matched Linux block device name for the ANS `0x0e` FW/Boot namespace.
    pub fw_block_dev: Option<String>,
    /// Matched Linux block device name for the ANS `0x0d` EAN namespace.
    pub ean_block_dev: Option<String>,
    /// Read-only EAN superblock + key summary from `ean_block_dev`.
    pub ean_summary: Option<EanSummary>,
    /// Why EAN header read/parse failed when the block device was found.
    pub ean_error: Option<String>,
}

/// Whether the disk has the partition Apple's restore writes the system
/// recoveryOS into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryContainer {
    Present { number: u32, bytes: u64 },
    Absent,
}

/// GPT type of the system recoveryOS container (`Apple_APFS_Recovery`,
/// 52637672-7900-11AA-AA11-00306543ECAC), in GPT wire byte order.
const RECOVERY_CONTAINER_TYPE: [u8; 16] = [
    0x72, 0x76, 0x63, 0x52, 0x00, 0x79, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac,
];

/// Find the recoveryOS container in the GPT of `disk`: a regular file is
/// scanned as a disk image, a block device with its logical sector size from
/// sysfs. Opened read only.
pub fn read_recovery_container(disk: &Path) -> Result<RecoveryContainer> {
    let dev = Arc::new(apfuse_fs::FileDevice::open(disk, true)?);
    let map = if std::fs::metadata(disk)?.is_file() {
        apfuse_fs::partition::Gpt::read_image(dev)?
    } else {
        read_block_gpt(dev, disk)?
    };
    let Some(map) = map else {
        refuse!(
            "{} has no GPT; name the whole disk, not a partition",
            disk.display()
        );
    };
    Ok(recovery_container_of(
        map.partitions()
            .iter()
            .map(|p| (p.number, p.type_guid, p.length)),
    ))
}

/// The first `(number, type GUID, length in bytes)` entry of the
/// recoveryOS container type.
pub fn recovery_container_of(
    entries: impl IntoIterator<Item = (u32, [u8; 16], u64)>,
) -> RecoveryContainer {
    entries
        .into_iter()
        .find(|(_, ty, _)| *ty == RECOVERY_CONTAINER_TYPE)
        .map_or(RecoveryContainer::Absent, |(number, _, bytes)| {
            RecoveryContainer::Present { number, bytes }
        })
}

#[cfg(target_os = "linux")]
fn read_block_gpt(
    dev: Arc<apfuse_fs::FileDevice>,
    disk: &Path,
) -> Result<Option<apfuse_fs::partition::Gpt>> {
    Ok(apfuse_fs::partition::Gpt::read_disk(
        dev,
        logical_sector_size(disk)?,
    )?)
}

#[cfg(not(target_os = "linux"))]
fn read_block_gpt(
    _dev: Arc<apfuse_fs::FileDevice>,
    disk: &Path,
) -> Result<Option<apfuse_fs::partition::Gpt>> {
    refuse!(
        "{}: block devices are read on Linux only; give a disk image",
        disk.display()
    )
}

#[cfg(target_os = "linux")]
fn logical_sector_size(disk: &Path) -> Result<usize> {
    let canon = std::fs::canonicalize(disk)?;
    let name = canon.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        crate::error::Error::Usage(format!("{}: not a disk name", disk.display()))
    })?;
    let sysfs = Path::new("/sys/class/block").join(name);
    if sysfs.join("partition").exists() {
        refuse!(
            "{} is a partition; name the whole disk (e.g. /dev/nvme0n1)",
            disk.display()
        );
    }
    match read_string(&sysfs.join("queue"), "logical_block_size").and_then(|s| s.parse().ok()) {
        Some(n) => Ok(n),
        None => refuse!("{}: no logical sector size in sysfs", disk.display()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Meets,
    Below,
    Unknown,
    /// iSCPreboot's SFR record and the running iBoot1 name different
    /// releases: a firmware update did not finish (seen after a DFU update
    /// that stopped before it wrote the SFR plists).
    Inconsistent,
}

impl Facts {
    /// The system firmware version the verdict uses: iSCPreboot first. A
    /// source whose version does not parse (absent `ProductVersion`,
    /// `27.2.unknown`) is skipped, never compared.
    pub fn system_firmware(&self) -> Option<&str> {
        self.sfr
            .as_ref()
            .map(|r| r.version.as_str())
            .filter(|v| is_version(v))
            .or(self.chosen_system_fw.as_deref().filter(|v| is_version(v)))
    }

    pub fn verdict(&self, target: &str) -> Verdict {
        if self.chosen_error.is_some() {
            return Verdict::Inconsistent;
        }
        match self.system_firmware() {
            None => Verdict::Unknown,
            Some(_) if self.sources_disagree() => Verdict::Inconsistent,
            Some(v) if version_gt(target, v) => Verdict::Below,
            Some(_) => Verdict::Meets,
        }
    }

    /// iSCPreboot and the running system disagree on the version.
    /// `/chosen` may carry fewer components ("27.2" for an SFR of 27.2.1);
    /// that is agreement, not a conflict.
    pub fn sources_disagree(&self) -> bool {
        let (Some(r), Some(c)) = (&self.sfr, &self.chosen_system_fw) else {
            return false;
        };
        match (parse_version_parts(&r.version), parse_version_parts(c)) {
            (Some(a), Some(b)) => {
                let n = a.len().min(b.len());
                a[..n] != b[..n]
            }
            // An unparseable source is reported on its own and not used.
            _ => false,
        }
    }

    /// Whether the running system firmware is confirmed at or above `floor`
    /// for a Stage 1 update.
    ///
    /// Stage 1 publishes `system-fw-version` from its own release table, so a
    /// release newer than that table (macOS 27.3 under Stage 1 b20) reads
    /// `unknown` while `iboot1-version` still names the running iBoot1. Then
    /// the running firmware is confirmed by the boot itself: system firmware
    /// is never older than the OS firmware it boots, so an iBoot1 at least as
    /// new as the running iBoot2 of an OS firmware that meets `floor`, together
    /// with an iSCPreboot release that meets `floor`, confirms it. A numeric
    /// `system-fw-version` is still required to agree with iSCPreboot.
    pub fn running_firmware_meets(&self, floor: &str) -> bool {
        let iboot = |v: &Option<String>| {
            v.as_deref()
                .and_then(parse_iboot_version)
                .filter(|v| v.len() >= 3)
        };
        let Some(iboot1) = iboot(&self.chosen_iboot1) else {
            return false;
        };
        if !matches!(self.verdict(floor), Verdict::Meets) {
            return false;
        }
        match self.chosen_system_fw.as_deref() {
            Some(v) if is_version(v) => parse_version_parts(v).is_some_and(|v| v.len() >= 2),
            // Absent: an older Stage 1 that publishes nothing; not confirmed.
            None => false,
            Some(_) => {
                let Some(iboot2) = iboot(&self.chosen_iboot2) else {
                    return false;
                };
                let os_meets = self
                    .chosen_os_fw
                    .as_deref()
                    .filter(|v| parse_version_parts(v).is_some_and(|v| v.len() >= 2))
                    .is_some_and(|v| !version_gt(floor, v));
                os_meets && !iboot_lt(&iboot1, &iboot2)
            }
        }
    }

    /// The firmware region of the NOR is exposed writable to Linux.
    pub fn nor_firmware_writable(&self) -> Option<bool> {
        self.nor
            .iter()
            .find(|m| m.name == "firmware")
            .map(|m| m.writable)
    }
}

/// `a` is an older iBoot than `b` (missing components count as zero).
fn iboot_lt(a: &[u32], b: &[u32]) -> bool {
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x < y;
        }
    }
    false
}

/// Dotted decimal only, such as `27.2` or `27.2.1`.
fn is_version(v: &str) -> bool {
    parse_version_parts(v).is_some()
}

fn read_string(dir: &Path, name: &str) -> Option<String> {
    std::fs::read(dir.join(name))
        .ok()
        .map(|b| {
            String::from_utf8_lossy(&b)
                .trim_end_matches('\0')
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty())
}

/// The running firmware and iBoot1 are independent requirements. A readable
/// alias must never hide another spelling that disagrees or cannot be read.
pub(crate) fn running_versions(chosen: &Path) -> Result<(Option<String>, Option<String>)> {
    let read = |name: &str| -> Result<Option<String>> {
        let mut seen = None;
        for prefix in ["aurora,", "asahi,", ""] {
            let prop = format!("{prefix}{name}");
            let raw = match std::fs::read_to_string(chosen.join(&prop)) {
                Ok(raw) => raw,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => refuse!("cannot read boot property {prop}: {e}"),
            };
            let value = raw.strip_suffix('\0').unwrap_or(&raw);
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_graphic()) {
                refuse!("invalid boot property {prop}");
            }
            if seen.as_deref().is_some_and(|previous| previous != value) {
                refuse!("conflicting {name} values in the device tree");
            }
            seen = Some(value.to_owned());
        }
        Ok(seen)
    };
    Ok((read("system-fw-version")?, read("iboot1-version")?))
}

pub fn read_chosen(facts: &mut Facts, chosen: &Path) {
    (facts.chosen_system_fw, facts.chosen_iboot1, facts.chosen_error) =
        match running_versions(chosen) {
            Ok((system, boot)) => (system, boot, None),
            Err(e) => (None, None, Some(e.to_string())),
        };
    facts.chosen_os_fw = read_string(chosen, "asahi,os-fw-version");
    facts.chosen_iboot2 = read_string(chosen, "asahi,iboot2-version");
}

const MAX_ADT: u64 = 16 * 1024 * 1024;
const ADT_MAX_DEPTH: usize = 32;
const ADT_MAX_NODES: usize = 16_384;
const ADT_PROP_NAME_LEN: usize = 32;
const ADT_PROP_HDR_LEN: usize = ADT_PROP_NAME_LEN + 4;
const ADT_LEN_MASK: u32 = 0x7fff_ffff;

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn cstr_prefix(bytes: &[u8]) -> &str {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end]).unwrap_or("")
}

// One flash can contain several firmware regions plus unrelated factory data.
// Preserve the parent node identity until all of its children have been read.
#[derive(Default)]
struct NorMap<'a> {
    parent: Option<usize>,
    firmware: Option<&'a [u8]>,
    syscfg: Option<&'a [u8]>,
    anvram: Option<&'a [u8]>,
}

impl<'a> NorMap<'a> {
    fn record(&mut self, parent: usize, name: &str, reg: &'a [u8], repeated: bool) -> Result<()> {
        let field = match name {
            "firmware" => &mut self.firmware,
            "syscfg" => &mut self.syscfg,
            "anvram" => &mut self.anvram,
            _ => return Ok(()),
        };
        if *self.parent.get_or_insert(parent) != parent {
            refuse!("multiple SPI NOR devices describe boot storage");
        }
        if repeated || field.replace(reg).is_some() {
            refuse!("duplicate SPI NOR {name} map");
        }
        Ok(())
    }

    fn finish(self, nand: bool) -> Result<Option<NorFirmware>> {
        let Some(fw) = self.firmware.filter(|b| !b.is_empty()) else {
            return Ok(None);
        };
        if nand {
            refuse!("both PCIe NAND and SPI NOR describe boot firmware");
        }
        let mut ranges = Vec::new();
        let mut bytes = 0u64;
        for (role, data) in [
            ("firmware", fw),
            ("syscfg", self.syscfg.unwrap_or_default()),
            ("anvram", self.anvram.unwrap_or_default()),
        ] {
            if !data.len().is_multiple_of(8) {
                refuse!("invalid SPI NOR {role} map length");
            }
            for pair in data.chunks_exact(8) {
                let start = u32::from_le_bytes(pair[..4].try_into().unwrap());
                let size = u32::from_le_bytes(pair[4..].try_into().unwrap());
                // Inclusive last byte permits a region ending at the address limit.
                let Some(last) = size.checked_sub(1).and_then(|n| start.checked_add(n)) else {
                    refuse!("empty or overflowing SPI NOR {role} region");
                };
                ranges.push((start, last));
                if role == "firmware" {
                    bytes += u64::from(size);
                }
            }
        }
        ranges.sort_unstable();
        if ranges.windows(2).any(|w| w[0].1 >= w[1].0) {
            refuse!("overlapping SPI NOR regions");
        }
        Ok(Some(NorFirmware {
            regions: fw.len() / 8,
            bytes,
            has_syscfg: self.syscfg.is_some_and(|v| !v.is_empty()),
            has_anvram: self.anvram.is_some_and(|v| !v.is_empty()),
        }))
    }
}

fn walk_adt_node<'a>(
    data: &'a [u8],
    mut off: usize,
    (parent_path, parent_id): (&str, usize),
    depth: usize,
    visited: &mut usize,
    out: &mut AdtStorage,
    nor: &mut NorMap<'a>,
) -> Result<usize> {
    // A repeated path can still describe two distinct parent nodes.
    let node_id = off;
    if depth > ADT_MAX_DEPTH {
        refuse!("ADT nesting exceeds {ADT_MAX_DEPTH} levels");
    }
    *visited += 1;
    if *visited > ADT_MAX_NODES {
        refuse!("ADT node count exceeds {ADT_MAX_NODES}");
    }
    let Some(nprops) = read_u32_le(data, off) else {
        refuse!("truncated ADT node header at offset {off:#x}");
    };
    let Some(nchildren) = read_u32_le(data, off + 4) else {
        refuse!("truncated ADT node header at offset {off:#x}");
    };
    off += 8;

    let mut node_name: Option<&str> = None;
    let mut pcie_nand_prop = false;
    let mut snap_combined_prop = false;
    let mut ean_present_prop = false;
    let mut reg_val: Option<&[u8]> = None;
    let mut repeated_reg = false;
    let mut ns_val: Option<&[u8]> = None;
    let mut repeated_ns = false;

    for _ in 0..nprops {
        let Some(hdr) = data.get(off..off.saturating_add(ADT_PROP_HDR_LEN)) else {
            refuse!("truncated ADT property header at offset {off:#x}");
        };
        let prop_name = cstr_prefix(&hdr[..ADT_PROP_NAME_LEN]);
        let plen = (u32::from_le_bytes(hdr[ADT_PROP_NAME_LEN..ADT_PROP_HDR_LEN].try_into().unwrap())
            & ADT_LEN_MASK) as usize;
        off += ADT_PROP_HDR_LEN;
        let Some(val) = data.get(off..off.saturating_add(plen)) else {
            refuse!("truncated ADT property value for {prop_name:?} at offset {off:#x}");
        };
        let pad = (4 - (plen & 3)) & 3;
        let Some(next) = off.checked_add(plen).and_then(|n| n.checked_add(pad)) else {
            refuse!("ADT property offset overflow");
        };
        if next > data.len() {
            refuse!("truncated ADT property padding for {prop_name:?}");
        }
        off = next;

        match prop_name {
            "name" => {
                let name = cstr_prefix(val);
                // The path comparisons below depend on each name being a
                // single unambiguous path component.
                if node_name.replace(name).is_some() || name.contains('/') {
                    refuse!("ambiguous ADT node name");
                }
            }
            "pcie-nand-boot-supported" => pcie_nand_prop = true,
            "snap-has-combined-images" => snap_combined_prop = true,
            "ean-storage-present" => ean_present_prop = true,
            "reg" => repeated_reg |= reg_val.replace(val).is_some(),
            "namespaces" => repeated_ns |= ns_val.replace(val).is_some(),
            _ => {}
        }
    }

    let cur_path = if parent_path.is_empty() {
        "/".to_string()
    } else {
        let seg = node_name.unwrap_or("");
        if parent_path == "/" {
            format!("/{seg}")
        } else {
            format!("{parent_path}/{seg}")
        }
    };

    if cur_path == "/defaults" {
        out.pcie_nand_boot |= pcie_nand_prop;
        out.snap_has_combined_images |= snap_combined_prop;
        out.ean_storage_present |= ean_present_prop;
    } else if parent_path.ends_with("/spinor") {
        nor.record(
            parent_id,
            node_name.unwrap_or_default(),
            reg_val.unwrap_or_default(),
            repeated_reg,
        )?;
    } else if cur_path == "/arm-io/ans"
        && let Some(raw) = ns_val
    {
        if repeated_ns || !out.ans_namespaces.is_empty() {
            refuse!("multiple ANS namespace tables");
        }
        if raw.is_empty() || !raw.len().is_multiple_of(12) {
            refuse!("invalid ANS namespace table length");
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut roles = std::collections::BTreeSet::new();
        for chunk in raw.chunks_exact(12) {
            let nsid = u32::from_le_bytes(chunk[0..4].try_into().unwrap());
            let kind = u32::from_le_bytes(chunk[4..8].try_into().unwrap());
            let blocks_4k = u32::from_le_bytes(chunk[8..12].try_into().unwrap());
            if nsid == 0 || nsid == u32::MAX || !ids.insert(nsid) {
                refuse!("reserved or duplicate ANS namespace ID");
            }
            if matches!(kind, ANS_NS_EAN | ANS_NS_FW_BOOT)
                && (blocks_4k == 0 || !roles.insert(kind))
            {
                refuse!("empty or ambiguous ANS firmware namespace");
            }
            out.ans_namespaces.push(AnsNamespace {
                nsid,
                kind,
                blocks_4k,
            });
        }
    }

    for _ in 0..nchildren {
        off = walk_adt_node(
            data,
            off,
            (&cur_path, node_id),
            depth + 1,
            visited,
            out,
            nor,
        )?;
    }
    Ok(off)
}

/// Parse boot-firmware storage properties from a raw binary Apple Device Tree.
pub fn parse_adt_storage(data: &[u8]) -> Result<AdtStorage> {
    if data.len() < 8 {
        refuse!("ADT image is smaller than the 8-byte root header");
    }
    let mut out = AdtStorage::default();
    let mut visited = 0usize;
    let mut nor = NorMap::default();
    walk_adt_node(data, 0, ("", 0), 0, &mut visited, &mut out, &mut nor)?;
    out.nor_firmware = nor.finish(out.pcie_nand_boot)?;
    Ok(out)
}

/// Read and parse a binary ADT file (at most 16 MiB).
pub fn read_adt_storage(path: &Path) -> Result<AdtStorage> {
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > MAX_ADT {
        refuse!("{}: ADT exceeds 16 MiB", path.display());
    }
    read_adt_stream(file, path)
}

fn read_adt_stream(reader: impl Read, path: &Path) -> Result<AdtStorage> {
    // A sysfs file can report a short size and an offline image can grow.
    // Read one byte past the limit to distinguish overflow from an exact fit.
    let mut bytes = Vec::new();
    reader.take(MAX_ADT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_ADT {
        refuse!("{}: ADT exceeds 16 MiB", path.display());
    }
    parse_adt_storage(&bytes)
}

/// Match an ADT ANS namespace (`0x0d` EAN or `0x0e` FW/Boot) against a Linux
/// `/sys/class/block`-shaped directory by `(nsid, byte_size)`.
///
/// Require the controller's `device/device/driver` link to identify
/// `nvme-apple`. An external drive can have the same namespace ID and size.
pub fn find_ans_block_dev(sys_block: &Path, ns: AnsNamespace) -> Option<String> {
    if ns.blocks_4k == 0 {
        return None;
    }
    let expected_sectors_512 = u64::from(ns.blocks_4k) * 8;
    let Ok(dir) = std::fs::read_dir(sys_block) else {
        return None;
    };
    let matches: Vec<String> = dir
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            if !name.starts_with("nvme") || !name.contains('n') {
                return None;
            }
            let p = e.path();
            if p.join("partition").exists() {
                return None;
            }
            let nsid: u32 = read_string(&p, "nsid")?.parse().ok()?;
            if nsid != ns.nsid {
                return None;
            }
            let sectors: u64 = read_string(&p, "size")?.parse().ok()?;
            if sectors != expected_sectors_512 {
                return None;
            }
            let ctrl_driver = p.join("device").join("device").join("driver");
            let target = std::fs::read_link(ctrl_driver).ok()?;
            if target.file_name()? != "nvme-apple" {
                return None;
            }
            Some(name)
        })
        .collect();
    // Sorting the names cannot establish which controller owns this namespace.
    if matches.len() != 1 {
        return None;
    }
    matches.into_iter().next()
}

fn probe_ans(storage: &AdtStorage, sys_block: &Path, dev_root: &Path, facts: &mut Facts) {
    let find = |kind| {
        storage
            .namespace_by_kind(kind)
            .and_then(|ns| find_ans_block_dev(sys_block, ns))
    };
    let fw = find(ANS_NS_FW_BOOT);
    let ean = find(ANS_NS_EAN);

    // Both roles came from a single ANS node. Two independent, unique matches
    // can still belong to different controllers using the same driver.
    if let (Some(boot), Some(aux)) = (&fw, &ean) {
        let controller = |dev: &str| sys_block.join(dev).join("device").canonicalize();
        if !matches!((controller(boot), controller(aux)), (Ok(a), Ok(b)) if a == b) {
            facts.ean_error =
                Some("cannot confirm a common ANS controller for boot and EAN".into());
            return;
        }
    }
    facts.fw_block_dev = fw;
    facts.ean_block_dev = ean;
    if let Some(dev) = &facts.ean_block_dev {
        match read_ean_summary(&dev_root.join(dev)) {
            Ok(summary) => facts.ean_summary = Some(summary),
            Err(e) => facts.ean_error = Some(e.to_string()),
        }
    }
}

const EAN_MAGIC: u32 = 0xeaea_eaea;
const EAN_DIR_OFFSET: usize = 0x1ec;
const EAN_ENTRY_LEN: usize = 24;
const EAN_MAX_ENTRIES: usize = 64;

/// Parse an ANS EAN (`0x0d`) superblock and key directory from its first
/// 4 KiB block (read only).
pub fn parse_ean_header(buf: &[u8]) -> Option<EanSummary> {
    if buf.len() < EAN_DIR_OFFSET {
        return None;
    }
    let version = read_u32_le(buf, 0)?;
    let magic = read_u32_le(buf, 4)?;
    let count = read_u32_le(buf, 8)? as usize;
    let total_bytes = read_u32_le(buf, 12)?;
    let used_bytes = read_u32_le(buf, 16)?;
    if version != 1 || magic != EAN_MAGIC || total_bytes == 0 || used_bytes > total_bytes {
        return None;
    }
    if count > EAN_MAX_ENTRIES {
        return None;
    }
    let dir_end = EAN_DIR_OFFSET.checked_add(count.checked_mul(EAN_ENTRY_LEN)?)?;
    if dir_end > buf.len() {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let off = EAN_DIR_OFFSET + i * EAN_ENTRY_LEN;
        let raw_key = [buf[off + 3], buf[off + 2], buf[off + 1], buf[off]];
        if !raw_key.iter().all(|b| b.is_ascii_graphic()) {
            return None;
        }
        let key = String::from_utf8(raw_key.to_vec()).ok()?;
        let offset = read_u32_le(buf, off + 4)?;
        let size = read_u32_le(buf, off + 8)?;
        let generation = read_u32_le(buf, off + 12)?;
        if u64::from(offset) + u64::from(size) > u64::from(total_bytes) {
            return None;
        }
        entries.push(EanEntry {
            key,
            offset,
            size,
            generation,
        });
    }
    Some(EanSummary {
        version,
        total_bytes,
        used_bytes,
        entries,
    })
}

/// Read the first 4 KiB of an EAN block device (read only) and parse its
/// directory header.
pub fn read_ean_summary(dev: &Path) -> Result<EanSummary> {
    let mut f = std::fs::File::open(dev)?;
    let mut buf = [0u8; 4096];
    f.read_exact(&mut buf)?;
    match parse_ean_header(&buf) {
        Some(s) => Ok(s),
        None => refuse!("{}: unrecognized EAN superblock header", dev.display()),
    }
}

/// MTD_WRITEABLE in `include/uapi/mtd/mtd-abi.h`.
const MTD_WRITEABLE: u64 = 0x400;

/// Read the NOR partitions from a `/sys/class/mtd`-shaped directory.
pub fn read_mtd(class: &Path) -> Vec<Mtd> {
    let Ok(dir) = std::fs::read_dir(class) else {
        return Vec::new();
    };
    let mut out: Vec<Mtd> = dir
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let dev = e.file_name().to_string_lossy().into_owned();
            // mtdN only, not the mtdNro aliases.
            let n = dev.strip_prefix("mtd")?;
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let p = e.path();
            if read_string(&p, "type").as_deref() != Some("nor") {
                return None;
            }
            let num = |f: &str| -> Option<u64> {
                let s = read_string(&p, f)?;
                match s.strip_prefix("0x") {
                    Some(h) => u64::from_str_radix(h, 16).ok(),
                    None => s.parse().ok(),
                }
            };
            Some(Mtd {
                name: read_string(&p, "name")?,
                size: num("size")?,
                writable: num("flags")? & MTD_WRITEABLE != 0,
                dev,
            })
        })
        .collect();
    out.sort_by(|a, b| a.dev.cmp(&b.dev));
    out
}

fn release_of(bytes: &[u8]) -> Result<Release> {
    let v = plist::parse(bytes)?;
    let field = |k: &str| v.string_at(&[k]).unwrap_or("?").to_string();
    Ok(Release {
        version: field("ProductVersion"),
        build: field("ProductBuildVersion"),
    })
}

/// Read `SFR/current` and every `SystemRecovery/<nsih>` record from the
/// iSCPreboot container at `isc` (opened read only).
pub fn read_isc(facts: &mut Facts, isc: &Path) -> Result<()> {
    let dev = stub::open_device(isc, false)?;
    let cx = Arc::new(Container::open(dev)?);
    for (_, oid) in cx.volume_slots() {
        let Ok(vol) = Volume::open(&cx, oid) else {
            continue;
        };
        let Some(sv) = stub::find(&vol, "SFR/current/SystemVersion.plist")? else {
            continue;
        };
        facts.sfr = Some(release_of(&stub::read(&vol, &sv, 1 << 20)?)?);
        if let Some(t) = stub::find(&vol, "SFR/current/apticket.der")? {
            let id = crate::tss::identity_from_apticket(&stub::read(&vol, &t, 1 << 20)?)?;
            facts.identity = Some((id.board_id, id.chip_id));
        }
        if let Some(dir) = stub::find(&vol, "SystemRecovery")? {
            for (name, node) in stub::list(&vol, &dir)? {
                if !node.is_dir() {
                    continue;
                }
                let path = format!("SystemRecovery/{name}/SystemVersion.plist");
                if let Some(n) = stub::find(&vol, &path)? {
                    facts
                        .system_recovery
                        .push(release_of(&stub::read(&vol, &n, 1 << 20)?)?);
                }
            }
        }
        return Ok(());
    }
    refuse!(
        "no volume in {} has SFR/current/SystemVersion.plist; is it the iSCPreboot container?",
        isc.display()
    )
}

/// Gather the facts from the running system and, if named, iSCPreboot.
pub fn gather(isc: Option<&Path>, chosen: &Path, mtd: &Path) -> Facts {
    let mut f = Facts::default();
    read_chosen(&mut f, chosen);
    f.nor = read_mtd(mtd);
    if let Some(isc) = isc
        && let Err(e) = read_isc(&mut f, isc)
    {
        f.isc_error = Some(e.to_string());
    }
    f
}

fn opt(s: &Option<String>) -> &str {
    s.as_deref().unwrap_or("(absent)")
}

pub fn print_status(f: &Facts, target: &str) -> Verdict {
    println!("system firmware");
    match &f.sfr {
        Some(r) => println!(
            "  iSCPreboot SFR/current: macOS {} ({})",
            r.version, r.build
        ),
        None => match &f.isc_error {
            Some(e) => println!("  iSCPreboot: unreadable: {e}"),
            None => println!("  iSCPreboot: not given (--isc)"),
        },
    }
    println!(
        "  running (/chosen): system-fw {}  iBoot1 {}",
        opt(&f.chosen_system_fw),
        opt(&f.chosen_iboot1)
    );
    println!(
        "  booted OS firmware (/chosen): os-fw {}  iBoot2 {}",
        opt(&f.chosen_os_fw),
        opt(&f.chosen_iboot2)
    );
    if let (Some(a), Some(b)) = (
        f.chosen_iboot1.as_deref().and_then(parse_iboot_version),
        f.chosen_iboot2.as_deref().and_then(parse_iboot_version),
    ) && b > a
    {
        println!("  note: the booted OS's iBoot2 is newer than the system iBoot1");
    }
    for r in &f.system_recovery {
        println!(
            "  system recoveryOS record: macOS {} ({})",
            r.version, r.build
        );
    }
    match (&f.recovery_container, &f.disk_error) {
        (Some(RecoveryContainer::Present { number, bytes }), _) => println!(
            "  recoveryOS container (GPT): partition {number}, {:.1} GB",
            *bytes as f64 / 1e9
        ),
        (Some(RecoveryContainer::Absent), _) => {
            println!("  recoveryOS container (GPT): ABSENT (no Apple_APFS_Recovery partition)")
        }
        (None, Some(e)) => println!("  recoveryOS container: disk unreadable: {e}"),
        (None, None) => println!("  recoveryOS container: not checked (--disk)"),
    }
    if let Some((board, chip)) = f.identity {
        println!("  identity (SFR apticket): board {board:#x} chip {chip:#x}");
    }
    if let Some(adt) = &f.adt_storage {
        match adt.boot_backend() {
            BootBackend::PcieNand {
                fw_nsid,
                fw_bytes,
                combined_images,
            } => {
                let ns_desc = match (fw_nsid, &f.fw_block_dev, fw_bytes) {
                    (Some(nsid), Some(dev), Some(b)) => format!(
                        "ANS nsid {nsid} -> /dev/{dev}, {:.1} MiB",
                        b as f64 / (1024.0 * 1024.0)
                    ),
                    (Some(nsid), None, Some(b)) => {
                        format!("ANS nsid {nsid}, {:.1} MiB", b as f64 / (1024.0 * 1024.0))
                    }
                    _ => "ANS FW/Boot namespace not listed".to_string(),
                };
                let comb = if combined_images {
                    ", combined-images"
                } else {
                    ""
                };
                println!("  boot firmware storage (ADT): pcie-nand ({ns_desc}{comb})");
            }
            BootBackend::SpiNor(fw) => {
                println!(
                    "  boot firmware storage (ADT): spi-nor ({} firmware regions, {} bytes, active slot unknown)",
                    fw.regions, fw.bytes
                );
                let coverage = |present| if present { "disjoint" } else { "unchecked" };
                println!(
                    "  NOR region checks (ADT): syscfg {}, anvram {}. A firmware partition may include factory data.",
                    coverage(fw.has_syscfg), coverage(fw.has_anvram)
                );
            }
            BootBackend::Unknown => {
                println!("  boot firmware storage (ADT): unknown");
            }
        }
        if let Some(ean_ns) = adt.namespace_by_kind(ANS_NS_EAN) {
            let dev_str = match &f.ean_block_dev {
                Some(dev) => format!("ANS nsid {} -> /dev/{dev}", ean_ns.nsid),
                None => format!("ANS nsid {}", ean_ns.nsid),
            };
            match (&f.ean_summary, &f.ean_error) {
                (Some(ean), _) => {
                    let keys: Vec<&str> = ean.entries.iter().map(|e| e.key.as_str()).collect();
                    println!(
                        "  EAN storage (ADT): {dev_str} ({:.0} MiB, {} keys, {:.1} MiB used: {})",
                        ean.total_bytes as f64 / (1024.0 * 1024.0),
                        ean.entries.len(),
                        ean.used_bytes as f64 / (1024.0 * 1024.0),
                        keys.join(", ")
                    );
                }
                (None, Some(e)) => println!("  EAN storage (ADT): {dev_str} (unreadable: {e})"),
                (None, None) => println!(
                    "  EAN storage (ADT): {dev_str} ({:.0} MiB)",
                    ean_ns.bytes() as f64 / (1024.0 * 1024.0)
                ),
            }
        }
    } else if let Some(e) = &f.adt_error {
        println!("  boot firmware storage (ADT): unreadable: {e}");
    }
    match f.nor_firmware_writable() {
        Some(true) => println!("  NOR firmware partition: WRITABLE from Linux (unexpected)"),
        Some(false) => println!("  NOR firmware partition: read only from Linux"),
        None => println!("  NOR firmware partition: not exposed"),
    }
    if let Some(r) = f.sfr.as_ref().filter(|r| !is_version(&r.version)) {
        println!(
            "  WARNING: iSCPreboot SFR version {:?} is not a version; ignored",
            r.version
        );
    }
    if let Some(c) = f.chosen_system_fw.as_deref().filter(|c| !is_version(c)) {
        println!("  WARNING: /chosen system-fw {c:?} is not a version; ignored");
    }
    if let Some(error) = &f.chosen_error {
        println!("verdict: INCONSISTENT: {error}");
        return Verdict::Inconsistent;
    }
    let v = f.verdict(target);
    match v {
        Verdict::Meets => println!(
            "verdict: OK: system firmware {} >= target {target}",
            f.system_firmware().unwrap_or("?")
        ),
        Verdict::Below => println!(
            "verdict: BELOW: system firmware {} < target {target}; `aurora-stub sysfw plan` lists the ways to raise it",
            f.system_firmware().unwrap_or("?")
        ),
        Verdict::Inconsistent => println!(
            "verdict: INCONSISTENT: iSCPreboot SFR/current says {} but this boot's system firmware is {}: \
             the last firmware update did not finish. `create` and `policy` go by iSCPreboot; \
             finish the update (`sysfw plan`) before relying on either",
            f.sfr.as_ref().map(|r| r.version.as_str()).unwrap_or("?"),
            opt(&f.chosen_system_fw)
        ),
        Verdict::Unknown => println!(
            "verdict: UNKNOWN: no source names the system firmware (give --isc <iSCPreboot partition>)"
        ),
    }
    v
}

/// The routes `plan` knows, safest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// A non-erase DFU "update" restore driven by another host
    /// (idevicerestore). Proven on lab Macs.
    DfuUpdate,
    /// Apple's installer run in a recoveryOS, onto a new throwaway volume.
    RecoveryInstall,
    /// Software Update inside a macOS that is still installed on this Mac.
    MacosUpdate,
    /// Apple's installer app on an external USB disk built from Linux.
    /// Runs a full macOS install onto a target volume (no standalone
    /// firmware-only prompt; tested on T8140 2026-12-10).
    InstallerUsb,
    /// A Linux-made stub whose own recoveryOS installs the update.
    /// Refused: it does not work on hardware (see `route_steps`).
    StubFinish,
    /// Linux writes system firmware (SPI NOR or PCIe NAND + EAN) and
    /// iSCPreboot itself. Refused until protocol and fallback milestones pass.
    LinuxNative,
}

impl Route {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "dfu-update" => Route::DfuUpdate,
            "recovery-install" => Route::RecoveryInstall,
            "macos-update" => Route::MacosUpdate,
            "installer-usb" => Route::InstallerUsb,
            "stub-finish" => Route::StubFinish,
            "linux-native" => Route::LinuxNative,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Route::DfuUpdate => "dfu-update",
            Route::RecoveryInstall => "recovery-install",
            Route::MacosUpdate => "macos-update",
            Route::InstallerUsb => "installer-usb",
            Route::StubFinish => "stub-finish",
            Route::LinuxNative => "linux-native",
        }
    }
}

/// The ordered steps of a route; every step names who acts and where.
pub fn route_steps(route: Route, target: &str) -> Result<Vec<String>> {
    let s = |x: &str| x.to_string();
    Ok(match route {
        Route::DfuUpdate => vec![
            s(
                "host: a second machine running Linux with idevicerestore + usbmuxd, cabled to the target's DFU port",
            ),
            format!(
                "host: fetch the signed UniversalMac IPSW (>= {target}); check it has an Update identity for this board/chip"
            ),
            s(
                "target: record `aurora-stub sysfw status --isc <iSCPreboot>`, the default boot entry and a GPT backup",
            ),
            s(
                "target: the disk must have a RecoveryOSContainer (Apple_APFS_Recovery) partition (`--disk` checks it); \
                 without one the update writes NOR and SEP firmware, then stops before the SFR records (INCONSISTENT)",
            ),
            s("host: put the target in DFU (VDM over the tether, or the key combination)"),
            s(
                "host: idevicerestore update (never erase): personalizes via TSS and writes system firmware + system recoveryOS",
            ),
            s(
                "target: the restore clears the startup disk choice, so the Mac may boot another OS (or sit at its \
                 setup) instead of this one; then hold power to Startup Options, pick this OS and choose Always Use",
            ),
            s(
                "target: run `sysfw status` again: SFR/current must name the new release, with a system recoveryOS record",
            ),
            s(
                "target: the raise also replaced the sepOS: check that aurora-sep.service is active before relying on \
                 SEP keys or Touch ID; a refused unlock while `sysfw status` says INCONSISTENT means the update did \
                 not finish: finish it, and keep the key bag",
            ),
        ],
        Route::RecoveryInstall => vec![
            s(
                "target: create a throwaway APFS volume for the installer to target (macOS diskutil in recoveryOS)",
            ),
            format!(
                "recoveryOS: run Apple's installer for macOS >= {target} onto that volume (owner authenticates)"
            ),
            s(
                "Apple's installer updates the system firmware as part of the install; the main macOS and Linux stay untouched",
            ),
            s(
                "target: back in Linux, `sysfw status` must name the new release; then delete the throwaway volume",
            ),
        ],
        Route::MacosUpdate => vec![
            s(
                "target: needs a macOS on this Mac that starts by itself (it has its own startup security \
                 policy); a whole-disk Aurora install has none: use installer-usb or recovery-install. \
                 Write down the startup disk and `sysfw status` first",
            ),
            s(
                "owner: shut down, hold the power button, pick the macOS volume in Startup Options, log in",
            ),
            format!(
                "owner: System Settings > General > Software Update: install macOS {target} or newer \
                 (an upgrade, not a smaller update of the current major version), owner password"
            ),
            s(
                "Apple's updater commits iBoot/EAN/SEP firmware from the running macOS, updates system \
                 recoveryOS, and re-signs all volume groups' LocalPolicies; Aurora Linux stubs stay \
                 bootable (custom-kernel macOS volumes need `kmutil configure-boot` in 1TR afterwards)",
            ),
            s(
                "owner: the update leaves the updated macOS as the startup disk; to put back the one that was \
                 the startup disk before (written down in the first step), shut down, hold the power button, \
                 pick that volume, Option + 'Always Use'",
            ),
            s(
                "target: back in Linux, `sysfw status` must name the new release; the raise also replaced \
                 the sepOS: check that aurora-sep.service is active",
            ),
        ],
        Route::InstallerUsb => vec![
            s(
                "target: note that a macOS installer USB runs a FULL macOS install onto a target volume \
                 (there is no standalone firmware-only prompt; verified on T8140 2026-12-10). If a macOS \
                 install is already present, use macos-update instead",
            ),
            format!(
                "any Linux machine: build an HFS+ 'Install macOS' volume (>= {target}) from Apple's public \
                 InstallAssistant package (full polyglot pkgdmg, checked against Apple's catalog) on an \
                 erasable EXTERNAL USB disk of 32 GB or more; the internal disk is not touched"
            ),
            s(
                "owner: plug the USB disk into the Mac, shut down, hold the power button, pick the \
                 'Install macOS' volume in Startup Options",
            ),
            s(
                "recoveryOS: install macOS onto a throwaway APFS volume (owner password); system firmware \
                 and system recoveryOS rise as part of the install while Aurora Linux stays untouched",
            ),
            s(
                "owner: shut down, hold the power button, pick the volume that was the startup disk before, \
                 Option + 'Always Use'",
            ),
            s(
                "target: back in Linux, `sysfw status` must name the new release; check that aurora-sep.service \
                 is active (new sepOS); then delete the throwaway volume and reuse the USB disk",
            ),
        ],
        Route::StubFinish => refuse!(
            "stub-finish does not work: a stub newer than the system firmware, picked in Startup Options, \
             stalls at the Apple logo and never offers the update (T8140 on 26.6.2 system firmware with a 27.2 stub, \
             2026-12-07, with and without a Data volume); use macos-update, recovery-install or dfu-update"
        ),
        Route::LinuxNative => refuse!(
            "linux-native is not implemented and stays refused: while ADT exposes SPI NOR vs PCIe NAND (0x0e) \
             and EAN (0x0d) storage, the ANS/NOR write contracts, TSS nonce slot acquisition, and SEP/SFR commit \
             semantics are not yet closed and verified (DESIGN.md)"
        ),
    })
}

/// What `plan` checks in an IPSW's BuildManifest for this Mac.
pub fn update_identities(manifest: &Value, board: u64, chip: u64) -> Vec<(String, String)> {
    let num = |v: &str| crate::tss::parse_u64(v, "id").ok();
    let Some(ids) = manifest.get("BuildIdentities").and_then(Value::as_array) else {
        return Vec::new();
    };
    ids.iter()
        .filter(|i| {
            i.string_at(&["ApBoardID"]).and_then(num) == Some(board)
                && i.string_at(&["ApChipID"]).and_then(num) == Some(chip)
                && i.string_at(&["Info", "RestoreBehavior"]) == Some("Update")
        })
        .map(|i| {
            (
                i.string_at(&["Info", "Variant"]).unwrap_or("?").to_string(),
                i.string_at(&["Info", "DeviceClass"])
                    .unwrap_or("?")
                    .to_string(),
            )
        })
        .collect()
}

fn check_ipsw(location: &str, facts: &Facts, target: &str) -> Result<()> {
    let src = crate::source::open(location)?;
    let zip = crate::zip::Archive::open(src)?;
    let Some(e) = zip.entry("BuildManifest.plist") else {
        refuse!("{location} has no BuildManifest.plist");
    };
    let manifest = plist::parse(&zip.read(e)?)?;
    let version = manifest.string_at(&["ProductVersion"]).unwrap_or("?");
    let build = manifest.string_at(&["ProductBuildVersion"]).unwrap_or("?");
    println!("  IPSW: macOS {version} ({build})");
    if !is_version(version) {
        refuse!("the IPSW's ProductVersion {version:?} is not a version");
    }
    if version_gt(target, version) {
        refuse!("the IPSW's macOS {version} is older than the target {target}");
    }
    let Some((board, chip)) = facts.identity else {
        println!("  IPSW: identity unknown (give --isc); not matched against this Mac");
        return Ok(());
    };
    let ids = update_identities(&manifest, board, chip);
    if ids.is_empty() {
        refuse!("the IPSW has no Update identity for board {board:#x} chip {chip:#x}");
    }
    for (variant, class) in ids {
        println!("  IPSW: Update identity {class} \"{variant}\"");
    }
    Ok(())
}

pub fn run(a: &Args) -> Result<Verdict> {
    let target = a.target.as_deref().unwrap_or(DEFAULT_TARGET);
    if parse_version_parts(target).is_none() {
        refuse!("--target {target:?} is not a version such as 27.2");
    }
    let mut facts = gather(
        a.isc.as_deref(),
        Path::new("/proc/device-tree/chosen"),
        Path::new("/sys/class/mtd"),
    );
    let default_adt = Path::new(DEFAULT_ADT_PATH);
    let adt_source = match a.adt.as_deref() {
        Some(p) => Some((p, true)),
        None if default_adt.exists() => Some((default_adt, false)),
        None => None,
    };
    if let Some((adt_path, explicit)) = adt_source {
        match read_adt_storage(adt_path) {
            Ok(storage) => {
                // Only probe live Linux NVMe block devices when reading the live
                // host ADT (never probe host /dev when inspecting an offline --adt).
                if !explicit {
                    probe_ans(
                        &storage,
                        Path::new("/sys/class/block"),
                        Path::new("/dev"),
                        &mut facts,
                    );
                }
                facts.adt_storage = Some(storage);
            }
            Err(e) => facts.adt_error = Some(e.to_string()),
        }
    }
    if let Some(disk) = a.disk.as_deref() {
        match read_recovery_container(disk) {
            Ok(rc) => facts.recovery_container = Some(rc),
            Err(e) => facts.disk_error = Some(e.to_string()),
        }
    }
    let verdict = print_status(&facts, target);
    if a.action == "status" {
        return Ok(verdict);
    }
    plan(
        &facts,
        verdict,
        a.route.as_deref(),
        a.ipsw.as_deref(),
        target,
    )
}

/// An update restore writes the NOR and SEP firmware, then the system
/// recoveryOS into the `Apple_APFS_Recovery` partition, and only then the SFR
/// records. On a disk without that partition it stops in between and leaves
/// the Mac INCONSISTENT, so the plan refuses such a disk. A disk that was not
/// named (or not readable) is reported, not refused: the step list says what
/// to check.
fn check_recovery_container(facts: &Facts) -> Result<()> {
    match (&facts.recovery_container, &facts.disk_error) {
        (Some(RecoveryContainer::Absent), _) => refuse!(
            "the disk has no recoveryOS container (Apple_APFS_Recovery): an update restore would write the NOR and \
             SEP firmware, then stop before the SFR records; make room for the container first"
        ),
        (Some(RecoveryContainer::Present { .. }), _) => {
            println!("  recoveryOS container: present, the update restore can finish");
        }
        (None, Some(_)) => println!("  recoveryOS container: NOT checked, the disk was unreadable"),
        (None, None) => println!("  recoveryOS container: NOT checked (give --disk <whole disk>)"),
    }
    Ok(())
}

/// The `plan` half of `run`, after the status report.
pub fn plan(
    facts: &Facts,
    verdict: Verdict,
    route: Option<&str>,
    ipsw: Option<&str>,
    target: &str,
) -> Result<Verdict> {
    let route = match route {
        None => Route::DfuUpdate,
        Some(r) => Route::parse(r).ok_or_else(|| {
            crate::Error::Usage(
                "--route is dfu-update, recovery-install, macos-update, installer-usb, stub-finish or linux-native"
                    .into(),
            )
        })?,
    };
    println!("plan ({}), dry run: this tool writes nothing", route.name());
    // The route and the IPSW are checked whatever the verdict, so a Mac that
    // already meets the target gets the same refusals as one below it.
    let steps = route_steps(route, target)?;
    if let Some(ipsw) = ipsw {
        check_ipsw(ipsw, facts, target)?;
    }
    if route == Route::DfuUpdate {
        check_recovery_container(facts)?;
    }
    if verdict == Verdict::Meets {
        println!("  nothing to do: the system firmware already meets {target}");
        return Ok(verdict);
    }
    for (n, step) in steps.iter().enumerate() {
        println!("  {}. {step}", n + 1);
    }
    Ok(verdict)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("aurora-stub-sysfw-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// aurora-silicon/apfs#192: Stage 1 b20 on macOS 27.3 (26C62) publishes
    /// system-fw-version "unknown" beside iBoot1 mBoot-20457.61.4.
    #[test]
    fn running_firmware_unknown_release() {
        let release = |v: &str| Some(Release { version: v.into(), build: "26C62".into() });
        let reported = Facts {
            chosen_system_fw: Some("unknown".into()),
            chosen_iboot1: Some("mBoot-20457.61.4".into()),
            chosen_os_fw: Some("27.2".into()),
            chosen_iboot2: Some("mBoot-20457.41.3".into()),
            sfr: release("27.3"),
            ..Facts::default()
        };
        assert!(reported.running_firmware_meets("27.2"));
        // A numeric /chosen value still has to agree with iSCPreboot.
        let mut f = reported.clone();
        f.chosen_system_fw = Some("27.3".into());
        assert!(f.running_firmware_meets("27.2"));
        f.chosen_system_fw = Some("26.2".into());
        assert!(!f.running_firmware_meets("27.2"));
        // Nothing published: an older Stage 1, not confirmed.
        f.chosen_system_fw = None;
        assert!(!f.running_firmware_meets("27.2"));
        // An unknown release is confirmed only by the boot itself.
        let refuse = |edit: &dyn Fn(&mut Facts), why: &str| {
            let mut f = reported.clone();
            edit(&mut f);
            assert!(!f.running_firmware_meets("27.2"), "{why}");
        };
        refuse(&|f| f.chosen_iboot1 = Some("mBoot-20457.1.29".into()), "iBoot1 older than iBoot2");
        refuse(&|f| f.chosen_iboot1 = None, "no iBoot1");
        refuse(&|f| f.chosen_iboot1 = Some("mBoot-20457".into()), "short iBoot1");
        refuse(&|f| f.chosen_iboot2 = None, "no iBoot2");
        refuse(&|f| f.chosen_iboot2 = Some("garbage".into()), "bad iBoot2");
        refuse(&|f| f.chosen_os_fw = Some("26.6".into()), "OS firmware below the floor");
        refuse(&|f| f.chosen_os_fw = Some("unknown".into()), "OS firmware unknown");
        refuse(&|f| f.chosen_os_fw = None, "no OS firmware");
        refuse(&|f| f.sfr = release("26.2"), "iSCPreboot below the floor");
        refuse(&|f| f.sfr = None, "no iSCPreboot release");
        refuse(&|f| f.sfr = release("?"), "unreadable iSCPreboot release");
        // Same iBoot as the OS firmware: system firmware equals the OS release.
        let mut f = reported.clone();
        f.chosen_iboot1 = Some("mBoot-20457.41.3".into());
        assert!(f.running_firmware_meets("27.2"));
    }

    #[test]
    fn running_firmware_aliases_must_agree_even_with_current_sfr() {
        let d = tmp("running-aliases");
        let mut f = Facts {
            sfr: Some(Release {
                version: "27.2".into(),
                build: "26B123".into(),
            }),
            ..Default::default()
        };
        for prefix in ["aurora,", "asahi,", ""] {
            std::fs::write(d.join(format!("{prefix}system-fw-version")), b"27.2\0").unwrap();
            std::fs::write(d.join(format!("{prefix}iboot1-version")), b"mBoot-20457.80.1").unwrap();
            read_chosen(&mut f, &d);
            assert_eq!(f.chosen_system_fw.as_deref(), Some("27.2"));
            assert_eq!(f.chosen_iboot1.as_deref(), Some("mBoot-20457.80.1"));
            assert_eq!(f.verdict("27.2"), Verdict::Meets);
        }

        for (name, value) in [
            ("aurora,system-fw-version", b"26.6.2".as_slice()),
            ("asahi,iboot1-version", b"mBoot-20457.41.3"),
            ("system-fw-version", b"27.2\0\0"),
            ("iboot1-version", b""),
            ("aurora,iboot1-version", b"\xff"),
        ] {
            let path = d.join(name);
            let saved = std::fs::read(&path).unwrap();
            std::fs::write(&path, value).unwrap();
            read_chosen(&mut f, &d);
            assert_eq!(f.verdict("27.2"), Verdict::Inconsistent, "{name}");
            assert!(f.chosen_error.as_deref().unwrap().contains(name.split(',').next_back().unwrap()));
            std::fs::write(&path, saved).unwrap();
        }

        let path = d.join("asahi,system-fw-version");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        read_chosen(&mut f, &d);
        assert_eq!(f.verdict("27.2"), Verdict::Inconsistent);
        std::fs::remove_dir(&path).unwrap();
        read_chosen(&mut f, &d);
        assert_eq!(f.verdict("27.2"), Verdict::Meets);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn chosen_and_verdict() {
        let d = tmp("chosen");
        std::fs::write(d.join("asahi,system-fw-version"), b"26.2\0").unwrap();
        std::fs::write(d.join("asahi,iboot1-version"), b"iBoot-13822.61.10\0").unwrap();
        std::fs::write(d.join("asahi,os-fw-version"), b"13.5\0").unwrap();
        let mut f = Facts::default();
        read_chosen(&mut f, &d);
        assert_eq!(f.chosen_system_fw.as_deref(), Some("26.2"));
        assert_eq!(f.chosen_iboot2, None);
        assert_eq!(f.verdict("27.2"), Verdict::Below);
        assert_eq!(f.verdict("26.2"), Verdict::Meets);
        assert_eq!(f.verdict("13.5"), Verdict::Meets);
        // iSCPreboot wins over /chosen, and the disagreement is visible.
        f.sfr = Some(Release {
            version: "27.2.1".into(),
            build: "26B131".into(),
        });
        assert_eq!(f.verdict("27.2"), Verdict::Inconsistent);
        assert!(f.sources_disagree());
        f.chosen_system_fw = Some("27.2".into());
        assert!(!f.sources_disagree(), "/chosen truncates the patch level");
        assert_eq!(f.verdict("27.2"), Verdict::Meets);
        f.chosen_system_fw = Some("27.3".into());
        assert!(f.sources_disagree());
        // The j316s after a DFU update that stopped at 41%: NOR runs 27.2,
        // the SFR plist still says 26.2. Neither OK nor BELOW.
        f.sfr = Some(Release {
            version: "26.2".into(),
            build: "25C56".into(),
        });
        f.chosen_system_fw = Some("27.2".into());
        assert_eq!(f.verdict("27.2"), Verdict::Inconsistent);
        assert_eq!(f.verdict("13.5"), Verdict::Inconsistent);
        assert_eq!(Facts::default().verdict("27.2"), Verdict::Unknown);
        // A malformed or missing SFR version is skipped, never compared.
        for bad in ["?", "27.2.unknown", "", "27..2"] {
            f.sfr = Some(Release {
                version: bad.into(),
                build: "?".into(),
            });
            f.chosen_system_fw = Some("27.2".into());
            assert_eq!(f.verdict("27.2"), Verdict::Meets, "{bad:?} masked /chosen");
            assert!(!f.sources_disagree());
            f.chosen_system_fw = None;
            assert_eq!(f.verdict("27.2"), Verdict::Unknown, "{bad:?}");
            f.chosen_system_fw = Some("27.x".into());
            assert_eq!(f.verdict("27.2"), Verdict::Unknown, "{bad:?} + bad /chosen");
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn mtd_flags() {
        let d = tmp("mtd");
        for (dev, name, size, flags, ty) in [
            ("mtd3", "nvram", "1048576", "0xc00", "nor"),
            ("mtd4", "firmware", "7340032", "0x800", "nor"),
            ("mtd0", "aura_stage1.log", "16384", "0x1c00", "ram"),
        ] {
            let p = d.join(dev);
            std::fs::create_dir_all(&p).unwrap();
            for (f, v) in [
                ("name", name),
                ("size", size),
                ("flags", flags),
                ("type", ty),
            ] {
                std::fs::write(p.join(f), format!("{v}\n")).unwrap();
            }
        }
        std::fs::create_dir_all(d.join("mtd4ro")).unwrap();
        let m = read_mtd(&d);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].name, "nvram");
        assert!(m[0].writable);
        assert_eq!(m[1].size, 0x700000);
        let f = Facts {
            nor: m,
            ..Default::default()
        };
        assert_eq!(f.nor_firmware_writable(), Some(false));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn plan_checks_route_and_ipsw_even_when_met() {
        let f = Facts {
            chosen_system_fw: Some("27.2".into()),
            ..Default::default()
        };
        let v = f.verdict("27.2");
        assert_eq!(v, Verdict::Meets);
        assert!(plan(&f, v, Some("linux-native"), None, "27.2").is_err());
        assert!(plan(&f, v, Some("nor"), None, "27.2").is_err());
        let missing = std::env::temp_dir().join("aurora-stub-sysfw-no-such.ipsw");
        assert!(plan(&f, v, None, Some(missing.to_str().unwrap()), "27.2").is_err());
        assert_eq!(plan(&f, v, None, None, "27.2").unwrap(), Verdict::Meets);
        let below = Facts {
            chosen_system_fw: Some("26.2".into()),
            ..Default::default()
        };
        assert!(plan(&below, Verdict::Below, Some("linux-native"), None, "27.2").is_err());
        assert_eq!(
            plan(&below, Verdict::Below, Some("dfu-update"), None, "27.2").unwrap(),
            Verdict::Below
        );
    }

    /// A 64-sector GPT image with 4 KiB sectors (the internal NVMe's
    /// logical size), one partition per `(type GUID, first, last)`.
    fn gpt_image(tag: &str, parts: &[([u8; 16], u64, u64)]) -> PathBuf {
        use apfuse_core::gpt::crc32;
        const BS: usize = 4096;
        const SECTORS: u64 = 64;
        let mut img = vec![0u8; BS * SECTORS as usize];
        // Protective MBR.
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&((SECTORS - 1) as u32).to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        let mut array = vec![0u8; 128 * 128];
        for (n, (ty, first, last)) in parts.iter().enumerate() {
            let e = &mut array[n * 128..(n + 1) * 128];
            e[..16].copy_from_slice(ty);
            e[16] = 0x10 + n as u8; // unique, nonzero partition GUID
            e[31] = 0x5a;
            e[32..40].copy_from_slice(&first.to_le_bytes());
            e[40..48].copy_from_slice(&last.to_le_bytes());
        }
        let array_crc = crc32(0, &array);
        let (first_usable, last_usable) = (6u64, SECTORS - 6);
        for (lba, other, array_lba) in [(1u64, SECTORS - 1, 2u64), (SECTORS - 1, 1, SECTORS - 5)] {
            let mut h = [0u8; 92];
            h[..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            h[24..32].copy_from_slice(&lba.to_le_bytes());
            h[32..40].copy_from_slice(&other.to_le_bytes());
            h[40..48].copy_from_slice(&first_usable.to_le_bytes());
            h[48..56].copy_from_slice(&last_usable.to_le_bytes());
            h[56] = 0xd1; // nonzero disk GUID
            h[72..80].copy_from_slice(&array_lba.to_le_bytes());
            h[80..84].copy_from_slice(&128u32.to_le_bytes());
            h[84..88].copy_from_slice(&128u32.to_le_bytes());
            h[88..92].copy_from_slice(&array_crc.to_le_bytes());
            let crc = crc32(0, &h);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
            let at = lba as usize * BS;
            img[at..at + 92].copy_from_slice(&h);
            let at = array_lba as usize * BS;
            img[at..at + array.len()].copy_from_slice(&array);
        }
        let path = tmp(tag).join("disk.img");
        std::fs::write(&path, img).unwrap();
        path
    }

    /// Apple APFS container type (7C3457EF-0000-11AA-AA11-00306543ECAC).
    const APFS_TYPE: [u8; 16] = [
        0xef, 0x57, 0x34, 0x7c, 0x00, 0x00, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec,
        0xac,
    ];

    #[test]
    fn recovery_container_from_gpt() {
        let with = gpt_image(
            "rc-with",
            &[(APFS_TYPE, 6, 40), (RECOVERY_CONTAINER_TYPE, 41, 58)],
        );
        assert_eq!(
            read_recovery_container(&with).unwrap(),
            RecoveryContainer::Present {
                number: 2,
                bytes: 18 * 4096
            }
        );
        // The j316s shape: containers, but no Apple_APFS_Recovery.
        let without = gpt_image("rc-without", &[(APFS_TYPE, 6, 40), (APFS_TYPE, 41, 58)]);
        assert_eq!(
            read_recovery_container(&without).unwrap(),
            RecoveryContainer::Absent
        );
        // A file with no GPT is refused, not reported as Absent.
        let blank = tmp("rc-blank").join("blank.img");
        std::fs::write(&blank, vec![0u8; 64 * 4096]).unwrap();
        assert!(read_recovery_container(&blank).is_err());
    }

    #[test]
    fn dfu_update_plan_refuses_a_disk_without_recovery_container() {
        let below = Facts {
            chosen_system_fw: Some("26.2".into()),
            ..Default::default()
        };
        assert_eq!(below.verdict("27.2"), Verdict::Below);
        let mut f = below.clone();
        f.recovery_container = Some(RecoveryContainer::Absent);
        assert!(plan(&f, Verdict::Below, None, None, "27.2").is_err());
        assert!(plan(&f, Verdict::Below, Some("dfu-update"), None, "27.2").is_err());
        // Other routes do not go through the update restore.
        assert!(plan(&f, Verdict::Below, Some("recovery-install"), None, "27.2").is_ok());
        // Refused even when the target is met: same rule as the IPSW check.
        assert!(plan(&f, Verdict::Meets, None, None, "27.2").is_err());
        f.recovery_container = Some(RecoveryContainer::Present {
            number: 7,
            bytes: 5_000_000_000,
        });
        assert_eq!(
            plan(&f, Verdict::Below, None, None, "27.2").unwrap(),
            Verdict::Below
        );
        // Not named or unreadable: reported, not refused.
        assert!(plan(&below, Verdict::Below, None, None, "27.2").is_ok());
        let mut unreadable = below.clone();
        unreadable.disk_error = Some("permission denied".into());
        assert!(plan(&unreadable, Verdict::Below, None, None, "27.2").is_ok());
    }

    #[test]
    fn routes() {
        assert!(route_steps(Route::DfuUpdate, "27.2").unwrap().len() > 3);
        assert!(route_steps(Route::LinuxNative, "27.2").is_err());
        assert!(route_steps(Route::StubFinish, "27.2").is_err());
        assert!(
            route_steps(Route::MacosUpdate, "27.2")
                .unwrap()
                .iter()
                .any(|l| l.contains("27.2"))
        );
        for r in [
            "dfu-update",
            "recovery-install",
            "macos-update",
            "installer-usb",
            "stub-finish",
            "linux-native",
        ] {
            assert_eq!(Route::parse(r).unwrap().name(), r);
        }
        assert!(Route::parse("nor").is_none());
        let usb = route_steps(Route::InstallerUsb, "27.2").unwrap();
        assert!(
            usb.iter()
                .any(|l| l.contains("EXTERNAL") && l.contains("27.2"))
        );
        assert!(usb.iter().any(|l| l.contains("no standalone firmware-only")));
    }

    fn build_adt_node(name: &str, props: &[(&str, &[u8])], children: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        let nprops = (props.len() + 1) as u32;
        out.extend_from_slice(&nprops.to_le_bytes());
        out.extend_from_slice(&(children.len() as u32).to_le_bytes());
        let push_prop = |buf: &mut Vec<u8>, k: &str, v: &[u8]| {
            let mut key = [0u8; 32];
            let kb = k.as_bytes();
            key[..kb.len()].copy_from_slice(kb);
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
        let mut out = Vec::new();
        for &(nsid, kind, blocks) in entries {
            out.extend_from_slice(&nsid.to_le_bytes());
            out.extend_from_slice(&kind.to_le_bytes());
            out.extend_from_slice(&blocks.to_le_bytes());
        }
        out
    }

    fn nor_regs(ranges: &[(u32, u32)]) -> Vec<u8> {
        ranges
            .iter()
            .flat_map(|&(start, size)| start.to_le_bytes().into_iter().chain(size.to_le_bytes()))
            .collect()
    }

    fn nor_tree(parts: &[Vec<u8>]) -> Vec<u8> {
        build_adt_node("device-tree", &[], &[build_adt_node("arm-io", &[], parts)])
    }

    fn nor_child(name: &str, reg: &[u8]) -> Vec<u8> {
        build_adt_node(name, &[("reg", reg)], &[])
    }

    #[test]
    fn adt_nor_rejects_bad_extents() {
        for bad in [
            vec![0; 7],
            vec![0; 9],
            nor_regs(&[(4, 0)]),
            nor_regs(&[(u32::MAX, 2)]),
            nor_regs(&[(0, 8), (4, 8)]),
            nor_regs(&[(8, 2), (0, 12)]),
            nor_regs(&[(0, 4), (0, 4)]),
        ] {
            let chip = build_adt_node("spinor", &[], &[nor_child("firmware", &bad)]);
            assert!(parse_adt_storage(&nor_tree(&[chip])).is_err());
        }
    }

    #[test]
    fn adt_nor_separates_factory_data() {
        let firmware = nor_child("firmware", &nor_regs(&[(12, 4), (0, 4)]));
        let make = |key, reg: &[u8]| {
            let extra = nor_child(key, reg);
            let chip = build_adt_node("spinor", &[], &[extra, firmware.clone()]);
            parse_adt_storage(&nor_tree(&[chip]))
        };
        for name in ["syscfg", "anvram"] {
            assert!(make(name, &nor_regs(&[(4, 9)])).is_err());
            assert!(make(name, &nor_regs(&[(4, 4), (13, 1)])).is_err());
            assert!(make(name, &nor_regs(&[(4, 8)])).is_ok());
        }
        assert!(make("firmware", &nor_regs(&[(4, 8)])).is_err());
    }

    #[test]
    fn adt_nor_rejects_mixed_sources() {
        let a = nor_regs(&[(0, 4)]);
        let b = nor_regs(&[(4, 4)]);
        let repeated = build_adt_node("firmware", &[("reg", &a), ("reg", &b)], &[]);
        let chip = |node| build_adt_node("spinor", &[], &[node]);
        assert!(parse_adt_storage(&nor_tree(&[chip(repeated)])).is_err());
        let first = chip(nor_child("firmware", &a));
        let second = chip(nor_child("syscfg", &b));
        assert!(parse_adt_storage(&nor_tree(&[first.clone(), second])).is_err());
        let nand = build_adt_node("defaults", &[("pcie-nand-boot-supported", &[])], &[]);
        let tree = build_adt_node("device-tree", &[], &[nand, first]);
        assert!(parse_adt_storage(&tree).is_err());
    }

    #[test]
    fn adt_nor_counts_bytes_without_including_gaps() {
        let chip = build_adt_node(
            "spinor",
            &[],
            &[
                nor_child("syscfg", &nor_regs(&[(4, 2), (8, 4)])),
                nor_child("firmware", &nor_regs(&[(12, 4), (0, 4)])),
                nor_child("anvram", &nor_regs(&[(16, 4)])),
            ],
        );
        let map = parse_adt_storage(&nor_tree(&[chip])).unwrap();
        assert_eq!(
            map.nor_firmware,
            Some(NorFirmware {
                regions: 2,
                bytes: 8,
                has_syscfg: true,
                has_anvram: true,
            })
        );
        let top = nor_child("firmware", &nor_regs(&[(u32::MAX, 1)]));
        let chip = build_adt_node("spinor", &[], &[top]);
        assert_eq!(
            parse_adt_storage(&nor_tree(&[chip]))
                .unwrap()
                .nor_firmware
                .unwrap()
                .bytes,
            1
        );
    }

    #[test]
    fn adt_storage_selects_nor_vs_pcie_nand_by_properties() {
        const ANS_NS_MAIN: u32 = 0x01;
        const ANS_NS_PANIC: u32 = 0x08;
        // Three consecutive regions and a separate EAN namespace.
        let nor_reg = nor_regs(&[(0, 4), (4, 12), (16, 12)]);
        let nor_ns = ns_bytes(&[(1, ANS_NS_MAIN, 0), (2, ANS_NS_PANIC, 0x300), (3, ANS_NS_EAN, 0x8000)]);
        let nor_adt = build_adt_node(
            "device-tree",
            &[],
            &[
                build_adt_node("defaults", &[("ean-storage-present", &[])], &[]),
                build_adt_node(
                    "arm-io",
                    &[],
                    &[
                        build_adt_node("ans", &[("namespaces", &nor_ns)], &[]),
                        build_adt_node(
                            "spi0",
                            &[],
                            &[build_adt_node(
                                "spinor",
                                &[],
                                &[build_adt_node("firmware", &[("reg", &nor_reg)], &[])],
                            )],
                        ),
                    ],
                ),
            ],
        );
        let parsed = parse_adt_storage(&nor_adt).unwrap();
        assert_eq!(
            parsed.boot_backend(),
            BootBackend::SpiNor(NorFirmware {
                regions: 3,
                bytes: 28,
                has_syscfg: false,
                has_anvram: false,
            })
        );
        assert_eq!(parsed.namespace_by_kind(ANS_NS_EAN).unwrap().nsid, 3);
        assert_eq!(parsed.namespace_by_kind(ANS_NS_FW_BOOT), None);

        // PCIe NAND Mac (Neo T8140 shape): n2=FW/Boot(0x0e), n4=EAN(0x0d).
        let neo_ns = ns_bytes(&[
            (1, ANS_NS_MAIN, 0),
            (2, ANS_NS_FW_BOOT, 0x800),
            (3, ANS_NS_PANIC, 0x300),
            (4, ANS_NS_EAN, 0x8000),
        ]);
        let neo_adt = build_adt_node(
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
                build_adt_node("arm-io", &[], &[build_adt_node("ans", &[("namespaces", &neo_ns)], &[])]),
            ],
        );
        let parsed = parse_adt_storage(&neo_adt).unwrap();
        assert_eq!(
            parsed.boot_backend(),
            BootBackend::PcieNand {
                fw_nsid: Some(2),
                fw_bytes: Some(8 * 1024 * 1024),
                combined_images: true,
            }
        );
        assert_eq!(parsed.namespace_by_kind(ANS_NS_EAN).unwrap().nsid, 4);

        // PCIe NAND Mac (M5 T8152 shape): swapped NSIDs n3=EAN(0x0d), n4=FW/Boot(0x0e).
        let m5_ns = ns_bytes(&[
            (1, ANS_NS_MAIN, 0),
            (2, ANS_NS_PANIC, 0x300),
            (3, ANS_NS_EAN, 0x8000),
            (4, ANS_NS_FW_BOOT, 0x800),
        ]);
        let m5_adt = build_adt_node(
            "device-tree",
            &[],
            &[
                build_adt_node(
                    "defaults",
                    &[("pcie-nand-boot-supported", &[]), ("ean-storage-present", &[])],
                    &[],
                ),
                build_adt_node(
                    "arm-io",
                    &[],
                    &[
                        build_adt_node("ans", &[("namespaces", &m5_ns)], &[]),
                        build_adt_node(
                            "spinor",
                            &[],
                            &[build_adt_node("firmware", &[("reg", &[])], &[])],
                        ),
                    ],
                ),
            ],
        );
        let parsed = parse_adt_storage(&m5_adt).unwrap();
        assert_eq!(
            parsed.boot_backend(),
            BootBackend::PcieNand {
                fw_nsid: Some(4),
                fw_bytes: Some(8 * 1024 * 1024),
                combined_images: false,
            }
        );
        assert_eq!(parsed.namespace_by_kind(ANS_NS_EAN).unwrap().nsid, 3);

        // Malformed / truncated ADT is rejected cleanly.
        assert!(parse_adt_storage(&[]).is_err());
        assert!(parse_adt_storage(&[1, 0, 0, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn storage_mapping_requires_one_complete_ans_table() {
        let ans = |ns: &[u8]| build_adt_node("ans", &[("namespaces", ns)], &[]);
        let tree = |nodes: &[Vec<u8>]| {
            build_adt_node("device-tree", &[], &[build_adt_node("arm-io", &[], nodes)])
        };
        let ean = ns_bytes(&[(3, ANS_NS_EAN, 32)]);
        let mut truncated = ean.clone();
        truncated.push(0);
        for raw in [
            vec![],
            truncated,
            ns_bytes(&[(0, ANS_NS_EAN, 32)]),
            ns_bytes(&[(u32::MAX, ANS_NS_FW_BOOT, 32)]),
            ns_bytes(&[(3, ANS_NS_EAN, 0)]),
            ns_bytes(&[(3, ANS_NS_FW_BOOT, 0)]),
            ns_bytes(&[(3, ANS_NS_EAN, 32), (3, 1, 0)]),
            ns_bytes(&[(3, ANS_NS_EAN, 32), (4, ANS_NS_EAN, 32)]),
            ns_bytes(&[(3, ANS_NS_FW_BOOT, 32), (4, ANS_NS_FW_BOOT, 32)]),
        ] {
            assert!(parse_adt_storage(&tree(&[ans(&raw)])).is_err());
        }
        let repeated = build_adt_node("ans", &[("namespaces", &ean), ("namespaces", &ean)], &[]);
        assert!(parse_adt_storage(&tree(&[repeated])).is_err());
        assert!(parse_adt_storage(&tree(&[ans(&ean), ans(&ean)])).is_err());
        // Ignore a different bus with a child of the same name. Other
        // namespace types need not have unique roles or nonzero sizes.
        let other = build_adt_node("other", &[], &[ans(&ean)]);
        let raw = ns_bytes(&[(1, 1, 0), (2, 1, 0), (5, ANS_NS_EAN, 32)]);
        let parsed = parse_adt_storage(&tree(&[other, ans(&raw)])).unwrap();
        assert_eq!(parsed.namespace_by_kind(ANS_NS_EAN).unwrap().nsid, 5);
    }

    #[test]
    fn ean_header_parse_and_validation() {
        let mut buf = vec![0u8; 4096];
        buf[0..4].copy_from_slice(&1u32.to_le_bytes());
        buf[4..8].copy_from_slice(&EAN_MAGIC.to_le_bytes());
        buf[8..12].copy_from_slice(&2u32.to_le_bytes());
        buf[12..16].copy_from_slice(&(128u32 * 1024 * 1024).to_le_bytes());
        buf[16..20].copy_from_slice(&(4u32 * 1024 * 1024).to_le_bytes());
        // Entry 0: "ifw1" stored reversed as "1wfi"
        let e0 = EAN_DIR_OFFSET;
        buf[e0..e0 + 4].copy_from_slice(b"1wfi");
        buf[e0 + 4..e0 + 8].copy_from_slice(&0x1000u32.to_le_bytes());
        buf[e0 + 8..e0 + 12].copy_from_slice(&0x30_0000u32.to_le_bytes());
        buf[e0 + 12..e0 + 16].copy_from_slice(&5u32.to_le_bytes());
        // Entry 1: "nefw" stored reversed as "wfen"
        let e1 = EAN_DIR_OFFSET + EAN_ENTRY_LEN;
        buf[e1..e1 + 4].copy_from_slice(b"wfen");
        buf[e1 + 4..e1 + 8].copy_from_slice(&0x30_1000u32.to_le_bytes());
        buf[e1 + 8..e1 + 12].copy_from_slice(&0x0b_e000u32.to_le_bytes());
        buf[e1 + 12..e1 + 16].copy_from_slice(&8u32.to_le_bytes());

        let s = parse_ean_header(&buf).unwrap();
        assert_eq!(s.entries.len(), 2);
        assert_eq!(s.entries[0].key, "ifw1");
        assert_eq!(s.entries[0].size, 0x30_0000);
        assert_eq!(s.entries[0].generation, 5);
        assert_eq!(s.entries[1].key, "nefw");

        // Bad magic rejected.
        let mut bad = buf.clone();
        bad[4] = 0;
        assert!(parse_ean_header(&bad).is_none());

        // Out-of-bounds entry rejected.
        let mut oob = buf.clone();
        oob[e0 + 4..e0 + 8].copy_from_slice(&(128u32 * 1024 * 1024).to_le_bytes());
        assert!(parse_ean_header(&oob).is_none());
    }

    #[test]
    fn adt_read_bounds_the_stream_even_without_a_reported_length() {
        // An empty root node followed by padding would parse even if truncated.
        let path = Path::new("stream");
        assert!(read_adt_stream(std::io::repeat(0).take(MAX_ADT), path).is_ok());
        let mut oversized = std::io::repeat(0).take(MAX_ADT + 2);
        let err = read_adt_stream(&mut oversized, path).unwrap_err();
        assert!(err.to_string().contains("ADT exceeds 16 MiB"));
        assert_eq!(oversized.limit(), 1);
    }

    #[test]
    fn find_ans_block_dev_requires_driver_nsid_and_size() {
        use std::os::unix::fs::symlink;

        let d = tmp("ans-sysfs");
        let n2 = d.join("nvme0n2");
        std::fs::create_dir_all(n2.join("device/device")).unwrap();
        std::fs::write(n2.join("nsid"), "2\n").unwrap();
        std::fs::write(n2.join("size"), format!("{}\n", 0x800u64 * 8)).unwrap();
        let fw_ns = AnsNamespace {
            nsid: 2,
            kind: ANS_NS_FW_BOOT,
            blocks_4k: 0x800,
        };
        let driver = n2.join("device/device/driver");
        assert_eq!(find_ans_block_dev(&d, fw_ns), None);
        std::fs::write(&driver, "nvme-apple").unwrap();
        assert_eq!(find_ans_block_dev(&d, fw_ns), None);
        std::fs::remove_file(&driver).unwrap();
        symlink("../../../drivers/nvme", &driver).unwrap();
        assert_eq!(find_ans_block_dev(&d, fw_ns), None);
        std::fs::remove_file(&driver).unwrap();
        symlink("../../../drivers/nvme-apple", &driver).unwrap();
        assert_eq!(find_ans_block_dev(&d, fw_ns).as_deref(), Some("nvme0n2"));
        let second = d.join("nvme1n2");
        symlink(&n2, &second).unwrap();
        assert_eq!(find_ans_block_dev(&d, fw_ns), None);
        std::fs::remove_file(second).unwrap();
        assert_eq!(find_ans_block_dev(&d, fw_ns).as_deref(), Some("nvme0n2"));
        let wrong_id = AnsNamespace { nsid: 4, ..fw_ns };
        let wrong_size = AnsNamespace {
            blocks_4k: 0x8000,
            ..fw_ns
        };
        assert_eq!(find_ans_block_dev(&d, wrong_id), None);
        assert_eq!(find_ans_block_dev(&d, wrong_size), None);
        std::fs::write(n2.join("partition"), "1\n").unwrap();
        assert_eq!(find_ans_block_dev(&d, fw_ns), None);
    }

    #[test]
    fn boot_and_ean_must_share_a_controller() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let root = tmp("ans-pair");
        let sys = root.join("block");
        let boot = AnsNamespace {
            nsid: 2,
            kind: ANS_NS_FW_BOOT,
            blocks_4k: 2048,
        };
        let ean = AnsNamespace {
            nsid: 4,
            kind: ANS_NS_EAN,
            blocks_4k: 32768,
        };
        let mut storage = AdtStorage {
            pcie_nand_boot: true,
            ean_storage_present: true,
            ans_namespaces: vec![boot, ean],
            ..Default::default()
        };
        for (name, ns, ctrl) in [("nvme0n2", boot, "a"), ("nvme1n4", ean, "b")] {
            let disk = sys.join(name);
            let parent = root.join(ctrl);
            fs::create_dir_all(&disk).unwrap();
            fs::create_dir_all(parent.join("device")).unwrap();
            symlink("../../drivers/nvme-apple", parent.join("device/driver")).unwrap();
            symlink(parent, disk.join("device")).unwrap();
            fs::write(disk.join("nsid"), ns.nsid.to_string()).unwrap();
            fs::write(disk.join("size"), (ns.bytes() / 512).to_string()).unwrap();
        }
        let mut header = [0u8; 4096];
        header[..4].copy_from_slice(&1u32.to_le_bytes());
        header[4..8].copy_from_slice(&EAN_MAGIC.to_le_bytes());
        header[12..16].copy_from_slice(&(ean.bytes() as u32).to_le_bytes());
        fs::write(root.join("nvme1n4"), header).unwrap();
        let probe = |storage: &AdtStorage| {
            let mut facts = Facts::default();
            probe_ans(storage, &sys, &root, &mut facts);
            facts
        };
        let split = probe(&storage);
        assert!(split.ean_summary.is_none());
        assert!(split.fw_block_dev.is_none() && split.ean_block_dev.is_none());
        assert!(split.ean_error.unwrap().contains("controller"));

        // Follow sysfs links. Neither disk names nor matching driver names identify the controller.
        fs::remove_file(sys.join("nvme1n4/device")).unwrap();
        symlink("../../a", sys.join("nvme1n4/device")).unwrap();
        let paired = probe(&storage);
        assert_eq!(paired.fw_block_dev.as_deref(), Some("nvme0n2"));
        assert_eq!(paired.ean_block_dev.as_deref(), Some("nvme1n4"));
        assert!(paired.ean_summary.is_some());

        storage.ans_namespaces = vec![ean];
        storage.pcie_nand_boot = false;
        assert!(probe(&storage).ean_summary.is_some());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn manifest_update_identity() {
        let id = |board: &str, behavior: &str| {
            Value::Dict(vec![
                ("ApBoardID".into(), Value::String(board.into())),
                ("ApChipID".into(), Value::String("0x6000".into())),
                (
                    "Info".into(),
                    Value::Dict(vec![
                        ("RestoreBehavior".into(), Value::String(behavior.into())),
                        ("Variant".into(), Value::String("macOS Customer".into())),
                        ("DeviceClass".into(), Value::String("j316sap".into())),
                    ]),
                ),
            ])
        };
        let m = Value::Dict(vec![(
            "BuildIdentities".into(),
            Value::Array(vec![
                id("0x0A", "Erase"),
                id("0x0A", "Update"),
                id("0x08", "Update"),
            ]),
        )]);
        let got = update_identities(&m, 0x0a, 0x6000);
        assert_eq!(got, vec![("macOS Customer".into(), "j316sap".into())]);
        assert!(update_identities(&m, 0x0b, 0x6000).is_empty());
    }
}
