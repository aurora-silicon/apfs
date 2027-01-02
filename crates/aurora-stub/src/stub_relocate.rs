// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Crash-safe offline in-place stub growth with rightward partition relocation.
//!
//! When partitions sit immediately after the Aurora stub APFS container (e.g.
//! ESP `p11`, `/boot` `p12`, LUKS2+btrfs root `p13` on 4 KiB-sector Macs,
//! followed by protected System Recovery `p14`), shrinking the tail of the root
//! partition opens free space at the far end of the disk, not adjacent to the
//! stub. This module shifts the intervening partitions right into the freed
//! tail, updates both GPT copies atomically, and grows the stub APFS container
//! in place.
//!
//! Crash-safety properties:
//! - **Offline & locked**: refuses if any moving partition (or the stub) is
//!   mounted, active as swap, or has any kernel device-mapper / sysfs holder.
//!   LUKS volumes MUST remain locked; raw encrypted bytes (including the inline
//!   LUKS2 header) are moved intact without touching keys or passphrases.
//! - **Back-to-front copy with `chunk_bytes <= shift_bytes`**: copying chunks
//!   in strictly descending LBA order guarantees every chunk's source and
//!   destination are disjoint (`src_end <= dst_start`) and no unread source
//!   sector is ever overwritten.
//! - **Read-back SHA-256 verification**: every chunk is synced (`fdatasync`),
//!   dropped from page cache (`POSIX_FADV_DONTNEED`), and read back to verify
//!   its SHA-256 matches the source before advancing the checkpoint.
//! - **Dual-slot A/B ping-pong journal**: stored by default in a reserved tail
//!   region on the same disk strictly outside every moving source/destination
//!   extent and strictly before any protected partition (or in an external
//!   `--journal-file`). Each slot is independently protected by magic, format
//!   version, monotonic generation, and SHA-256. A power cut mid-write can only
//!   corrupt the inactive slot; the previously committed slot remains valid.
//! - **Resume across every phase**: `--resume` auto-discovers the on-disk
//!   journal from whichever valid GPT copy exists (even if a power cut tore the
//!   primary GPT between primary and backup writes), validates disk identity
//!   and the last committed chunk digest, and finishes cleanly.
//! - **Crash-safe rollback**: `--rollback` copies already-shifted chunks back
//!   in ascending (front-to-back) order with A/B checkpoints (resumable even if
//!   power cuts during rollback), restores the exact original dual GPT, and
//!   verifies every partition's pre-move header digest.
//! - **Strict power gate**: requires AC online and host battery strictly above
//!   50% (`>= 51%`), refusing `50%`, missing/invalid capacity, and AC loss both
//!   before starting and during copy checkpoints.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use apfuse_fs::Container;

use crate::error::{Error, Result, refuse};
use crate::growth_power::{check_growth_power_in, detect_chassis_requires_battery};
use crate::hash::sha256;
use crate::stub;

/// Journal slot magic header.
const JOURNAL_MAGIC: &[u8; 8] = b"AURRELOC";
/// Binary journal format version.
const JOURNAL_VERSION: u32 = 1;
/// Size of one A/B journal slot (128 KiB, aligned to 512B and 4096B sectors).
pub const JOURNAL_SLOT_BYTES: u64 = 128 * 1024;
/// Total on-disk journal reservation (Slot A + Slot B = 256 KiB).
pub const JOURNAL_TOTAL_BYTES: u64 = 2 * JOURNAL_SLOT_BYTES;
/// Default chunk size (4 MiB; clamped to `<= shift_bytes` automatically).
pub const DEFAULT_CHUNK_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum allowed chunk size (32 MiB).
pub const MAX_CHUNK_BYTES: u64 = 32 * 1024 * 1024;
/// Prefix bytes hashed per moving partition before move and verified after move/rollback.
const HEADER_PREFIX_BYTES: usize = 64 * 1024;
/// APFS superblock magic (`NXSB`) at offset 32.
const APFS_NXSB_MAGIC: &[u8; 4] = b"NXSB";

/// Partition type GUIDs in raw GPT mixed-endian 16-byte on-disk representation.
/// Apple APFS: `7C3457EF-0000-11AA-AA11-00306543ECAC`
const GPT_TYPE_APFS: [u8; 16] = [
    0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11, 0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC,
];
/// EFI System Partition: `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`
const GPT_TYPE_ESP: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];
/// Linux filesystem data: `0FC63DAF-8483-4772-8E79-3D69D8477DE4`
const GPT_TYPE_LINUX_FS: [u8; 16] = [
    0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4,
];
/// Linux Extended Boot (XBOOTLDR): `BC13C2FF-59E6-4262-A352-B275FD6F7172`
const GPT_TYPE_XBOOTLDR: [u8; 16] = [
    0xFF, 0xC2, 0x13, 0xBC, 0xE6, 0x59, 0x62, 0x42, 0xA3, 0x52, 0xB2, 0x75, 0xFD, 0x6F, 0x71, 0x72,
];
/// Linux root (ARM64): `B921B045-1DF0-41C3-AF44-4C6F280D3FAE`
const GPT_TYPE_LINUX_ROOT_ARM64: [u8; 16] = [
    0x45, 0xB0, 0x21, 0xB9, 0xF0, 0x1D, 0xC3, 0x41, 0xAF, 0x44, 0x4C, 0x6F, 0x28, 0x0D, 0x3F, 0xAE,
];
/// Linux root (x86_64): `4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709`
const GPT_TYPE_LINUX_ROOT_X86_64: [u8; 16] = [
    0xE3, 0xBC, 0x68, 0x4F, 0xCD, 0xE8, 0xB1, 0x4D, 0x96, 0xE7, 0xFB, 0xCA, 0xF9, 0x84, 0xB7, 0x09,
];
/// Linux home: `933AC7E1-2EB4-4F13-B844-0E14E2AEF915`
const GPT_TYPE_LINUX_HOME: [u8; 16] = [
    0xE1, 0xC7, 0x3A, 0x93, 0xB4, 0x2E, 0x13, 0x4F, 0xB8, 0x44, 0x0E, 0x14, 0xE2, 0xAE, 0xF9, 0x15,
];
/// Linux LUKS: `CA7D7CCB-63ED-4C53-861C-1742536059CC`
const GPT_TYPE_LINUX_LUKS: [u8; 16] = [
    0xCB, 0x7C, 0x7D, 0xCA, 0xED, 0x63, 0x53, 0x4C, 0x86, 0x1C, 0x17, 0x42, 0x53, 0x60, 0x59, 0xCC,
];

fn is_movable_partition_type(type_guid: &[u8; 16]) -> bool {
    *type_guid == GPT_TYPE_ESP
        || *type_guid == GPT_TYPE_LINUX_FS
        || *type_guid == GPT_TYPE_XBOOTLDR
        || *type_guid == GPT_TYPE_LINUX_ROOT_ARM64
        || *type_guid == GPT_TYPE_LINUX_ROOT_X86_64
        || *type_guid == GPT_TYPE_LINUX_HOME
        || *type_guid == GPT_TYPE_LINUX_LUKS
}

/// Action requested by `aurora-stub relocate-grow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelocateAction {
    Start,
    Resume,
    Rollback,
    Status,
}

/// CLI options for `aurora-stub relocate-grow`.
#[derive(Clone, Debug)]
pub struct RelocateOptions {
    pub action: RelocateAction,
    pub disk: PathBuf,
    pub stub_partition: Option<PathBuf>,
    pub target_bytes: Option<u64>,
    pub move_through: Option<usize>,
    pub chunk_bytes: Option<u64>,
    pub journal_file: Option<PathBuf>,
    pub journal_lba: Option<u64>,
    pub grow_apfs: bool,
    pub dry_run: bool,
    pub commit: bool,
    pub skip_power_check: bool,
    pub power_supply_root: Option<PathBuf>,
    pub chassis_type: Option<String>,
}

/// Persistent relocation phase stored in the A/B journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RelocatePhase {
    Planned = 0,
    Shifting = 1,
    Copied = 2,
    UpdatingGpt = 3,
    GptUpdated = 4,
    GrowingApfs = 5,
    Completed = 6,
    RollingBack = 7,
    RolledBack = 8,
}

impl RelocatePhase {
    fn from_u8(v: u8) -> Result<Self> {
        match v {
            0 => Ok(Self::Planned),
            1 => Ok(Self::Shifting),
            2 => Ok(Self::Copied),
            3 => Ok(Self::UpdatingGpt),
            4 => Ok(Self::GptUpdated),
            5 => Ok(Self::GrowingApfs),
            6 => Ok(Self::Completed),
            7 => Ok(Self::RollingBack),
            8 => Ok(Self::RolledBack),
            _ => refuse!("unknown relocation journal phase {v}"),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Shifting => "shifting",
            Self::Copied => "copied",
            Self::UpdatingGpt => "updating-gpt",
            Self::GptUpdated => "gpt-updated",
            Self::GrowingApfs => "growing-apfs",
            Self::Completed => "completed",
            Self::RollingBack => "rolling-back",
            Self::RolledBack => "rolled-back",
        }
    }
}

/// Descriptor for one moving partition pinned in the relocation journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MovingPartition {
    pub part_num: u32,
    pub part_guid: [u8; 16],
    pub type_guid: [u8; 16],
    pub old_start_lba: u64,
    pub new_start_lba: u64,
    pub size_sectors: u64,
    pub header_prefix_len: u32,
    pub header_prefix_sha256: [u8; 32],
}

/// Full persisted relocation journal record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocateJournal {
    pub generation: u64,
    pub phase: RelocatePhase,
    pub grow_apfs: bool,
    /// True when the machine chassis requires a recognized host battery (fail-closed
    /// for laptops and unknown chassis; false only for explicit desktop/all-in-one/server).
    pub require_battery: bool,
    pub disk_guid: [u8; 16],
    pub disk_bytes: u64,
    pub sector_size: u64,
    /// Non-zero when stored on-disk in the reserved tail; 0 when stored in an external file.
    pub journal_lba: u64,
    pub stub_part_num: u32,
    pub stub_part_guid: [u8; 16],
    pub stub_start_lba: u64,
    pub stub_old_sectors: u64,
    pub stub_new_sectors: u64,
    pub stub_container_uuid: [u8; 16],
    pub shift_sectors: u64,
    pub chunk_bytes: u64,
    pub total_chunks: u64,
    /// Chunks in `[completed_tail_start, total_chunks)` are copied and verified at destination.
    pub completed_tail_start: u64,
    pub last_verified_chunk: Option<u64>,
    pub last_verified_sha256: [u8; 32],
    pub chain_sha256: [u8; 32],
    /// During rollback, chunks in `[completed_tail_start, rollback_next)` are restored to source.
    pub rollback_next: u64,
    pub moving: Vec<MovingPartition>,
    pub orig_gpt_header: Vec<u8>,
    pub orig_gpt_array: Vec<u8>,
    pub target_gpt_header: Vec<u8>,
    pub target_gpt_array: Vec<u8>,
}

/// Parsed GPT copy (primary or backup) read directly from raw disk bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RawGptCopy {
    sector_size: u64,
    my_lba: u64,
    alt_lba: u64,
    first_usable_lba: u64,
    last_usable_lba: u64,
    disk_guid: [u8; 16],
    entries_lba: u64,
    num_entries: u32,
    entry_size: u32,
    entries_crc: u32,
    header_sector: Vec<u8>,
    entry_array: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RawGptPart {
    part_num: u32,
    type_guid: [u8; 16],
    part_guid: [u8; 16],
    start_lba: u64,
    end_lba: u64,
    attrs: u64,
}

impl RawGptPart {
    fn size_sectors(&self) -> u64 {
        self.end_lba - self.start_lba + 1
    }
}

/// One chunk transfer descriptor derived deterministically from a [`RelocateJournal`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChunkSpec {
    pub chunk_index: u64,
    pub part_num: u32,
    pub src_offset: u64,
    pub dst_offset: u64,
    pub len: usize,
}

/// Storage backend for A/B journal slots (either reserved on-disk LBA range or external file).
enum JournalStore<'a> {
    OnDisk { disk: &'a File, base_offset: u64 },
    External { file: File },
}

impl JournalStore<'_> {
    fn write_slot(&self, slot_idx: usize, data: &[u8]) -> Result<()> {
        debug_assert!(slot_idx < 2);
        debug_assert_eq!(data.len(), JOURNAL_SLOT_BYTES as usize);
        let slot_off = (slot_idx as u64) * JOURNAL_SLOT_BYTES;
        match self {
            JournalStore::OnDisk { disk, base_offset } => {
                let off = base_offset
                    .checked_add(slot_off)
                    .ok_or_else(|| Error::Refused("journal offset overflow".into()))?;
                disk.write_all_at(data, off)?;
                disk.sync_data()?;
                drop_page_cache(disk, off, data.len() as u64);
                let mut rb = vec![0u8; data.len()];
                disk.read_exact_at(&mut rb, off)?;
                if rb != data {
                    return Err(Error::Verify("on-disk journal slot readback mismatch".into()));
                }
            }
            JournalStore::External { file } => {
                file.write_all_at(data, slot_off)?;
                file.sync_all()?;
                drop_page_cache(file, slot_off, data.len() as u64);
                let mut rb = vec![0u8; data.len()];
                file.read_exact_at(&mut rb, slot_off)?;
                if rb != data {
                    return Err(Error::Verify("external journal slot readback mismatch".into()));
                }
            }
        }
        Ok(())
    }

    fn read_best(&self) -> Result<Option<RelocateJournal>> {
        let mut best: Option<RelocateJournal> = None;
        let mut checksum_valid_unknown_err: Option<Error> = None;
        let mut buf = vec![0u8; JOURNAL_SLOT_BYTES as usize];
        for slot_idx in 0..2usize {
            let slot_off = (slot_idx as u64) * JOURNAL_SLOT_BYTES;
            let read_res = match self {
                JournalStore::OnDisk { disk, base_offset } => {
                    let off = base_offset
                        .checked_add(slot_off)
                        .ok_or_else(|| Error::Refused("journal offset overflow".into()))?;
                    disk.read_exact_at(&mut buf, off)
                }
                JournalStore::External { file } => file.read_exact_at(&mut buf, slot_off),
            };
            read_res?;
            match decode_journal_slot(&buf) {
                Ok(j) => {
                    let replace = match &best {
                        None => true,
                        Some(prev) => j.generation > prev.generation,
                    };
                    if replace {
                        best = Some(j);
                    }
                }
                Err(e) if is_checksum_valid_unknown_format_slot(&buf, &e) => {
                    checksum_valid_unknown_err = Some(e);
                }
                Err(_) => {}
            }
        }
        if let Some(err) = checksum_valid_unknown_err {
            refuse!(
                "found a partition-move journal with a valid checksum but an unsupported version or phase ({err}); keeping the disk locked so nothing writes over a partition that may be half-moved. This version can't tell whether the move finished. Keep all volumes unmounted and start a newer Aurora recovery image that supports this journal."
            );
        }
        Ok(best)
    }
}

/// True when `slot` carries valid `AURRELOC` magic and SHA-256 over header+payload
/// but failed decoding because of an unknown version or `RelocatePhase`.
fn is_checksum_valid_unknown_format_slot(slot: &[u8], err: &Error) -> bool {
    if slot.len() != JOURNAL_SLOT_BYTES as usize || &slot[0..8] != JOURNAL_MAGIC {
        return false;
    }
    let version = u32::from_le_bytes(slot[8..12].try_into().unwrap());
    let payload_len = u32::from_le_bytes(slot[12..16].try_into().unwrap()) as usize;
    if payload_len == 0 || 48 + payload_len > slot.len() {
        return false;
    }
    let mut hash_input = Vec::with_capacity(16 + payload_len);
    hash_input.extend_from_slice(&slot[0..16]);
    hash_input.extend_from_slice(&slot[48..48 + payload_len]);
    if sha256(&hash_input)[..] != slot[16..48] {
        return false;
    }
    version != JOURNAL_VERSION || err.to_string().contains("unknown relocation journal phase")
}

/// Top-level entry point for `aurora-stub relocate-grow`.
pub fn run_relocate_grow(opts: &RelocateOptions) -> Result<()> {
    if opts.journal_lba == Some(0) {
        refuse!("journal LBA zero is reserved for the protective MBR");
    }
    if opts.journal_file.is_some() && opts.journal_lba.is_some() {
        refuse!("select either --journal-file or --journal-lba, not both");
    }
    // Resolve persistent links once. A by-id name uses "-partN", while
    // the kernel node behind it may use either "N" or "pN".
    let mut resolved = opts.clone();
    if fs::metadata(&opts.disk)?.file_type().is_block_device() {
        resolved.disk = fs::canonicalize(&opts.disk)?;
        if let Some(part) = &opts.stub_partition {
            let part = fs::canonicalize(part)?;
            let n = parse_part_num_from_device(&resolved.disk, &part)?;
            if part != partition_node_path(&resolved.disk, n) {
                refuse!("{} is not a partition of {}", part.display(), resolved.disk.display());
            }
            resolved.stub_partition = Some(part);
        }
    }
    let opts = &resolved;
    match opts.action {
        RelocateAction::Status => run_status(opts),
        RelocateAction::Start => run_start(opts),
        RelocateAction::Resume => run_resume(opts),
        RelocateAction::Rollback => run_rollback(opts),
    }
}

fn check_power_if_enabled(opts: &RelocateOptions, journal_require_battery: Option<bool>) -> Result<()> {
    if opts.skip_power_check {
        return Ok(());
    }
    let root = opts
        .power_supply_root
        .as_deref()
        .unwrap_or_else(|| Path::new("/sys/class/power_supply"));
    let live_req = detect_chassis_requires_battery(opts.chassis_type.as_deref());
    let require_battery = journal_require_battery.unwrap_or(false) || live_req;
    check_growth_power_in(root, require_battery)
}

// A chunk or journal sync can outlast the power sample that allowed it.
// Check once for the whole GPT pair, never between primary and backup.
fn check_gpt_power(opts: &RelocateOptions, journal: &RelocateJournal) -> Result<()> {
    let direction = if journal.phase == RelocatePhase::RollingBack {
        "rollback"
    } else {
        "forward"
    };
    let result = check_power_if_enabled(opts, Some(journal.require_battery));
    if let Err(err) = &result {
        eprintln!("RELOCATE_GPT_POWER direction={direction} decision=pause reason={err}");
    } else if journal.phase != RelocatePhase::Copied {
        // Copied is the earlier guard before persisting UpdatingGpt.
        let decision = if opts.skip_power_check { "skipped" } else { "allow" };
        eprintln!("RELOCATE_GPT_POWER direction={direction} decision={decision}");
    }
    result
}

fn run_status(opts: &RelocateOptions) -> Result<()> {
    let (disk_file, disk_bytes, sector_size) = open_disk(&opts.disk, false)?;
    let found = load_existing_journal(&disk_file, disk_bytes, sector_size, opts)?;
    match found {
        // Automatic discovery is also used on ordinary boots without a move.
        // An explicit selector, however, must identify a readable journal.
        None if opts.journal_file.is_some() || opts.journal_lba.is_some() => {
            refuse!(
                "cannot verify the selected relocation journal; keep moving volumes offline and check the journal location"
            );
        }
        None => {
            println!("RELOCATE_STATUS active=false disk={}", opts.disk.display());
            Ok(())
        }
        Some((journal, _loc)) => {
            // A completed record for another disk must not authorize boot.
            if opts.journal_file.is_some() || opts.journal_lba.is_some() {
                let gpt = read_any_valid_gpt(&disk_file, disk_bytes, sector_size)?;
                if journal.disk_bytes != disk_bytes
                    || journal.sector_size != sector_size
                    || journal.disk_guid != gpt.disk_guid
                    || journal.journal_lba != opts.journal_lba.unwrap_or(0)
                {
                    refuse!("selected relocation journal does not match this disk or location");
                }
            }
            let active = !matches!(
                journal.phase,
                RelocatePhase::Completed | RelocatePhase::RolledBack
            );
            let done_chunks = journal.total_chunks.saturating_sub(journal.completed_tail_start);
            println!(
                "RELOCATE_STATUS active={} phase={} gen={} disk_guid={} stub_part={} shift_sectors={} chunks={}/{} rollback_next={} journal_lba={}",
                active,
                journal.phase.name(),
                journal.generation,
                format_guid(&journal.disk_guid),
                journal.stub_part_num,
                journal.shift_sectors,
                done_chunks,
                journal.total_chunks,
                journal.rollback_next,
                journal.journal_lba,
            );
            Ok(())
        }
    }
}

fn run_start(opts: &RelocateOptions) -> Result<()> {
    if opts.dry_run && opts.commit {
        refuse!("relocate-grow cannot combine --dry-run and --commit");
    }
    check_power_if_enabled(opts, None)?;

    let stub_part_path = opts
        .stub_partition
        .as_deref()
        .ok_or_else(|| Error::Refused("relocate-grow needs --device <stub-partition>".into()))?;
    let target_bytes = opts
        .target_bytes
        .ok_or_else(|| Error::Refused("relocate-grow needs --target-mb <mib>".into()))?;

    let writable = !opts.dry_run && opts.commit;
    let (disk_file, disk_bytes, sector_size) = open_disk(&opts.disk, writable)?;

    // An explicit location does not exempt a new move from checking the
    // other GPT gaps. Generations only order slots in the same journal.
    let previous = scan_disk_journals(&disk_file, disk_bytes, sector_size)?;
    if previous.iter().any(|(j, _)| is_active(j)) {
        refuse!("an incomplete relocation journal exists on disk; resume or roll it back first");
    }

    if let Some(path) = &opts.journal_file {
        // Check the destination even for a preview, without creating a file.
        if path.try_exists()? {
            open_external_journal(&disk_file, path, false, true)?;
        } else {
            journal_directory(&disk_file, path)?;
        }
    }
    if opts.journal_lba.is_some() {
        if let Some((existing, _)) = load_selected_journal(&disk_file, sector_size, opts)? {
            if is_active(&existing) {
                refuse!("the selected relocation journal is still active; resume or roll it back first");
            }
        }
    }

    let mut journal = build_relocation_plan(
        &disk_file,
        &opts.disk,
        stub_part_path,
        disk_bytes,
        sector_size,
        target_bytes,
        opts,
    )?;

    print_relocation_plan(&opts.disk, &journal, opts.journal_file.as_deref());

    if opts.dry_run || !opts.commit {
        if !opts.dry_run {
            println!("dry-run only (pass --commit to execute offline relocation)");
        }
        return Ok(());
    }

    let claims = claim_partitions(&disk_file, &opts.disk, &journal)?;
    verify_recovery_layout(&disk_file, &journal)?;
    verify_moving_headers(&disk_file, &journal, false)?;
    let store = open_journal_store(&disk_file, &journal, opts.journal_file.as_deref(), true)?;
    // The plan checked both GPT copies and every partition is offline.
    // Retire known terminal slots before starting at generation one.
    for (terminal, location) in previous {
        if terminal.journal_lba != journal.journal_lba {
            let old = open_journal_store_from_loc(&disk_file, location, true)?;
            clear_inactive_slots(&old)?;
        }
    }
    execute_initial_and_forward(&disk_file, &store, &mut journal, opts, claims)
}

fn run_resume(opts: &RelocateOptions) -> Result<()> {
    if opts.dry_run && opts.commit {
        refuse!("relocate-grow --resume cannot combine --dry-run and --commit");
    }
    let writable = !opts.dry_run && opts.commit;
    let (disk_file, disk_bytes, sector_size) = open_disk(&opts.disk, writable)?;
    let Some((mut journal, loc)) = load_existing_journal(&disk_file, disk_bytes, sector_size, opts)?
    else {
        refuse!(
            "no valid relocation journal found for {}; nothing to resume",
            opts.disk.display()
        );
    };
    if let Some(part) = &opts.stub_partition {
        if parse_part_num_from_device(&opts.disk, part)? != journal.stub_part_num as usize {
            refuse!("requested stub partition does not match the relocation journal");
        }
    }
    check_power_if_enabled(opts, Some(journal.require_battery))?;

    if journal.disk_bytes != disk_bytes || journal.sector_size != sector_size {
        refuse!(
            "disk geometry mismatch on resume: journal=({} bytes, {}B sectors) disk=({} bytes, {}B sectors)",
            journal.disk_bytes,
            journal.sector_size,
            disk_bytes,
            sector_size
        );
    }

    // Verify disk GUID from whichever valid GPT copy is currently readable.
    let valid_gpt = read_any_valid_gpt(&disk_file, disk_bytes, sector_size)?;
    if valid_gpt.disk_guid != journal.disk_guid {
        refuse!(
            "disk GUID mismatch on resume: journal={} disk={}",
            format_guid(&journal.disk_guid),
            format_guid(&valid_gpt.disk_guid)
        );
    }

    if journal.phase == RelocatePhase::Completed {
        println!(
            "RELOCATE_OK already_completed=true stub_part={} stub_bytes={} moved_parts={}",
            journal.stub_part_num,
            journal.stub_new_sectors * journal.sector_size,
            journal.moving.len()
        );
        return Ok(());
    }
    if journal.phase == RelocatePhase::RollingBack {
        refuse!(
            "relocation is already in rolling-back phase (gen={}); run --rollback --commit to finish rollback",
            journal.generation
        );
    }
    if journal.phase == RelocatePhase::RolledBack {
        refuse!("relocation was already rolled back; start a fresh relocation if desired");
    }

    let claims = claim_partitions(&disk_file, &opts.disk, &journal)?;
    verify_recovery_layout(&disk_file, &journal)?;
    verify_sources_unused(&disk_file, &journal)?;

    if opts.dry_run || !opts.commit {
        println!(
            "RESUME_PLAN phase={} gen={} remaining_chunks={}/{}",
            journal.phase.name(),
            journal.generation,
            journal.completed_tail_start,
            journal.total_chunks
        );
        return Ok(());
    }

    let store = open_journal_store_from_loc(&disk_file, loc, true)?;
    if store.read_best()?.as_ref() != Some(&journal) {
        refuse!("relocation checkpoint changed while opening it for recovery");
    }
    execute_forward_from_journal(&disk_file, &store, &mut journal, opts, claims)
}

fn run_rollback(opts: &RelocateOptions) -> Result<()> {
    if opts.dry_run && opts.commit {
        refuse!("relocate-grow --rollback cannot combine --dry-run and --commit");
    }
    let writable = !opts.dry_run && opts.commit;
    let (disk_file, disk_bytes, sector_size) = open_disk(&opts.disk, writable)?;
    let Some((mut journal, loc)) = load_existing_journal(&disk_file, disk_bytes, sector_size, opts)?
    else {
        refuse!(
            "no valid relocation journal found for {}; nothing to roll back",
            opts.disk.display()
        );
    };
    if let Some(part) = &opts.stub_partition {
        if parse_part_num_from_device(&opts.disk, part)? != journal.stub_part_num as usize {
            refuse!("requested stub partition does not match the relocation journal");
        }
    }
    check_power_if_enabled(opts, Some(journal.require_battery))?;

    if journal.disk_bytes != disk_bytes || journal.sector_size != sector_size {
        refuse!("disk geometry mismatch on rollback");
    }
    let valid_gpt = read_any_valid_gpt(&disk_file, disk_bytes, sector_size)?;
    if valid_gpt.disk_guid != journal.disk_guid {
        refuse!("disk GUID mismatch on rollback");
    }

    if journal.phase == RelocatePhase::RolledBack {
        println!("RELOCATE_ROLLBACK_OK already_rolled_back=true");
        return Ok(());
    }
    if matches!(
        journal.phase,
        RelocatePhase::GrowingApfs | RelocatePhase::Completed
    ) {
        refuse!(
            "relocation already reached phase {}; refusing to roll back after APFS container growth started",
            journal.phase.name()
        );
    }

    let claims = claim_partitions(&disk_file, &opts.disk, &journal)?;
    verify_recovery_layout(&disk_file, &journal)?;
    verify_sources_unused(&disk_file, &journal)?;

    if opts.dry_run || !opts.commit {
        let to_restore = journal
            .total_chunks
            .saturating_sub(journal.rollback_next.max(journal.completed_tail_start));
        println!(
            "ROLLBACK_PLAN phase={} gen={} chunks_to_restore={}",
            journal.phase.name(),
            journal.generation,
            to_restore
        );
        return Ok(());
    }

    let store = open_journal_store_from_loc(&disk_file, loc, true)?;
    if store.read_best()?.as_ref() != Some(&journal) {
        refuse!("relocation checkpoint changed while opening it for recovery");
    }
    execute_rollback_from_journal(&disk_file, &store, &mut journal, opts, claims)
}

fn clear_inactive_slots(store: &JournalStore<'_>) -> Result<()> {
    // Clear the older checkpoint first. Losing power between these
    // writes must not resurrect a superseded active checkpoint.
    let latest = match store.read_best()? {
        Some(j) if is_active(&j) => refuse!("cannot clear an active relocation journal"),
        Some(j) => (j.generation % 2) as usize,
        None => 1,
    };
    let zero = vec![0; JOURNAL_SLOT_BYTES as usize];
    store.write_slot(1 - latest, &zero)?;
    store.write_slot(latest, &zero)
}

fn execute_initial_and_forward(
    disk: &File,
    store: &JournalStore<'_>,
    journal: &mut RelocateJournal,
    opts: &RelocateOptions,
    claims: Vec<File>,
) -> Result<()> {
    // Clear any prior completed/rolled-back journal slots before writing generation 1
    // so a stale higher generation in the inactive slot can never shadow the new run.
    clear_inactive_slots(store)?;

    // Phase 1: write initial journal checkpoint (generation 1, Planned -> Shifting).
    journal.generation = 1;
    journal.phase = if journal.total_chunks > 0 {
        RelocatePhase::Shifting
    } else {
        RelocatePhase::Copied
    };
    persist_journal(store, journal)?;
    maybe_inject_relocate_fault("after-journal-init");

    execute_forward_from_journal(disk, store, journal, opts, claims)
}

fn execute_forward_from_journal(
    disk: &File,
    store: &JournalStore<'_>,
    journal: &mut RelocateJournal,
    opts: &RelocateOptions,
    claims: Vec<File>,
) -> Result<()> {
    // Phase 2: Back-to-front chunk copy (descending chunk index).
    if matches!(
        journal.phase,
        RelocatePhase::Planned | RelocatePhase::Shifting
    ) {
        if let Some(last_idx) = journal.last_verified_chunk {
            // Verify boundary chunk persisted on disk before resuming writes.
            let spec = chunk_spec(journal, last_idx)?;
            let mut verify_buf = vec![0u8; spec.len];
            drop_page_cache(disk, spec.dst_offset, spec.len as u64);
            disk.read_exact_at(&mut verify_buf, spec.dst_offset)?;
            if sha256(&verify_buf) != journal.last_verified_sha256 {
                return Err(Error::Verify(format!(
                    "resumed boundary chunk {last_idx} at offset {} failed SHA-256 verification",
                    spec.dst_offset
                )));
            }
        }

        let start_done_chunks = journal.total_chunks - journal.completed_tail_start;
        let mut progress = CopyProgress::new(journal, false)?;
        let mut session_chunks: u64 = 0;
        let mut buf = vec![0u8; journal.chunk_bytes as usize];
        let mut readback = vec![0u8; journal.chunk_bytes as usize];

        while journal.completed_tail_start > 0 {
            check_power_if_enabled(opts, Some(journal.require_battery))?;

            let chunk_idx = journal.completed_tail_start - 1;
            let spec = chunk_spec(journal, chunk_idx)?;
            let data = &mut buf[..spec.len];
            let rb = &mut readback[..spec.len];

            // Verify non-overlap invariant before every single write.
            if spec.src_offset + spec.len as u64 > spec.dst_offset {
                return Err(Error::Verify(format!(
                    "internal invariant violated: chunk {chunk_idx} src [{}..{}) overlaps dst {}",
                    spec.src_offset,
                    spec.src_offset + spec.len as u64,
                    spec.dst_offset
                )));
            }

            disk.read_exact_at(data, spec.src_offset)?;
            let src_digest = sha256(data);

            disk.write_all_at(data, spec.dst_offset)?;
            disk.sync_data()?;

            session_chunks += 1;
            maybe_inject_chunk_fault("mid-chunk-before-checkpoint", session_chunks, spec.part_num);

            drop_page_cache(disk, spec.dst_offset, spec.len as u64);
            disk.read_exact_at(rb, spec.dst_offset)?;
            let dst_digest = sha256(rb);
            if dst_digest != src_digest {
                return Err(Error::Verify(format!(
                    "chunk {chunk_idx} (part {}) readback SHA-256 mismatch at offset {}",
                    spec.part_num, spec.dst_offset
                )));
            }

            // Update chain digest and commit alternate A/B journal slot.
            let mut chain_in = [0u8; 72];
            chain_in[..32].copy_from_slice(&journal.chain_sha256);
            chain_in[32..40].copy_from_slice(&chunk_idx.to_le_bytes());
            chain_in[40..72].copy_from_slice(&src_digest);
            journal.chain_sha256 = sha256(&chain_in);
            journal.completed_tail_start = chunk_idx;
            journal.last_verified_chunk = Some(chunk_idx);
            journal.last_verified_sha256 = src_digest;
            journal.generation = journal
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::Refused("journal generation overflow".into()))?;
            journal.phase = RelocatePhase::Shifting;
            persist_journal(store, journal)?;

            let done_chunks = journal.total_chunks - journal.completed_tail_start;
            progress.checkpoint(&spec, done_chunks);

            maybe_inject_chunk_fault("after-chunk-checkpoint", session_chunks, spec.part_num);
            if start_done_chunks == 0 && done_chunks == journal.total_chunks / 2 && journal.total_chunks >= 2 {
                maybe_inject_relocate_fault("after-chunk-checkpoint:mid");
            }
        }

        // Verify every moved partition's header prefix SHA-256 at its NEW LBA before touching GPT!
        verify_moving_headers(disk, journal, true)?;

        journal.phase = RelocatePhase::Copied;
        journal.generation += 1;
        persist_journal(store, journal)?;
        maybe_inject_relocate_fault("after-copy-complete");
    }

    // Phase 3: Atomic dual primary + backup GPT update.
    if matches!(
        journal.phase,
        RelocatePhase::Copied | RelocatePhase::UpdatingGpt
    ) {
        if journal.phase != RelocatePhase::UpdatingGpt {
            check_gpt_power(opts, journal)?;
            journal.phase = RelocatePhase::UpdatingGpt;
            journal.generation += 1;
            persist_journal(store, journal)?;
        }
        maybe_inject_relocate_fault("before-gpt-update");

        check_gpt_power(opts, journal)?;
        write_dual_gpt_from_primary(
            disk,
            journal.disk_bytes,
            journal.sector_size,
            &journal.target_gpt_header,
            &journal.target_gpt_array,
            Some("after-primary-gpt-write"),
        )?;

        // Verify both GPT copies match and have exact target LBAs.
        verify_gpt_matches_snapshot(
            disk,
            journal.disk_bytes,
            journal.sector_size,
            &journal.target_gpt_array,
        )?;

        journal.phase = RelocatePhase::GptUpdated;
        journal.generation += 1;
        persist_journal(store, journal)?;
        maybe_inject_relocate_fault("after-gpt-update");
    }

    // Phase 4: Optional in-place APFS container growth.
    if matches!(
        journal.phase,
        RelocatePhase::GptUpdated | RelocatePhase::GrowingApfs
    ) {
        // A resumed GptUpdated checkpoint may predate a rollback that
        // rewrote GPT too early. Never start growth against the old layout.
        let gpt = verify_gpt_matches_snapshot(
            disk,
            journal.disk_bytes,
            journal.sector_size,
            &journal.target_gpt_array,
        )?;
        // Leave GptUpdated recoverable until the kernel sees the new layout.
        // BLKRRPART must be able to close the old partition devices.
        drop(claims);
        refresh_kernel_partitions(disk, &opts.disk, journal, &gpt)?;
        // The APFS writer takes its own writable O_EXCL stub claim.
        let moved: Vec<_> = journal.moving.iter().map(|p| p.part_num).collect();
        let _refreshed = verify_part_nums_offline(&opts.disk, &moved)?;
        if journal.grow_apfs && journal.stub_container_uuid != [0u8; 16] {
            check_power_if_enabled(opts, Some(journal.require_battery))?;
            if journal.phase != RelocatePhase::GrowingApfs {
                journal.phase = RelocatePhase::GrowingApfs;
                journal.generation += 1;
                persist_journal(store, journal)?;
            }
            let stub_part = opts
                .stub_partition
                .clone()
                .unwrap_or_else(|| partition_node_path(&opts.disk, journal.stub_part_num as usize));
            grow_apfs_container_in_place(
                &stub_part,
                journal.stub_container_uuid,
                journal.stub_new_sectors * journal.sector_size,
            )?;
            maybe_inject_relocate_fault("after-apfs-grow");
        }
    }

    // Phase 5: Final verification and clean completion.
    let gpt = verify_gpt_matches_snapshot(
        disk,
        journal.disk_bytes,
        journal.sector_size,
        &journal.target_gpt_array,
    )?;
    verify_moving_headers(disk, journal, true)?;
    verify_kernel_partitions(disk, &opts.disk, journal, &gpt)?;

    journal.phase = RelocatePhase::Completed;
    journal.generation += 1;
    persist_journal(store, journal)?;

    println!(
        "RELOCATE_OK disk={} stub_part={} stub_bytes={} shift_sectors={} moved_parts={} apfs_grown={} gen={}",
        opts.disk.display(),
        journal.stub_part_num,
        journal.stub_new_sectors * journal.sector_size,
        journal.shift_sectors,
        journal.moving.len(),
        journal.grow_apfs && journal.stub_container_uuid != [0u8; 16],
        journal.generation,
    );
    Ok(())
}

fn execute_rollback_from_journal(
    disk: &File,
    store: &JournalStore<'_>,
    journal: &mut RelocateJournal,
    opts: &RelocateOptions,
    claims: Vec<File>,
) -> Result<()> {
    // Make rollback durable before restoring any data. The original GPT
    // must only be published after every chunk is back at its source.
    if journal.phase != RelocatePhase::RollingBack {
        journal.rollback_next = journal.completed_tail_start;
        journal.phase = RelocatePhase::RollingBack;
        journal.generation += 1;
        persist_journal(store, journal)?;
        maybe_inject_relocate_fault("after-rollback-intent");
    }

    let mut progress = CopyProgress::new(journal, true)?;
    let mut buf = vec![0u8; journal.chunk_bytes as usize];
    let mut readback = vec![0u8; journal.chunk_bytes as usize];
    let mut session_chunks: u64 = 0;

    // Front-to-back copy: ascending j from rollback_next up to total_chunks - 1.
    while journal.rollback_next < journal.total_chunks {
        check_power_if_enabled(opts, Some(journal.require_battery))?;

        let chunk_idx = journal.rollback_next;
        let spec = chunk_spec(journal, chunk_idx)?;
        let data = &mut buf[..spec.len];
        let rb = &mut readback[..spec.len];

        if spec.src_offset + spec.len as u64 > spec.dst_offset {
            return Err(Error::Verify(format!(
                "rollback non-overlap invariant violated on chunk {chunk_idx}"
            )));
        }

        drop_page_cache(disk, spec.dst_offset, spec.len as u64);
        disk.read_exact_at(data, spec.dst_offset)?;
        let digest = sha256(data);
        if journal.last_verified_chunk == Some(chunk_idx) && digest != journal.last_verified_sha256
        {
            return Err(Error::Verify(format!(
                "rollback boundary chunk {chunk_idx} failed SHA-256 verification"
            )));
        }

        disk.write_all_at(data, spec.src_offset)?;
        disk.sync_data()?;

        drop_page_cache(disk, spec.src_offset, spec.len as u64);
        disk.read_exact_at(rb, spec.src_offset)?;
        if sha256(rb) != digest {
            return Err(Error::Verify(format!(
                "rollback chunk {chunk_idx} readback SHA-256 mismatch at offset {}",
                spec.src_offset
            )));
        }

        journal.rollback_next = chunk_idx + 1;
        journal.generation += 1;
        persist_journal(store, journal)?;

        session_chunks += 1;
        progress.checkpoint(&spec, journal.rollback_next - journal.completed_tail_start);
        maybe_inject_chunk_fault("mid-rollback-chunk", session_chunks, spec.part_num);
    }

    // Ensure original dual GPT is in place and matches, and verify original partition header digests.
    check_gpt_power(opts, journal)?;
    write_dual_gpt_from_primary(
        disk,
        journal.disk_bytes,
        journal.sector_size,
        &journal.orig_gpt_header,
        &journal.orig_gpt_array,
        None,
    )?;
    let gpt = verify_gpt_matches_snapshot(
        disk,
        journal.disk_bytes,
        journal.sector_size,
        &journal.orig_gpt_array,
    )?;
    drop(claims);
    refresh_kernel_partitions(disk, &opts.disk, journal, &gpt)?;
    let _refreshed = claim_partitions(disk, &opts.disk, journal)?;
    verify_moving_headers(disk, journal, false)?;

    journal.phase = RelocatePhase::RolledBack;
    journal.generation += 1;
    persist_journal(store, journal)?;

    println!(
        "RELOCATE_ROLLBACK_OK disk={} stub_part={} restored_chunks={} gen={}",
        opts.disk.display(),
        journal.stub_part_num,
        journal.total_chunks - journal.completed_tail_start,
        journal.generation,
    );
    Ok(())
}

fn grow_apfs_container_in_place(
    stub_part: &Path,
    expected_container: [u8; 16],
    target_bytes: u64,
) -> Result<()> {
    if fs::metadata(stub_part).is_ok_and(|m| m.file_type().is_block_device()) {
        let cur_size = read_blockdev_u64(stub_part, "--getsize64")?;
        if cur_size < target_bytes {
            return Err(Error::Verify(format!(
                "kernel size of {} is {} bytes (< target {} bytes) after GPT refresh; refusing APFS resize",
                stub_part.display(),
                cur_size,
                target_bytes
            )));
        }
    }
    let dev = stub::open_device(stub_part, true)?;
    let cx = Arc::new(Container::open(dev)?);
    if cx.superblock().uuid != expected_container {
        refuse!("APFS container UUID mismatch on {} during in-place grow", stub_part.display());
    }
    let bs = cx.block_size() as u64;
    let new_blocks = target_bytes / bs;
    if new_blocks <= cx.block_count() {
        return Ok(());
    }
    let next_cx = apfuse_fs::manage::resize_container(&cx, new_blocks)?;
    let grown_bytes = next_cx.block_count() * bs;
    println!(
        "APFS_GROW_OK device={} blocks={} bytes={} xid={}",
        stub_part.display(),
        next_cx.block_count(),
        grown_bytes,
        next_cx.xid()
    );
    Ok(())
}

fn build_relocation_plan(
    disk_file: &File,
    disk_path: &Path,
    stub_part_path: &Path,
    disk_bytes: u64,
    sector_size: u64,
    target_bytes: u64,
    opts: &RelocateOptions,
) -> Result<RelocateJournal> {
    // 1. Verify BOTH primary and backup GPT copies exist and agree byte-for-byte.
    let (pri, bak) = read_and_verify_dual_gpt(disk_file, disk_bytes, sector_size)?;
    if pri.entry_array != bak.entry_array || pri.disk_guid != bak.disk_guid {
        refuse!("primary and backup GPT copies disagree before relocation");
    }

    let parts = parse_gpt_entries(&pri)?;
    let stub_num = parse_part_num_from_device(disk_path, stub_part_path)?;
    let Some(stub_idx) = parts.iter().position(|p| p.part_num as usize == stub_num) else {
        refuse!(
            "stub partition {} (part {}) not found in GPT on {}",
            stub_part_path.display(),
            stub_num,
            disk_path.display()
        );
    };
    let stub_part = &parts[stub_idx];
    let stub_cur_sectors = stub_part.size_sectors();
    let stub_cur_bytes = stub_cur_sectors
        .checked_mul(sector_size)
        .ok_or_else(|| Error::Refused("stub size overflow".into()))?;

    if target_bytes % sector_size != 0 || target_bytes % 4096 != 0 {
        refuse!(
            "target stub size {} bytes must be aligned to sector size ({}B) and 4096B",
            target_bytes,
            sector_size
        );
    }
    if target_bytes <= stub_cur_bytes {
        refuse!(
            "target stub size {} bytes is not larger than current stub size {} bytes",
            target_bytes,
            stub_cur_bytes
        );
    }

    let stub_new_sectors = target_bytes / sector_size;
    let needed_extra_sectors = stub_new_sectors - stub_cur_sectors;
    let journal_reserve_sectors = if opts.journal_file.is_some() {
        0
    } else {
        JOURNAL_TOTAL_BYTES / sector_size
    };

    // Sort all partitions by ascending start LBA and verify no overlaps.
    let mut ordered = parts.clone();
    ordered.sort_by_key(|p| p.start_lba);
    for w in ordered.windows(2) {
        if w[0].end_lba >= w[1].start_lba {
            refuse!(
                "GPT partitions {} and {} overlap; refusing relocation",
                w[0].part_num,
                w[1].part_num
            );
        }
    }

    let ord_stub_pos = ordered
        .iter()
        .position(|p| p.part_num == stub_part.part_num)
        .unwrap();
    let stub_old_end_excl = stub_part.end_lba + 1;

    // Check if there is already enough adjacent free space immediately after the stub.
    let next_lba_after_stub = ordered
        .get(ord_stub_pos + 1)
        .map_or(pri.last_usable_lba + 1, |p| p.start_lba);
    let immediate_gap = next_lba_after_stub.saturating_sub(stub_old_end_excl);

    let (moving_raw, tail_gap_end, shift_sectors) = if immediate_gap >= needed_extra_sectors
        && opts.move_through.is_none()
    {
        // Adjacent space is already sufficient; no partitions need to move!
        // Still reserve journal at tail of immediate_gap (or disk tail) if needed.
        let tail_end = next_lba_after_stub;
        if journal_reserve_sectors > 0 && immediate_gap < needed_extra_sectors + journal_reserve_sectors {
            // Fall through to check whether moving following partitions opens journal room, or
            // if no following partitions exist, refuse insufficient space for journal.
            if ord_stub_pos + 1 == ordered.len() {
                refuse!(
                    "need {} sectors for stub growth + {} sectors for on-disk journal ({} total), only {} free",
                    needed_extra_sectors,
                    journal_reserve_sectors,
                    needed_extra_sectors + journal_reserve_sectors,
                    immediate_gap
                );
            }
            select_moving_chain(
                &ordered,
                ord_stub_pos,
                pri.last_usable_lba + 1,
                needed_extra_sectors,
                journal_reserve_sectors,
                opts.move_through,
                sector_size,
            )?
        } else {
            (Vec::new(), tail_end, needed_extra_sectors)
        }
    } else {
        select_moving_chain(
            &ordered,
            ord_stub_pos,
            pri.last_usable_lba + 1,
            needed_extra_sectors,
            journal_reserve_sectors,
            opts.move_through,
            sector_size,
        )?
    };

    // Determine journal LBA (when on-disk).
    let journal_lba = if opts.journal_file.is_some() {
        0
    } else if let Some(explicit) = opts.journal_lba {
        explicit
    } else {
        align_down_4k_lba(tail_gap_end - journal_reserve_sectors, sector_size)
    };

    // Verify journal region (if on-disk) is strictly disjoint from stub target AND all moving src/dst AND all other partitions!
    if opts.journal_file.is_none() {
        let j_end = journal_lba
            .checked_add(journal_reserve_sectors)
            .ok_or_else(|| Error::Refused("journal LBA overflow".into()))?;
        if journal_lba < pri.first_usable_lba || j_end > pri.last_usable_lba + 1 {
            refuse!("on-disk journal region {journal_lba}..{j_end} outside usable GPT range");
        }
        // New records must remain discoverable from both GPT layouts.
        // Recovery can still explicitly select a legacy nonstandard LBA.
        let visible = |end: u64| {
            end.checked_sub(journal_reserve_sectors)
                .is_some_and(|lba| align_down_4k_lba(lba, sector_size) == journal_lba)
        };
        if !visible(pri.last_usable_lba + 1)
            && !ordered.iter().any(|p| {
                visible(p.start_lba) && !moving_raw.iter().any(|m| m.part_num == p.part_num)
            })
        {
            refuse!("on-disk journal must end at a discoverable, stationary GPT gap boundary");
        }
        let stub_new_end = stub_part.start_lba + stub_new_sectors;
        if ranges_overlap(journal_lba, j_end, stub_part.start_lba, stub_new_end) {
            refuse!("on-disk journal overlaps grown stub range");
        }
        for p in &ordered {
            if p.part_num == stub_part.part_num {
                continue;
            }
            if ranges_overlap(journal_lba, j_end, p.start_lba, p.end_lba + 1) {
                refuse!(
                    "on-disk journal {journal_lba}..{j_end} overlaps partition {}",
                    p.part_num
                );
            }
        }
        for p in &moving_raw {
            let new_start = p.start_lba + shift_sectors;
            let new_end = p.end_lba + 1 + shift_sectors;
            if ranges_overlap(journal_lba, j_end, new_start, new_end) {
                refuse!(
                    "on-disk journal {journal_lba}..{j_end} overlaps destination of partition {}",
                    p.part_num
                );
            }
        }
    }

    // Enforce offline/locked state for the stub AND every moving partition.
    let mut part_nums_to_check = vec![stub_part.part_num];
    for p in &moving_raw {
        part_nums_to_check.push(p.part_num);
    }
    verify_part_nums_offline(disk_path, &part_nums_to_check)?;

    // Choose chunk size: default 4 MiB, clamped to `<= shift_bytes` and aligned down to `sector_size`.
    let shift_bytes = shift_sectors
        .checked_mul(sector_size)
        .ok_or_else(|| Error::Refused("shift byte size overflow".into()))?;
    let requested_chunk = opts.chunk_bytes.unwrap_or(DEFAULT_CHUNK_BYTES);
    if requested_chunk == 0 || requested_chunk > MAX_CHUNK_BYTES {
        refuse!("chunk size must be between 1 sector and {} MiB", MAX_CHUNK_BYTES >> 20);
    }
    let chunk_bytes = (requested_chunk.min(shift_bytes) / sector_size) * sector_size;
    if chunk_bytes == 0 {
        refuse!("shift size ({shift_bytes} bytes) smaller than one sector");
    }

    // Inspect stub partition for APFS container UUID if APFS growth is enabled.
    let stub_container_uuid = detect_stub_apfs_uuid(disk_file, stub_part.start_lba * sector_size)?;
    if opts.grow_apfs && stub_part.type_guid == GPT_TYPE_APFS && stub_container_uuid == [0u8; 16] {
        refuse!(
            "stub partition {} has APFS type GUID but no valid NXSB superblock",
            stub_part_path.display()
        );
    }

    // Capture pre-move header prefix SHA-256 for every moving partition.
    let mut moving = Vec::with_capacity(moving_raw.len());
    let mut total_chunks: u64 = 0;
    for p in &moving_raw {
        let size_bytes = p.size_sectors() * sector_size;
        let prefix_len = (HEADER_PREFIX_BYTES as u64).min(size_bytes) as usize;
        let mut prefix = vec![0u8; prefix_len];
        disk_file.read_exact_at(&mut prefix, p.start_lba * sector_size)?;
        let header_prefix_sha256 = sha256(&prefix);
        let p_chunks = size_bytes.div_ceil(chunk_bytes);
        total_chunks = total_chunks
            .checked_add(p_chunks)
            .ok_or_else(|| Error::Refused("chunk count overflow".into()))?;
        moving.push(MovingPartition {
            part_num: p.part_num,
            part_guid: p.part_guid,
            type_guid: p.type_guid,
            old_start_lba: p.start_lba,
            new_start_lba: p.start_lba + shift_sectors,
            size_sectors: p.size_sectors(),
            header_prefix_len: prefix_len as u32,
            header_prefix_sha256,
        });
    }

    // Build target primary GPT header + partition array in memory.
    let (target_gpt_header, target_gpt_array) = build_target_gpt(
        &pri,
        stub_part.part_num,
        stub_part.start_lba + stub_new_sectors - 1,
        &moving,
    )?;

    Ok(RelocateJournal {
        generation: 0,
        phase: RelocatePhase::Planned,
        grow_apfs: opts.grow_apfs && stub_container_uuid != [0u8; 16],
        require_battery: detect_chassis_requires_battery(opts.chassis_type.as_deref()),
        disk_guid: pri.disk_guid,
        disk_bytes,
        sector_size,
        journal_lba,
        stub_part_num: stub_part.part_num,
        stub_part_guid: stub_part.part_guid,
        stub_start_lba: stub_part.start_lba,
        stub_old_sectors: stub_cur_sectors,
        stub_new_sectors,
        stub_container_uuid,
        shift_sectors,
        chunk_bytes,
        total_chunks,
        completed_tail_start: total_chunks,
        last_verified_chunk: None,
        last_verified_sha256: [0u8; 32],
        chain_sha256: [0u8; 32],
        rollback_next: total_chunks,
        moving,
        orig_gpt_header: pri.header_sector,
        orig_gpt_array: pri.entry_array,
        target_gpt_header,
        target_gpt_array,
    })
}

fn select_moving_chain(
    ordered: &[RawGptPart],
    ord_stub_pos: usize,
    last_usable_excl: u64,
    needed_extra_sectors: u64,
    journal_reserve_sectors: u64,
    move_through: Option<usize>,
    sector_size: u64,
) -> Result<(Vec<RawGptPart>, u64, u64)> {
    let stub = &ordered[ord_stub_pos];
    let stub_new_end_excl = stub.start_lba + stub.size_sectors() + needed_extra_sectors;
    let mut moving = Vec::new();

    for idx in (ord_stub_pos + 1)..ordered.len() {
        let p = &ordered[idx];
        if !is_movable_partition_type(&p.type_guid) {
            if moving.is_empty() {
                refuse!(
                    "partition {} immediately following stub is a protected/non-movable type ({}); refusing relocation",
                    p.part_num,
                    format_guid(&p.type_guid)
                );
            }
            break;
        }
        moving.push(p.clone());

        let next_start = ordered
            .get(idx + 1)
            .map_or(last_usable_excl, |np| np.start_lba);
        let tail_gap = next_start.saturating_sub(p.end_lba + 1);
        let first_moving_start = moving[0].start_lba;
        // Minimum right shift so moving[0] starts at or after stub_new_end_excl.
        let required_shift = stub_new_end_excl.saturating_sub(first_moving_start);
        // Align required shift up to 4 KiB (8 x 512B sectors or 1 x 4096B sector) for clean 4K alignment.
        let align_secs = (4096 / sector_size).max(1);
        let shift_sectors = required_shift.div_ceil(align_secs) * align_secs;

        let reached_explicit = move_through.is_some_and(|t| p.part_num as usize == t);
        let journal_tail_start = if journal_reserve_sectors > 0 {
            align_down_4k_lba(next_start.saturating_sub(journal_reserve_sectors), sector_size)
        } else {
            next_start
        };
        let shifted_end = p.end_lba + 1 + shift_sectors;

        if shifted_end <= journal_tail_start && tail_gap >= shift_sectors + journal_reserve_sectors {
            if move_through.is_none() || reached_explicit {
                return Ok((moving, next_start, shift_sectors));
            }
        }
        if reached_explicit {
            let need_total = shift_sectors + journal_reserve_sectors;
            let short_mib = ((need_total.saturating_sub(tail_gap)) * sector_size).div_ceil(1024 * 1024);
            refuse!(
                "insufficient free space after partition {}: need {} sectors ({} MiB incl. journal) \
                 but only {} sectors are free before LBA {}; shrink root by at least {} MiB more first",
                p.part_num,
                need_total,
                (need_total * sector_size).div_ceil(1024 * 1024),
                tail_gap,
                next_start,
                short_mib
            );
        }
    }

    if let Some(last) = moving.last() {
        let last_idx = ordered.iter().position(|p| p.part_num == last.part_num).unwrap();
        let next_start = ordered
            .get(last_idx + 1)
            .map_or(last_usable_excl, |np| np.start_lba);
        let tail_gap = next_start.saturating_sub(last.end_lba + 1);
        let required_shift = stub_new_end_excl.saturating_sub(moving[0].start_lba);
        let align_secs = (4096 / sector_size).max(1);
        let shift_sectors = required_shift.div_ceil(align_secs) * align_secs;
        let need_total = shift_sectors + journal_reserve_sectors;
        let short_mib = ((need_total.saturating_sub(tail_gap)) * sector_size).div_ceil(1024 * 1024);
        refuse!(
            "insufficient free tail after partition {}: need {} sectors ({} MiB incl. journal) \
             but only {} sectors are free before LBA {}; shrink root by at least {} MiB more first",
            last.part_num,
            need_total,
            (need_total * sector_size).div_ceil(1024 * 1024),
            tail_gap,
            next_start,
            short_mib
        );
    }

    refuse!("no movable partitions or sufficient free space found after stub partition")
}

fn print_relocation_plan(disk: &Path, j: &RelocateJournal, journal_file: Option<&Path>) {
    let total_move_bytes: u64 = j.moving.iter().map(|p| p.size_sectors * j.sector_size).sum();
    println!(
        "relocate-plan: disk={} guid={} sector={}B",
        disk.display(),
        format_guid(&j.disk_guid),
        j.sector_size
    );
    println!(
        "  stub: part={} start_lba={} sectors={}->{} ({} -> {} MiB) grow_apfs={}",
        j.stub_part_num,
        j.stub_start_lba,
        j.stub_old_sectors,
        j.stub_new_sectors,
        (j.stub_old_sectors * j.sector_size) >> 20,
        (j.stub_new_sectors * j.sector_size) >> 20,
        j.grow_apfs
    );
    println!(
        "  shift: +{} sectors ({} MiB), chunk={} KiB, total_chunks={}, total_bytes={} ({} MiB)",
        j.shift_sectors,
        (j.shift_sectors * j.sector_size) >> 20,
        j.chunk_bytes >> 10,
        j.total_chunks,
        total_move_bytes,
        total_move_bytes >> 20
    );
    if let Some(jf) = journal_file {
        println!("  journal: external file {}", jf.display());
    } else {
        println!(
            "  journal: on-disk reserved tail LBA {}..{} ({} KiB A/B ping-pong)",
            j.journal_lba,
            j.journal_lba + (JOURNAL_TOTAL_BYTES / j.sector_size),
            JOURNAL_TOTAL_BYTES >> 10
        );
    }
    for p in &j.moving {
        println!(
            "  move: part={} LBA {} -> {} ({} sectors, {} MiB)",
            p.part_num,
            p.old_start_lba,
            p.new_start_lba,
            p.size_sectors,
            (p.size_sectors * j.sector_size) >> 20
        );
    }
}

/// Compute exact byte offsets for logical chunk `chunk_idx` in `[0, total_chunks)`.
pub fn chunk_spec(journal: &RelocateJournal, chunk_idx: u64) -> Result<ChunkSpec> {
    if chunk_idx >= journal.total_chunks {
        refuse!(
            "chunk index {chunk_idx} out of range (total={})",
            journal.total_chunks
        );
    }
    let shift_bytes = journal
        .shift_sectors
        .checked_mul(journal.sector_size)
        .ok_or_else(|| Error::Refused("shift bytes overflow".into()))?;
    let mut rem = chunk_idx;
    for p in &journal.moving {
        let p_bytes = p.size_sectors * journal.sector_size;
        let p_chunks = p_bytes.div_ceil(journal.chunk_bytes);
        if rem < p_chunks {
            let local_off = rem * journal.chunk_bytes;
            let len = journal.chunk_bytes.min(p_bytes - local_off) as usize;
            let src_offset = p.old_start_lba * journal.sector_size + local_off;
            let dst_offset = src_offset + shift_bytes;
            return Ok(ChunkSpec {
                chunk_index: chunk_idx,
                part_num: p.part_num,
                src_offset,
                dst_offset,
                len,
            });
        }
        rem -= p_chunks;
    }
    refuse!("chunk index {chunk_idx} did not map to any moving partition")
}

// Count only the copied tail when reversing an interrupted move. A partial
// chunk can occur at the end of each partition, so chunk count * chunk size
// is not a reliable byte offset. Compute the baseline once per session.
fn tail_bytes(journal: &RelocateJournal, first: u64) -> Result<u64> {
    if first > journal.total_chunks || journal.chunk_bytes == 0 {
        refuse!("invalid relocation progress boundary");
    }
    let mut chunks = journal.total_chunks - first;
    let mut total = 0u64;
    for part in journal.moving.iter().rev() {
        if chunks == 0 {
            break;
        }
        let bytes = part.size_sectors.checked_mul(journal.sector_size)
            .ok_or_else(|| Error::Refused("relocation partition size overflow".into()))?;
        let count = bytes.div_ceil(journal.chunk_bytes);
        let take = chunks.min(count);
        let used = bytes - (count - take) * journal.chunk_bytes;
        total = total.checked_add(used)
            .ok_or_else(|| Error::Refused("relocation size overflow".into()))?;
        chunks -= take;
    }
    if chunks != 0 {
        refuse!("relocation progress exceeds the recorded partitions");
    }
    Ok(total)
}

struct CopyProgress {
    label: &'static str,
    chunks: u64,
    total: u64,
    previous: u64,
    copied: u64,
    start: Instant,
}

impl CopyProgress {
    fn new(journal: &RelocateJournal, rollback: bool) -> Result<Self> {
        let moved = tail_bytes(journal, journal.completed_tail_start)?;
        let (label, chunks, total, previous) = if rollback {
            if journal.rollback_next < journal.completed_tail_start {
                refuse!("rollback progress precedes the moved region");
            }
            let remaining = tail_bytes(journal, journal.rollback_next)?;
            ("RELOCATE_ROLLBACK_PROGRESS", journal.total_chunks - journal.completed_tail_start,
             moved, moved - remaining)
        } else {
            ("RELOCATE_PROGRESS", journal.total_chunks, tail_bytes(journal, 0)?, moved)
        };
        Ok(Self { label, chunks, total, previous, copied: 0, start: Instant::now() })
    }

    // Publish only after the alternate journal slot has synced and verified.
    fn checkpoint(&mut self, spec: &ChunkSpec, done_chunks: u64) {
        self.copied += spec.len as u64;
        let done = self.previous + self.copied;
        let rate = self.copied as f64 / self.start.elapsed().as_secs_f64().max(1e-6);
        let eta = (self.total.saturating_sub(done) as f64 / rate).ceil() as u64;
        let pct = done as f64 * 100.0 / self.total as f64;
        println!(
            "{} part={} chunk={}/{} pct={:.1}% done={}B total={}B rate={:.1}MiB/s eta={}s",
            self.label, spec.part_num, done_chunks, self.chunks, pct, done, self.total,
            rate / (1024.0 * 1024.0), eta
        );
        let _ = io::stdout().flush();
    }
}

fn verify_moving_headers(disk: &File, journal: &RelocateJournal, at_destination: bool) -> Result<()> {
    for p in &journal.moving {
        let lba = if at_destination {
            p.new_start_lba
        } else {
            p.old_start_lba
        };
        let off = lba * journal.sector_size;
        let len = p.header_prefix_len as usize;
        let mut buf = vec![0u8; len];
        drop_page_cache(disk, off, len as u64);
        disk.read_exact_at(&mut buf, off)?;
        if sha256(&buf) != p.header_prefix_sha256 {
            return Err(Error::Verify(format!(
                "partition {} header prefix SHA-256 mismatch at {} LBA {}",
                p.part_num,
                if at_destination { "destination" } else { "source" },
                lba
            )));
        }
    }
    Ok(())
}

/// Refuse to continue a stopped copy if the old layout was used since.
/// The old GPT is still live here, so Linux may have been booted and written
/// to a chunk that is already copied. Compare each copied chunk whose source
/// no later copy, finished or torn, can have overwritten.
fn verify_sources_unused(disk: &File, journal: &RelocateJournal) -> Result<()> {
    let first = journal.completed_tail_start;
    if !matches!(journal.phase, RelocatePhase::Shifting | RelocatePhase::Copied)
        || first >= journal.total_chunks
    {
        return Ok(());
    }
    let intact_end = chunk_spec(journal, first.saturating_sub(1))?.dst_offset;
    let mut old = vec![0u8; journal.chunk_bytes as usize];
    let mut new = vec![0u8; journal.chunk_bytes as usize];
    for idx in first..journal.total_chunks {
        let spec = chunk_spec(journal, idx)?;
        if spec.src_offset + spec.len as u64 > intact_end {
            break;
        }
        for (buf, offset) in [(&mut old, spec.src_offset), (&mut new, spec.dst_offset)] {
            drop_page_cache(disk, offset, spec.len as u64);
            disk.read_exact_at(&mut buf[..spec.len], offset)?;
        }
        if old[..spec.len] != new[..spec.len] {
            refuse!(
                "partition {} was changed after the move stopped; resume or rollback would mix old and new data. Nothing was written. Back up this system before doing anything else",
                spec.part_num
            );
        }
    }
    Ok(())
}

fn persist_journal(store: &JournalStore<'_>, journal: &RelocateJournal) -> Result<()> {
    let slot_bytes = encode_journal_slot(journal)?;
    let slot_idx = (journal.generation % 2) as usize;
    store.write_slot(slot_idx, &slot_bytes)
}

#[derive(Clone, Debug)]
enum JournalLocation {
    OnDisk(u64),
    External(PathBuf),
}

fn open_journal_store<'a>(
    disk: &'a File,
    journal: &RelocateJournal,
    external: Option<&Path>,
    writable: bool,
) -> Result<JournalStore<'a>> {
    if let Some(ext) = external {
        open_external_journal(disk, ext, writable, true)
    } else {
        open_journal_store_from_loc(
            disk,
            JournalLocation::OnDisk(journal.journal_lba * journal.sector_size),
            writable,
        )
    }
}

fn open_journal_store_from_loc<'a>(
    disk: &'a File,
    loc: JournalLocation,
    writable: bool,
) -> Result<JournalStore<'a>> {
    match loc {
        JournalLocation::OnDisk(base_offset) => Ok(JournalStore::OnDisk { disk, base_offset }),
        JournalLocation::External(path) => open_external_journal(disk, &path, writable, false),
    }
}

// Btrfs st_dev identifies an anonymous subvolume device. Resolve the mounted
// filesystem by FSID and require exactly one present backing block device.
fn btrfs_device(dir: &File) -> Result<PathBuf> {
    let mut info = [0u8; 1024];
    // SAFETY: BTRFS_IOC_FS_INFO writes a 1024-byte btrfs_ioctl_fs_info_args.
    // The fd stays open and the reserved bytes and input flags are zero.
    let request = libc::_IOR::<[u8; 1024]>(0x94, 31);
    if unsafe { libc::ioctl(dir.as_raw_fd(), request, info.as_mut_ptr()) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let id = u128::from_be_bytes(info[16..32].try_into().unwrap());
    let hex = format!("{id:032x}");
    let uuid = format!(
        "{}-{}-{}-{}-{}",
        &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]
    );
    let devices = fs::read_dir(format!("/sys/fs/btrfs/{uuid}/devices"))?
        .collect::<std::io::Result<Vec<_>>>()?;
    if u64::from_ne_bytes(info[8..16].try_into().unwrap()) != 1 || devices.len() != 1 {
        refuse!("external journal requires a single independent Btrfs device");
    }
    Ok(fs::canonicalize(devices[0].path())?)
}

fn journal_directory(disk: &File, path: &Path) -> Result<File> {
    let parent = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let dir = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY).open(parent)?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes stat on success. dir owns the live fd.
    if unsafe { libc::fstatfs(dir.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: the call above succeeded.
    let kind = unsafe { stat.assume_init() }.f_type;
    const RAMFS_MAGIC: u32 = 0x8584_58f6; // linux/magic.h
    if kind == libc::TMPFS_MAGIC || kind as u32 == RAMFS_MAGIC {
        refuse!("external journal needs persistent storage, not tmpfs or ramfs");
    }
    let target = disk.metadata()?;
    if target.is_file() {
        // Regular-file fixtures have no partition devices to relocate.
        return Ok(dir);
    }
    let target_sys = fs::canonicalize(sys_block_path(target.rdev()))?;
    let backing = match kind {
        libc::BTRFS_SUPER_MAGIC => btrfs_device(&dir)?,
        libc::EXT4_SUPER_MAGIC | libc::XFS_SUPER_MAGIC => {
            fs::canonicalize(sys_block_path(dir.metadata()?.dev()))?
        }
        _ => refuse!("cannot establish persistent backing for the external journal"),
    };
    // Only a directly attached disk or partition can establish independence
    // here. A loop, device mapper or other virtual stack can hide the target.
    if backing.starts_with(&target_sys) || backing.starts_with("/sys/devices/virtual") {
        refuse!("external journal must be on a separate directly backed disk");
    }
    Ok(dir)
}

fn open_external_journal<'a>(
    disk: &File,
    path: &Path,
    writable: bool,
    start: bool,
) -> Result<JournalStore<'a>> {
    let dir = journal_directory(disk, path)?;
    let name = path.file_name().ok_or_else(|| Error::Refused("missing journal filename".into()))?;
    // Pin the directory used for both creation and the subsequent fsync.
    let pinned = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name);
    let mut options = OpenOptions::new();
    options.read(true).write(writable).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let (file, created) = match options.open(&pinned) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && start && writable => {
            (options.create_new(true).open(&pinned)?, true)
        }
        result => (result?, false),
    };
    let target = disk.metadata()?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.dev() != dir.metadata()?.dev()
        || (meta.dev(), meta.ino()) == (target.dev(), target.ino())
    {
        refuse!("expected a separate regular journal file in the selected directory");
    }
    if !created && meta.len() != JOURNAL_TOTAL_BYTES {
        refuse!("cannot verify the selected relocation journal length");
    }
    if writable {
        // SAFETY: file owns this fd. No other writer may use the two slots
        // between validation, allocation and the final checkpoint.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    let store = JournalStore::External { file };
    if start && !created {
        match store.read_best()? {
            Some(j) if !is_active(&j) && j.journal_lba == 0 => {}
            _ => refuse!("refusing to overwrite an active or unrecognized external journal"),
        }
    }
    if writable {
        let JournalStore::External { file } = &store else {
            unreachable!()
        };
        // Reserve both slots before any payload or on-disk checkpoint write.
        // SAFETY: the fd is open for writing, and this range fits off_t.
        if unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, JOURNAL_TOTAL_BYTES as libc::off_t) } != 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        file.sync_all()?;
        dir.sync_all()?;
    }
    Ok(store)
}

fn load_existing_journal(
    disk: &File,
    disk_bytes: u64,
    sector_size: u64,
    opts: &RelocateOptions,
) -> Result<Option<(RelocateJournal, JournalLocation)>> {
    let discovered = discover_on_disk_journal(disk, disk_bytes, sector_size)?;
    if opts.journal_file.is_none() && opts.journal_lba.is_none() {
        return Ok(discovered);
    }
    if let Some((active, _)) = discovered {
        if is_active(&active) && Some(active.journal_lba) != opts.journal_lba {
            refuse!("selected journal conflicts with an active relocation elsewhere on disk");
        }
    }
    let selected = load_selected_journal(disk, sector_size, opts)?;
    if let Some((j, _)) = &selected {
        if j.journal_lba != opts.journal_lba.unwrap_or(0) {
            refuse!("selected journal does not match the requested location");
        }
    }
    Ok(selected)
}

fn load_selected_journal(
    disk: &File,
    sector_size: u64,
    opts: &RelocateOptions,
) -> Result<Option<(RelocateJournal, JournalLocation)>> {
    if let Some(ext) = &opts.journal_file {
        if !ext.try_exists()? {
            return Ok(None);
        }
        let store = open_journal_store_from_loc(
            disk,
            JournalLocation::External(ext.clone()),
            false,
        )?;
        return Ok(store
            .read_best()?
            .map(|j| (j, JournalLocation::External(ext.clone()))));
    }

    if let Some(lba) = opts.journal_lba {
        let base_offset = lba
            .checked_mul(sector_size)
            .ok_or_else(|| Error::Refused("journal LBA overflow".into()))?;
        let store = JournalStore::OnDisk { disk, base_offset };
        return Ok(store
            .read_best()?
            .map(|j| (j, JournalLocation::OnDisk(base_offset))));
    }

    Ok(None)
}

fn is_active(j: &RelocateJournal) -> bool {
    !matches!(j.phase, RelocatePhase::Completed | RelocatePhase::RolledBack)
}

fn discover_on_disk_journal(
    disk: &File,
    disk_bytes: u64,
    sector_size: u64,
) -> Result<Option<(RelocateJournal, JournalLocation)>> {
    let mut best: Option<(RelocateJournal, JournalLocation)> = None;
    for (j, location) in scan_disk_journals(disk, disk_bytes, sector_size)? {
        if let Some((previous, _)) = &best {
            if is_active(previous) && is_active(&j) {
                refuse!("multiple active relocation journals; keep moving volumes offline");
            }
            if is_active(previous) || (!is_active(&j) && previous.generation >= j.generation) {
                continue;
            }
        }
        best = Some((j, location));
    }
    Ok(best)
}

fn scan_disk_journals(
    disk: &File,
    disk_bytes: u64,
    sector_size: u64,
) -> Result<Vec<(RelocateJournal, JournalLocation)>> {
    let journal_sectors = JOURNAL_TOTAL_BYTES / sector_size;
    let mut candidates = BTreeSet::new();
    let mut expected_guid: Option<[u8; 16]> = None;

    for copy in [
        read_gpt_copy(disk, disk_bytes, sector_size, true).ok(),
        read_gpt_copy(disk, disk_bytes, sector_size, false).ok(),
    ]
    .into_iter()
    .flatten()
    {
        if expected_guid.is_some_and(|guid| guid != copy.disk_guid) {
            refuse!("GPT copies identify different disks");
        }
        expected_guid = Some(copy.disk_guid);
        {
            let mut parts = parse_gpt_entries(&copy)?;
            parts.sort_by_key(|p| p.start_lba);
            let mut prev_end = copy.first_usable_lba;
            for p in &parts {
                if p.start_lba >= prev_end + journal_sectors {
                    let cand = align_down_4k_lba(p.start_lba - journal_sectors, sector_size);
                    if cand >= prev_end {
                        candidates.insert(cand);
                    }
                }
                prev_end = p.end_lba + 1;
            }
            let usable_end = copy.last_usable_lba + 1;
            if usable_end >= prev_end + journal_sectors {
                let cand = align_down_4k_lba(usable_end - journal_sectors, sector_size);
                if cand >= prev_end {
                    candidates.insert(cand);
                }
            }
        }
    }

    if expected_guid.is_none() {
        refuse!("no valid GPT copy for relocation journal discovery");
    }
    let mut journals = Vec::new();
    for lba in candidates {
        let base_offset = lba * sector_size;
        let store = JournalStore::OnDisk { disk, base_offset };
        if let Some(j) = store.read_best()? {
            if j.journal_lba != lba || Some(j.disk_guid) != expected_guid {
                continue;
            }
            if j.disk_bytes != disk_bytes || j.sector_size != sector_size {
                refuse!("relocation journal geometry does not match this disk");
            }
            journals.push((j, JournalLocation::OnDisk(base_offset)));
        }
    }
    Ok(journals)
}

/// Encode a [`RelocateJournal`] into a fixed 128 KiB checksummed binary slot.
pub fn encode_journal_slot(j: &RelocateJournal) -> Result<Vec<u8>> {
    let mut payload = Vec::with_capacity(48 * 1024);
    payload.extend_from_slice(&j.generation.to_le_bytes());
    payload.push(j.phase as u8);
    payload.push(u8::from(j.grow_apfs));
    payload.push(u8::from(j.require_battery));
    payload.extend_from_slice(&j.disk_guid);
    payload.extend_from_slice(&j.disk_bytes.to_le_bytes());
    payload.extend_from_slice(&j.sector_size.to_le_bytes());
    payload.extend_from_slice(&j.journal_lba.to_le_bytes());
    payload.extend_from_slice(&j.stub_part_num.to_le_bytes());
    payload.extend_from_slice(&j.stub_part_guid);
    payload.extend_from_slice(&j.stub_start_lba.to_le_bytes());
    payload.extend_from_slice(&j.stub_old_sectors.to_le_bytes());
    payload.extend_from_slice(&j.stub_new_sectors.to_le_bytes());
    payload.extend_from_slice(&j.stub_container_uuid);
    payload.extend_from_slice(&j.shift_sectors.to_le_bytes());
    payload.extend_from_slice(&j.chunk_bytes.to_le_bytes());
    payload.extend_from_slice(&j.total_chunks.to_le_bytes());
    payload.extend_from_slice(&j.completed_tail_start.to_le_bytes());
    payload.push(u8::from(j.last_verified_chunk.is_some()));
    payload.extend_from_slice(&j.last_verified_chunk.unwrap_or(0).to_le_bytes());
    payload.extend_from_slice(&j.last_verified_sha256);
    payload.extend_from_slice(&j.chain_sha256);
    payload.extend_from_slice(&j.rollback_next.to_le_bytes());

    let moving_len = u32::try_from(j.moving.len())
        .map_err(|_| Error::Refused("too many moving partitions".into()))?;
    payload.extend_from_slice(&moving_len.to_le_bytes());
    for p in &j.moving {
        payload.extend_from_slice(&p.part_num.to_le_bytes());
        payload.extend_from_slice(&p.part_guid);
        payload.extend_from_slice(&p.type_guid);
        payload.extend_from_slice(&p.old_start_lba.to_le_bytes());
        payload.extend_from_slice(&p.new_start_lba.to_le_bytes());
        payload.extend_from_slice(&p.size_sectors.to_le_bytes());
        payload.extend_from_slice(&p.header_prefix_len.to_le_bytes());
        payload.extend_from_slice(&p.header_prefix_sha256);
    }

    for blob in [
        &j.orig_gpt_header,
        &j.orig_gpt_array,
        &j.target_gpt_header,
        &j.target_gpt_array,
    ] {
        let len = u32::try_from(blob.len())
            .map_err(|_| Error::Refused("GPT snapshot too large for journal".into()))?;
        payload.extend_from_slice(&len.to_le_bytes());
        payload.extend_from_slice(blob);
    }

    let max_payload = (JOURNAL_SLOT_BYTES as usize) - 48;
    if payload.len() > max_payload {
        refuse!(
            "relocation journal payload ({} bytes) exceeds slot capacity ({max_payload} bytes)",
            payload.len()
        );
    }

    let mut slot = vec![0u8; JOURNAL_SLOT_BYTES as usize];
    slot[0..8].copy_from_slice(JOURNAL_MAGIC);
    slot[8..12].copy_from_slice(&JOURNAL_VERSION.to_le_bytes());
    slot[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    slot[48..48 + payload.len()].copy_from_slice(&payload);

    let mut hash_input = Vec::with_capacity(16 + payload.len());
    hash_input.extend_from_slice(&slot[0..16]);
    hash_input.extend_from_slice(&payload);
    let digest = sha256(&hash_input);
    slot[16..48].copy_from_slice(&digest);
    Ok(slot)
}

/// Decode and SHA-256 verify one 128 KiB journal slot.
pub fn decode_journal_slot(slot: &[u8]) -> Result<RelocateJournal> {
    if slot.len() != JOURNAL_SLOT_BYTES as usize {
        refuse!("invalid journal slot length {}", slot.len());
    }
    if &slot[0..8] != JOURNAL_MAGIC {
        refuse!("journal slot missing AURRELOC magic");
    }
    let version = u32::from_le_bytes(slot[8..12].try_into().unwrap());
    if version != JOURNAL_VERSION {
        refuse!("unsupported relocation journal version {version}");
    }
    let payload_len = u32::from_le_bytes(slot[12..16].try_into().unwrap()) as usize;
    if payload_len == 0 || 48 + payload_len > slot.len() {
        refuse!("invalid relocation journal payload length {payload_len}");
    }
    let stored_digest = &slot[16..48];
    let payload = &slot[48..48 + payload_len];
    let mut hash_input = Vec::with_capacity(16 + payload_len);
    hash_input.extend_from_slice(&slot[0..16]);
    hash_input.extend_from_slice(payload);
    if sha256(&hash_input) != stored_digest {
        return Err(Error::Verify("relocation journal slot SHA-256 mismatch".into()));
    }

    let mut cur = 0usize;
    let take = |cur: &mut usize, n: usize| -> Result<&[u8]> {
        let end = cur
            .checked_add(n)
            .ok_or_else(|| Error::Refused("journal decode overflow".into()))?;
        if end > payload.len() {
            refuse!("truncated relocation journal payload");
        }
        let s = &payload[*cur..end];
        *cur = end;
        Ok(s)
    };
    let read_u8 = |cur: &mut usize| -> Result<u8> { Ok(take(cur, 1)?[0]) };
    let read_u32 = |cur: &mut usize| -> Result<u32> {
        Ok(u32::from_le_bytes(take(cur, 4)?.try_into().unwrap()))
    };
    let read_u64 = |cur: &mut usize| -> Result<u64> {
        Ok(u64::from_le_bytes(take(cur, 8)?.try_into().unwrap()))
    };
    let read_16 = |cur: &mut usize| -> Result<[u8; 16]> {
        Ok(take(cur, 16)?.try_into().unwrap())
    };
    let read_32 = |cur: &mut usize| -> Result<[u8; 32]> {
        Ok(take(cur, 32)?.try_into().unwrap())
    };

    let generation = read_u64(&mut cur)?;
    let phase = RelocatePhase::from_u8(read_u8(&mut cur)?)?;
    let grow_apfs = read_u8(&mut cur)? != 0;
    let require_battery = read_u8(&mut cur)? != 0;
    let disk_guid = read_16(&mut cur)?;
    let disk_bytes = read_u64(&mut cur)?;
    let sector_size = read_u64(&mut cur)?;
    let journal_lba = read_u64(&mut cur)?;
    let stub_part_num = read_u32(&mut cur)?;
    let stub_part_guid = read_16(&mut cur)?;
    let stub_start_lba = read_u64(&mut cur)?;
    let stub_old_sectors = read_u64(&mut cur)?;
    let stub_new_sectors = read_u64(&mut cur)?;
    let stub_container_uuid = read_16(&mut cur)?;
    let shift_sectors = read_u64(&mut cur)?;
    let chunk_bytes = read_u64(&mut cur)?;
    let total_chunks = read_u64(&mut cur)?;
    let completed_tail_start = read_u64(&mut cur)?;
    let has_last = read_u8(&mut cur)? != 0;
    let last_val = read_u64(&mut cur)?;
    let last_verified_chunk = has_last.then_some(last_val);
    let last_verified_sha256 = read_32(&mut cur)?;
    let chain_sha256 = read_32(&mut cur)?;
    let rollback_next = read_u64(&mut cur)?;

    let moving_count = read_u32(&mut cur)? as usize;
    if moving_count > 64 {
        refuse!("unreasonable moving partition count {moving_count}");
    }
    let mut moving = Vec::with_capacity(moving_count);
    for _ in 0..moving_count {
        moving.push(MovingPartition {
            part_num: read_u32(&mut cur)?,
            part_guid: read_16(&mut cur)?,
            type_guid: read_16(&mut cur)?,
            old_start_lba: read_u64(&mut cur)?,
            new_start_lba: read_u64(&mut cur)?,
            size_sectors: read_u64(&mut cur)?,
            header_prefix_len: read_u32(&mut cur)?,
            header_prefix_sha256: read_32(&mut cur)?,
        });
    }

    let read_blob = |cur: &mut usize| -> Result<Vec<u8>> {
        let len = read_u32(cur)? as usize;
        Ok(take(cur, len)?.to_vec())
    };
    let orig_gpt_header = read_blob(&mut cur)?;
    let orig_gpt_array = read_blob(&mut cur)?;
    let target_gpt_header = read_blob(&mut cur)?;
    let target_gpt_array = read_blob(&mut cur)?;

    if cur != payload.len() {
        refuse!("trailing bytes in relocation journal payload");
    }

    Ok(RelocateJournal {
        generation,
        phase,
        grow_apfs,
        require_battery,
        disk_guid,
        disk_bytes,
        sector_size,
        journal_lba,
        stub_part_num,
        stub_part_guid,
        stub_start_lba,
        stub_old_sectors,
        stub_new_sectors,
        stub_container_uuid,
        shift_sectors,
        chunk_bytes,
        total_chunks,
        completed_tail_start,
        last_verified_chunk,
        last_verified_sha256,
        chain_sha256,
        rollback_next,
        moving,
        orig_gpt_header,
        orig_gpt_array,
        target_gpt_header,
        target_gpt_array,
    })
}

fn open_disk(disk: &Path, writable: bool) -> Result<(File, u64, u64)> {
    let meta = fs::metadata(disk)?;
    let is_blk = meta.file_type().is_block_device();
    let file = OpenOptions::new().read(true).write(writable).open(disk)?;
    let (disk_bytes, sector_size) = if is_blk {
        let sz = read_blockdev_u64(disk, "--getsize64")?;
        let ss = read_blockdev_u64(disk, "--getss")?;
        (sz, ss)
    } else {
        let sz = meta.len();
        let ss = detect_image_gpt_sector_size(&file, sz)?;
        (sz, ss)
    };
    if !matches!(sector_size, 512 | 4096) {
        refuse!("unsupported logical sector size {sector_size} on {}", disk.display());
    }
    Ok((file, disk_bytes, sector_size))
}

fn detect_image_gpt_sector_size(file: &File, disk_bytes: u64) -> Result<u64> {
    for ss in [4096u64, 512u64] {
        if disk_bytes >= ss * 6 {
            let mut hdr = [0u8; 8];
            if file.read_exact_at(&mut hdr, ss).is_ok() && &hdr == b"EFI PART" {
                return Ok(ss);
            }
            let total_lbas = disk_bytes / ss;
            if file
                .read_exact_at(&mut hdr, (total_lbas - 1) * ss)
                .is_ok()
                && &hdr == b"EFI PART"
            {
                return Ok(ss);
            }
        }
    }
    refuse!("could not locate EFI PART GPT header at 512B or 4096B sector boundary")
}

fn read_and_verify_dual_gpt(
    disk: &File,
    disk_bytes: u64,
    sector_size: u64,
) -> Result<(RawGptCopy, RawGptCopy)> {
    let pri = read_gpt_copy(disk, disk_bytes, sector_size, true)?;
    let bak = read_gpt_copy(disk, disk_bytes, sector_size, false)?;
    let total_lbas = disk_bytes / sector_size;
    if pri.my_lba != 1 || pri.alt_lba != total_lbas - 1 {
        return Err(Error::Verify("primary GPT LBA pointers invalid".into()));
    }
    if bak.my_lba != total_lbas - 1 || bak.alt_lba != 1 {
        return Err(Error::Verify("backup GPT LBA pointers invalid".into()));
    }
    if pri.disk_guid != bak.disk_guid
        || pri.first_usable_lba != bak.first_usable_lba
        || pri.last_usable_lba != bak.last_usable_lba
        || pri.num_entries != bak.num_entries
        || pri.entry_size != bak.entry_size
        || pri.entries_crc != bak.entries_crc
        || pri.entry_array != bak.entry_array
    {
        return Err(Error::Verify(
            "primary and backup GPT partition arrays disagree".into(),
        ));
    }
    Ok((pri, bak))
}

fn read_any_valid_gpt(disk: &File, disk_bytes: u64, sector_size: u64) -> Result<RawGptCopy> {
    if let Ok(pri) = read_gpt_copy(disk, disk_bytes, sector_size, true) {
        return Ok(pri);
    }
    read_gpt_copy(disk, disk_bytes, sector_size, false)
}

fn read_gpt_copy(
    disk: &File,
    disk_bytes: u64,
    sector_size: u64,
    primary: bool,
) -> Result<RawGptCopy> {
    let total_lbas = disk_bytes / sector_size;
    if total_lbas < 6 {
        refuse!("disk too small for GPT ({total_lbas} LBAs)");
    }
    let expected_my_lba = if primary { 1 } else { total_lbas - 1 };
    let mut header_sector = vec![0u8; sector_size as usize];
    disk.read_exact_at(&mut header_sector, expected_my_lba * sector_size)?;
    decode_gpt_copy(header_sector, total_lbas, sector_size, primary, |offset, len| {
        let mut bytes = vec![0u8; len];
        disk.read_exact_at(&mut bytes, offset)?;
        Ok(bytes)
    })
}

// Use the same geometry and checksum rules on live media and on the two
// snapshots that can later be written back by recovery.
fn decode_gpt_copy(
    header_sector: Vec<u8>,
    total_lbas: u64,
    sector_size: u64,
    primary: bool,
    read_array: impl FnOnce(u64, usize) -> Result<Vec<u8>>,
) -> Result<RawGptCopy> {
    if total_lbas < 6 || header_sector.len() as u64 != sector_size || sector_size < 92 {
        refuse!("invalid GPT sector geometry");
    }
    let expected_my_lba = if primary { 1 } else { total_lbas - 1 };
    if &header_sector[0..8] != b"EFI PART" {
        return Err(Error::Verify(format!(
            "{} GPT missing EFI PART",
            if primary { "primary" } else { "backup" }
        )));
    }
    let hsz = u32::from_le_bytes(header_sector[12..16].try_into().unwrap()) as usize;
    if hsz < 92 || hsz > header_sector.len() {
        return Err(Error::Verify(format!("invalid GPT header size {hsz}")));
    }
    let stored_crc = u32::from_le_bytes(header_sector[16..20].try_into().unwrap());
    let mut tmp = header_sector[..hsz].to_vec();
    tmp[16..20].fill(0);
    if crc32_ieee(&tmp) != stored_crc {
        return Err(Error::Verify(format!(
            "{} GPT header CRC32 mismatch",
            if primary { "primary" } else { "backup" }
        )));
    }
    let my_lba = u64::from_le_bytes(header_sector[24..32].try_into().unwrap());
    let alt_lba = u64::from_le_bytes(header_sector[32..40].try_into().unwrap());
    let first_usable_lba = u64::from_le_bytes(header_sector[40..48].try_into().unwrap());
    let last_usable_lba = u64::from_le_bytes(header_sector[48..56].try_into().unwrap());
    let disk_guid: [u8; 16] = header_sector[56..72].try_into().unwrap();
    let entries_lba = u64::from_le_bytes(header_sector[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(header_sector[80..84].try_into().unwrap());
    let entry_size = u32::from_le_bytes(header_sector[84..88].try_into().unwrap());
    let entries_crc = u32::from_le_bytes(header_sector[88..92].try_into().unwrap());
    if my_lba != expected_my_lba {
        return Err(Error::Verify(format!(
            "GPT my_lba={my_lba} != expected {expected_my_lba}"
        )));
    }
    let arr_len = (num_entries as usize)
        .checked_mul(entry_size as usize)
        .ok_or_else(|| Error::Verify("GPT array length overflow".into()))?;
    if arr_len == 0 || arr_len > 64 * 1024 || entry_size < 128 {
        return Err(Error::Verify(format!(
            "unsupported GPT partition array geometry ({num_entries} x {entry_size})"
        )));
    }
    let sectors = (arr_len as u64).div_ceil(sector_size);
    let backup_start = (total_lbas - 1).checked_sub(sectors)
        .ok_or_else(|| Error::Refused("GPT arrays exceed disk".into()))?;
    // The writer places the backup array immediately before its header.
    // Never silently relocate it into space owned by another partition.
    if alt_lba != (if primary { total_lbas - 1 } else { 1 })
        || first_usable_lba < 2 + sectors
        || first_usable_lba > last_usable_lba
        || last_usable_lba >= backup_start
        || (primary && !(2..=first_usable_lba - sectors).contains(&entries_lba))
        || (!primary && entries_lba != backup_start)
    {
        refuse!("invalid GPT usable bounds or partition array position");
    }
    let offset = entries_lba.checked_mul(sector_size)
        .ok_or_else(|| Error::Refused("GPT array offset overflow".into()))?;
    let entry_array = read_array(offset, arr_len)?;
    if entry_array.len() != arr_len {
        refuse!("GPT array length differs from the header");
    }
    if crc32_ieee(&entry_array) != entries_crc {
        return Err(Error::Verify(format!(
            "{} GPT partition array CRC32 mismatch",
            if primary { "primary" } else { "backup" }
        )));
    }
    Ok(RawGptCopy {
        sector_size,
        my_lba,
        alt_lba,
        first_usable_lba,
        last_usable_lba,
        disk_guid,
        entries_lba,
        num_entries,
        entry_size,
        entries_crc,
        header_sector,
        entry_array,
    })
}

fn parse_gpt_entries(gpt: &RawGptCopy) -> Result<Vec<RawGptPart>> {
    let mut out = Vec::new();
    let esz = gpt.entry_size as usize;
    for idx in 0..(gpt.num_entries as usize) {
        let off = idx * esz;
        let ent = &gpt.entry_array[off..off + esz];
        let type_guid: [u8; 16] = ent[0..16].try_into().unwrap();
        if type_guid == [0u8; 16] {
            continue;
        }
        let part_guid: [u8; 16] = ent[16..32].try_into().unwrap();
        let start_lba = u64::from_le_bytes(ent[32..40].try_into().unwrap());
        let end_lba = u64::from_le_bytes(ent[40..48].try_into().unwrap());
        let attrs = u64::from_le_bytes(ent[48..56].try_into().unwrap());
        if start_lba < gpt.first_usable_lba || end_lba < start_lba || end_lba > gpt.last_usable_lba
        {
            refuse!(
                "GPT partition {} has out-of-range LBAs {}..={}",
                idx + 1,
                start_lba,
                end_lba
            );
        }
        out.push(RawGptPart {
            part_num: (idx + 1) as u32,
            type_guid,
            part_guid,
            start_lba,
            end_lba,
            attrs,
        });
    }
    Ok(out)
}

fn build_target_gpt(
    orig: &RawGptCopy,
    stub_part_num: u32,
    stub_new_end_lba: u64,
    moving: &[MovingPartition],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut new_array = orig.entry_array.clone();
    let esz = orig.entry_size as usize;

    // Update stub ending LBA only (start LBA, type GUID, part GUID, attrs, name unchanged).
    let stub_off = (stub_part_num as usize - 1) * esz;
    new_array[stub_off + 40..stub_off + 48].copy_from_slice(&stub_new_end_lba.to_le_bytes());

    // Update each moving partition's start + end LBAs only.
    for m in moving {
        let off = (m.part_num as usize - 1) * esz;
        let new_end = m.new_start_lba + m.size_sectors - 1;
        new_array[off + 32..off + 40].copy_from_slice(&m.new_start_lba.to_le_bytes());
        new_array[off + 40..off + 48].copy_from_slice(&new_end.to_le_bytes());
    }

    let arr_crc = crc32_ieee(&new_array);
    let mut new_hdr = orig.header_sector.clone();
    new_hdr[88..92].copy_from_slice(&arr_crc.to_le_bytes());
    let hsz = u32::from_le_bytes(new_hdr[12..16].try_into().unwrap()) as usize;
    new_hdr[16..20].fill(0);
    let hdr_crc = crc32_ieee(&new_hdr[..hsz]);
    new_hdr[16..20].copy_from_slice(&hdr_crc.to_le_bytes());

    Ok((new_hdr, new_array))
}

fn checked_snapshot(header: &[u8], array: &[u8], lbas: u64, ss: u64) -> Result<RawGptCopy> {
    let gpt = decode_gpt_copy(header.to_vec(), lbas, ss, true, |_, _| Ok(array.to_vec()))?;
    parse_gpt_entries(&gpt)?;
    Ok(gpt)
}

fn verify_recovery_layout(disk: &File, j: &RelocateJournal) -> Result<()> {
    let ss = j.sector_size;
    let lbas = j.disk_bytes / ss;
    let old = checked_snapshot(&j.orig_gpt_header, &j.orig_gpt_array, lbas, ss)?;
    let new = checked_snapshot(&j.target_gpt_header, &j.target_gpt_array, lbas, ss)?;
    let mut valid = false;
    for primary in [true, false] {
        let live = match read_gpt_copy(disk, j.disk_bytes, ss, primary) {
            Ok(copy) => copy,
            // A torn copy may have an invalid signature or CRC. The other
            // must still identify a known layout. Never ignore I/O errors.
            Err(Error::Verify(_)) => continue,
            Err(e) => return Err(e),
        };
        let matches = |saved: &RawGptCopy| {
            live.disk_guid == j.disk_guid && saved.disk_guid == j.disk_guid
                && live.first_usable_lba == saved.first_usable_lba
                && live.last_usable_lba == saved.last_usable_lba
                && live.entry_size == saved.entry_size
                && live.num_entries == saved.num_entries
                && (!primary || live.entries_lba == saved.entries_lba)
                && live.entry_array == saved.entry_array
        };
        let original = matches(&old);
        let target = matches(&new);
        let accepted = match j.phase {
            RelocatePhase::Planned | RelocatePhase::Shifting | RelocatePhase::Copied
            | RelocatePhase::RolledBack => original,
            RelocatePhase::GrowingApfs | RelocatePhase::Completed => target,
            // Either copy can be mid-publication. Older rollback attempts
            // could already have written the old table at GptUpdated.
            RelocatePhase::UpdatingGpt | RelocatePhase::GptUpdated
            | RelocatePhase::RollingBack => original || target,
        };
        if !accepted {
            refuse!("live GPT differs from the recorded relocation layouts");
        }
        valid = true;
    }
    if !valid {
        refuse!("no intact GPT copy matches the relocation journal");
    }
    Ok(())
}

fn write_dual_gpt_from_primary(
    disk: &File,
    disk_bytes: u64,
    sector_size: u64,
    primary_header: &[u8],
    entry_array: &[u8],
    fault_after_primary: Option<&str>,
) -> Result<()> {
    let total_lbas = disk_bytes / sector_size;
    let checked = checked_snapshot(primary_header, entry_array, total_lbas, sector_size)?;
    let pri_entries_lba = checked.entries_lba;
    let arr_sectors = (entry_array.len() as u64).div_ceil(sector_size);
    let bak_hdr_lba = total_lbas - 1;
    let bak_entries_lba = bak_hdr_lba - arr_sectors;

    // 1. Write primary partition array + primary header, then fdatasync.
    disk.write_all_at(entry_array, pri_entries_lba * sector_size)?;
    disk.write_all_at(primary_header, sector_size)?;
    disk.sync_data()?;

    if let Some(checkpoint) = fault_after_primary {
        maybe_inject_relocate_fault(checkpoint);
    }

    // 2. Construct matching backup header and write backup array + backup header, then fdatasync.
    let mut bak_hdr = primary_header.to_vec();
    bak_hdr[24..32].copy_from_slice(&bak_hdr_lba.to_le_bytes()); // my_lba
    bak_hdr[32..40].copy_from_slice(&1u64.to_le_bytes()); // alternate_lba
    bak_hdr[72..80].copy_from_slice(&bak_entries_lba.to_le_bytes()); // entries_lba
    let hsz = u32::from_le_bytes(bak_hdr[12..16].try_into().unwrap()) as usize;
    bak_hdr[16..20].fill(0);
    let bak_crc = crc32_ieee(&bak_hdr[..hsz]);
    bak_hdr[16..20].copy_from_slice(&bak_crc.to_le_bytes());

    disk.write_all_at(entry_array, bak_entries_lba * sector_size)?;
    disk.write_all_at(&bak_hdr, bak_hdr_lba * sector_size)?;
    disk.sync_data()?;
    Ok(())
}

fn verify_gpt_matches_snapshot(
    disk: &File,
    disk_bytes: u64,
    sector_size: u64,
    expected_array: &[u8],
) -> Result<RawGptCopy> {
    let (pri, bak) = read_and_verify_dual_gpt(disk, disk_bytes, sector_size)?;
    if pri.entry_array != expected_array || bak.entry_array != expected_array {
        return Err(Error::Verify(
            "verified dual GPT partition array does not match expected snapshot".into(),
        ));
    }
    Ok(pri)
}

fn detect_stub_apfs_uuid(disk: &File, stub_byte_offset: u64) -> Result<[u8; 16]> {
    let mut sb = [0u8; 96];
    disk.read_exact_at(&mut sb, stub_byte_offset)?;
    if &sb[32..36] != APFS_NXSB_MAGIC {
        return Ok([0u8; 16]);
    }
    // Container UUID sits at bytes 72..88 of nx_superblock_t.
    let uuid: [u8; 16] = sb[72..88].try_into().unwrap();
    Ok(uuid)
}

fn claim_partitions(disk: &File, disk_path: &Path, journal: &RelocateJournal) -> Result<Vec<File>> {
    if disk.metadata()?.rdev() != fs::metadata(disk_path)?.rdev() {
        refuse!("relocation disk changed before claiming partitions");
    }
    // A torn primary can leave Linux with no partitions at all. Only
    // recover table publication in this state. A missing /dev node on
    // an enumerated disk must still fail the per-partition checks below.
    let meta = disk.metadata()?;
    if meta.file_type().is_block_device()
        && matches!(journal.phase, RelocatePhase::UpdatingGpt | RelocatePhase::RollingBack)
        && matches!(
            read_gpt_copy(disk, journal.disk_bytes, journal.sector_size, true),
            Err(Error::Verify(_))
        )
    {
        let sys = fs::canonicalize(sys_block_path(meta.rdev()))?;
        if !has_partitions(&sys)? {
            let claim = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_EXCL | libc::O_NOFOLLOW)
                .open(disk_path)?;
            let opened = claim.metadata()?;
            if !opened.file_type().is_block_device() || opened.rdev() != meta.rdev()
                || sys.join("partition").try_exists()?
                || fs::read_dir(sys.join("holders"))?.next().is_some()
                || has_partitions(&sys)?
            {
                refuse!("cannot establish exclusive disk access for GPT recovery");
            }
            // The caller revalidates the surviving copy against the
            // journal while this claim is held, before any writes.
            read_gpt_copy(disk, journal.disk_bytes, journal.sector_size, false)?;
            return Ok(vec![claim]);
        }
    }
    let mut nums = vec![journal.stub_part_num];
    for p in &journal.moving {
        nums.push(p.part_num);
    }
    verify_part_nums_offline(disk_path, &nums)
}

fn has_partitions(sys: &Path) -> Result<bool> {
    for entry in fs::read_dir(sys)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() && entry.path().join("partition").try_exists()? {
            return Ok(true);
        }
    }
    Ok(false)
}

// Keep the descriptors alive through the last data and GPT write. Mount
// listings alone cannot see other mount namespaces or every Btrfs device.
fn verify_part_nums_offline(disk_path: &Path, part_nums: &[u32]) -> Result<Vec<File>> {
    let mut claims = Vec::new();
    let meta = fs::metadata(disk_path)?;
    if meta.is_file() {
        // Synthetic disk images have no kernel partition devices.
        return Ok(claims);
    }
    if !meta.file_type().is_block_device() {
        refuse!("expected a block device or disk image at {}", disk_path.display());
    }

    let disk_sys = fs::canonicalize(sys_block_path(meta.rdev()))?;
    if fs::read_dir(disk_sys.join("holders"))?.next().is_some() {
        refuse!("whole relocation disk has active holders");
    }
    let mounts = fs::read_to_string("/proc/self/mounts")?;
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    let swaps = fs::read_to_string("/proc/swaps")?;

    for &pnum in part_nums {
        let ppath = partition_node_path(disk_path, pnum as usize);
        let pmeta = fs::metadata(&ppath).map_err(|e| {
            Error::Refused(format!("cannot inspect partition {}: {e}", ppath.display()))
        })?;
        if !pmeta.file_type().is_block_device() {
            refuse!("{} is not a block device", ppath.display());
        }
        let part_sys = fs::canonicalize(sys_block_path(pmeta.rdev()))?;
        if part_sys.parent() != Some(disk_sys.as_path())
            || fs::read_to_string(part_sys.join("partition"))?.trim() != pnum.to_string()
        {
            refuse!("{} does not identify partition {} of {}", ppath.display(), pnum, disk_path.display());
        }
        let prdev = (libc_major(pmeta.rdev()), libc_minor(pmeta.rdev()));

        // mountinfo supplies the device number even when a mount source
        // no longer resolves. Keep the source check for multi-device filesystems.
        let dev = format!("{}:{}", prdev.0, prdev.1);
        if mountinfo.lines().any(|line| line.split_whitespace().nth(2) == Some(dev.as_str())) {
            refuse!(
                "partition {} (part {}) is currently mounted; unmount it before offline relocation",
                ppath.display(),
                pnum
            );
        }

        // Check active mounts by major:minor so symlinks (/dev/disk/by-uuid/...) cannot hide a mount.
        for line in mounts.lines() {
            let mut toks = line.split_whitespace();
            let (Some(src), Some(mp)) = (toks.next(), toks.next()) else {
                continue;
            };
            if src.starts_with('/') {
                if let Ok(sm) = fs::metadata(src) {
                    if sm.file_type().is_block_device()
                        && (libc_major(sm.rdev()), libc_minor(sm.rdev())) == prdev
                    {
                        refuse!(
                            "partition {} (part {}) is currently mounted at {}; unmount it before offline relocation",
                            ppath.display(),
                            pnum,
                            mp
                        );
                    }
                }
            }
        }

        // Check active swap.
        for line in swaps.lines().skip(1) {
            if let Some(src) = line.split_whitespace().next() {
                if src.starts_with('/') {
                    if let Ok(sm) = fs::metadata(src) {
                        if sm.file_type().is_block_device()
                            && (libc_major(sm.rdev()), libc_minor(sm.rdev())) == prdev
                        {
                            refuse!(
                                "partition {} (part {}) is active swap; disable swap before offline relocation",
                                ppath.display(),
                                pnum
                            );
                        }
                    }
                }
            }
        }

        // Check sysfs holders (catches open LUKS / dm-crypt mappings, LVM, mdraid, etc.).
        if let Some(holder) = fs::read_dir(part_sys.join("holders"))?.next() {
            refuse!(
                "partition {} (part {}) has active holder(s) ({}); close/lock LUKS or dm mappings before offline relocation",
                ppath.display(),
                pnum,
                holder?.file_name().to_string_lossy()
            );
        }
        let claim = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_EXCL | libc::O_NOFOLLOW)
            .open(&ppath)
            .map_err(|e| Error::Refused(format!("cannot claim {} exclusively: {e}", ppath.display())))?;
        let opened = claim.metadata()?;
        if !opened.file_type().is_block_device() || opened.rdev() != pmeta.rdev() {
            refuse!("partition {} changed while claiming it", ppath.display());
        }
        claims.push(claim);
    }

    Ok(claims)
}

fn sys_block_path(dev: u64) -> PathBuf {
    PathBuf::from(format!("/sys/dev/block/{}:{}", libc_major(dev), libc_minor(dev)))
}

fn partition_node_path(disk: &Path, part_num: usize) -> PathBuf {
    let s = disk.to_string_lossy();
    let sep = if s.ends_with(|c: char| c.is_ascii_digit()) {
        "p"
    } else {
        ""
    };
    PathBuf::from(format!("{s}{sep}{part_num}"))
}

fn parse_part_num_from_device(disk: &Path, partition: &Path) -> Result<usize> {
    let d = disk.to_string_lossy();
    let p = partition.to_string_lossy();
    if let Some(suffix) = p.strip_prefix(d.as_ref()) {
        let suffix = if d.ends_with(|c: char| c.is_ascii_digit()) {
            suffix.strip_prefix('p').unwrap_or(suffix)
        } else {
            suffix
        };
        if let Ok(n) = suffix.parse::<usize>() {
            if n > 0 {
                return Ok(n);
            }
        }
    }
    // Fallback: parse trailing digits (e.g. when partition is passed via symlink).
    let digits: String = p
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if let Ok(n) = digits.parse::<usize>() {
        if n > 0 {
            return Ok(n);
        }
    }
    refuse!(
        "cannot determine partition number of {} on {}",
        partition.display(),
        disk.display()
    )
}

fn check_kernel_extent(
    sys: &Path,
    part: &RawGptPart,
    sector_size: u64,
) -> Result<()> {
    // Linux sysfs always reports 512-byte sectors, including on 4Kn disks.
    let expected = [("start", part.start_lba), ("size", part.size_sectors())];
    for (attr, sectors) in expected {
        let value = sectors.checked_mul(sector_size / 512)
            .ok_or_else(|| Error::Verify("kernel partition extent overflow".into()))?;
        let observed = fs::read_to_string(sys.join(attr))?;
        if observed.trim().parse::<u64>().ok() != Some(value) {
            refuse!(
                "kernel partition {} {} differs from GPT (expected {}, got {}); keep volumes offline",
                part.part_num, attr, value, observed.trim()
            );
        }
    }
    Ok(())
}

fn verify_kernel_partitions(
    disk: &File,
    path: &Path,
    journal: &RelocateJournal,
    gpt: &RawGptCopy,
) -> Result<()> {
    let meta = disk.metadata()?;
    if meta.is_file() {
        return Ok(());
    }
    let node = fs::metadata(path)?;
    if !node.file_type().is_block_device() || node.rdev() != meta.rdev() {
        refuse!("relocation disk node changed during partition refresh");
    }
    let parent = fs::canonicalize(sys_block_path(meta.rdev()))?;
    let entries = parse_gpt_entries(gpt)?;
    let numbers = std::iter::once(journal.stub_part_num)
        .chain(journal.moving.iter().map(|p| p.part_num));
    for num in numbers {
        let part = entries.iter().find(|p| p.part_num == num)
            .ok_or_else(|| Error::Verify(format!("missing partition {num} in committed GPT")))?;
        let dev = fs::metadata(partition_node_path(path, num as usize))?;
        if !dev.file_type().is_block_device() {
            refuse!("missing partition device {num} after GPT update");
        }
        let sys = fs::canonicalize(sys_block_path(dev.rdev()))?;
        if sys.parent() != Some(parent.as_path())
            || fs::read_to_string(sys.join("partition"))?.trim() != num.to_string()
        {
            refuse!("partition {num} has the wrong kernel device identity after GPT update");
        }
        check_kernel_extent(&sys, part, gpt.sector_size)?;
    }
    Ok(())
}

// Updating all slots in GPT index order can remove a partition before its
// destination is free. partx may still report success. Free each destination
// first, following the physical order of the verified layout, not slot numbers.
fn refresh_order(journal: &RelocateJournal, gpt: &RawGptCopy) -> Result<Vec<u32>> {
    let entries = parse_gpt_entries(gpt)?;
    let mut parts = Vec::with_capacity(journal.moving.len() + 1);
    for num in std::iter::once(journal.stub_part_num)
        .chain(journal.moving.iter().map(|p| p.part_num))
    {
        let entry = entries.iter().find(|part| part.part_num == num)
            .ok_or_else(|| Error::Verify(format!("missing partition {num} in committed GPT")))?;
        parts.push((entry.start_lba, num));
    }
    parts.sort_unstable();
    if journal.phase != RelocatePhase::RollingBack {
        parts.reverse();
    }
    Ok(parts.into_iter().map(|(_, num)| num).collect())
}

fn refresh_kernel_partitions(
    disk: &File,
    path: &Path,
    journal: &RelocateJournal,
    gpt: &RawGptCopy,
) -> Result<()> {
    // A fresh boot can already have the correct offsets. Do not disturb
    // other partitions when there is nothing to refresh.
    let verify = || verify_kernel_partitions(disk, path, journal, gpt);
    if verify().is_ok() {
        return Ok(());
    }
    let dev = disk.metadata()?.rdev();
    let run = |program: &str, args: &[&str]| -> Result<bool> {
        let node = fs::metadata(path)?;
        if !node.file_type().is_block_device() || node.rdev() != dev {
            refuse!("relocation disk node changed before partition refresh");
        }
        match Command::new(program).args(args).arg(path).stdout(Stdio::null()).status() {
            Ok(status) if status.success() => return Ok(true),
            Ok(status) => eprintln!("relocate-grow: {program} {args:?} failed ({status})"),
            Err(e) => eprintln!("relocate-grow: cannot execute {program} {args:?}: {e}"),
        }
        Ok(false)
    };
    let confirmed = |program: &str| -> Result<bool> {
        // Minimal initramfs images can use devtmpfs without udev. In both
        // cases the kernel device, offset and size must match the GPT.
        match Command::new("udevadm").args(["settle", "--timeout=10"]).status() {
            Ok(status) if !status.success() => refuse!("udevadm settle failed after {program}"),
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => (),
        }
        if let Err(e) = verify() {
            eprintln!("relocate-grow: kernel view after {program}: {e}");
            return Ok(false);
        }
        Ok(true)
    };

    // If a torn primary GPT left no partitions, use the full reread to
    // re-enumerate stationary partitions too.
    if has_partitions(&fs::canonicalize(sys_block_path(dev))?)? {
        let mut updated = true;
        for num in refresh_order(journal, gpt)? {
            if !run("partx", &["-u", "--nr", &num.to_string()])? {
                updated = false;
                break;
            }
        }
        if updated && confirmed("partx -u")? {
            return Ok(());
        }
    }
    if run("blockdev", &["--rereadpt"])? && confirmed("blockdev --rereadpt")? {
        return Ok(());
    }
    refuse!("cannot confirm kernel partition offsets and sizes; keep volumes offline and retry recovery")
}

fn read_blockdev_u64(dev: &Path, flag: &str) -> Result<u64> {
    let out = Command::new("blockdev")
        .args([flag, &dev.to_string_lossy()])
        .output()?;
    if !out.status.success() {
        refuse!("blockdev {flag} {} failed", dev.display());
    }
    let text = std::str::from_utf8(&out.stdout)
        .map_err(|_| Error::Refused("invalid blockdev output".into()))?;
    text.trim()
        .parse::<u64>()
        .map_err(|_| Error::Refused(format!("invalid blockdev {flag} value {:?}", text.trim())))
}

fn drop_page_cache(file: &File, offset: u64, len: u64) {
    // SAFETY: `posix_fadvise` on a valid raw file descriptor with POSIX_FADV_DONTNEED is safe
    // and only advises the kernel to release cached pages for that byte range.
    unsafe {
        let _ = libc::posix_fadvise(
            file.as_raw_fd(),
            offset as libc::off_t,
            len as libc::off_t,
            libc::POSIX_FADV_DONTNEED,
        );
    }
}

fn align_down_4k_lba(lba: u64, sector_size: u64) -> u64 {
    let align_secs = (4096 / sector_size).max(1);
    (lba / align_secs) * align_secs
}

fn ranges_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

fn libc_major(dev: u64) -> u32 {
    (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32
}

fn libc_minor(dev: u64) -> u32 {
    ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn format_guid(g: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes(g[0..4].try_into().unwrap());
    let d2 = u16::from_le_bytes(g[4..6].try_into().unwrap());
    let d3 = u16::from_le_bytes(g[6..8].try_into().unwrap());
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

/// Test-only power-cut fault injection hook. Completely inactive unless
/// `AURORA_STUB_RELOCATE_FAULT_AT` matches `checkpoint`.
fn maybe_inject_relocate_fault(checkpoint: &str) {
    let Ok(target) = std::env::var("AURORA_STUB_RELOCATE_FAULT_AT") else {
        return;
    };
    if target != checkpoint {
        return;
    }
    trigger_relocate_fault(checkpoint);
}

fn maybe_inject_chunk_fault(base: &str, session_chunk_num: u64, part_num: u32) {
    let Ok(target) = std::env::var("AURORA_STUB_RELOCATE_FAULT_AT") else {
        return;
    };
    let matched = target == base && session_chunk_num == 1
        || target == format!("{base}:{session_chunk_num}")
        || target == format!("{base}:part:{part_num}");
    if matched {
        trigger_relocate_fault(&target);
    }
}

fn trigger_relocate_fault(marker: &str) {
    println!("RELOCATE_CHECKPOINT {marker}");
    let _ = io::stdout().flush();
    let mode = std::env::var("AURORA_STUB_RELOCATE_FAULT_MODE").unwrap_or_default();
    if mode == "marker-wait" {
        // SAFETY: inside an isolated VM guest, `libc::sync()` flushes all guest buffers
        // before the host kills QEMU with SIGKILL.
        unsafe {
            libc::sync();
        }
        std::thread::sleep(Duration::from_secs(60));
    }
    // SAFETY: `SIGKILL` terminates immediately without running destructors;
    // the target disk fd was already flushed with `sync_data()` prior to the checkpoint.
    unsafe {
        libc::raise(libc::SIGKILL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn kernel_extents_use_linux_sectors_and_reject_stale_values() {
        let dir = temp_dir("kernel-extent");
        let part = RawGptPart {
            part_num: 13, type_guid: GPT_TYPE_LINUX_FS, part_guid: [13; 16],
            start_lba: 123, end_lba: 445, attrs: 0,
        };
        assert!(check_kernel_extent(&dir, &part, 4096).is_err());
        for ss in [512u64, 4096] {
            let scale = ss / 512;
            fs::write(dir.join("start"), format!("{}\n", 123 * scale)).unwrap();
            fs::write(dir.join("size"), format!("{}\n", 323 * scale)).unwrap();
            check_kernel_extent(&dir, &part, ss).unwrap();
            fs::write(dir.join("start"), "122").unwrap();
            assert!(check_kernel_extent(&dir, &part, ss).is_err());
            fs::write(dir.join("start"), format!("{}", 123 * scale)).unwrap();
            for bad in ["0", "322", "unknown"] {
                fs::write(dir.join("size"), bad).unwrap();
                assert!(check_kernel_extent(&dir, &part, ss).is_err());
            }
        }
        fs::remove_dir_all(dir).unwrap();
    }

    fn temp_dir(tag: &str) -> PathBuf {
        temp_dir_in(&std::env::temp_dir(), tag)
    }

    fn temp_dir_in(root: &Path, tag: &str) -> PathBuf {
        let n = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = root.join(format!(
            "aurora-stub-relocate-test-{}-{}-{n}",
            std::process::id(),
            tag
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Create a synthetic GPT disk image with arbitrary sector size and partitions.
    fn make_gpt_image(
        path: &Path,
        sector_size: u64,
        total_sectors: u64,
        disk_guid: [u8; 16],
        parts: &[(u32, [u8; 16], [u8; 16], u64, u64)],
    ) {
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            .unwrap();
        f.set_len(total_sectors * sector_size).unwrap();

        let num_entries: u32 = 128;
        let entry_size: u32 = 128;
        let arr_len = (num_entries * entry_size) as usize;
        let arr_sectors = (arr_len as u64).div_ceil(sector_size);
        let first_usable = 2 + arr_sectors;
        let last_usable = total_sectors - 2 - arr_sectors;

        let mut array = vec![0u8; arr_len];
        for &(pnum, type_guid, part_guid, start_lba, size_sectors) in parts {
            let off = (pnum as usize - 1) * (entry_size as usize);
            array[off..off + 16].copy_from_slice(&type_guid);
            array[off + 16..off + 32].copy_from_slice(&part_guid);
            array[off + 32..off + 40].copy_from_slice(&start_lba.to_le_bytes());
            array[off + 40..off + 48]
                .copy_from_slice(&(start_lba + size_sectors - 1).to_le_bytes());
        }
        let arr_crc = crc32_ieee(&array);

        let mut hdr = vec![0u8; sector_size as usize];
        hdr[0..8].copy_from_slice(b"EFI PART");
        hdr[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
        hdr[12..16].copy_from_slice(&92u32.to_le_bytes());
        hdr[24..32].copy_from_slice(&1u64.to_le_bytes());
        hdr[32..40].copy_from_slice(&(total_sectors - 1).to_le_bytes());
        hdr[40..48].copy_from_slice(&first_usable.to_le_bytes());
        hdr[48..56].copy_from_slice(&last_usable.to_le_bytes());
        hdr[56..72].copy_from_slice(&disk_guid);
        hdr[72..80].copy_from_slice(&2u64.to_le_bytes());
        hdr[80..84].copy_from_slice(&num_entries.to_le_bytes());
        hdr[84..88].copy_from_slice(&entry_size.to_le_bytes());
        hdr[88..92].copy_from_slice(&arr_crc.to_le_bytes());
        let hcrc = crc32_ieee(&hdr[..92]);
        hdr[16..20].copy_from_slice(&hcrc.to_le_bytes());

        write_dual_gpt_from_primary(&f, total_sectors * sector_size, sector_size, &hdr, &array, None)
            .unwrap();
    }

    fn write_deterministic_pattern(f: &File, offset: u64, len: usize, seed: u8) -> [u8; 32] {
        let mut data = vec![0u8; len];
        for (i, b) in data.iter_mut().enumerate() {
            *b = seed.wrapping_add((i.wrapping_mul(31) ^ (i >> 7)) as u8);
        }
        f.write_all_at(&data, offset).unwrap();
        sha256(&data)
    }

    fn read_range_sha(f: &File, offset: u64, len: usize) -> [u8; 32] {
        let mut data = vec![0u8; len];
        f.read_exact_at(&mut data, offset).unwrap();
        sha256(&data)
    }

    #[test]
    fn power_gate_desktop_usb_does_not_measure_mains() {
        let d = temp_dir("desktop-usb");
        fs::create_dir_all(d.join("port")).unwrap();
        fs::write(d.join("port/type"), "USB").unwrap();
        fs::write(d.join("port/online"), "0").unwrap();
        assert!(check_growth_power_in(&d, false).is_ok());
        assert!(check_growth_power_in(&d, true).is_err());
        fs::create_dir_all(d.join("AC")).unwrap();
        fs::write(d.join("AC/type"), "Mains").unwrap();
        fs::write(d.join("AC/online"), "0").unwrap();
        assert!(check_growth_power_in(&d, false).is_err());
        fs::write(d.join("port/online"), "1").unwrap();
        assert!(check_growth_power_in(&d, false).is_err());
        fs::write(d.join("AC/online"), "1").unwrap();
        assert!(check_growth_power_in(&d, false).is_ok());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn power_gate_enforces_ac_and_strictly_above_50_percent() {
        let dir = temp_dir("power");

        // 1. Explicit desktop (require_battery=false, no battery, Mains online=1): PASS
        let d_desk = dir.join("desktop");
        fs::create_dir_all(d_desk.join("AC")).unwrap();
        fs::write(d_desk.join("AC/type"), "Mains\n").unwrap();
        fs::write(d_desk.join("AC/online"), "1\n").unwrap();
        assert!(check_growth_power_in(&d_desk, false).is_ok());
        // Same Mains-only directory on a laptop/unknown chassis (require_battery=true): REFUSE (#502)!
        assert!(check_growth_power_in(&d_desk, true).is_err());

        // 2. Empty power_supply dir: desktop PASS, laptop/unknown REFUSE (#502)!
        let d_empty = dir.join("empty");
        fs::create_dir_all(&d_empty).unwrap();
        assert!(check_growth_power_in(&d_empty, false).is_ok());
        assert!(check_growth_power_in(&d_empty, true).is_err());

        // 3. Laptop at 50% with AC online: REFUSE (must be strictly > 50%)
        let d_50 = dir.join("bat50");
        fs::create_dir_all(d_50.join("AC")).unwrap();
        fs::create_dir_all(d_50.join("BAT0")).unwrap();
        fs::write(d_50.join("AC/type"), "Mains\n").unwrap();
        fs::write(d_50.join("AC/online"), "1\n").unwrap();
        fs::write(d_50.join("BAT0/type"), "Battery\n").unwrap();
        fs::write(d_50.join("BAT0/present"), "1\n").unwrap();
        fs::write(d_50.join("BAT0/capacity"), "50\n").unwrap();
        let err = check_growth_power_in(&d_50, true).unwrap_err().to_string();
        assert!(err.contains("50%"), "unexpected err: {err}");

        // 4. Laptop at 51% with AC online + present=1: PASS
        fs::write(d_50.join("BAT0/capacity"), "51\n").unwrap();
        assert!(check_growth_power_in(&d_50, true).is_ok());

        // 5. Laptop with present=0 and stale capacity=80: REFUSE (#502)!
        fs::write(d_50.join("BAT0/present"), "0\n").unwrap();
        fs::write(d_50.join("BAT0/capacity"), "80\n").unwrap();
        assert!(check_growth_power_in(&d_50, true).is_err());
        assert!(check_growth_power_in(&d_50, false).is_err());
        fs::write(d_50.join("BAT0/present"), "1\n").unwrap();

        // 6. Laptop with status=Discharging even with AC online=1 and capacity=80: REFUSE!
        fs::write(d_50.join("BAT0/status"), "Discharging\n").unwrap();
        assert!(check_growth_power_in(&d_50, true).is_err());
        fs::write(d_50.join("BAT0/status"), "Charging\n").unwrap();

        // 7. Laptop with missing capacity and AC online: REFUSE
        fs::remove_file(d_50.join("BAT0/capacity")).unwrap();
        assert!(check_growth_power_in(&d_50, true).is_err());

        // 8. Laptop with invalid capacity string and AC online: REFUSE
        fs::write(d_50.join("BAT0/capacity"), "not-a-number\n").unwrap();
        assert!(check_growth_power_in(&d_50, true).is_err());

        // 9. Laptop with AC offline even at 95% battery: REFUSE
        fs::write(d_50.join("BAT0/capacity"), "95\n").unwrap();
        fs::write(d_50.join("AC/online"), "0\n").unwrap();
        assert!(check_growth_power_in(&d_50, true).is_err());

        // 10. Peripheral battery (scope=Device) alone or with online Mains on laptop: REFUSE (#502)!
        let d_periph = dir.join("periph");
        fs::create_dir_all(d_periph.join("AC")).unwrap();
        fs::create_dir_all(d_periph.join("hid-mouse")).unwrap();
        fs::write(d_periph.join("AC/type"), "Mains\n").unwrap();
        fs::write(d_periph.join("AC/online"), "1\n").unwrap();
        fs::write(d_periph.join("hid-mouse/type"), "Battery\n").unwrap();
        fs::write(d_periph.join("hid-mouse/scope"), "Device\n").unwrap();
        fs::write(d_periph.join("hid-mouse/capacity"), "90\n").unwrap();
        assert!(check_growth_power_in(&d_periph, true).is_err());

        // 11. Unrecognized host battery type with online Mains: REFUSE (#502)!
        let d_unk = dir.join("unknown");
        fs::create_dir_all(d_unk.join("AC")).unwrap();
        fs::create_dir_all(d_unk.join("mystery")).unwrap();
        fs::write(d_unk.join("AC/type"), "Mains\n").unwrap();
        fs::write(d_unk.join("AC/online"), "1\n").unwrap();
        fs::write(d_unk.join("mystery/type"), "Unknown\n").unwrap();
        fs::write(d_unk.join("mystery/capacity"), "90\n").unwrap();
        assert!(check_growth_power_in(&d_unk, true).is_err());
        assert!(check_growth_power_in(&d_unk, false).is_err());

        // 12. Peripheral battery (scope=Device, 10%) ignored when host battery is 51% on AC: PASS
        fs::write(d_50.join("AC/online"), "1\n").unwrap();
        fs::write(d_50.join("BAT0/capacity"), "51\n").unwrap();
        fs::create_dir_all(d_50.join("hid-mouse")).unwrap();
        fs::write(d_50.join("hid-mouse/type"), "Battery\n").unwrap();
        fs::write(d_50.join("hid-mouse/scope"), "Device\n").unwrap();
        fs::write(d_50.join("hid-mouse/capacity"), "10\n").unwrap();
        assert!(check_growth_power_in(&d_50, true).is_ok());

        // 13. Chassis classification fail-closed check
        assert!(!detect_chassis_requires_battery(Some("desktop\0")));
        assert!(!detect_chassis_requires_battery(Some("all-in-one")));
        assert!(!detect_chassis_requires_battery(Some("server")));
        assert!(detect_chassis_requires_battery(Some("laptop")));
        assert!(detect_chassis_requires_battery(Some("portable")));
        assert!(detect_chassis_requires_battery(Some("")));
        assert!(detect_chassis_requires_battery(Some("unknown")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gpt_metadata_must_fit_outside_the_usable_range() {
        let dir = temp_dir("bounds");
        let path = dir.join("disk.img");
        for ss in [512u64, 4096] {
            let n = 16384;
            make_gpt_image(&path, ss, n, [0x12; 16], &[]);
            let f = OpenOptions::new().read(true).write(true).open(&path).unwrap();
            let (pri, bak) = read_and_verify_dual_gpt(&f, n * ss, ss).unwrap();
            for (copy, off, value) in [
                (&pri, 40, pri.first_usable_lba - 1),
                (&pri, 48, bak.entries_lba),
                (&pri, 72, u64::MAX),
                (&bak, 72, bak.entries_lba - 1),
                (&bak, 72, bak.entries_lba + 1),
            ] {
                let mut hdr = copy.header_sector.clone();
                hdr[off..off + 8].copy_from_slice(&value.to_le_bytes());
                hdr[16..20].fill(0);
                let crc = crc32_ieee(&hdr[..92]);
                hdr[16..20].copy_from_slice(&crc.to_le_bytes());
                let bad = decode_gpt_copy(hdr.clone(), n, ss, copy.my_lba == 1, |_, _| {
                    panic!("invalid GPT geometry must be rejected before reading the array");
                });
                assert!(bad.is_err());
                if copy.my_lba == 1 {
                    assert!(write_dual_gpt_from_primary(
                        &f, n * ss, ss, &hdr, &pri.entry_array, None
                    ).is_err());
                }
            }
            read_and_verify_dual_gpt(&f, n * ss, ss).unwrap();
        }
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn journal_ab_ping_pong_roundtrip_and_torn_slot_recovery() {
        let dir = temp_dir("journal-ab");
        let img = dir.join("disk.img");
        let ss = 4096u64;
        let total_sectors = 16384u64; // 64 MiB
        let disk_guid = [0x42u8; 16];
        let stub_guid = [0x10u8; 16];
        let esp_guid = [0x11u8; 16];
        let boot_guid = [0x12u8; 16];
        let root_guid = [0x13u8; 16];
        let rec_guid = [0x14u8; 16];
        // J616s-like 4K layout: p10 stub (4M), p11 ESP (2M), p12 boot (2M), p13 root (8M), free tail (8M), p14 Recovery (2M)
        make_gpt_image(
            &img,
            ss,
            total_sectors,
            disk_guid,
            &[
                (10, GPT_TYPE_APFS, stub_guid, 256, 1024),
                (11, GPT_TYPE_ESP, esp_guid, 1280, 512),
                (12, GPT_TYPE_LINUX_FS, boot_guid, 1792, 512),
                (13, GPT_TYPE_LINUX_FS, root_guid, 2304, 2048),
                (14, [0x72, 0x76, 0x63, 0x52, 0, 0, 0xAA, 0x11, 0xAA, 0x11, 0, 0x30, 0x65, 0x43, 0xEC, 0xAC], rec_guid, 6400, 512),
            ],
        );

        let f = OpenOptions::new().read(true).write(true).open(&img).unwrap();
        let opts = RelocateOptions {
            action: RelocateAction::Start,
            disk: img.clone(),
            stub_partition: Some(PathBuf::from(format!("{}p10", img.display()))),
            target_bytes: Some(8 * 1024 * 1024), // grow p10 from 4 MiB -> 8 MiB (+4 MiB shift)
            move_through: None,
            chunk_bytes: Some(1024 * 1024),
            journal_file: None,
            journal_lba: None,
            grow_apfs: false,
            dry_run: false,
            commit: true,
            skip_power_check: true,
            power_supply_root: None,
            chassis_type: None,
        };
        let mut j = build_relocation_plan(
            &f,
            &img,
            opts.stub_partition.as_deref().unwrap(),
            total_sectors * ss,
            ss,
            8 * 1024 * 1024,
            &opts,
        )
        .unwrap();
        assert_eq!(j.moving.len(), 3);
        assert_eq!(j.moving[0].part_num, 11);
        assert_eq!(j.moving[1].part_num, 12);
        assert_eq!(j.moving[2].part_num, 13);
        assert_eq!(j.shift_sectors, 1024);

        let old = checked_snapshot(&j.orig_gpt_header, &j.orig_gpt_array, total_sectors, ss).unwrap();
        let mut new = checked_snapshot(&j.target_gpt_header, &j.target_gpt_array, total_sectors, ss).unwrap();
        let mut plan = j.clone();
        plan.phase = RelocatePhase::GptUpdated;
        plan.moving.reverse();
        assert_eq!(refresh_order(&plan, &new).unwrap(), [13, 12, 11, 10]);
        // Swap slots 11 and 12 without changing the set of affected slots.
        let size = new.entry_size as usize;
        for offset in 0..size {
            new.entry_array.swap(10 * size + offset, 11 * size + offset);
        }
        assert_eq!(refresh_order(&plan, &new).unwrap(), [13, 11, 12, 10]);
        plan.phase = RelocatePhase::RollingBack;
        assert_eq!(refresh_order(&plan, &old).unwrap(), [10, 11, 12, 13]);
        plan.moving[0].part_num = 99;
        assert!(refresh_order(&plan, &old).is_err());

        // Progress across three partitions with different short end chunks.
        let mut uneven = j.clone();
        uneven.moving[0].size_sectors = 511;
        uneven.moving[1].size_sectors = 509;
        uneven.moving[2].size_sectors = 2043;
        let mut expected = 0;
        for first in (0..=uneven.total_chunks).rev() {
            assert_eq!(tail_bytes(&uneven, first).unwrap(), expected);
            if first > 0 {
                expected += chunk_spec(&uneven, first - 1).unwrap().len as u64;
            }
        }
        uneven.completed_tail_start = uneven.total_chunks - 5;
        uneven.rollback_next = uneven.total_chunks - 3;
        let reverse = CopyProgress::new(&uneven, true).unwrap();
        assert_eq!(reverse.chunks, 5);
        assert_eq!(reverse.previous, 2 * uneven.chunk_bytes);
        assert_eq!(reverse.total, 5 * uneven.chunk_bytes - 5 * ss);
        assert_eq!(CopyProgress::new(&uneven, false).unwrap().previous, reverse.total);
        uneven.rollback_next = uneven.completed_tail_start - 1;
        assert!(CopyProgress::new(&uneven, true).is_err());
        assert!(tail_bytes(&uneven, uneven.total_chunks + 1).is_err());

        let mut query = opts.clone();
        query.action = RelocateAction::Status;
        query.commit = false;
        // No automatic journal is a normal clean boot. Explicit recovery
        // must not treat an unavailable or unreadable journal as clean.
        run_status(&query).unwrap();
        query.journal_lba = Some(j.journal_lba);
        assert!(run_status(&query).is_err());
        // On tmpfs hosts, exercise the real refusal before placing the
        // external fixture beside the Cargo test executable on disk.
        let mut ext = dir.join("external.journal");
        let mut persistent = None;
        if let Err(err) = journal_directory(&f, &ext) {
            assert!(err.to_string().contains("tmpfs or ramfs"), "{err}");
            assert!(open_journal_store(&f, &j, Some(&ext), true).is_err());
            assert!(!ext.exists());
            let exe = std::env::current_exe().unwrap();
            let base = temp_dir_in(exe.parent().unwrap(), "journal-store");
            ext = base.join("external.journal");
            persistent = Some(base);
        }
        query.journal_file = Some(ext.clone());
        assert!(run_relocate_grow(&query).is_err());
        query.journal_lba = None;
        assert!(run_status(&query).is_err());
        assert!(!ext.exists());
        fs::write(&ext, b"short").unwrap();
        assert!(run_status(&query).is_err());
        fs::write(&ext, vec![0; JOURNAL_TOTAL_BYTES as usize]).unwrap();
        assert!(run_status(&query).is_err());
        // A start cannot repurpose an unknown file, and recovery must
        // never create a missing checkpoint.
        assert!(open_journal_store(&f, &j, Some(&ext), true).is_err());
        fs::remove_file(&ext).unwrap();
        let loc = JournalLocation::External(ext.clone());
        assert!(open_journal_store_from_loc(&f, loc, true).is_err());
        assert!(!ext.exists());
        let external = open_journal_store(&f, &j, Some(&ext), true).unwrap();
        let attrs = ext.metadata().unwrap();
        assert_eq!(attrs.len(), JOURNAL_TOTAL_BYTES);
        assert!(attrs.blocks() * 512 >= JOURNAL_TOTAL_BYTES);
        assert!(open_journal_store(&f, &j, Some(&ext), true).is_err());
        let mut other = j.clone();
        other.journal_lba = 0;
        other.phase = RelocatePhase::Completed;
        other.generation = 1;
        other.disk_guid[0] ^= 1;
        persist_journal(&external, &other).unwrap();
        assert!(run_status(&query).is_err());
        other.disk_guid = j.disk_guid;
        other.generation += 1;
        persist_journal(&external, &other).unwrap();
        run_status(&query).unwrap();
        query.journal_file = None;
        query.journal_lba = Some(j.journal_lba);

        let store = open_journal_store(&f, &j, None, true).unwrap();
        j.generation = 1;
        j.phase = RelocatePhase::Shifting;
        persist_journal(&store, &j).unwrap();

        j.generation = 2;
        j.completed_tail_start = j.total_chunks - 1;
        persist_journal(&store, &j).unwrap();

        // Corrupt slot 0 (which holds generation 2) to simulate a torn write mid-checkpoint!
        let base_off = j.journal_lba * ss;
        f.write_all_at(&[0xDE, 0xAD, 0xBE, 0xEF], base_off + 64).unwrap();

        // Auto-discovery must seamlessly fall back to slot 1 (generation 1)!
        let (recovered, _) = discover_on_disk_journal(&f, total_sectors * ss, ss)
            .unwrap()
            .expect("must recover valid slot 1");
        run_status(&query).unwrap();
        assert_eq!(recovered.generation, 1);
        assert_eq!(recovered.completed_tail_start, j.total_chunks);

        // Generations are local to one A/B pair. A prior completed move
        // before p10 must never hide generation 1 in the tail gap.
        let mut stale = j.clone();
        stale.journal_lba = 256 - JOURNAL_TOTAL_BYTES / ss;
        stale.generation = 500;
        stale.phase = RelocatePhase::Completed;
        let prior = open_journal_store(&f, &stale, None, true).unwrap();
        persist_journal(&prior, &stale).unwrap();
        let discover = || discover_on_disk_journal(&f, total_sectors * ss, ss);
        assert!(clear_inactive_slots(&store).is_err());
        clear_inactive_slots(&prior).unwrap();
        assert!(prior.read_best().unwrap().is_none());
        persist_journal(&prior, &stale).unwrap();
        assert_eq!(discover().unwrap().unwrap().0.generation, 1);
        query.journal_lba = Some(stale.journal_lba);
        assert!(run_status(&query).is_err());
        let mut attempt = opts.clone();
        attempt.journal_file = Some(ext);
        attempt.dry_run = true;
        attempt.commit = false;
        assert!(run_start(&attempt).unwrap_err().to_string().contains("incomplete"));
        attempt.journal_file = None;
        attempt.journal_lba = Some(0);
        assert!(run_relocate_grow(&attempt).unwrap_err().to_string().contains("LBA zero"));
        for lba in [0, stale.journal_lba - 1] {
            attempt.journal_lba = Some(lba);
            assert!(build_relocation_plan(
                &f, &img, opts.stub_partition.as_deref().unwrap(), total_sectors * ss,
                ss, opts.target_bytes.unwrap(), &attempt,
            ).is_err());
        }
        stale.generation += 1;
        stale.phase = RelocatePhase::Shifting;
        persist_journal(&prior, &stale).unwrap();
        assert!(discover().unwrap_err().to_string().contains("multiple active"));

        if let Some(base) = persistent {
            fs::remove_dir_all(base).unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn checksum_valid_unknown_version_or_phase_fails_closed_without_false_lockouts() {
        let dir = temp_dir("unknown-journal-format");
        let img = dir.join("disk.img");
        let ss = 4096u64;
        let total_sectors = 16384u64;
        make_gpt_image(
            &img,
            ss,
            total_sectors,
            [0x51; 16],
            &[
                (10, GPT_TYPE_APFS, [0x10; 16], 256, 1024),
                (11, GPT_TYPE_ESP, [0x11; 16], 1280, 512),
                (12, GPT_TYPE_LINUX_FS, [0x12; 16], 1792, 512),
                (13, GPT_TYPE_LINUX_FS, [0x13; 16], 2304, 2048),
                (
                    14,
                    [
                        0x72, 0x76, 0x63, 0x52, 0, 0, 0xAA, 0x11, 0xAA, 0x11, 0, 0x30, 0x65, 0x43,
                        0xEC, 0xAC,
                    ],
                    [0x14; 16],
                    6400,
                    512,
                ),
            ],
        );
        let f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&img)
            .unwrap();
        let start_opts = RelocateOptions {
            action: RelocateAction::Start,
            disk: img.clone(),
            stub_partition: Some(PathBuf::from(format!("{}p10", img.display()))),
            target_bytes: Some(8 * 1024 * 1024),
            move_through: None,
            chunk_bytes: Some(1024 * 1024),
            journal_file: None,
            journal_lba: None,
            grow_apfs: false,
            dry_run: false,
            commit: true,
            skip_power_check: true,
            power_supply_root: None,
            chassis_type: None,
        };
        let status_opts = RelocateOptions {
            action: RelocateAction::Status,
            stub_partition: None,
            target_bytes: None,
            commit: false,
            ..start_opts.clone()
        };
        // Clean disk.
        run_status(&status_opts).unwrap();

        let mut j = build_relocation_plan(
            &f,
            &img,
            start_opts.stub_partition.as_deref().unwrap(),
            total_sectors * ss,
            ss,
            start_opts.target_bytes.unwrap(),
            &start_opts,
        )
        .unwrap();
        let store = open_journal_store(&f, &j, None, true).unwrap();
        let base_off = j.journal_lba * ss;
        j.generation = 1;
        j.phase = RelocatePhase::Shifting;
        persist_journal(&store, &j).unwrap();
        j.generation = 2;
        persist_journal(&store, &j).unwrap();

        let mut slot0 = vec![0u8; JOURNAL_SLOT_BYTES as usize];
        f.read_exact_at(&mut slot0, base_off).unwrap();
        let plen = u32::from_le_bytes(slot0[12..16].try_into().unwrap()) as usize;
        let update_checksum = |slot: &mut [u8]| {
            let mut h = Vec::with_capacity(16 + plen);
            h.extend_from_slice(&slot[0..16]);
            h.extend_from_slice(&slot[48..48 + plen]);
            slot[16..48].copy_from_slice(&sha256(&h));
        };

        // Checksum-valid v2 journal in both slots must refuse.
        let mut v2_slot = slot0.clone();
        v2_slot[8..12].copy_from_slice(&2u32.to_le_bytes());
        update_checksum(&mut v2_slot);
        f.write_all_at(&v2_slot, base_off).unwrap();
        f.write_all_at(&v2_slot, base_off + JOURNAL_SLOT_BYTES)
            .unwrap();
        let err = run_status(&status_opts).unwrap_err().to_string();
        assert!(
            err.contains("unsupported version or phase")
                && err.contains("can't tell whether the move finished")
                && err.contains("newer Aurora recovery image"),
            "{err}"
        );

        // Valid v1 slot next to a checksum-valid v2 sibling must refuse.
        f.write_all_at(&slot0, base_off).unwrap();
        f.write_all_at(&v2_slot, base_off + JOURNAL_SLOT_BYTES)
            .unwrap();
        let err = run_status(&status_opts).unwrap_err().to_string();
        assert!(
            err.contains("unsupported version or phase")
                && err.contains("can't tell whether the move finished")
                && err.contains("newer Aurora recovery image"),
            "{err}"
        );

        // Valid SHA-256 with unknown phase next to a Completed v1 sibling must refuse.
        let mut ph9_slot = slot0.clone();
        ph9_slot[48 + 8] = 9;
        update_checksum(&mut ph9_slot);
        j.generation = 17;
        j.phase = RelocatePhase::Completed;
        let done_slot = encode_journal_slot(&j).unwrap();
        f.write_all_at(&done_slot, base_off).unwrap();
        f.write_all_at(&ph9_slot, base_off + JOURNAL_SLOT_BYTES)
            .unwrap();
        let err = run_status(&status_opts).unwrap_err().to_string();
        assert!(
            err.contains("unsupported version or phase")
                && err.contains("can't tell whether the move finished")
                && err.contains("newer Aurora recovery image"),
            "{err}"
        );

        // Checksum-invalid version=0 or 99 in an inactive slot is ignored when sibling is valid.
        for bad_ver in [0u32, 99u32] {
            let mut torn = slot0.clone();
            torn[8..12].copy_from_slice(&bad_ver.to_le_bytes());
            f.write_all_at(&torn, base_off).unwrap();
            f.write_all_at(&done_slot, base_off + JOURNAL_SLOT_BYTES)
                .unwrap();
            run_status(&status_opts).unwrap();
        }

        // Stale checksum-invalid AURRELOC+zeros in a GPT gap is ignored.
        let mut stale = vec![0u8; JOURNAL_SLOT_BYTES as usize];
        stale[0..8].copy_from_slice(JOURNAL_MAGIC);
        f.write_all_at(&stale, base_off).unwrap();
        f.write_all_at(
            &vec![0u8; JOURNAL_SLOT_BYTES as usize],
            base_off + JOURNAL_SLOT_BYTES,
        )
        .unwrap();
        run_status(&status_opts).unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn end_to_end_shift_resume_across_torn_gpt_and_rollback_preserve_all_bytes() {
        let dir = temp_dir("e2e-file");
        let img = dir.join("j616s-sim.img");
        let ss = 4096u64;
        let total_sectors = 16384u64; // 64 MiB
        let disk_guid = [0x99u8; 16];
        let rec_type = [0x72, 0x76, 0x63, 0x52, 0, 0, 0xAA, 0x11, 0xAA, 0x11, 0, 0x30, 0x65, 0x43, 0xEC, 0xAC];
        make_gpt_image(
            &img,
            ss,
            total_sectors,
            disk_guid,
            &[
                (1, rec_type, [0x01; 16], 64, 128),          // protected p1 before stub
                (10, GPT_TYPE_APFS, [0x10; 16], 256, 1024),  // stub p10 (4 MiB -> 8 MiB)
                (11, GPT_TYPE_ESP, [0x11; 16], 1280, 512),   // ESP p11 (2 MiB)
                (12, GPT_TYPE_LINUX_FS, [0x12; 16], 1792, 512), // boot p12 (2 MiB)
                (13, GPT_TYPE_LINUX_FS, [0x13; 16], 2304, 2048), // root p13 (8 MiB)
                (14, rec_type, [0x14; 16], 6400, 512),       // protected p14 Recovery
            ],
        );

        let f = OpenOptions::new().read(true).write(true).open(&img).unwrap();
        let p1_sha = write_deterministic_pattern(&f, 64 * ss, (128 * ss) as usize, 0x11);
        let p10_sha = write_deterministic_pattern(&f, 256 * ss, (1024 * ss) as usize, 0x22);
        let p11_sha = write_deterministic_pattern(&f, 1280 * ss, (512 * ss) as usize, 0x33);
        let p12_sha = write_deterministic_pattern(&f, 1792 * ss, (512 * ss) as usize, 0x44);
        let p13_sha = write_deterministic_pattern(&f, 2304 * ss, (2048 * ss) as usize, 0x55);
        let p14_sha = write_deterministic_pattern(&f, 6400 * ss, (512 * ss) as usize, 0x66);
        f.sync_all().unwrap();

        // Test 1: Start partial shift (simulate interruption halfway through), then ROLLBACK!
        let opts = RelocateOptions {
            action: RelocateAction::Start,
            disk: img.clone(),
            stub_partition: Some(PathBuf::from(format!("{}p10", img.display()))),
            target_bytes: Some(8 * 1024 * 1024),
            move_through: None,
            chunk_bytes: Some(1024 * 1024), // 12 chunks total across p11+p12+p13
            journal_file: None,
            journal_lba: None,
            grow_apfs: false,
            dry_run: false,
            commit: true,
            skip_power_check: true,
            power_supply_root: None,
            chassis_type: None,
        };
        let mut j = build_relocation_plan(
            &f,
            &img,
            opts.stub_partition.as_deref().unwrap(),
            total_sectors * ss,
            ss,
            8 * 1024 * 1024,
            &opts,
        )
        .unwrap();
        let store = open_journal_store(&f, &j, None, true).unwrap();
        j.generation = 1;
        j.phase = RelocatePhase::Shifting;
        persist_journal(&store, &j).unwrap();

        // Manually copy 6 chunks descending (simulating power cut halfway through shifting p13).
        for _ in 0..6 {
            let idx = j.completed_tail_start - 1;
            let spec = chunk_spec(&j, idx).unwrap();
            let mut buf = vec![0u8; spec.len];
            f.read_exact_at(&mut buf, spec.src_offset).unwrap();
            let digest = sha256(&buf);
            f.write_all_at(&buf, spec.dst_offset).unwrap();
            j.completed_tail_start = idx;
            j.last_verified_chunk = Some(idx);
            j.last_verified_sha256 = digest;
            j.generation += 1;
            persist_journal(&store, &j).unwrap();
        }
        // Also tear destination of next uncommitted chunk (simulating power cut mid-write).
        let torn_spec = chunk_spec(&j, j.completed_tail_start - 1).unwrap();
        f.write_all_at(&vec![0xFFu8; torn_spec.len], torn_spec.dst_offset)
            .unwrap();

        // A valid, unrelated edit on either side of an otherwise familiar
        // disk must stop both recovery directions before any new writes.
        let original = j.orig_gpt_header.clone();
        let mut changed = j.orig_gpt_array.clone();
        changed[56] ^= 1; // protected partition name
        let mut hdr = original.clone();
        hdr[88..92].copy_from_slice(&crc32_ieee(&changed).to_le_bytes());
        hdr[16..20].fill(0);
        let crc = crc32_ieee(&hdr[..92]);
        hdr[16..20].copy_from_slice(&crc.to_le_bytes());
        f.write_all_at(&changed, 2 * ss).unwrap();
        f.write_all_at(&hdr, ss).unwrap();
        for action in [RelocateAction::Resume, RelocateAction::Rollback] {
            let attempt = RelocateOptions { action, ..opts.clone() };
            let err = run_relocate_grow(&attempt).unwrap_err().to_string();
            assert!(err.contains("live GPT differs"), "{err}");
            assert_eq!(store.read_best().unwrap().as_ref(), Some(&j));
        }
        f.write_all_at(&j.orig_gpt_array, 2 * ss).unwrap();
        f.write_all_at(&original, ss).unwrap();

        // Execute rollback!
        let rb_opts = RelocateOptions {
            action: RelocateAction::Rollback,
            ..opts.clone()
        };
        run_rollback(&rb_opts).unwrap();

        // Recreate the last rollback checkpoint with restored data but shifted GPTs.
        // No chunk remains to trigger a power check inside the copy loop.
        let mut restored = store.read_best().unwrap().unwrap();
        restored.phase = RelocatePhase::RollingBack;
        restored.generation += 1;
        assert_eq!(restored.rollback_next, restored.total_chunks);
        persist_journal(&store, &restored).unwrap();
        write_dual_gpt_from_primary(
            &f, restored.disk_bytes, ss, &restored.target_gpt_header, &restored.target_gpt_array, None,
        ).unwrap();
        let power = dir.join("power");
        fs::create_dir_all(power.join("BAT")).unwrap();
        fs::write(power.join("BAT/type"), "Battery").unwrap();
        fs::write(power.join("BAT/capacity"), "51").unwrap();
        fs::create_dir_all(power.join("AC")).unwrap();
        fs::write(power.join("AC/type"), "Mains").unwrap();
        fs::write(power.join("AC/online"), "0").unwrap();
        let checked = RelocateOptions {
            skip_power_check: false,
            power_supply_root: Some(power.clone()),
            ..rb_opts
        };
        let err = execute_rollback_from_journal(&f, &store, &mut restored, &checked, vec![])
            .unwrap_err();
        assert!(err.to_string().contains("AC power adapter"), "{err}");
        assert_eq!(store.read_best().unwrap().as_ref(), Some(&restored));
        verify_gpt_matches_snapshot(&f, restored.disk_bytes, ss, &restored.target_gpt_array).unwrap();
        fs::write(power.join("AC/online"), "1").unwrap();
        run_rollback(&checked).unwrap();
        verify_gpt_matches_snapshot(&f, restored.disk_bytes, ss, &restored.orig_gpt_array).unwrap();

        // Every single partition must be byte-for-byte identical at its ORIGINAL LBA!
        assert_eq!(read_range_sha(&f, 64 * ss, (128 * ss) as usize), p1_sha);
        assert_eq!(read_range_sha(&f, 256 * ss, (1024 * ss) as usize), p10_sha);
        assert_eq!(read_range_sha(&f, 1280 * ss, (512 * ss) as usize), p11_sha);
        assert_eq!(read_range_sha(&f, 1792 * ss, (512 * ss) as usize), p12_sha);
        assert_eq!(read_range_sha(&f, 2304 * ss, (2048 * ss) as usize), p13_sha);
        assert_eq!(read_range_sha(&f, 6400 * ss, (512 * ss) as usize), p14_sha);

        // Test 2: Full uninterrupted forward relocation.
        run_start(&opts).unwrap();
        // Verify all shifted partitions at their NEW LBAs (+1024 sectors) and protected p1/p14 untouched!
        assert_eq!(read_range_sha(&f, 64 * ss, (128 * ss) as usize), p1_sha);
        assert_eq!(read_range_sha(&f, 256 * ss, (1024 * ss) as usize), p10_sha);
        assert_eq!(read_range_sha(&f, (1280 + 1024) * ss, (512 * ss) as usize), p11_sha);
        assert_eq!(read_range_sha(&f, (1792 + 1024) * ss, (512 * ss) as usize), p12_sha);
        assert_eq!(read_range_sha(&f, (2304 + 1024) * ss, (2048 * ss) as usize), p13_sha);
        assert_eq!(read_range_sha(&f, 6400 * ss, (512 * ss) as usize), p14_sha);

        let (pri, bak) = read_and_verify_dual_gpt(&f, total_sectors * ss, ss).unwrap();
        assert_eq!(pri.entry_array, bak.entry_array);
        let new_parts = parse_gpt_entries(&pri).unwrap();
        let new_p10 = new_parts.iter().find(|p| p.part_num == 10).unwrap();
        assert_eq!(new_p10.start_lba, 256);
        assert_eq!(new_p10.size_sectors(), 2048); // grown 4 MiB -> 8 MiB!

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stopped_move_refuses_a_root_used_since_the_stop() {
        let ss = 4096u64;
        let root = 2304 * ss;
        let mut wrong = Vec::new();
        for (action, tail_written) in [
            (RelocateAction::Resume, true),
            (RelocateAction::Rollback, true),
            (RelocateAction::Resume, false),
        ] {
            let dir = temp_dir("used-after-stop");
            let img = dir.join("disk.img");
            make_gpt_image(&img, ss, 16384, [0x99; 16], &[
                (10, GPT_TYPE_APFS, [0x10; 16], 256, 1024),
                (11, GPT_TYPE_ESP, [0x11; 16], 1280, 512),
                (13, GPT_TYPE_LINUX_FS, [0x13; 16], 2304, 2048),
            ]);
            let f = OpenOptions::new().read(true).write(true).open(&img).unwrap();
            write_deterministic_pattern(&f, 1280 * ss, (512 * ss) as usize, 0x33);
            write_deterministic_pattern(&f, root, (2048 * ss) as usize, 0x55);
            let opts = RelocateOptions {
                action,
                disk: img.clone(),
                stub_partition: Some(PathBuf::from(format!("{}p10", img.display()))),
                target_bytes: Some(8 << 20),
                move_through: None,
                chunk_bytes: Some(1 << 20),
                journal_file: None,
                journal_lba: None,
                grow_apfs: false,
                dry_run: false,
                commit: true,
                skip_power_check: true,
                power_supply_root: None,
                chassis_type: None,
            };
            let mut j = build_relocation_plan(
                &f, &img, opts.stub_partition.as_deref().unwrap(), 16384 * ss, ss, 8 << 20, &opts,
            )
            .unwrap();
            let store = open_journal_store(&f, &j, None, true).unwrap();
            j.generation = 1;
            j.phase = RelocatePhase::Shifting;
            persist_journal(&store, &j).unwrap();
            // Two of ten chunks: only free space was written so far.
            for _ in 0..2 {
                let spec = chunk_spec(&j, j.completed_tail_start - 1).unwrap();
                let mut buf = vec![0u8; spec.len];
                f.read_exact_at(&mut buf, spec.src_offset).unwrap();
                f.write_all_at(&buf, spec.dst_offset).unwrap();
                j.completed_tail_start -= 1;
                j.last_verified_chunk = Some(j.completed_tail_start);
                j.last_verified_sha256 = sha256(&buf);
                j.generation += 1;
                persist_journal(&store, &j).unwrap();
            }
            // The old layout still boots. Linux writes past the 64 KiB header
            // and, in the first two cases, in the part already copied.
            f.write_all_at(&[0xA5; 4096], root + 64 * 1024).unwrap();
            if tail_written {
                f.write_all_at(&[0xA5; 4096], root + 7 * (1 << 20)).unwrap();
            }
            let used = read_range_sha(&f, root, (2048 * ss) as usize);
            let before = fs::read(&img).unwrap();

            let result = run_relocate_grow(&opts);
            let live = parse_gpt_entries(&read_any_valid_gpt(&f, 16384 * ss, ss).unwrap()).unwrap();
            let start = live.iter().find(|p| p.part_num == 13).unwrap().start_lba;
            let kept = read_range_sha(&f, start * ss, (2048 * ss) as usize) == used;
            let right = if tail_written {
                result.is_err() && fs::read(&img).unwrap() == before
            } else {
                result.is_ok()
            };
            if !kept || !right {
                wrong.push(format!(
                    "{action:?} tail_written={tail_written} result={result:?} root_lba={start} root_kept={kept}"
                ));
            }
            fs::remove_dir_all(&dir).unwrap();
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}
