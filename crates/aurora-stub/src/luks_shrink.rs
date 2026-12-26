// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Verified root partition shrink support for `aurora-stub` (`upgrade-stub`).
//!
//! Handles:
//! - LUKS2 with an inline header + single-device mounted Btrfs (`btrfs-in-LUKS`)
//!   on both 512-byte and 4096-byte logical sector disks, regardless of whether
//!   the active mapping holds its volume key in `keyring` or `dm-crypt` or was
//!   opened by `cryptsetup` or `systemd-cryptsetup` in initramfs.
//! - Plain (unencrypted) single-device mounted Btrfs.
//! - Plain (unencrypted) unmounted ext4 (offline `e2fsck` + `resize2fs`).
//!
//! Cleanly refuses (with zero disk writes) any unsupported or ambiguous layout:
//! - LVM (PV on partition, LVM logical volume, LVM-on-LUKS, or nested dm)
//! - Detached LUKS headers or plain dm-crypt without an inline LUKS2 header
//! - LUKS1 headers
//! - Ongoing LUKS2 reencryption / multi-segment dm-crypt tables
//! - Multi-device Btrfs filesystems
//! - Mounted ext4 filesystems (ext4 cannot shrink online)
//! - Locked/closed LUKS partitions or unrecognized filesystems
//!
//! With `--token-only`, require an enrolled token and try only that method.
//! Otherwise, use this order for `cryptsetup resize`.
//! 1. Try non-interactively (`cryptsetup resize --batch-mode` with stdin closed).
//! 2. On refusal, if LUKS2 metadata reports an enrolled token, try
//!    `cryptsetup resize --token-only --batch-mode`.
//! 3. On refusal, unless `--non-interactive` was specified, fall back to
//!    ONE local passphrase prompt via `cryptsetup`'s own prompt (`--tries 1`)
//!    attached directly to the local controlling terminal. This helper never
//!    reads, stores, or logs passphrases and never invokes `dmsetup --showkeys`
//!    or extracts keys from the kernel keyring.

use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{refuse, Error, Result};
use crate::json::{self, Value};

/// Minimum inner filesystem size accepted by a shrink plan (64 MiB).
pub const MIN_FILESYSTEM_BYTES: u64 = 64 * 1024 * 1024;

/// Supported shrink layout kinds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShrinkLayout {
    Luks2Btrfs {
        mapper_name: String,
        mapper_dev: PathBuf,
        dm_kname: String,
        payload_offset_bytes: u64,
        current_mapping_bytes: u64,
        key_location: String,
        has_tokens: bool,
        mountpoint: PathBuf,
        btrfs_devid: u64,
    },
    PlainBtrfs {
        mountpoint: PathBuf,
        btrfs_devid: u64,
    },
    PlainExt4Offline {
        block_size: u64,
        current_blocks: u64,
    },
}

impl ShrinkLayout {
    pub fn kind_name(&self) -> &'static str {
        match self {
            ShrinkLayout::Luks2Btrfs { .. } => "luks2-btrfs",
            ShrinkLayout::PlainBtrfs { .. } => "plain-btrfs",
            ShrinkLayout::PlainExt4Offline { .. } => "plain-ext4-offline",
        }
    }
}

/// Authentication policy for `cryptsetup resize`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResizeAuthPolicy {
    /// Try non-interactive, then enrolled token if present, then ONE local tty prompt.
    TryNonInteractiveThenPrompt,
    /// Try non-interactive, then enrolled token if present; never prompt.
    NonInteractiveOnly,
    /// Require an enrolled token. Never fall back to other methods or a prompt.
    TokenOnly,
}

/// How `cryptsetup resize` succeeded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResizeAuthUsed {
    NotApplicable,
    NonInteractive,
    TokenOnly,
    LocalPrompt,
}

impl fmt::Display for ResizeAuthUsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResizeAuthUsed::NotApplicable => f.write_str("none"),
            ResizeAuthUsed::NonInteractive => f.write_str("non-interactive"),
            ResizeAuthUsed::TokenOnly => f.write_str("token-only"),
            ResizeAuthUsed::LocalPrompt => f.write_str("local-prompt"),
        }
    }
}

/// Options for planning or executing a verified root partition shrink.
#[derive(Clone, Debug)]
pub struct ShrinkOptions {
    pub disk: PathBuf,
    pub partition: PathBuf,
    pub target_bytes: u64,
    pub mountpoint: Option<PathBuf>,
    pub auth_policy: ResizeAuthPolicy,
    pub dry_run: bool,
    pub commit: bool,
}

/// Verified pre-flight plan produced before any write occurs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShrinkPlan {
    pub disk: PathBuf,
    pub partition: PathBuf,
    pub part_num: usize,
    pub sector_size: u64,
    pub part_start_lba: u64,
    pub current_part_sectors: u64,
    pub target_part_sectors: u64,
    pub current_part_bytes: u64,
    pub target_part_bytes: u64,
    pub target_inner_bytes: u64,
    pub layout: ShrinkLayout,
}

/// Summary returned after a completed shrink.
#[derive(Clone, Debug)]
pub struct ShrinkReport {
    pub plan: ShrinkPlan,
    pub auth_used: ResizeAuthUsed,
    pub verified_part_bytes: u64,
    pub verified_mapping_bytes: Option<u64>,
}

/// Parsed single-segment `dmsetup table` crypt entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmCryptSegment {
    pub start_512: u64,
    pub length_512: u64,
    pub backing_major: u32,
    pub backing_minor: u32,
    pub data_offset_512: u64,
}

/// Parsed `cryptsetup status` output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptStatus {
    pub luks_type: String,
    pub device: Option<String>,
    pub header: Option<String>,
    pub key_location: String,
    pub offset_512: u64,
    pub size_512: u64,
}

/// Parsed LUKS2 JSON metadata facts needed to validate an inline shrink.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Luks2Metadata {
    pub payload_offset_bytes: u64,
    pub has_tokens: bool,
    pub reencrypt_active: bool,
}

/// Parsed GPT partition entry from `sfdisk --json`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct GptPartEntry {
    node: String,
    part_num: usize,
    start_lba: u64,
    size_sectors: u64,
}

/// Parsed `sfdisk --json` table.
#[derive(Clone, Debug, PartialEq, Eq)]
struct GptTableInfo {
    sector_size: u64,
    last_lba: u64,
    partitions: Vec<GptPartEntry>,
}

/// Top-level entry point for `aurora-stub shrink-root`.
pub fn run_shrink_root(opts: &ShrinkOptions) -> Result<()> {
    let plan = plan_root_shrink(opts)?;
    print_plan(&plan);
    if opts.dry_run || !opts.commit {
        if !opts.dry_run {
            println!("dry-run only (pass --commit to execute shrink)");
        }
        return Ok(());
    }
    let report = execute_root_shrink(opts, &plan)?;
    println!(
        "SHRINK_OK layout={} sectors={}B part={}->{}B inner={}B mapping={} auth={}",
        report.plan.layout.kind_name(),
        report.plan.sector_size,
        report.plan.current_part_bytes,
        report.verified_part_bytes,
        report.plan.target_inner_bytes,
        report
            .verified_mapping_bytes
            .map_or_else(|| "none".into(), |b| format!("{b}B")),
        report.auth_used,
    );
    Ok(())
}

fn print_plan(plan: &ShrinkPlan) {
    println!("layout: {}", plan.layout.kind_name());
    println!("disk: {} (logical sector {} bytes)", plan.disk.display(), plan.sector_size);
    println!(
        "partition: {} (part {}, start LBA {}, {} -> {} sectors, {} -> {} bytes)",
        plan.partition.display(),
        plan.part_num,
        plan.part_start_lba,
        plan.current_part_sectors,
        plan.target_part_sectors,
        plan.current_part_bytes,
        plan.target_part_bytes,
    );
    match &plan.layout {
        ShrinkLayout::Luks2Btrfs {
            mapper_name,
            payload_offset_bytes,
            current_mapping_bytes,
            key_location,
            has_tokens,
            mountpoint,
            btrfs_devid,
            ..
        } => {
            println!(
                "luks2: mapper={} key_location={} offset={}B mapping={}->{}B tokens={}",
                mapper_name,
                key_location,
                payload_offset_bytes,
                current_mapping_bytes,
                plan.target_inner_bytes,
                has_tokens,
            );
            println!(
                "btrfs: mount={} devid={} target={}B",
                mountpoint.display(),
                btrfs_devid,
                plan.target_inner_bytes,
            );
        }
        ShrinkLayout::PlainBtrfs { mountpoint, btrfs_devid } => {
            println!(
                "btrfs: mount={} devid={} target={}B",
                mountpoint.display(),
                btrfs_devid,
                plan.target_inner_bytes,
            );
        }
        ShrinkLayout::PlainExt4Offline {
            block_size,
            current_blocks,
        } => {
            println!(
                "ext4-offline: block_size={}B blocks={}->{}",
                block_size,
                current_blocks,
                plan.target_inner_bytes / block_size,
            );
        }
    }
}

/// Inspect disk, GPT, device-mapper graph, LUKS2 metadata, and filesystem without
/// modifying any block on disk. Refuses any unsupported or inconsistent layout.
pub fn plan_root_shrink(opts: &ShrinkOptions) -> Result<ShrinkPlan> {
    if !is_block_device(&opts.disk) {
        refuse!("disk {} is not a block device", opts.disk.display());
    }
    if !is_block_device(&opts.partition) {
        refuse!("partition {} is not a block device", opts.partition.display());
    }
    if opts.target_bytes == 0 {
        refuse!("target size must be non-zero");
    }

    let table = read_sfdisk_gpt(&opts.disk)?;
    let kernel_ss = read_blockdev_u64(&opts.disk, "--getss")?;
    if kernel_ss != table.sector_size {
        refuse!(
            "disk {} logical sector size mismatch: blockdev={} sfdisk={}",
            opts.disk.display(),
            kernel_ss,
            table.sector_size
        );
    }
    if !table.sector_size.is_power_of_two() || table.sector_size < 512 {
        refuse!("unsupported logical sector size {}", table.sector_size);
    }

    // Verify both primary and backup GPT copies are valid before touching anything.
    verify_gpt_dual_copies(&opts.disk, table.sector_size, None).map_err(preflight_gpt_error)?;

    let part_rdev = device_rdev(&opts.partition)?;
    let entry = locate_partition_in_gpt(&table, &opts.partition, part_rdev)?;
    let current_part_bytes = entry
        .size_sectors
        .checked_mul(table.sector_size)
        .ok_or_else(|| Error::Refused("partition byte size overflow".into()))?;

    if opts.target_bytes % table.sector_size != 0 {
        refuse!(
            "target size {} bytes is not a multiple of logical sector size {} bytes",
            opts.target_bytes,
            table.sector_size
        );
    }
    if opts.target_bytes % 4096 != 0 {
        refuse!(
            "target size {} bytes is not 4096-byte aligned",
            opts.target_bytes
        );
    }
    if opts.target_bytes >= current_part_bytes {
        refuse!(
            "target size {} bytes must be smaller than current partition size {} bytes",
            opts.target_bytes,
            current_part_bytes
        );
    }
    let target_part_sectors = opts.target_bytes / table.sector_size;
    if entry
        .start_lba
        .checked_add(target_part_sectors)
        .is_none_or(|end| end > table.last_lba + 1)
    {
        refuse!("target partition end exceeds GPT last usable LBA");
    }

    let header_8k = read_first_bytes(&opts.partition, 8192)?;
    if detect_lvm_magic(&header_8k) {
        refuse!(
            "LVM physical volume detected on {}; LVM layouts are not supported",
            opts.partition.display()
        );
    }
    let part_fstype = probe_blkid_type(&opts.partition)?;
    if part_fstype.as_deref() == Some("LVM2_member") {
        refuse!(
            "LVM physical volume (LVM2_member) detected on {}; LVM layouts are not supported",
            opts.partition.display()
        );
    }

    let holders = list_sysfs_holders(part_rdev.0, part_rdev.1)?;
    for h in &holders {
        if let Some(uuid) = read_dm_uuid(h) {
            if uuid.starts_with("LVM-") {
                refuse!(
                    "LVM logical volume ({h}, uuid {uuid}) holds {}; LVM layouts are not supported",
                    opts.partition.display()
                );
            }
        }
    }
    if holders.len() > 1 {
        refuse!(
            "partition {} has multiple active holders ({}); refusing ambiguous layout",
            opts.partition.display(),
            holders.join(", ")
        );
    }

    if let Some(holder_kname) = holders.first() {
        // Active holder: must be a single inline LUKS2 dm-crypt mapping with no nested holders.
        let dm_uuid = read_dm_uuid(holder_kname).ok_or_else(|| {
            Error::Refused(format!(
                "holder {holder_kname} of {} is not a device-mapper device",
                opts.partition.display()
            ))
        })?;
        if !dm_uuid.starts_with("CRYPT-") {
            refuse!(
                "holder {holder_kname} ({dm_uuid}) of {} is not a dm-crypt mapping",
                opts.partition.display()
            );
        }
        let child_holders = list_sysfs_holders_by_kname(holder_kname)?;
        if !child_holders.is_empty() {
            for ch in &child_holders {
                if read_dm_uuid(ch).is_some_and(|u| u.starts_with("LVM-")) {
                    refuse!(
                        "LVM-on-LUKS detected ({ch} atop {holder_kname}); LVM layouts are not supported"
                    );
                }
            }
            refuse!(
                "nested holder(s) ({}) atop dm-crypt mapping {holder_kname}; refusing unsupported stack",
                child_holders.join(", ")
            );
        }

        // Check inline LUKS header directly on backing partition first.
        match detect_luks_magic(&header_8k) {
            None => {
                refuse!(
                    "active dm-crypt mapping {holder_kname} over {} has no inline LUKS header \
                     (detached LUKS header or plain dm-crypt is not supported)",
                    opts.partition.display()
                );
            }
            Some(1) => {
                refuse!(
                    "LUKS1 header on {} is not supported; LUKS2 with an inline header is required",
                    opts.partition.display()
                );
            }
            Some(2) => {}
            Some(v) => {
                refuse!(
                    "unsupported LUKS version {v} on {}",
                    opts.partition.display()
                );
            }
        }

        let mapper_name = read_dm_name(holder_kname)?;
        let mapper_dev = PathBuf::from("/dev/mapper").join(&mapper_name);
        if !is_block_device(&mapper_dev) {
            refuse!("mapper device {} is not present", mapper_dev.display());
        }

        // Never invoke dmsetup --showkeys.
        let table_text = run_stdout("dmsetup", &["table", &mapper_name])?;
        let dm_seg = parse_dmsetup_table(&table_text)?;
        if (dm_seg.backing_major, dm_seg.backing_minor) != part_rdev {
            refuse!(
                "dm-crypt mapping {mapper_name} backs {}:{} instead of {} ({}:{})",
                dm_seg.backing_major,
                dm_seg.backing_minor,
                opts.partition.display(),
                part_rdev.0,
                part_rdev.1
            );
        }

        let status_text = run_stdout("cryptsetup", &["status", &mapper_name])?;
        let status = parse_cryptsetup_status(&status_text)?;
        if status.header.is_some() {
            refuse!(
                "detached LUKS header reported for {mapper_name}; detached headers are not supported"
            );
        }
        if status.luks_type != "LUKS2" {
            refuse!(
                "dm-crypt mapping {mapper_name} has type {} (only LUKS2 is supported)",
                status.luks_type
            );
        }
        if status.offset_512 != dm_seg.data_offset_512 {
            refuse!(
                "LUKS2 offset mismatch for {mapper_name}: status={} dmsetup={}",
                status.offset_512,
                dm_seg.data_offset_512
            );
        }
        if status.size_512 != dm_seg.length_512 {
            refuse!(
                "LUKS2 size mismatch for {mapper_name}: status={} dmsetup={}",
                status.size_512,
                dm_seg.length_512
            );
        }

        let luks_json = run_stdout(
            "cryptsetup",
            &[
                "luksDump",
                "--dump-json-metadata",
                &opts.partition.to_string_lossy(),
            ],
        )?;
        let meta = parse_luks2_metadata_json(&luks_json)?;
        if opts.auth_policy == ResizeAuthPolicy::TokenOnly && !meta.has_tokens {
            refuse!("--token-only requires an enrolled token. No resize was performed.");
        }
        if meta.reencrypt_active {
            refuse!(
                "ongoing LUKS2 reencryption detected on {}; wait for it to complete",
                opts.partition.display()
            );
        }
        let payload_offset_bytes = dm_seg
            .data_offset_512
            .checked_mul(512)
            .ok_or_else(|| Error::Refused("LUKS2 payload offset overflow".into()))?;
        if meta.payload_offset_bytes != payload_offset_bytes {
            refuse!(
                "LUKS2 metadata segment offset ({}) disagrees with active dm-crypt offset ({})",
                meta.payload_offset_bytes,
                payload_offset_bytes
            );
        }

        if opts.target_bytes <= payload_offset_bytes {
            refuse!(
                "target partition size {} bytes does not exceed LUKS2 payload offset {} bytes",
                opts.target_bytes,
                payload_offset_bytes
            );
        }
        let target_inner_bytes = opts.target_bytes - payload_offset_bytes;
        if target_inner_bytes < MIN_FILESYSTEM_BYTES {
            refuse!(
                "target LUKS2 payload size {} bytes is below minimum {} bytes",
                target_inner_bytes,
                MIN_FILESYSTEM_BYTES
            );
        }
        if target_inner_bytes % 4096 != 0 || target_inner_bytes % 512 != 0 {
            refuse!(
                "target LUKS2 payload size {} bytes is not 4096-byte aligned",
                target_inner_bytes
            );
        }

        // Check inner device for LVM or unsupported filesystem.
        let inner_header = read_first_bytes(&mapper_dev, 8192)?;
        if detect_lvm_magic(&inner_header) {
            refuse!(
                "LVM physical volume detected inside LUKS mapping {mapper_name}; LVM layouts are not supported"
            );
        }
        let inner_fs = probe_blkid_type(&mapper_dev)?;
        match inner_fs.as_deref() {
            Some("LVM2_member") => {
                refuse!(
                    "LVM physical volume (LVM2_member) detected inside LUKS mapping {mapper_name}; \
                     LVM layouts are not supported"
                );
            }
            Some("btrfs") => {
                let mountpoint = resolve_mounted_rw_target(
                    &mapper_dev,
                    opts.mountpoint.as_deref(),
                    "btrfs",
                )?;
                let (btrfs_devid, _) = verify_single_device_btrfs(&mountpoint, &mapper_dev)?;
                let current_mapping_bytes = dm_seg
                    .length_512
                    .checked_mul(512)
                    .ok_or_else(|| Error::Refused("dm-crypt mapping size overflow".into()))?;
                if target_inner_bytes >= current_mapping_bytes {
                    refuse!(
                        "target LUKS2 payload {} bytes is not smaller than current mapping {} bytes",
                        target_inner_bytes,
                        current_mapping_bytes
                    );
                }
                return Ok(ShrinkPlan {
                    disk: opts.disk.clone(),
                    partition: opts.partition.clone(),
                    part_num: entry.part_num,
                    sector_size: table.sector_size,
                    part_start_lba: entry.start_lba,
                    current_part_sectors: entry.size_sectors,
                    target_part_sectors,
                    current_part_bytes,
                    target_part_bytes: opts.target_bytes,
                    target_inner_bytes,
                    layout: ShrinkLayout::Luks2Btrfs {
                        mapper_name,
                        mapper_dev,
                        dm_kname: holder_kname.clone(),
                        payload_offset_bytes,
                        current_mapping_bytes,
                        key_location: status.key_location,
                        has_tokens: meta.has_tokens,
                        mountpoint,
                        btrfs_devid,
                    },
                });
            }
            Some("ext4") => {
                if find_mounts_for_device(&mapper_dev)?.is_some() {
                    refuse!(
                        "mounted ext4 inside LUKS mapping {mapper_name} cannot be shrunk online"
                    );
                }
                refuse!(
                    "ext4 inside LUKS mapping {mapper_name} is not a supported live-root shrink layout"
                );
            }
            other => {
                refuse!(
                    "unsupported filesystem {:?} inside LUKS mapping {mapper_name}",
                    other.unwrap_or("unknown")
                );
            }
        }
    }

    // No dm holder on partition: check for closed LUKS or plain filesystem.
    match detect_luks_magic(&header_8k) {
        Some(1) => {
            refuse!(
                "closed LUKS1 volume on {} is not supported",
                opts.partition.display()
            );
        }
        Some(2) => {
            refuse!(
                "LUKS2 volume on {} is not open; unlock and mount it before shrinking",
                opts.partition.display()
            );
        }
        Some(v) => {
            refuse!(
                "closed LUKS version {v} volume on {} is not supported",
                opts.partition.display()
            );
        }
        None => {}
    }

    if opts.target_bytes < MIN_FILESYSTEM_BYTES {
        refuse!(
            "target size {} bytes is below minimum {} bytes",
            opts.target_bytes,
            MIN_FILESYSTEM_BYTES
        );
    }

    match part_fstype.as_deref() {
        Some("btrfs") => {
            let mountpoint = resolve_mounted_rw_target(
                &opts.partition,
                opts.mountpoint.as_deref(),
                "btrfs",
            )?;
            let (btrfs_devid, _) = verify_single_device_btrfs(&mountpoint, &opts.partition)?;
            Ok(ShrinkPlan {
                disk: opts.disk.clone(),
                partition: opts.partition.clone(),
                part_num: entry.part_num,
                sector_size: table.sector_size,
                part_start_lba: entry.start_lba,
                current_part_sectors: entry.size_sectors,
                target_part_sectors,
                current_part_bytes,
                target_part_bytes: opts.target_bytes,
                target_inner_bytes: opts.target_bytes,
                layout: ShrinkLayout::PlainBtrfs {
                    mountpoint,
                    btrfs_devid,
                },
            })
        }
        Some("ext4") => {
            if let Some(mp) = find_mounts_for_device(&opts.partition)? {
                refuse!(
                    "mounted ext4 on {} (mounted at {}) cannot be shrunk online",
                    opts.partition.display(),
                    mp.display()
                );
            }
            if opts.mountpoint.is_some() {
                refuse!(
                    "ext4 on {} cannot be shrunk while mounted (--mount specified)",
                    opts.partition.display()
                );
            }
            let dump = run_stdout("dumpe2fs", &["-h", &opts.partition.to_string_lossy()])?;
            let (current_blocks, block_size) = parse_dumpe2fs_geometry(&dump)?;
            if opts.target_bytes % block_size != 0 {
                refuse!(
                    "target size {} bytes is not a multiple of ext4 block size {} bytes",
                    opts.target_bytes,
                    block_size
                );
            }
            Ok(ShrinkPlan {
                disk: opts.disk.clone(),
                partition: opts.partition.clone(),
                part_num: entry.part_num,
                sector_size: table.sector_size,
                part_start_lba: entry.start_lba,
                current_part_sectors: entry.size_sectors,
                target_part_sectors,
                current_part_bytes,
                target_part_bytes: opts.target_bytes,
                target_inner_bytes: opts.target_bytes,
                layout: ShrinkLayout::PlainExt4Offline {
                    block_size,
                    current_blocks,
                },
            })
        }
        other => {
            refuse!(
                "unsupported filesystem {:?} on {}",
                other.unwrap_or("unknown"),
                opts.partition.display()
            );
        }
    }
}

/// Execute a previously verified [`ShrinkPlan`], verifying every step before
/// advancing to the next. Never shortens the GPT partition if an earlier step fails.
pub fn execute_root_shrink(opts: &ShrinkOptions, plan: &ShrinkPlan) -> Result<ShrinkReport> {
    let mut auth_used = ResizeAuthUsed::NotApplicable;
    let mut verified_mapping_bytes = None;

    match &plan.layout {
        ShrinkLayout::Luks2Btrfs {
            mapper_name,
            mapper_dev,
            dm_kname,
            payload_offset_bytes,
            has_tokens,
            mountpoint,
            btrfs_devid,
            current_mapping_bytes,
            ..
        } => {
            // Keep the original filesystem length. It can be smaller than the
            // mapping, especially after an earlier interrupted shrink.
            let (id, original) = verify_single_device_btrfs(mountpoint, mapper_dev)?;
            if id != *btrfs_devid || original > *current_mapping_bytes {
                refuse!("Btrfs geometry changed before shrink");
            }
            let smaller = original > plan.target_inner_bytes;
            if smaller {
                resize_and_verify_btrfs(mountpoint, mapper_dev, *btrfs_devid, plan.target_inner_bytes)?;
            }
            maybe_inject_fault("after-fs-shrink");

            // Step 2: shrink the active dm-crypt mapping (behaviour-driven auth, never key extraction).
            let target_crypt_sectors_512 = plan.target_inner_bytes / 512;
            auth_used = match resize_crypt_mapping_with_policy(
                mapper_name,
                target_crypt_sectors_512,
                *has_tokens,
                opts.auth_policy,
            ) {
                Ok(method) => method,
                Err(error) if !smaller => return Err(error),
                Err(error) => {
                    // A failed subprocess may still have changed the mapping.
                    // Only undo our own filesystem change after a fresh audit.
                    if let Err(undo) = restore_btrfs_after_refusal(opts, plan, original) {
                        return Err(Error::Verify(format!(
                            "{error}. Could not confirm Btrfs restoration to {original} bytes: {undo}. \
                             GPT untouched. Check the mapping and filesystem before retrying."
                        )));
                    }
                    let reason = match error {
                        Error::Refused(reason) => reason,
                        other => other.to_string(),
                    };
                    refuse!("{reason}. Restored Btrfs to {original} bytes.");
                }
            };

            // Verify active mapping size from both dmsetup table (no --showkeys) and sysfs.
            let post_table = run_stdout("dmsetup", &["table", mapper_name])?;
            let post_seg = parse_dmsetup_table(&post_table)?;
            let active_bytes = post_seg
                .length_512
                .checked_mul(512)
                .ok_or_else(|| Error::Verify("dm-crypt post-resize length overflow".into()))?;
            let sysfs_sectors = read_sysfs_block_size_512(dm_kname)?;
            let sysfs_bytes = sysfs_sectors
                .checked_mul(512)
                .ok_or_else(|| Error::Verify("sysfs dm size overflow".into()))?;
            if active_bytes != sysfs_bytes {
                return Err(Error::Verify(format!(
                    "dm-crypt size mismatch after resize: dmsetup={active_bytes} sysfs={sysfs_bytes}"
                )));
            }
            if post_seg.data_offset_512.checked_mul(512) != Some(*payload_offset_bytes)
                || (post_seg.backing_major, post_seg.backing_minor) != device_rdev(&plan.partition)?
            {
                return Err(Error::Verify(
                    "mapping offset or backing partition changed. GPT untouched".into(),
                ));
            }
            if active_bytes != plan.target_inner_bytes {
                return Err(Error::Verify(format!(
                    "dm-crypt mapping {} is {} bytes (expected {} bytes). GPT untouched",
                    mapper_name, active_bytes, plan.target_inner_bytes
                )));
            }
            let mapping_end = payload_offset_bytes
                .checked_add(active_bytes)
                .ok_or_else(|| Error::Verify("mapping end overflow".into()))?;
            if mapping_end > plan.target_part_bytes {
                return Err(Error::Verify(format!(
                    "LUKS2 mapping end {} exceeds target partition size {} bytes; refusing to touch GPT",
                    mapping_end, plan.target_part_bytes
                )));
            }
            verified_mapping_bytes = Some(active_bytes);
            maybe_inject_fault("after-crypt-resize");
        }
        ShrinkLayout::PlainBtrfs {
            mountpoint,
            btrfs_devid,
        } => {
            resize_and_verify_btrfs(
                mountpoint,
                &plan.partition,
                *btrfs_devid,
                plan.target_inner_bytes,
            )?;
            maybe_inject_fault("after-fs-shrink");
        }
        ShrinkLayout::PlainExt4Offline { block_size, .. } => {
            if let Some(mp) = find_mounts_for_device(&plan.partition)? {
                refuse!(
                    "ext4 partition {} became mounted at {} before shrink",
                    plan.partition.display(),
                    mp.display()
                );
            }
            let e2_st = Command::new("e2fsck")
                .args(["-f", "-p", &plan.partition.to_string_lossy()])
                .status()?;
            let code = e2_st.code().unwrap_or(255);
            if code > 1 {
                refuse!(
                    "e2fsck -f -p {} failed with exit code {code}; refusing to resize",
                    plan.partition.display()
                );
            }
            let target_blocks = plan.target_inner_bytes / block_size;
            run_checked(
                "resize2fs",
                &[
                    &plan.partition.to_string_lossy(),
                    &target_blocks.to_string(),
                ],
            )?;
            let dump = run_stdout("dumpe2fs", &["-h", &plan.partition.to_string_lossy()])?;
            let (new_blocks, new_bs) = parse_dumpe2fs_geometry(&dump)?;
            let new_fs_bytes = new_blocks
                .checked_mul(new_bs)
                .ok_or_else(|| Error::Verify("ext4 post-resize byte count overflow".into()))?;
            if new_fs_bytes > plan.target_inner_bytes {
                return Err(Error::Verify(format!(
                    "ext4 size {} bytes exceeds target {} bytes after resize2fs; refusing to touch GPT",
                    new_fs_bytes, plan.target_inner_bytes
                )));
            }
            sync_block_device(&plan.partition)?;
            maybe_inject_fault("after-fs-shrink");
        }
    }

    // Step 3: shrink GPT partition entry without moving its start LBA, then verify both GPT copies.
    shrink_gpt_partition_entry(
        &plan.disk,
        plan.part_num,
        plan.target_part_sectors,
    )?;
    sync_block_device(&plan.disk)?;
    verify_gpt_dual_copies(
        &plan.disk,
        plan.sector_size,
        Some((
            plan.part_num,
            plan.part_start_lba,
            plan.part_start_lba + plan.target_part_sectors - 1,
        )),
    )?;
    maybe_inject_fault("after-gpt-write");

    // Step 4: refresh kernel partition geometry and verify live size.
    run_checked(
        "partx",
        &[
            "-u",
            "-n",
            &plan.part_num.to_string(),
            &plan.disk.to_string_lossy(),
        ],
    )?;
    let verified_part_bytes = read_blockdev_u64(&plan.partition, "--getsize64")?;
    if verified_part_bytes != plan.target_part_bytes {
        return Err(Error::Verify(format!(
            "live partition {} size is {} bytes after partx -u (expected {} bytes)",
            plan.partition.display(),
            verified_part_bytes,
            plan.target_part_bytes
        )));
    }
    maybe_inject_fault("after-partx");

    Ok(ShrinkReport {
        plan: plan.clone(),
        auth_used,
        verified_part_bytes,
        verified_mapping_bytes,
    })
}

fn restore_btrfs_after_refusal(opts: &ShrinkOptions, plan: &ShrinkPlan, original: u64) -> Result<()> {
    let ShrinkLayout::Luks2Btrfs {
        mountpoint, mapper_dev, btrfs_devid, current_mapping_bytes, ..
    } = &plan.layout else {
        refuse!("expected a LUKS2 Btrfs mapping");
    };
    if &plan_root_shrink(opts)? != plan
        || read_blockdev_u64(mapper_dev, "--getsize64")? != *current_mapping_bytes
        || original > *current_mapping_bytes
    {
        refuse!("mapping or partition changed during resize");
    }
    let (id, size) = verify_single_device_btrfs(mountpoint, mapper_dev)?;
    if id != *btrfs_devid || size > plan.target_inner_bytes {
        refuse!("unexpected Btrfs device or length during restoration");
    }
    resize_and_verify_btrfs(mountpoint, mapper_dev, id, original)?;
    if verify_single_device_btrfs(mountpoint, mapper_dev)? != (id, original) {
        refuse!("Btrfs did not return to its original length");
    }
    Ok(())
}

fn resize_and_verify_btrfs(
    mountpoint: &Path,
    expected_dev: &Path,
    devid: u64,
    target_bytes: u64,
) -> Result<()> {
    let spec = format!("{devid}:{target_bytes}");
    run_checked(
        "btrfs",
        &[
            "filesystem",
            "resize",
            &spec,
            &mountpoint.to_string_lossy(),
        ],
    )?;
    run_checked("btrfs", &["filesystem", "sync", &mountpoint.to_string_lossy()])?;
    // SAFETY: `libc::sync()` takes no arguments and flushes kernel dirty buffers.
    unsafe {
        libc::sync();
    }
    let show = run_stdout(
        "btrfs",
        &["filesystem", "show", "--raw", &mountpoint.to_string_lossy()],
    )?;
    let (total, devs) = parse_btrfs_show_raw(&show)?;
    if total != 1 || devs.len() != 1 {
        return Err(Error::Verify(format!(
            "btrfs device count changed unexpectedly after resize (total={total})"
        )));
    }
    let (got_id, got_size, got_path) = &devs[0];
    if *got_id != devid {
        return Err(Error::Verify(format!(
            "btrfs devid mismatch after resize: expected {devid}, got {got_id}"
        )));
    }
    if device_rdev(Path::new(got_path))? != device_rdev(expected_dev)? {
        return Err(Error::Verify(format!(
            "btrfs device path {got_path} no longer matches {}",
            expected_dev.display()
        )));
    }
    if *got_size == 0 || *got_size > target_bytes {
        return Err(Error::Verify(format!(
            "invalid Btrfs device size {} bytes after resize to {} bytes",
            got_size, target_bytes
        )));
    }
    Ok(())
}

/// Core behaviour-driven `cryptsetup resize` state machine, decoupled from real
/// subprocess invocation so unit tests can exercise every branch deterministically.
fn run_resize_auth_flow<FNonInt, FToken, FPrompt>(
    policy: ResizeAuthPolicy,
    has_tokens: bool,
    has_local_tty: bool,
    mut try_non_interactive: FNonInt,
    mut try_token_only: FToken,
    mut try_local_prompt: FPrompt,
) -> Result<ResizeAuthUsed>
where
    FNonInt: FnMut() -> std::result::Result<(), String>,
    FToken: FnMut() -> std::result::Result<(), String>,
    FPrompt: FnMut() -> std::result::Result<(), String>,
{
    if matches!(policy, ResizeAuthPolicy::TokenOnly) {
        return match try_token_only() {
            Ok(()) => Ok(ResizeAuthUsed::TokenOnly),
            Err(tok_err) => {
                refuse!(
                    "cryptsetup resize --token-only failed ({tok_err}); GPT untouched"
                )
            }
        };
    }

    let non_int_err = match try_non_interactive() {
        Ok(()) => return Ok(ResizeAuthUsed::NonInteractive),
        Err(e) => e,
    };

    if has_tokens {
        if try_token_only().is_ok() {
            return Ok(ResizeAuthUsed::TokenOnly);
        }
    }

    if matches!(policy, ResizeAuthPolicy::NonInteractiveOnly) {
        refuse!(
            "cryptsetup resize requires authentication ({non_int_err}) and --non-interactive \
             was set; GPT untouched"
        );
    }

    if !has_local_tty {
        refuse!(
            "cryptsetup resize requires local authentication ({non_int_err}) but no local \
             terminal is available; GPT untouched"
        );
    }

    match try_local_prompt() {
        Ok(()) => Ok(ResizeAuthUsed::LocalPrompt),
        Err(prompt_err) => {
            refuse!(
                "cryptsetup resize local passphrase prompt failed or was cancelled \
                 ({prompt_err}); GPT untouched"
            )
        }
    }
}

// This command runs on a single thread. A terminal interrupt reaches both
// cryptsetup and its parent. Keep the parent alive to audit the mapping
// and restore the original Btrfs length on refusal. Caught dispositions
// reset on exec, so cryptsetup still receives terminal signals normally.
static PROMPT_INTERRUPTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

extern "C" fn prompt_interrupted(_: libc::c_int) {
    PROMPT_INTERRUPTED.store(true, std::sync::atomic::Ordering::SeqCst);
}

struct PromptSignal(libc::c_int, libc::sigaction);

impl PromptSignal {
    fn catch(signal: libc::c_int) -> std::io::Result<Self> {
        // SAFETY: both structures are writable and initialized, the mask is
        // empty and the handler only performs a lock-free atomic store.
        unsafe {
            let mut handler: libc::sigaction = std::mem::zeroed();
            let mut prior = std::mem::zeroed();
            handler.sa_sigaction = prompt_interrupted as *const () as libc::sighandler_t;
            handler.sa_flags = libc::SA_RESTART;
            if libc::sigemptyset(&mut handler.sa_mask) != 0
                || libc::sigaction(signal, &handler, &mut prior) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(Self(signal, prior))
        }
    }
}

impl Drop for PromptSignal {
    fn drop(&mut self) {
        // SAFETY: restore the action saved by sigaction for this same signal.
        unsafe { libc::sigaction(self.0, &self.1, std::ptr::null_mut()) };
    }
}

fn resize_crypt_mapping_with_policy(
    mapper_name: &str,
    target_sectors_512: u64,
    has_tokens: bool,
    policy: ResizeAuthPolicy,
) -> Result<ResizeAuthUsed> {
    let size_arg = target_sectors_512.to_string();
    let has_tty = local_tty_available();
    run_resize_auth_flow(
        policy,
        has_tokens,
        has_tty,
        || {
            let out = Command::new("cryptsetup")
                .args(["resize", "--batch-mode", "--size", &size_arg, mapper_name])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                Ok(())
            } else {
                Err(summarize_cmd_err(&out.stdout, &out.stderr, out.status.code()))
            }
        },
        || {
            let out = Command::new("cryptsetup")
                .args([
                    "resize",
                    "--token-only",
                    "--batch-mode",
                    "--size",
                    &size_arg,
                    mapper_name,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .map_err(|e| e.to_string())?;
            if out.status.success() {
                Ok(())
            } else {
                Err(summarize_cmd_err(&out.stdout, &out.stderr, out.status.code()))
            }
        },
        || {
            // Attach cryptsetup directly to the local terminal with --tries 1.
            // This helper never reads, intercepts, stores, or logs the passphrase.
            let mut cmd = Command::new("cryptsetup");
            cmd.args(["resize", "--tries", "1", "--size", &size_arg, mapper_name]);
            if stdin_is_tty() {
                cmd.stdin(Stdio::inherit());
            } else {
                let tty = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/tty")
                    .map_err(|e| format!("cannot open /dev/tty: {e}"))?;
                cmd.stdin(Stdio::from(tty));
            }
            cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
            use std::sync::atomic::Ordering;
            PROMPT_INTERRUPTED.store(false, Ordering::SeqCst);
            let interrupt = PromptSignal::catch(libc::SIGINT).map_err(|e| e.to_string())?;
            let hangup = PromptSignal::catch(libc::SIGHUP).map_err(|e| e.to_string())?;
            let st = cmd.status().map_err(|e| e.to_string())?;
            drop(hangup);
            drop(interrupt);
            if PROMPT_INTERRUPTED.load(Ordering::SeqCst) {
                return Err("local authentication interrupted".into());
            }
            if st.success() {
                Ok(())
            } else {
                Err(format!(
                    "cryptsetup resize --tries 1 exited with status {}",
                    st.code().map_or_else(|| "signal".into(), |c| c.to_string())
                ))
            }
        },
    )
}

fn stdin_is_tty() -> bool {
    // SAFETY: `libc::isatty(0)` inspects file descriptor 0 without dereferencing pointers.
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

fn local_tty_available() -> bool {
    if stdin_is_tty() {
        return true;
    }
    fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .is_ok()
}

fn shrink_gpt_partition_entry(disk: &Path, part_num: usize, target_sectors: u64) -> Result<()> {
    let mut child = Command::new("sfdisk")
        .args([
            "--no-reread",
            "--no-tell-kernel",
            "--wipe", "never",
            "--wipe-partitions", "never",
            "-N",
            &part_num.to_string(),
            &disk.to_string_lossy(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // Leading comma preserves the existing start LBA, partition type, UUID, attrs, and name.
        writeln!(stdin, ",{target_sectors}")?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        refuse!(
            "sfdisk failed shrinking partition {part_num} on {}: {}",
            disk.display(),
            summarize_cmd_err(&out.stdout, &out.stderr, out.status.code())
        );
    }
    Ok(())
}

/// Test-only power-cut fault injection hook. Completely inactive unless
/// `AURORA_STUB_SHRINK_FAULT_AT` matches `checkpoint`.
fn maybe_inject_fault(checkpoint: &str) {
    let Ok(target) = std::env::var("AURORA_STUB_SHRINK_FAULT_AT") else {
        return;
    };
    if target != checkpoint {
        return;
    }
    println!("SHRINK_CHECKPOINT {checkpoint}");
    let _ = std::io::stdout().flush();
    // SAFETY: `libc::sync()` flushes disk caches before simulating power loss.
    unsafe {
        libc::sync();
    }
    let mode = std::env::var("AURORA_STUB_SHRINK_FAULT_MODE").unwrap_or_default();
    if mode == "marker-wait" {
        // Used inside KVM VM tests where the host kills QEMU on seeing SHRINK_CHECKPOINT.
        std::thread::sleep(std::time::Duration::from_secs(60));
    }
    // SAFETY: raising SIGKILL terminates this process immediately without running destructors.
    unsafe {
        libc::raise(libc::SIGKILL);
    }
}

// The same reader also verifies writes. Only the initial check can say
// that no resize took place, including when the caller requested a commit.
fn preflight_gpt_error(error: Error) -> Error {
    match error {
        Error::Verify(reason) => Error::Refused(format!(
            "GPT preflight failed. No resize was performed. {reason}"
        )),
        other => other,
    }
}

/// Verify both primary and backup GPT headers and partition arrays directly on `disk`
/// using IEEE 802.3 CRC32. When `expected_part` is `Some((part_num, start_lba, end_lba))`,
/// also verify that 1-based partition entry matches those exact LBAs.
pub fn verify_gpt_dual_copies(
    disk: &Path,
    sector_size: u64,
    expected_part: Option<(usize, u64, u64)>,
) -> Result<()> {
    let mut f = File::open(disk)?;
    let disk_size = if is_block_device(disk) {
        read_blockdev_u64(disk, "--getsize64")?
    } else {
        f.metadata()?.len()
    };
    verify_gpt_reader(&mut f, disk_size, sector_size, expected_part)
}

fn verify_gpt_reader<R: Read + Seek>(
    reader: &mut R,
    disk_size: u64,
    sector_size: u64,
    expected_part: Option<(usize, u64, u64)>,
) -> Result<()> {
    if !sector_size.is_power_of_two() || sector_size < 512 {
        refuse!("invalid GPT sector size {sector_size}");
    }
    let total_lbas = disk_size / sector_size;
    if total_lbas < 6 {
        refuse!("disk too small for GPT ({total_lbas} LBAs)");
    }

    let pri_hdr = read_exact_at(reader, sector_size, sector_size as usize)?;
    let (pri_my_lba, pri_alt_lba, pri_entries_lba, pri_num, pri_entsz, pri_array_crc) =
        parse_and_verify_gpt_header(&pri_hdr, 1, "primary")?;

    if pri_my_lba != 1 {
        return Err(Error::Verify(format!(
            "primary GPT my_lba={pri_my_lba} (expected 1)"
        )));
    }
    if pri_alt_lba != total_lbas - 1 {
        return Err(Error::Verify(format!(
            "primary GPT alternate_lba={pri_alt_lba} (expected {})",
            total_lbas - 1
        )));
    }

    let bak_hdr = read_exact_at(reader, pri_alt_lba * sector_size, sector_size as usize)?;
    let (bak_my_lba, bak_alt_lba, bak_entries_lba, bak_num, bak_entsz, bak_array_crc) =
        parse_and_verify_gpt_header(&bak_hdr, pri_alt_lba, "backup")?;

    if bak_my_lba != pri_alt_lba || bak_alt_lba != 1 {
        return Err(Error::Verify(format!(
            "backup GPT LBA pointers inconsistent (my={bak_my_lba}, alt={bak_alt_lba})"
        )));
    }
    if pri_num != bak_num || pri_entsz != bak_entsz || pri_array_crc != bak_array_crc {
        return Err(Error::Verify(
            "primary and backup GPT partition array metadata disagree".into(),
        ));
    }

    let array_len = (pri_num as usize)
        .checked_mul(pri_entsz as usize)
        .ok_or_else(|| Error::Verify("GPT partition array length overflow".into()))?;
    if array_len == 0 || array_len > 4 * 1024 * 1024 {
        return Err(Error::Verify(format!(
            "unexpected GPT partition array size {array_len}"
        )));
    }

    let array_offset = |lba: u64| {
        lba.checked_mul(sector_size)
            .filter(|offset| disk_size.checked_sub(*offset).is_some_and(|n| n >= array_len as u64))
            .ok_or_else(|| Error::Verify("GPT partition array outside disk".into()))
    };
    let pri_array = read_exact_at(reader, array_offset(pri_entries_lba)?, array_len)?;
    let bak_array = read_exact_at(reader, array_offset(bak_entries_lba)?, array_len)?;

    let calc_pri_crc = crc32_ieee(&pri_array);
    let calc_bak_crc = crc32_ieee(&bak_array);
    if calc_pri_crc != pri_array_crc {
        return Err(Error::Verify(format!(
            "primary GPT partition array CRC32 mismatch (header {pri_array_crc:#010x}, actual {calc_pri_crc:#010x})"
        )));
    }
    if calc_bak_crc != bak_array_crc {
        return Err(Error::Verify(format!(
            "backup GPT partition array CRC32 mismatch (header {bak_array_crc:#010x}, actual {calc_bak_crc:#010x})"
        )));
    }
    if pri_array != bak_array {
        return Err(Error::Verify(
            "primary and backup GPT partition arrays are not byte-identical".into(),
        ));
    }

    if let Some((part_num, exp_start, exp_end)) = expected_part {
        if part_num == 0 || part_num > pri_num as usize {
            return Err(Error::Verify(format!(
                "GPT partition number {part_num} out of range 1..={pri_num}"
            )));
        }
        let off = (part_num - 1) * (pri_entsz as usize);
        let ent = &pri_array[off..off + pri_entsz as usize];
        if ent.len() < 48 {
            return Err(Error::Verify("GPT partition entry shorter than 48 bytes".into()));
        }
        let got_start = u64::from_le_bytes(ent[32..40].try_into().unwrap());
        let got_end = u64::from_le_bytes(ent[40..48].try_into().unwrap());
        if got_start != exp_start || got_end != exp_end {
            return Err(Error::Verify(format!(
                "GPT partition {part_num} LBA mismatch: got {got_start}..={got_end}, expected {exp_start}..={exp_end}"
            )));
        }
    }

    Ok(())
}

fn parse_and_verify_gpt_header(
    sector: &[u8],
    expected_my_lba: u64,
    label: &str,
) -> Result<(u64, u64, u64, u32, u32, u32)> {
    if sector.len() < 92 {
        return Err(Error::Verify(format!("{label} GPT header shorter than 92 bytes")));
    }
    if &sector[0..8] != b"EFI PART" {
        return Err(Error::Verify(format!("{label} GPT header missing EFI PART signature")));
    }
    let header_size = u32::from_le_bytes(sector[12..16].try_into().unwrap()) as usize;
    if header_size < 92 || header_size > sector.len() {
        return Err(Error::Verify(format!(
            "{label} GPT invalid header size {header_size}"
        )));
    }
    let stored_crc = u32::from_le_bytes(sector[16..20].try_into().unwrap());
    let mut copy = sector[..header_size].to_vec();
    copy[16..20].fill(0);
    let calc_crc = crc32_ieee(&copy);
    if calc_crc != stored_crc {
        return Err(Error::Verify(format!(
            "{label} GPT header CRC32 mismatch (stored {stored_crc:#010x}, actual {calc_crc:#010x})"
        )));
    }
    let my_lba = u64::from_le_bytes(sector[24..32].try_into().unwrap());
    let alt_lba = u64::from_le_bytes(sector[32..40].try_into().unwrap());
    let entries_lba = u64::from_le_bytes(sector[72..80].try_into().unwrap());
    let num_entries = u32::from_le_bytes(sector[80..84].try_into().unwrap());
    let entry_size = u32::from_le_bytes(sector[84..88].try_into().unwrap());
    let entries_crc = u32::from_le_bytes(sector[88..92].try_into().unwrap());
    if my_lba != expected_my_lba {
        return Err(Error::Verify(format!(
            "{label} GPT header my_lba={my_lba} (expected {expected_my_lba})"
        )));
    }
    Ok((my_lba, alt_lba, entries_lba, num_entries, entry_size, entries_crc))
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

fn read_exact_at<R: Read + Seek>(reader: &mut R, offset: u64, len: usize) -> Result<Vec<u8>> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

/// Parse `dmsetup table <name>` output (never `--showkeys`).
/// Refuses multi-segment tables (e.g. online reencryption) or non-crypt targets.
pub fn parse_dmsetup_table(text: &str) -> Result<DmCryptSegment> {
    let lines: Vec<Vec<&str>> = text
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|toks| !toks.is_empty())
        .collect();
    if lines.len() != 1 {
        refuse!(
            "expected a single dm-crypt table segment, found {} segments (possible ongoing reencryption or striping)",
            lines.len()
        );
    }
    let f = &lines[0];
    if f.len() < 8 {
        refuse!("dmsetup table line too short ({} fields)", f.len());
    }
    let start_512 = f[0]
        .parse::<u64>()
        .map_err(|_| Error::Refused(format!("invalid dmsetup start sector {:?}", f[0])))?;
    let length_512 = f[1]
        .parse::<u64>()
        .map_err(|_| Error::Refused(format!("invalid dmsetup length {:?}", f[1])))?;
    if start_512 != 0 {
        refuse!("dm-crypt segment starts at {start_512} (expected 0)");
    }
    if f[2] != "crypt" {
        refuse!("device-mapper target is {:?} (expected \"crypt\")", f[2]);
    }
    let (maj_s, min_s) = f[6]
        .split_once(':')
        .ok_or_else(|| Error::Refused(format!("invalid dm-crypt backing device {:?}", f[6])))?;
    let backing_major = maj_s
        .parse::<u32>()
        .map_err(|_| Error::Refused(format!("invalid backing major {maj_s:?}")))?;
    let backing_minor = min_s
        .parse::<u32>()
        .map_err(|_| Error::Refused(format!("invalid backing minor {min_s:?}")))?;
    let data_offset_512 = f[7]
        .parse::<u64>()
        .map_err(|_| Error::Refused(format!("invalid dm-crypt data offset {:?}", f[7])))?;
    Ok(DmCryptSegment {
        start_512,
        length_512,
        backing_major,
        backing_minor,
        data_offset_512,
    })
}

/// Parse `cryptsetup status <name>` output.
pub fn parse_cryptsetup_status(text: &str) -> Result<CryptStatus> {
    let mut luks_type = None;
    let mut device = None;
    let mut header = None;
    let mut key_location = String::from("unknown");
    let mut offset_512 = None;
    let mut size_512 = None;

    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "type" => luks_type = Some(val.to_string()),
            "device" => device = Some(val.to_string()),
            "header" => header = Some(val.to_string()),
            "key location" => key_location = val.to_string(),
            "offset" => {
                let n = val
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| Error::Refused(format!("invalid cryptsetup offset {val:?}")))?;
                offset_512 = Some(n);
            }
            "size" => {
                let n = val
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .ok_or_else(|| Error::Refused(format!("invalid cryptsetup size {val:?}")))?;
                size_512 = Some(n);
            }
            _ => {}
        }
    }

    let Some(luks_type) = luks_type else {
        refuse!("cryptsetup status missing type field");
    };
    let Some(offset_512) = offset_512 else {
        refuse!("cryptsetup status missing offset field");
    };
    let Some(size_512) = size_512 else {
        refuse!("cryptsetup status missing size field");
    };

    Ok(CryptStatus {
        luks_type,
        device,
        header,
        key_location,
        offset_512,
        size_512,
    })
}

/// Parse `cryptsetup luksDump --dump-json-metadata` output.
pub fn parse_luks2_metadata_json(text: &str) -> Result<Luks2Metadata> {
    let doc = json::parse(text)?;

    let mut reencrypt_active = false;
    if let Some(reqs) = doc
        .get("config")
        .and_then(|c| c.get("requirements"))
        .and_then(|r| r.get("mandatory"))
        .and_then(Value::as_array)
    {
        for req in reqs {
            if req
                .as_str()
                .is_some_and(|s| s.to_ascii_lowercase().contains("reencrypt"))
            {
                reencrypt_active = true;
            }
        }
    }

    let Some(segments) = doc.get("segments").and_then(Value::as_object) else {
        refuse!("LUKS2 JSON metadata missing segments object");
    };
    if segments.len() != 1 {
        refuse!(
            "LUKS2 metadata has {} segments (expected exactly 1 crypt segment)",
            segments.len()
        );
    }
    let seg = segments.values().next().unwrap();
    if seg.str_field("type") != Some("crypt") {
        refuse!(
            "LUKS2 segment type is {:?} (expected \"crypt\")",
            seg.str_field("type")
        );
    }
    // Resizing a live mapping does not rewrite a fixed extent in the header.
    // A later cold open must derive the payload size from the new partition.
    if seg.str_field("size") != Some("dynamic") {
        refuse!("LUKS2 shrink requires a dynamic segment size");
    }
    let offset_str = seg
        .str_field("offset")
        .ok_or_else(|| Error::Refused("LUKS2 segment missing offset".into()))?;
    let payload_offset_bytes = offset_str
        .parse::<u64>()
        .map_err(|_| Error::Refused(format!("invalid LUKS2 segment offset {offset_str:?}")))?;

    let has_tokens = doc
        .get("tokens")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty());

    Ok(Luks2Metadata {
        payload_offset_bytes,
        has_tokens,
        reencrypt_active,
    })
}

/// Detect inline LUKS header magic (`LUKS\xba\xbe`) and return its big-endian version.
pub fn detect_luks_magic(buf: &[u8]) -> Option<u16> {
    if buf.len() < 8 || &buf[0..6] != b"LUKS\xba\xbe" {
        return None;
    }
    Some(u16::from_be_bytes([buf[6], buf[7]]))
}

/// Detect LVM2 physical volume label (`LABELONE` + `LVM2 001` within the label sector).
pub fn detect_lvm_magic(buf: &[u8]) -> bool {
    for sector_off in [0usize, 512, 1024, 1536, 4096] {
        if sector_off + 32 <= buf.len()
            && &buf[sector_off..sector_off + 8] == b"LABELONE"
            && &buf[sector_off + 24..sector_off + 32] == b"LVM2 001"
        {
            return true;
        }
    }
    false
}

/// Parse `btrfs filesystem show --raw <mountpoint>` output.
pub fn parse_btrfs_show_raw(text: &str) -> Result<(u64, Vec<(u64, u64, String)>)> {
    let mut total_devices = None;
    let mut devs = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Total devices ") {
            if let Some(n) = rest.split_whitespace().next().and_then(|s| s.parse::<u64>().ok()) {
                total_devices = Some(n);
            }
        } else if trimmed.starts_with("devid ") {
            let toks: Vec<&str> = trimmed.split_whitespace().collect();
            // Expected: devid <id> size <bytes> used <bytes> path <path>
            if toks.len() >= 8 && toks[0] == "devid" && toks[2] == "size" && toks[6] == "path" {
                let id = toks[1]
                    .parse::<u64>()
                    .map_err(|_| Error::Refused(format!("invalid btrfs devid {:?}", toks[1])))?;
                let size = toks[3]
                    .parse::<u64>()
                    .map_err(|_| Error::Refused(format!("invalid btrfs size {:?}", toks[3])))?;
                let path = toks[7..].join(" ");
                devs.push((id, size, path));
            }
        }
    }
    let Some(total) = total_devices else {
        refuse!("btrfs filesystem show --raw missing Total devices line");
    };
    Ok((total, devs))
}

/// Parse `dumpe2fs -h <dev>` for `(block_count, block_size)`.
pub fn parse_dumpe2fs_geometry(text: &str) -> Result<(u64, u64)> {
    let mut block_count = None;
    let mut block_size = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim() {
            "Block count" => {
                block_count = v.trim().parse::<u64>().ok();
            }
            "Block size" => {
                block_size = v.trim().parse::<u64>().ok();
            }
            _ => {}
        }
    }
    match (block_count, block_size) {
        (Some(c), Some(s)) if s.is_power_of_two() && s >= 1024 => Ok((c, s)),
        _ => refuse!("dumpe2fs -h output missing valid Block count / Block size"),
    }
}

fn read_sfdisk_gpt(disk: &Path) -> Result<GptTableInfo> {
    let text = run_stdout("sfdisk", &["--json", &disk.to_string_lossy()])?;
    let doc = json::parse(&text)?;
    let Some(pt) = doc.get("partitiontable") else {
        refuse!("sfdisk JSON missing partitiontable");
    };
    if pt.str_field("label") != Some("gpt") {
        refuse!(
            "disk {} partition table label is {:?} (GPT required)",
            disk.display(),
            pt.str_field("label")
        );
    }
    let sector_size = pt
        .get("sectorsize")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::Refused("sfdisk JSON missing sectorsize".into()))?;
    let last_lba = pt
        .get("lastlba")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::Refused("sfdisk JSON missing lastlba".into()))?;
    let Some(parts) = pt.get("partitions").and_then(Value::as_array) else {
        refuse!("sfdisk JSON missing partitions array");
    };
    let mut out = Vec::new();
    for (idx, p) in parts.iter().enumerate() {
        let node = p
            .str_field("node")
            .ok_or_else(|| Error::Refused("sfdisk partition missing node".into()))?
            .to_string();
        let start_lba = p
            .get("start")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::Refused("sfdisk partition missing start".into()))?;
        let size_sectors = p
            .get("size")
            .and_then(Value::as_u64)
            .ok_or_else(|| Error::Refused("sfdisk partition missing size".into()))?;
        let part_num = parse_part_num_from_node(&node).unwrap_or(idx + 1);
        out.push(GptPartEntry {
            node,
            part_num,
            start_lba,
            size_sectors,
        });
    }
    Ok(GptTableInfo {
        sector_size,
        last_lba,
        partitions: out,
    })
}

fn parse_part_num_from_node(node: &str) -> Option<usize> {
    let digits: String = node
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<usize>().ok()
    }
}

fn locate_partition_in_gpt(
    table: &GptTableInfo,
    partition: &Path,
    part_rdev: (u32, u32),
) -> Result<GptPartEntry> {
    let target_str = partition.to_string_lossy();
    for p in &table.partitions {
        if p.node == target_str {
            return Ok(p.clone());
        }
        if let Ok(rdev) = device_rdev(Path::new(&p.node)) {
            if rdev == part_rdev {
                return Ok(p.clone());
            }
        }
    }
    refuse!(
        "partition {} not found in GPT table",
        partition.display()
    )
}

fn verify_single_device_btrfs(mountpoint: &Path, expected_dev: &Path) -> Result<(u64, u64)> {
    let show = run_stdout(
        "btrfs",
        &["filesystem", "show", "--raw", &mountpoint.to_string_lossy()],
    )?;
    let (total, devs) = parse_btrfs_show_raw(&show)?;
    if total != 1 || devs.len() != 1 {
        refuse!(
            "multi-device btrfs at {} ({total} devices) is not supported",
            mountpoint.display()
        );
    }
    let (devid, size, path) = &devs[0];
    if device_rdev(Path::new(path))? != device_rdev(expected_dev)? {
        refuse!(
            "btrfs at {} is backed by {path}, not {}",
            mountpoint.display(),
            expected_dev.display()
        );
    }
    Ok((*devid, *size))
}

fn resolve_mounted_rw_target(
    dev: &Path,
    explicit_mount: Option<&Path>,
    expected_fstype: &str,
) -> Result<PathBuf> {
    let target = match explicit_mount {
        Some(mp) => mp.to_path_buf(),
        None => find_mounts_for_device(dev)?.ok_or_else(|| {
            Error::Refused(format!(
                "{expected_fstype} device {} is not mounted; mount it read-write or pass --mount",
                dev.display()
            ))
        })?,
    };
    let out = run_stdout(
        "findmnt",
        &[
            "-n",
            "-o",
            "SOURCE,FSTYPE,OPTIONS",
            "--nofsroot",
            "--target",
            &target.to_string_lossy(),
        ],
    )?;
    let line = out
        .lines()
        .next()
        .ok_or_else(|| Error::Refused(format!("{} is not a mountpoint", target.display())))?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 3 {
        refuse!("unexpected findmnt output for {}: {line}", target.display());
    }
    let src_clean = cols[0].split('[').next().unwrap_or(cols[0]);
    if device_rdev(Path::new(src_clean))? != device_rdev(dev)? {
        refuse!(
            "mountpoint {} is backed by {}, not {}",
            target.display(),
            src_clean,
            dev.display()
        );
    }
    if cols[1] != expected_fstype {
        refuse!(
            "mountpoint {} has filesystem {} (expected {})",
            target.display(),
            cols[1],
            expected_fstype
        );
    }
    let opts: Vec<&str> = cols[2].split(',').collect();
    if !opts.contains(&"rw") {
        refuse!(
            "mountpoint {} is not mounted read-write ({})",
            target.display(),
            cols[2]
        );
    }
    Ok(target)
}

fn find_mounts_for_device(dev: &Path) -> Result<Option<PathBuf>> {
    let out = Command::new("findmnt")
        .args(["-n", "--nofsroot", "-o", "TARGET", "-S", &dev.to_string_lossy()])
        .output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let first = text.lines().map(str::trim).find(|l| !l.is_empty());
    Ok(first.map(PathBuf::from))
}

fn probe_blkid_type(dev: &Path) -> Result<Option<String>> {
    let out = Command::new("blkid")
        .args(["-p", "-o", "value", "-s", "TYPE", &dev.to_string_lossy()])
        .output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        Ok(None)
    } else {
        Ok(Some(s))
    }
}

fn list_sysfs_holders(major: u32, minor: u32) -> Result<Vec<String>> {
    let dir = PathBuf::from(format!("/sys/dev/block/{major}:{minor}/holders"));
    read_dir_names(&dir)
}

fn list_sysfs_holders_by_kname(kname: &str) -> Result<Vec<String>> {
    let dir = PathBuf::from(format!("/sys/block/{kname}/holders"));
    read_dir_names(&dir)
}

fn read_dir_names(dir: &Path) -> Result<Vec<String>> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut names = Vec::new();
    for ent in rd {
        let ent = ent?;
        names.push(ent.file_name().to_string_lossy().into_owned());
    }
    names.sort();
    Ok(names)
}

fn read_dm_uuid(kname: &str) -> Option<String> {
    fs::read_to_string(format!("/sys/block/{kname}/dm/uuid"))
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_dm_name(kname: &str) -> Result<String> {
    let s = fs::read_to_string(format!("/sys/block/{kname}/dm/name")).map_err(|e| {
        Error::Refused(format!("cannot read /sys/block/{kname}/dm/name: {e}"))
    })?;
    let name = s.trim().to_string();
    if name.is_empty() {
        refuse!("empty dm name for {kname}");
    }
    Ok(name)
}

fn read_sysfs_block_size_512(kname: &str) -> Result<u64> {
    let s = fs::read_to_string(format!("/sys/block/{kname}/size")).map_err(|e| {
        Error::Verify(format!("cannot read /sys/block/{kname}/size: {e}"))
    })?;
    s.trim()
        .parse::<u64>()
        .map_err(|_| Error::Verify(format!("invalid /sys/block/{kname}/size: {s:?}")))
}

fn read_first_bytes(path: &Path, len: usize) -> Result<Vec<u8>> {
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; len];
    let n = f.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

fn sync_block_device(path: &Path) -> Result<()> {
    let f = fs::OpenOptions::new().read(true).open(path)?;
    f.sync_all()?;
    Ok(())
}

fn is_block_device(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.file_type().is_block_device())
}

fn device_rdev(path: &Path) -> Result<(u32, u32)> {
    let meta = fs::metadata(path)?;
    if !meta.file_type().is_block_device() {
        refuse!("{} is not a block device", path.display());
    }
    let rdev = meta.rdev();
    let major = ((rdev >> 8) & 0xfff) as u32 | (((rdev >> 32) & !0xfff) as u32);
    let minor = (rdev & 0xff) as u32 | (((rdev >> 12) & !0xff) as u32);
    Ok((major, minor))
}

fn read_blockdev_u64(path: &Path, flag: &str) -> Result<u64> {
    let s = run_stdout("blockdev", &[flag, &path.to_string_lossy()])?;
    s.trim()
        .parse::<u64>()
        .map_err(|_| Error::Refused(format!("invalid blockdev {flag} output: {s:?}")))
}

fn run_stdout(program: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        refuse!(
            "{} {} failed: {}",
            program,
            args.join(" "),
            summarize_cmd_err(&out.stdout, &out.stderr, out.status.code())
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn run_checked(program: &str, args: &[&str]) -> Result<()> {
    let _ = run_stdout(program, args)?;
    Ok(())
}

fn summarize_cmd_err(stdout: &[u8], stderr: &[u8], code: Option<i32>) -> String {
    let err = String::from_utf8_lossy(stderr).trim().to_string();
    if !err.is_empty() {
        return err;
    }
    let out = String::from_utf8_lossy(stdout).trim().to_string();
    if !out.is_empty() {
        return out;
    }
    format!("exit status {:?}", code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn build_synthetic_gpt(sector_size: u64, total_lbas: u64, start_lba: u64, end_lba: u64) -> Vec<u8> {
        let mut img = vec![0u8; (total_lbas * sector_size) as usize];
        let num_entries: u32 = 128;
        let entry_size: u32 = 128;
        let array_len = (num_entries * entry_size) as usize;
        let array_lbas = (array_len as u64).div_ceil(sector_size);

        let mut array = vec![0u8; array_len];
        // Partition 1: Linux filesystem GUID + start/end LBA.
        array[0..16].copy_from_slice(&[
            0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47,
            0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
        ]);
        array[16..32].copy_from_slice(&[1u8; 16]);
        array[32..40].copy_from_slice(&start_lba.to_le_bytes());
        array[40..48].copy_from_slice(&end_lba.to_le_bytes());
        let array_crc = crc32_ieee(&array);

        let pri_entries_lba: u64 = 2;
        let bak_hdr_lba: u64 = total_lbas - 1;
        let bak_entries_lba: u64 = bak_hdr_lba - array_lbas;

        let make_hdr = |my_lba: u64, alt_lba: u64, entries_lba: u64| -> Vec<u8> {
            let mut h = vec![0u8; sector_size as usize];
            h[0..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            h[24..32].copy_from_slice(&my_lba.to_le_bytes());
            h[32..40].copy_from_slice(&alt_lba.to_le_bytes());
            h[40..48].copy_from_slice(&(pri_entries_lba + array_lbas).to_le_bytes());
            h[48..56].copy_from_slice(&(bak_entries_lba - 1).to_le_bytes());
            h[56..72].copy_from_slice(&[0x55u8; 16]);
            h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
            h[80..84].copy_from_slice(&num_entries.to_le_bytes());
            h[84..88].copy_from_slice(&entry_size.to_le_bytes());
            h[88..92].copy_from_slice(&array_crc.to_le_bytes());
            let hcrc = crc32_ieee(&h[..92]);
            h[16..20].copy_from_slice(&hcrc.to_le_bytes());
            h
        };

        let pri_hdr = make_hdr(1, bak_hdr_lba, pri_entries_lba);
        let bak_hdr = make_hdr(bak_hdr_lba, 1, bak_entries_lba);

        img[sector_size as usize..(2 * sector_size) as usize].copy_from_slice(&pri_hdr);
        img[(pri_entries_lba * sector_size) as usize
            ..(pri_entries_lba * sector_size) as usize + array_len]
            .copy_from_slice(&array);
        img[(bak_entries_lba * sector_size) as usize
            ..(bak_entries_lba * sector_size) as usize + array_len]
            .copy_from_slice(&array);
        img[(bak_hdr_lba * sector_size) as usize..((bak_hdr_lba + 1) * sector_size) as usize]
            .copy_from_slice(&bak_hdr);
        img
    }

    #[test]
    fn gpt_dual_verify_passes_for_512_and_4096_sectors() {
        for (ss, total, start, end) in [(512u64, 4096u64, 2048u64, 3071u64), (4096, 512, 256, 383)] {
            let img = build_synthetic_gpt(ss, total, start, end);
            let mut cur = Cursor::new(&img);
            verify_gpt_reader(&mut cur, img.len() as u64, ss, Some((1, start, end)))
                .expect("valid dual GPT must pass");
        }
    }

    #[test]
    fn gpt_array_offsets_must_fit_on_disk() {
        for header in [4096, 511 * 4096] {
            for lba in [511_u64, u64::MAX] {
                let mut img = build_synthetic_gpt(4096, 512, 256, 383);
                let h = &mut img[header..header + 92];
                h[72..80].copy_from_slice(&lba.to_le_bytes());
                h[16..20].fill(0);
                let crc = crc32_ieee(h);
                h[16..20].copy_from_slice(&crc.to_le_bytes());
                let err = verify_gpt_reader(&mut Cursor::new(&img), img.len() as u64, 4096, None)
                    .unwrap_err();
                assert!(err.to_string().contains("outside disk"), "{err}");
            }
        }
    }

    #[test]
    fn split_gpt_distinguishes_preflight_from_post_write_failure() {
        for (ss, total, start, end) in [(512u64, 4096u64, 2048u64, 3071u64), (4096, 512, 256, 383)] {
            let mut img = build_synthetic_gpt(ss, total, start, end);
            let shorter = build_synthetic_gpt(ss, total, start, end - 1);
            // Each copy has valid checksums, but they describe different extents.
            let backup = img.len() - ss as usize - 128 * 128;
            img[backup..].copy_from_slice(&shorter[backup..]);
            let check = |expected| {
                verify_gpt_reader(&mut Cursor::new(&img), img.len() as u64, ss, expected)
            };
            let before = check(None).map_err(preflight_gpt_error).unwrap_err();
            assert!(matches!(before, Error::Refused(_)));
            assert!(before.to_string().contains("No resize was performed"));
            assert!(before.to_string().contains("disagree"));
            assert!(!before.to_string().contains("after commit"));

            let after = check(Some((1, start, end))).unwrap_err();
            assert!(matches!(after, Error::Verify(_)));
            assert!(after.to_string().contains("after commit"));
            assert!(!after.to_string().contains("No resize was performed"));
        }
    }

    #[test]
    fn gpt_dual_verify_rejects_corrupt_backup_and_wrong_lba() {
        let mut img = build_synthetic_gpt(4096, 512, 256, 383);
        // Wrong expected end LBA fails.
        let mut cur = Cursor::new(&img);
        assert!(verify_gpt_reader(&mut cur, img.len() as u64, 4096, Some((1, 256, 380))).is_err());

        // Flip a byte in backup GPT header -> must fail CRC32 check.
        let last = img.len() - 4096;
        img[last + 60] ^= 0xFF;
        let mut cur = Cursor::new(&img);
        assert!(verify_gpt_reader(&mut cur, img.len() as u64, 4096, Some((1, 256, 383))).is_err());
    }

    #[test]
    fn dmsetup_table_accepts_single_crypt_and_rejects_multi_or_lvm() {
        let ok = "0 983040 crypt aes-xts-plain64 :64:logon:cryptsetup:abc-d0 0 7:1 32768 1 sector_size:4096\n";
        let seg = parse_dmsetup_table(ok).expect("single crypt segment must parse");
        assert_eq!(seg.start_512, 0);
        assert_eq!(seg.length_512, 983040);
        assert_eq!(seg.backing_major, 7);
        assert_eq!(seg.backing_minor, 1);
        assert_eq!(seg.data_offset_512, 32768);

        let multi = format!("{ok}983040 1000 crypt aes-xts-plain64 00 0 7:1 1015808\n");
        assert!(parse_dmsetup_table(&multi).is_err());

        let linear = "0 983040 linear 7:1 2048\n";
        assert!(parse_dmsetup_table(linear).is_err());
    }

    #[test]
    fn cryptsetup_status_parses_keyring_dmcrypt_and_detached_header() {
        let keyring = "\
/dev/mapper/root is active and is in use.
  type:    LUKS2
  cipher:  aes-xts-plain64
  keysize: 512 bits
  key location: keyring
  device:  /dev/loop0p1
  sector size:  4096
  offset:  32768 sectors
  size:    983040 sectors
  mode:    read/write
";
        let st = parse_cryptsetup_status(keyring).expect("valid keyring status");
        assert_eq!(st.luks_type, "LUKS2");
        assert_eq!(st.key_location, "keyring");
        assert_eq!(st.offset_512, 32768);
        assert_eq!(st.size_512, 983040);
        assert!(st.header.is_none());

        let detached = format!("{keyring}  header:  /tmp/detached.hdr\n");
        let st2 = parse_cryptsetup_status(&detached).expect("detached status parses");
        assert_eq!(st2.header.as_deref(), Some("/tmp/detached.hdr"));
    }

    #[test]
    fn luks2_metadata_parses_segments_tokens_and_reencrypt() {
        let clean = r#"{
          "config": { "json_size": "12288", "keyslots_size": "16744448" },
          "segments": { "0": { "type": "crypt", "offset": "16777216", "size": "dynamic" } },
          "tokens": {}
        }"#;
        let m = parse_luks2_metadata_json(clean).expect("clean luks2 json");
        assert_eq!(m.payload_offset_bytes, 16_777_216);
        assert!(!m.has_tokens);
        assert!(!m.reencrypt_active);

        let with_token_and_reenc = r#"{
          "config": { "requirements": { "mandatory": ["online-reencrypt-v2"] } },
          "segments": { "0": { "type": "crypt", "offset": "16777216", "size": "dynamic" } },
          "tokens": { "0": { "type": "systemd-tpm2", "keyslots": ["0"] } }
        }"#;
        let m2 = parse_luks2_metadata_json(with_token_and_reenc).expect("reencrypt json");
        assert!(m2.has_tokens);
        assert!(m2.reencrypt_active);
    }

    #[test]
    fn luks2_requires_an_explicit_dynamic_size() {
        let prefix = r#"{"segments":{"0":{"type":"crypt","offset":"16777216""#;
        for field in ["", r#","size":"536870912""#, r#","size":536870912"#,
                      r#","size":null"#, r#","size":"auto""#] {
            let doc = [prefix, field, "}}}"].concat();
            let err = parse_luks2_metadata_json(&doc).unwrap_err();
            assert!(err.to_string().contains("dynamic segment size"));
        }
    }

    #[test]
    fn magic_detectors_identify_luks1_luks2_and_lvm() {
        let mut buf = vec![0u8; 4096];
        assert_eq!(detect_luks_magic(&buf), None);
        assert!(!detect_lvm_magic(&buf));

        buf[0..8].copy_from_slice(b"LUKS\xba\xbe\x00\x01");
        assert_eq!(detect_luks_magic(&buf), Some(1));

        buf[0..8].copy_from_slice(b"LUKS\xba\xbe\x00\x02");
        assert_eq!(detect_luks_magic(&buf), Some(2));

        buf.fill(0);
        buf[512..520].copy_from_slice(b"LABELONE");
        buf[536..544].copy_from_slice(b"LVM2 001");
        assert!(detect_lvm_magic(&buf));
    }

    #[test]
    fn resize_auth_state_machine_tries_noninteractive_then_token_then_one_prompt() {
        use std::cell::RefCell;

        // 1. Non-interactive succeeds (e.g. dm-crypt key location): 0 token/prompt attempts.
        let calls = RefCell::new(Vec::new());
        let res = run_resize_auth_flow(
            ResizeAuthPolicy::TryNonInteractiveThenPrompt,
            true,
            true,
            || {
                calls.borrow_mut().push("non-int");
                Ok(())
            },
            || {
                calls.borrow_mut().push("token");
                Ok(())
            },
            || {
                calls.borrow_mut().push("prompt");
                Ok(())
            },
        )
        .expect("non-interactive path");
        assert_eq!(res, ResizeAuthUsed::NonInteractive);
        assert_eq!(*calls.borrow(), vec!["non-int"]);

        // 2. Non-interactive fails (e.g. keyring), enrolled token succeeds: 0 prompts.
        calls.borrow_mut().clear();
        let res = run_resize_auth_flow(
            ResizeAuthPolicy::TryNonInteractiveThenPrompt,
            true,
            true,
            || {
                calls.borrow_mut().push("non-int");
                Err("Nothing to read on input".into())
            },
            || {
                calls.borrow_mut().push("token");
                Ok(())
            },
            || {
                calls.borrow_mut().push("prompt");
                Ok(())
            },
        )
        .expect("token path");
        assert_eq!(res, ResizeAuthUsed::TokenOnly);
        assert_eq!(*calls.borrow(), vec!["non-int", "token"]);

        // 3. Non-interactive fails, no tokens, falls back to ONE local prompt.
        calls.borrow_mut().clear();
        let res = run_resize_auth_flow(
            ResizeAuthPolicy::TryNonInteractiveThenPrompt,
            false,
            true,
            || {
                calls.borrow_mut().push("non-int");
                Err("Nothing to read on input".into())
            },
            || {
                calls.borrow_mut().push("token");
                Err("no token".into())
            },
            || {
                calls.borrow_mut().push("prompt");
                Ok(())
            },
        )
        .expect("single local prompt path");
        assert_eq!(res, ResizeAuthUsed::LocalPrompt);
        assert_eq!(*calls.borrow(), vec!["non-int", "prompt"]);

        // 4. --token-only fails cleanly without prompting or falling back to password.
        calls.borrow_mut().clear();
        let err = run_resize_auth_flow(
            ResizeAuthPolicy::TokenOnly,
            false,
            true,
            || {
                calls.borrow_mut().push("non-int");
                Err("Nothing to read on input".into())
            },
            || {
                calls.borrow_mut().push("token");
                Err("No usable token is available".into())
            },
            || {
                calls.borrow_mut().push("prompt");
                Ok(())
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("--token-only"));
        assert_eq!(*calls.borrow(), vec!["token"]);

        // 5. --non-interactive fails cleanly without prompting.
        calls.borrow_mut().clear();
        let err = run_resize_auth_flow(
            ResizeAuthPolicy::NonInteractiveOnly,
            false,
            true,
            || {
                calls.borrow_mut().push("non-int");
                Err("Nothing to read on input".into())
            },
            || {
                calls.borrow_mut().push("token");
                Ok(())
            },
            || {
                calls.borrow_mut().push("prompt");
                Ok(())
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("--non-interactive"));
        assert_eq!(*calls.borrow(), vec!["non-int"]);

        // 6. Cancelled local prompt refuses cleanly (GPT untouched).
        calls.borrow_mut().clear();
        let err = run_resize_auth_flow(
            ResizeAuthPolicy::TryNonInteractiveThenPrompt,
            false,
            true,
            || {
                calls.borrow_mut().push("non-int");
                Err("Nothing to read on input".into())
            },
            || {
                calls.borrow_mut().push("token");
                Err("no token".into())
            },
            || {
                calls.borrow_mut().push("prompt");
                Err("exit status 2".into())
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("GPT untouched"));
        assert_eq!(*calls.borrow(), vec!["non-int", "prompt"]);
    }

    #[test]
    fn btrfs_and_dumpe2fs_parsers_handle_standard_outputs() {
        let btrfs_out = "\
Label: none  uuid: 4ecef93b-b508-441a-b978-3be92cb2544b
\tTotal devices 1 FS bytes used 1048576
\tdevid    1 size 385875968 used 67108864 path /dev/mapper/testroot
";
        let (total, devs) = parse_btrfs_show_raw(btrfs_out).expect("parse btrfs show");
        assert_eq!(total, 1);
        assert_eq!(devs, vec![(1, 385_875_968, "/dev/mapper/testroot".into())]);

        let ext4_out = "\
Filesystem volume name:   <none>
Block count:              131072
Block size:               4096
";
        let (cnt, bs) = parse_dumpe2fs_geometry(ext4_out).expect("parse dumpe2fs");
        assert_eq!(cnt, 131_072);
        assert_eq!(bs, 4096);
    }
}
