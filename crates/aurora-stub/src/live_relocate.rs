// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Crash-safe LIVE block-level relocation of a mounted LUKS2 root partition
//! (`pvmove` / `dm-mirror` style) for one-command, one-boot `upgrade-stub`.
//!
//! When the Aurora stub APFS container is smaller than the 8 GiB target and
//! followed immediately by the booted Linux install (`ESP`, optional `/boot`,
//! and an active mounted `LUKS2 + Btrfs` root partition):
//!
//! 1. **Online shrink**: shrinks Btrfs inside `/`, acquires the LUKS2 volume
//!    key into the kernel session keyring (reusing an active keyring key or
//!    enrolled token when possible, otherwise ONE local `cryptsetup` TTY
//!    prompt — this binary never reads, stores, or logs passphrases and never
//!    invokes `dmsetup --showkeys`), and atomically detaches + shrinks the
//!    active `dm-crypt` mapping onto a temporary `dm-linear` backing device
//!    over a direct-I/O whole-disk loop (`losetup --direct-io=on`).
//! 2. **Live `dm-mirror` ciphertext move**: copies encrypted root payload
//!    chunks strictly back-to-front (`chunk_bytes <= shift_bytes`, aligned to
//!    the LUKS2 payload boundary so no chunk ever straddles header/payload).
//!    Each chunk uses kernel `dm-mirror` so `/` stays live and writable during
//!    copying; once `dm-mirror` reports `100%` synced with both legs `AA`, an
//!    in-process `mlockall`-protected `/dev/mapper/control` ioctl suspends the
//!    backing DM device (no subprocess spawns while suspended — zero deadlock
//!    risk on `/`), syncs the raw disk, commits the A/B on-disk relocation
//!    journal (`live_mode = true`), and atomically resumes with `linear(dst)`.
//! 3. **Static tail & boot partitions**: copies the LUKS2 header (`[0..payload)`),
//!    temporarily unmounted `/boot`, and temporarily unmounted ESP back-to-front
//!    with SHA-256 readback verification and A/B journal checkpoints.
//! 4. **Live GPT + kernel partition refresh + reattach**: writes dual primary
//!    and backup GPT copies atomically, refreshes kernel partitions in reverse
//!    physical order (`partx -u`, which succeeds live because the root partition
//!    has zero holders while `dm-crypt` runs on the temporary backing),
//!    atomically reattaches `dm-crypt` directly back onto the moved root
//!    partition, removes the temporary backing and loop device, purges the
//!    temporary keyring key, remounts `/boot` and ESP, and grows the APFS stub
//!    container in place.
//! 5. **Power-cut recovery**: every phase uses the same on-disk A/B `AURRELOC`
//!    journal (`version = 2`, `live_mode = true`). If power is cut at any point
//!    mid-move, `aurora-relocate-initramfs.sh` / `relocate-grow --resume` (or
//!    `--rollback`) recovers cleanly on the cold boot before LUKS unlocks.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{FileExt, FileTypeExt, MetadataExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result, refuse};
use crate::growth_power::{check_growth_power_in, detect_chassis_requires_battery};
use crate::hash::sha256;
use crate::luks_shrink::{self, ResizeAuthPolicy, ShrinkLayout, ShrinkOptions};
use crate::stub_relocate::{
    self, DEFAULT_CHUNK_BYTES, JOURNAL_SLOT_BYTES, JOURNAL_TOTAL_BYTES,
    JournalStore, MAX_CHUNK_BYTES, MovingPartition, RelocateAction, RelocateJournal,
    RelocateOptions, RelocatePhase,
};

// Linux device-mapper ioctl ABI constants (`/usr/include/linux/dm-ioctl.h`).
const DM_IOCTL_MAGIC: u32 = 0xfd;
const DM_VERSION_MAJOR: u32 = 4;
const DM_VERSION_MINOR: u32 = 0;
const DM_VERSION_PATCHLEVEL: u32 = 0;

const DM_DEV_CREATE_CMD: u32 = 3;
const DM_DEV_REMOVE_CMD: u32 = 4;
const DM_DEV_SUSPEND_CMD: u32 = 6;
const DM_TABLE_LOAD_CMD: u32 = 9;
const DM_TABLE_CLEAR_CMD: u32 = 10;
const DM_TABLE_STATUS_CMD: u32 = 12;

const DM_SUSPEND_FLAG: u32 = 1 << 1;
const DM_STATUS_TABLE_FLAG: u32 = 1 << 4;
const DM_BUFFER_FULL_FLAG: u32 = 1 << 8;
const DM_SECURE_DATA_FLAG: u32 = 1 << 15;

const DM_NAME_LEN: usize = 128;
const DM_UUID_LEN: usize = 129;
const DM_MAX_TYPE_NAME: usize = 16;

const MIRROR_SYNC_TIMEOUT: Duration = Duration::from_secs(600);
const MIRROR_POLL_INTERVAL: Duration = Duration::from_millis(10);

#[repr(C)]
#[derive(Clone, Copy)]
struct DmIoctl {
    version: [u32; 3],
    data_size: u32,
    data_start: u32,
    target_count: u32,
    open_count: i32,
    flags: u32,
    event_nr: u32,
    padding: u32,
    dev: u64,
    name: [u8; DM_NAME_LEN],
    uuid: [u8; DM_UUID_LEN],
    data: [u8; 7],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DmTargetSpec {
    sector_start: u64,
    length: u64,
    status: i32,
    next: u32,
    target_type: [u8; DM_MAX_TYPE_NAME],
}

const _: () = assert!(std::mem::size_of::<DmIoctl>() == 312);
const _: () = assert!(std::mem::size_of::<DmTargetSpec>() == 40);

/// One target segment in a device-mapper table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DmTarget {
    pub sector_start: u64,
    pub length: u64,
    pub target_type: String,
    pub params: String,
}

/// Parsed single-segment live `dm-crypt` table preserving every optional parameter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveCryptTable {
    pub length_512: u64,
    pub cipher: String,
    pub key_spec: String,
    pub key_bytes: usize,
    pub backing_major: u32,
    pub backing_minor: u32,
    pub data_offset_512: u64,
    pub extra_params: String,
}

impl LiveCryptTable {
    /// Format a replacement `dm-crypt` parameter string, preserving cipher,
    /// `iv_offset = 0`, and every optional parameter verbatim.
    pub fn format_params(
        &self,
        key_spec: &str,
        backing_major: u32,
        backing_minor: u32,
        data_offset_512: u64,
    ) -> String {
        if self.extra_params.is_empty() {
            format!(
                "{} {} 0 {}:{} {}",
                self.cipher, key_spec, backing_major, backing_minor, data_offset_512
            )
        } else {
            format!(
                "{} {} 0 {}:{} {} {}",
                self.cipher,
                key_spec,
                backing_major,
                backing_minor,
                data_offset_512,
                self.extra_params
            )
        }
    }
}

/// Parsed runtime status of a `dm-mirror` segment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MirrorSync {
    Syncing { synced: u64, total: u64 },
    Complete { total: u64 },
}

/// Options for live stub growth + mounted LUKS2 root relocation.
#[derive(Clone, Debug)]
pub struct LiveRelocateOptions {
    pub disk: PathBuf,
    pub stub_partition: PathBuf,
    pub target_bytes: u64,
    pub chunk_bytes: Option<u64>,
    pub grow_apfs: bool,
    pub dry_run: bool,
    pub commit: bool,
    pub auth_policy: ResizeAuthPolicy,
    pub skip_power_check: bool,
    pub power_supply_root: Option<PathBuf>,
    pub chassis_type: Option<String>,
}

/// High-level plan returned by [`plan_live_relocate_grow`].
#[derive(Clone, Debug)]
pub enum LiveGrowPlan {
    AlreadyLargeEnough {
        cur_bytes: u64,
        target_bytes: u64,
    },
    DirectExtend {
        stub_part_num: u32,
        cur_bytes: u64,
        target_bytes: u64,
    },
    OfflineRelocate {
        stub_part_num: u32,
        cur_bytes: u64,
        target_bytes: u64,
        moving_part_nums: Vec<u32>,
    },
    LiveLuksRelocate(Box<LiveLuksPlan>),
}

/// Mount information captured for a non-root moving partition (ESP, `/boot`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedMount {
    pub part_num: u32,
    pub part_path: PathBuf,
    pub mountpoint: PathBuf,
    pub fstype: String,
    pub options: String,
}

/// Full pre-flight plan for a live shrink + `dm-mirror` move of a mounted LUKS2 root.
#[derive(Clone, Debug)]
pub struct LiveLuksPlan {
    pub disk: PathBuf,
    #[allow(dead_code)]
    pub stub_partition: PathBuf,
    pub stub_part_num: u32,
    pub stub_cur_bytes: u64,
    pub stub_target_bytes: u64,
    pub sector_size: u64,
    pub shift_sectors: u64,
    pub shift_bytes: u64,
    pub chunk_bytes: u64,
    pub moving_part_nums: Vec<u32>,
    pub non_root_mounts: Vec<SavedMount>,
    pub root_part_num: u32,
    pub root_part_path: PathBuf,
    pub root_old_start_lba: u64,
    pub root_cur_bytes: u64,
    pub root_target_bytes: u64,
    pub needed_shrink_bytes: u64,
    pub mapper_name: String,
    #[allow(dead_code)]
    pub mapper_dev: PathBuf,
    pub payload_offset_bytes: u64,
    pub has_tokens: bool,
    pub root_mountpoint: PathBuf,
    pub btrfs_devid: u64,
    #[allow(dead_code)]
    pub current_mapping_bytes: u64,
    pub target_inner_bytes: u64,
}

/// Decode a Linux kernel `huge_encode_dev` `u64` into `(major, minor)`.
pub fn decode_dm_dev(dev: u64) -> (u32, u32) {
    let major = (((dev >> 8) & 0xfff) | ((dev >> 32) & !0xfff)) as u32;
    let minor = ((dev & 0xff) | ((dev >> 12) & !0xff)) as u32;
    (major, minor)
}

fn dm_ioctl_req(cmd: u32) -> libc::Ioctl {
    libc::_IOWR::<DmIoctl>(DM_IOCTL_MAGIC, cmd)
}

fn init_dm_ioctl(name: &str, uuid: Option<&str>, data_size: usize, flags: u32) -> Result<DmIoctl> {
    if name.len() >= DM_NAME_LEN {
        refuse!("device-mapper name {name:?} exceeds {DM_NAME_LEN} bytes");
    }
    let mut hdr = DmIoctl {
        version: [DM_VERSION_MAJOR, DM_VERSION_MINOR, DM_VERSION_PATCHLEVEL],
        data_size: u32::try_from(data_size)
            .map_err(|_| Error::Refused("dm ioctl buffer overflow".into()))?,
        data_start: std::mem::size_of::<DmIoctl>() as u32,
        target_count: 0,
        open_count: 0,
        flags,
        event_nr: 0,
        padding: 0,
        dev: 0,
        name: [0u8; DM_NAME_LEN],
        uuid: [0u8; DM_UUID_LEN],
        data: [0u8; 7],
    };
    hdr.name[..name.len()].copy_from_slice(name.as_bytes());
    if let Some(u) = uuid {
        if u.len() >= DM_UUID_LEN {
            refuse!("device-mapper uuid {u:?} exceeds {DM_UUID_LEN} bytes");
        }
        hdr.uuid[..u.len()].copy_from_slice(u.as_bytes());
    }
    Ok(hdr)
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn encode_dm_table_buf(name: &str, targets: &[DmTarget], secure: bool) -> Result<Vec<u8>> {
    let hdr_sz = std::mem::size_of::<DmIoctl>();
    let spec_sz = std::mem::size_of::<DmTargetSpec>();
    let mut payload = Vec::with_capacity(targets.len() * 128);
    for (idx, t) in targets.iter().enumerate() {
        if t.target_type.len() >= DM_MAX_TYPE_NAME {
            refuse!("dm target type {:?} too long", t.target_type);
        }
        let param_bytes = t.params.as_bytes();
        let entry_len = align8(spec_sz + param_bytes.len() + 1);
        let next = if idx + 1 < targets.len() {
            u32::try_from(entry_len)
                .map_err(|_| Error::Refused("dm target entry overflow".into()))?
        } else {
            0
        };
        let mut spec = DmTargetSpec {
            sector_start: t.sector_start,
            length: t.length,
            status: 0,
            next,
            target_type: [0u8; DM_MAX_TYPE_NAME],
        };
        spec.target_type[..t.target_type.len()].copy_from_slice(t.target_type.as_bytes());
        let spec_bytes: [u8; 40] = unsafe { std::mem::transmute(spec) };
        payload.extend_from_slice(&spec_bytes);
        payload.extend_from_slice(param_bytes);
        payload.push(0);
        let pad = entry_len - (spec_sz + param_bytes.len() + 1);
        payload.extend(std::iter::repeat_n(0u8, pad));
    }
    let total = hdr_sz + payload.len();
    let flags = if secure { DM_SECURE_DATA_FLAG } else { 0 };
    let mut hdr = init_dm_ioctl(name, None, total, flags)?;
    hdr.target_count = u32::try_from(targets.len())
        .map_err(|_| Error::Refused("too many dm targets".into()))?;
    let mut buf = vec![0u8; total];
    let hdr_bytes: [u8; 312] = unsafe { std::mem::transmute(hdr) };
    buf[..hdr_sz].copy_from_slice(&hdr_bytes);
    buf[hdr_sz..].copy_from_slice(&payload);
    Ok(buf)
}

/// In-process `/dev/mapper/control` client. Never spawns subprocesses while
/// a device is suspended.
struct DmControl {
    file: File,
}

impl DmControl {
    fn open() -> Result<Self> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/mapper/control")
            .map_err(|e| {
                Error::Refused(format!(
                    "cannot open /dev/mapper/control ({e}); device-mapper kernel support is required"
                ))
            })?;
        Ok(Self { file })
    }

    fn ioctl_raw(&self, cmd: u32, buf: &mut [u8]) -> io::Result<()> {
        // SAFETY: `self.file` is an open `/dev/mapper/control` descriptor and
        // `buf` begins with a valid `DmIoctl` whose `data_size <= buf.len()`.
        let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), dm_ioctl_req(cmd), buf.as_mut_ptr()) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn create_device(&self, name: &str, uuid: &str) -> Result<(u32, u32)> {
        let hdr = init_dm_ioctl(name, Some(uuid), std::mem::size_of::<DmIoctl>(), 0)?;
        let mut buf: [u8; 312] = unsafe { std::mem::transmute(hdr) };
        self.ioctl_raw(DM_DEV_CREATE_CMD, &mut buf).map_err(|e| {
            Error::Refused(format!("DM_DEV_CREATE({name}) failed: {e}"))
        })?;
        let out: DmIoctl = unsafe { std::mem::transmute(buf) };
        Ok(decode_dm_dev(out.dev))
    }

    fn remove_device(&self, name: &str) -> Result<()> {
        let hdr = init_dm_ioctl(name, None, std::mem::size_of::<DmIoctl>(), 0)?;
        let mut buf: [u8; 312] = unsafe { std::mem::transmute(hdr) };
        self.ioctl_raw(DM_DEV_REMOVE_CMD, &mut buf).map_err(|e| {
            Error::Refused(format!("DM_DEV_REMOVE({name}) failed: {e}"))
        })
    }

    fn table_load(&self, name: &str, targets: &[DmTarget], secure: bool) -> Result<()> {
        let mut buf = encode_dm_table_buf(name, targets, secure)?;
        let res = self.ioctl_raw(DM_TABLE_LOAD_CMD, &mut buf);
        if secure {
            // Wipe our userspace copy immediately.
            buf.fill(0);
        }
        res.map_err(|e| Error::Refused(format!("DM_TABLE_LOAD({name}) failed: {e}")))
    }

    fn table_status(&self, name: &str, raw_table: bool) -> Result<Vec<(u64, u64, String, String)>> {
        let mut cap = 16 * 1024usize;
        for _ in 0..4 {
            let flags = if raw_table { DM_STATUS_TABLE_FLAG } else { 0 };
            let hdr = init_dm_ioctl(name, None, cap, flags)?;
            let mut buf = vec![0u8; cap];
            let hdr_bytes: [u8; 312] = unsafe { std::mem::transmute(hdr) };
            buf[..312].copy_from_slice(&hdr_bytes);
            self.ioctl_raw(DM_TABLE_STATUS_CMD, &mut buf).map_err(|e| {
                Error::Refused(format!("DM_TABLE_STATUS({name}) failed: {e}"))
            })?;
            let out_hdr: DmIoctl = unsafe {
                std::ptr::read_unaligned(buf.as_ptr() as *const DmIoctl)
            };
            if (out_hdr.flags & DM_BUFFER_FULL_FLAG) != 0 {
                cap *= 2;
                continue;
            }
            let mut targets = Vec::with_capacity(out_hdr.target_count as usize);
            let data_start = out_hdr.data_start as usize;
            let mut rel = 0usize;
            for _ in 0..out_hdr.target_count {
                let abs = data_start + rel;
                if abs + 40 > buf.len() {
                    refuse!("truncated DM_TABLE_STATUS response for {name}");
                }
                let spec: DmTargetSpec = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(abs) as *const DmTargetSpec)
                };
                let ttype_end = spec
                    .target_type
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(DM_MAX_TYPE_NAME);
                let ttype = String::from_utf8_lossy(&spec.target_type[..ttype_end]).to_string();
                let param_start = abs + 40;
                let param_end = buf[param_start..]
                    .iter()
                    .position(|&b| b == 0)
                    .map(|p| param_start + p)
                    .unwrap_or(buf.len());
                let params = String::from_utf8_lossy(&buf[param_start..param_end]).to_string();
                targets.push((spec.sector_start, spec.length, ttype, params));
                if spec.next == 0 {
                    break;
                }
                // For DM_TABLE_STATUS, `next` is relative to `data_start`!
                rel = spec.next as usize;
            }
            return Ok(targets);
        }
        refuse!("DM_TABLE_STATUS({name}) exceeded buffer limit")
    }

    /// Acquire `mlockall` and prepare ioctl buffers BEFORE loading any inactive
    /// table, then atomically suspend -> resume in-process. An RAII guard clears
    /// the inactive table on any failure before resume.
    fn atomic_swap(&self, name: &str, targets: &[DmTarget], secure: bool) -> Result<()> {
        let mut suspend_buf: [u8; 312] = unsafe {
            std::mem::transmute(init_dm_ioctl(name, None, 312, DM_SUSPEND_FLAG)?)
        };
        let mut resume_buf: [u8; 312] =
            unsafe { std::mem::transmute(init_dm_ioctl(name, None, 312, 0)?) };
        let clear_buf: [u8; 312] =
            unsafe { std::mem::transmute(init_dm_ioctl(name, None, 312, 0)?) };
        let _mlock = MlockGuard::lock_for(name)?;
        self.table_load(name, targets, secure)?;

        struct InactiveTableGuard<'a> {
            ctl: &'a DmControl,
            clear_buf: [u8; 312],
            armed: bool,
        }
        impl Drop for InactiveTableGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    let _ = self.ctl.ioctl_raw(DM_TABLE_CLEAR_CMD, &mut self.clear_buf);
                }
            }
        }
        let mut inactive = InactiveTableGuard {
            ctl: self,
            clear_buf,
            armed: true,
        };

        if let Err(e) = self.ioctl_raw(DM_DEV_SUSPEND_CMD, &mut suspend_buf) {
            refuse!("DM_DEV_SUSPEND(suspend, {name}) failed: {e}");
        }
        // Resume activates the loaded table (clearing the inactive slot).
        inactive.armed = false;
        if let Err(e) = self.ioctl_raw(DM_DEV_SUSPEND_CMD, &mut resume_buf) {
            refuse!("DM_DEV_SUSPEND(resume, {name}) failed: {e}");
        }
        Ok(())
    }

    /// Acquire `mlockall`, pre-load `targets` while LIVE, then:
    /// 1. `DM_DEV_SUSPEND` (flushes all in-flight mirrored writes to BOTH legs),
    /// 2. `fdatasync(disk)` + write A/B journal slot + `fdatasync(disk)` + readback verify,
    /// 3. Optional fault injection right after journal commit (before resume),
    /// 4. `DM_DEV_RESUME` (activates `targets`).
    ///
    /// If locking fails, no inactive table is loaded. If suspend or journal
    /// verification fails, clears the inactive table and resumes the OLD table
    /// so `/` is NEVER left suspended or with a stale inactive table.
    #[allow(clippy::too_many_arguments)]
    fn atomic_checkpoint_swap(
        &self,
        name: &str,
        targets: &[DmTarget],
        disk: &File,
        journal_slot_offset: u64,
        slot_bytes: &[u8],
        readback_buf: &mut [u8],
        fault_before_resume: Option<&str>,
    ) -> Result<()> {
        let mut suspend_buf: [u8; 312] = unsafe {
            std::mem::transmute(init_dm_ioctl(name, None, 312, DM_SUSPEND_FLAG)?)
        };
        let resume_buf: [u8; 312] =
            unsafe { std::mem::transmute(init_dm_ioctl(name, None, 312, 0)?) };
        let mut clear_buf: [u8; 312] =
            unsafe { std::mem::transmute(init_dm_ioctl(name, None, 312, 0)?) };

        let _mlock = MlockGuard::lock_for(name)?;
        self.table_load(name, targets, false)?;

        if let Err(e) = self.ioctl_raw(DM_DEV_SUSPEND_CMD, &mut suspend_buf) {
            let _ = self.ioctl_raw(DM_TABLE_CLEAR_CMD, &mut clear_buf);
            refuse!("DM_DEV_SUSPEND(suspend, {name}) failed: {e}");
        }

        // RAII guard ensures DM_DEV_RESUME runs even on early error or panic!
        struct SuspendGuard<'a> {
            ctl: &'a DmControl,
            resume_buf: [u8; 312],
            clear_buf: [u8; 312],
            active: bool,
        }
        impl SuspendGuard<'_> {
            fn commit_resume(mut self) -> io::Result<()> {
                self.active = false;
                self.ctl.ioctl_raw(DM_DEV_SUSPEND_CMD, &mut self.resume_buf)
            }
        }
        impl Drop for SuspendGuard<'_> {
            fn drop(&mut self) {
                if self.active {
                    let _ = self.ctl.ioctl_raw(DM_TABLE_CLEAR_CMD, &mut self.clear_buf);
                    let _ = self.ctl.ioctl_raw(DM_DEV_SUSPEND_CMD, &mut self.resume_buf);
                }
            }
        }

        let guard = SuspendGuard {
            ctl: self,
            resume_buf,
            clear_buf,
            active: true,
        };

        // Zero allocations, zero `/` filesystem calls while suspended!
        disk.sync_data()?;
        disk.write_all_at(slot_bytes, journal_slot_offset)?;
        disk.sync_data()?;
        stub_relocate::drop_page_cache(disk, journal_slot_offset, slot_bytes.len() as u64);
        disk.read_exact_at(readback_buf, journal_slot_offset)?;
        if readback_buf != slot_bytes {
            return Err(Error::Verify(
                "on-disk live relocation journal slot readback mismatch".into(),
            ));
        }

        if let Some(tag) = fault_before_resume {
            stub_relocate::maybe_inject_relocate_fault(tag);
        }

        guard.commit_resume().map_err(|e| {
            Error::Refused(format!("DM_DEV_SUSPEND(resume, {name}) failed: {e}"))
        })?;
        Ok(())
    }
}

struct MlockGuard {
    locked: bool,
}

impl MlockGuard {
    fn lock_for(dm_name: &str) -> Result<Self> {
        if let Ok(target) = std::env::var("AURORA_STUB_LIVE_FORCE_MLOCK_FAIL") {
            if target == "1" || target == dm_name {
                return Err(Error::Refused(format!(
                    "mlockall(MCL_CURRENT | MCL_FUTURE) failed before DM suspend for {dm_name} (injected ENOMEM); refusing to suspend root backing unlocked"
                )));
            }
        }
        Self::lock()
    }

    fn lock() -> Result<Self> {
        let try_mlock = || unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) };
        if try_mlock() == 0 {
            return Ok(Self { locked: true });
        }
        // Best-effort raise RLIMIT_MEMLOCK as root before retrying once.
        let unlim = libc::rlimit {
            rlim_cur: libc::RLIM_INFINITY,
            rlim_max: libc::RLIM_INFINITY,
        };
        // SAFETY: valid rlimit struct for RLIMIT_MEMLOCK.
        unsafe {
            let _ = libc::setrlimit(libc::RLIMIT_MEMLOCK, &unlim);
        }
        if try_mlock() == 0 {
            return Ok(Self { locked: true });
        }
        Err(Error::Refused(format!(
            "mlockall(MCL_CURRENT | MCL_FUTURE) failed before DM suspend ({}); refusing to suspend root backing unlocked",
            io::Error::last_os_error()
        )))
    }
}

impl Drop for MlockGuard {
    fn drop(&mut self) {
        if self.locked {
            // SAFETY: balances mlockall above.
            unsafe {
                libc::munlockall();
            }
        }
    }
}

/// Parse a single-segment live `dm-crypt` table from `DM_TABLE_STATUS`.
pub fn parse_crypt_table(targets: &[(u64, u64, String, String)]) -> Result<LiveCryptTable> {
    if targets.len() != 1 {
        refuse!(
            "live move requires a single-segment dm-crypt table (found {} segments)",
            targets.len()
        );
    }
    let (start, length_512, ref ttype, ref params) = targets[0];
    if start != 0 || ttype != "crypt" {
        refuse!("unexpected dm-crypt target ({ttype:?}, start={start})");
    }
    let tokens: Vec<&str> = params.split_whitespace().collect();
    if tokens.len() < 5 {
        refuse!("truncated dm-crypt table parameters: {params:?}");
    }
    let cipher = tokens[0].to_string();
    let key_spec = tokens[1].to_string();
    let iv_offset: u64 = tokens[2]
        .parse()
        .map_err(|_| Error::Refused(format!("invalid dm-crypt iv_offset {:?}", tokens[2])))?;
    if iv_offset != 0 {
        refuse!("live move requires dm-crypt iv_offset=0 (found {iv_offset})");
    }
    let (maj_s, min_s) = tokens[3]
        .split_once(':')
        .ok_or_else(|| Error::Refused(format!("invalid dm-crypt backing device {:?}", tokens[3])))?;
    let backing_major: u32 = maj_s
        .parse()
        .map_err(|_| Error::Refused(format!("invalid dm-crypt backing major {maj_s:?}")))?;
    let backing_minor: u32 = min_s
        .parse()
        .map_err(|_| Error::Refused(format!("invalid dm-crypt backing minor {min_s:?}")))?;
    let data_offset_512: u64 = tokens[4]
        .parse()
        .map_err(|_| Error::Refused(format!("invalid dm-crypt data_offset {:?}", tokens[4])))?;
    let key_bytes = parse_crypt_key_bytes(&key_spec)?;
    let extra_params = if tokens.len() > 5 {
        tokens[5..].join(" ")
    } else {
        String::new()
    };
    Ok(LiveCryptTable {
        length_512,
        cipher,
        key_spec,
        key_bytes,
        backing_major,
        backing_minor,
        data_offset_512,
        extra_params,
    })
}

fn parse_crypt_key_bytes(key_spec: &str) -> Result<usize> {
    if let Some(rest) = key_spec.strip_prefix(':') {
        let size_s = rest
            .split(':')
            .next()
            .ok_or_else(|| Error::Refused("malformed keyring dm-crypt key spec".into()))?;
        let n: usize = size_s
            .parse()
            .map_err(|_| Error::Refused(format!("invalid dm-crypt keyring key size {size_s:?}")))?;
        if n == 0 {
            refuse!("zero-length dm-crypt keyring key");
        }
        return Ok(n);
    }
    if key_spec.len() >= 2 && key_spec.len() % 2 == 0 && key_spec.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Ok(key_spec.len() / 2);
    }
    refuse!("unrecognized dm-crypt key specification")
}

/// Parse a `dm-mirror` runtime status string (from `DM_TABLE_STATUS` without
/// `DM_STATUS_TABLE_FLAG`).
///
/// Format: `<num_devs> <dev0> <dev1> <synced>/<total> <num_health> <health_chars> ...`
pub fn parse_mirror_status(status: &str) -> Result<MirrorSync> {
    let toks: Vec<&str> = status.split_whitespace().collect();
    if toks.len() < 4 {
        refuse!("truncated dm-mirror status: {status:?}");
    }
    let num_devs: usize = toks[0]
        .parse()
        .map_err(|_| Error::Refused(format!("invalid dm-mirror device count {:?}", toks[0])))?;
    if num_devs != 2 {
        refuse!("expected 2-leg dm-mirror, got {num_devs}");
    }
    let sync_idx = 1 + num_devs;
    if toks.len() <= sync_idx + 2 {
        refuse!("truncated dm-mirror health fields: {status:?}");
    }
    let (synced_s, total_s) = toks[sync_idx]
        .split_once('/')
        .ok_or_else(|| Error::Refused(format!("invalid dm-mirror sync ratio {:?}", toks[sync_idx])))?;
    let synced: u64 = synced_s
        .parse()
        .map_err(|_| Error::Refused(format!("invalid dm-mirror synced count {synced_s:?}")))?;
    let total: u64 = total_s
        .parse()
        .map_err(|_| Error::Refused(format!("invalid dm-mirror total count {total_s:?}")))?;
    let health_chars = toks[sync_idx + 2];
    if health_chars != "AA" {
        return Err(Error::Verify(format!(
            "dm-mirror leg degraded during live move (health={health_chars:?}, status={status:?})"
        )));
    }
    if total > 0 && synced == total {
        Ok(MirrorSync::Complete { total })
    } else {
        Ok(MirrorSync::Syncing { synced, total })
    }
}

/// Choose a live relocation chunk size that:
/// - is `<= requested.min(shift_bytes)` (guarantees non-overlap `src_end <= dst_start`),
/// - is a multiple of `max(sector_size, 4096)`, and
/// - divides `payload_offset_bytes` so NO chunk ever straddles the LUKS2
///   header/ciphertext boundary.
pub fn choose_live_chunk_bytes(
    requested: u64,
    shift_bytes: u64,
    payload_offset_bytes: u64,
    sector_size: u64,
) -> Result<u64> {
    let unit = sector_size.max(4096);
    if requested == 0 || requested > MAX_CHUNK_BYTES {
        refuse!("chunk size must be between {unit} bytes and {} MiB", MAX_CHUNK_BYTES >> 20);
    }
    if shift_bytes < unit {
        refuse!("shift size ({shift_bytes} bytes) is smaller than {unit} bytes");
    }
    if payload_offset_bytes == 0 || payload_offset_bytes % unit != 0 {
        refuse!("LUKS2 payload offset ({payload_offset_bytes} bytes) is not aligned to {unit} bytes");
    }
    let cap = requested.min(shift_bytes).min(payload_offset_bytes);
    // Find largest power-of-2 multiple of `unit` that is `<= cap` and divides `payload_offset_bytes`.
    let mut cand = unit;
    let mut best = 0u64;
    while cand <= cap {
        if payload_offset_bytes % cand == 0 {
            best = cand;
        }
        match cand.checked_mul(2) {
            Some(next) => cand = next,
            None => break,
        }
    }
    if best == 0 {
        refuse!(
            "cannot align live chunk size with shift={shift_bytes}B and payload_offset={payload_offset_bytes}B"
        );
    }
    Ok(best)
}

/// Choose a valid `dm-mirror` region size in 512-byte sectors (power of 2,
/// `>= max(sector_size/512, 16)`, `<= chunk_sectors_512`).
pub fn choose_mirror_region_sectors(chunk_sectors_512: u64, sector_size: u64) -> u64 {
    let min_region = (sector_size / 512).max(16);
    let preferred = 1024u64; // 512 KiB
    let mut r = preferred.min(chunk_sectors_512);
    // Round down to power of 2
    if r == 0 {
        return min_region;
    }
    r = 1u64 << (63 - r.leading_zeros());
    r.max(min_region).min(chunk_sectors_512)
}

/// Build the `aurora-move-backing` DM table for either:
/// - `mirror_chunk = Some((cstart_512, clen_512))`: `[0..cstart)` linear old,
///   `[cstart..cstart+clen)` `dm-mirror` old -> new, `[cstart+clen..inner_len)` linear new;
/// - `mirror_chunk = None` with `moved_tail_start_512`: `[0..moved)` linear old,
///   `[moved..inner_len)` linear new.
pub fn build_backing_targets(
    backing_dev: &str,
    old_data_lba_512: u64,
    new_data_lba_512: u64,
    inner_len_512: u64,
    moved_tail_start_512: u64,
    mirror_chunk: Option<(u64, u64)>,
    sector_size: u64,
) -> Result<Vec<DmTarget>> {
    if new_data_lba_512 <= old_data_lba_512 {
        refuse!("invalid live backing offsets: new <= old");
    }
    let mut targets = Vec::with_capacity(3);
    match mirror_chunk {
        Some((cstart, clen)) => {
            if clen == 0 || cstart + clen > inner_len_512 || cstart + clen != moved_tail_start_512 {
                refuse!(
                    "invalid mirror chunk [{cstart}..+{clen}) vs tail={moved_tail_start_512} inner={inner_len_512}"
                );
            }
            if cstart > 0 {
                targets.push(DmTarget {
                    sector_start: 0,
                    length: cstart,
                    target_type: "linear".into(),
                    params: format!("{backing_dev} {old_data_lba_512}"),
                });
            }
            let region = choose_mirror_region_sectors(clen, sector_size);
            targets.push(DmTarget {
                sector_start: cstart,
                length: clen,
                target_type: "mirror".into(),
                params: format!(
                    "core 1 {region} 2 {backing_dev} {} {backing_dev} {}",
                    old_data_lba_512 + cstart,
                    new_data_lba_512 + cstart
                ),
            });
            let tail_start = cstart + clen;
            if tail_start < inner_len_512 {
                targets.push(DmTarget {
                    sector_start: tail_start,
                    length: inner_len_512 - tail_start,
                    target_type: "linear".into(),
                    params: format!("{backing_dev} {}", new_data_lba_512 + tail_start),
                });
            }
        }
        None => {
            if moved_tail_start_512 > inner_len_512 {
                refuse!("moved_tail_start_512 exceeds inner_len_512");
            }
            if moved_tail_start_512 > 0 {
                targets.push(DmTarget {
                    sector_start: 0,
                    length: moved_tail_start_512,
                    target_type: "linear".into(),
                    params: format!("{backing_dev} {old_data_lba_512}"),
                });
            }
            if moved_tail_start_512 < inner_len_512 {
                targets.push(DmTarget {
                    sector_start: moved_tail_start_512,
                    length: inner_len_512 - moved_tail_start_512,
                    target_type: "linear".into(),
                    params: format!("{backing_dev} {}", new_data_lba_512 + moved_tail_start_512),
                });
            }
        }
    }
    Ok(targets)
}

/// RAII wrapper for a volume key linked into the root session keyring.
struct LinkedVolumeKey {
    key_spec: String,
    temp_key_id: Option<i32>,
    fallback_ring: Option<i32>,
}

impl LinkedVolumeKey {
    fn acquire(
        crypt_table: &LiveCryptTable,
        disk: &Path,
        root_old_start_bytes: u64,
        payload_offset_bytes: u64,
        sector_size: u64,
        has_tokens: bool,
        auth_policy: ResizeAuthPolicy,
    ) -> Result<Self> {
        // 1. If the live dm-crypt table already references a keyring key that is
        //    currently searchable in our session/user keyring, reuse it directly!
        if let Some(rest) = crypt_table.key_spec.strip_prefix(':') {
            let parts: Vec<&str> = rest.splitn(3, ':').collect();
            if parts.len() == 3 && matches!(parts[1], "logon" | "user") {
                if search_key_in_keyring(KEY_SPEC_SESSION_KEYRING, parts[1], parts[2]).is_some()
                    || keyctl_has_key(parts[1], parts[2])
                {
                    return Ok(Self {
                        key_spec: crypt_table.key_spec.clone(),
                        temp_key_id: None,
                        fallback_ring: None,
                    });
                }
            }
        }

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let pid = std::process::id();
        let desc = format!("aurora-live-vk-{pid}-{ts:x}");
        let probe_name = format!("aurora-vk-probe-{pid}");
        // Join a fresh anonymous session keyring attached directly to `current->cred`
        // BEFORE spawning `cryptsetup`. Unlike `KEYCTL_GET_KEYRING_ID(@s, 1)` (which
        // can fall back to `@us` without attaching a session keyring on non-PAM /
        // initramfs shells), `KEYCTL_JOIN_SESSION_KEYRING(NULL)` guarantees parent
        // `DM_TABLE_LOAD` and child `cryptsetup` share the exact same `@s` keyring
        // with full possessor permissions across all Linux kernels.
        let session_keyring_id = join_anonymous_session_keyring()?;
        let link_arg = format!("@s::%user:{desc}");

        // Attach a temporary read-only loop device covering ONLY the LUKS2 header +
        // one payload sector. Using `cryptsetup open --readonly --link-vk-to-keyring`
        // on this read-only loop avoids EBUSY on the mounted root partition AND works
        // identically on cryptsetup 2.7.0 (where `--test-passphrase` does not link
        // keys) through 2.8.x+, while still prompting at most once.
        let hdr_window = payload_offset_bytes.saturating_add(sector_size.max(4096) * 16);
        let hdr_loop = LoopBacking::attach_readonly_slice(
            disk,
            sector_size,
            root_old_start_bytes,
            hdr_window,
        )?;
        let hdr_dev = hdr_loop.path.to_string_lossy().to_string();

        struct ProbeCloseGuard(String);
        impl Drop for ProbeCloseGuard {
            fn drop(&mut self) {
                let _ = Command::new("cryptsetup")
                    .args(["close", &self.0])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        let _close_probe = ProbeCloseGuard(probe_name.clone());

        // 2. Try enrolled token non-interactively if requested or available.
        if matches!(auth_policy, ResizeAuthPolicy::TokenOnly) {
            let st = Command::new("cryptsetup")
                .args([
                    "open",
                    "--readonly",
                    "--token-only",
                    "--batch-mode",
                    "--link-vk-to-keyring",
                    &link_arg,
                    &hdr_dev,
                    &probe_name,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()?;
            if st.status.success() {
                drop(_close_probe);
                drop(hdr_loop);
                return Self::finish_linked(session_keyring_id, &desc, crypt_table.key_bytes);
            }
            refuse!(
                "cryptsetup --token-only volume-key link failed ({})",
                String::from_utf8_lossy(&st.stderr).trim()
            );
        }

        if has_tokens {
            let st = Command::new("cryptsetup")
                .args([
                    "open",
                    "--readonly",
                    "--token-only",
                    "--batch-mode",
                    "--link-vk-to-keyring",
                    &link_arg,
                    &hdr_dev,
                    &probe_name,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()?;
            if st.status.success() {
                drop(_close_probe);
                drop(hdr_loop);
                return Self::finish_linked(session_keyring_id, &desc, crypt_table.key_bytes);
            }
        }

        if matches!(auth_policy, ResizeAuthPolicy::NonInteractiveOnly) {
            refuse!(
                "live LUKS2 move needs the volume key in the kernel keyring (or an enrolled token), \
                 and --non-interactive was set"
            );
        }

        // 3. ONE local TTY prompt via cryptsetup itself (never reads/logs passphrase).
        let mut cmd = Command::new("cryptsetup");
        cmd.args([
            "open",
            "--readonly",
            "--tries",
            "1",
            "--link-vk-to-keyring",
            &link_arg,
            &hdr_dev,
            &probe_name,
        ]);
        if unsafe { libc::isatty(libc::STDIN_FILENO) == 1 } {
            cmd.stdin(Stdio::inherit());
        } else {
            let tty = OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/tty")
                .map_err(|e| {
                    Error::Refused(format!(
                        "live LUKS2 move needs a local terminal to link the volume key ({e})"
                    ))
                })?;
            cmd.stdin(Stdio::from(tty));
        }
        cmd.stdout(Stdio::inherit()).stderr(Stdio::inherit());
        let st = cmd.status()?;
        if !st.success() {
            refuse!("cryptsetup volume-key authentication failed or was cancelled");
        }
        drop(_close_probe);
        drop(hdr_loop);
        Self::finish_linked(session_keyring_id, &desc, crypt_table.key_bytes)
    }

    fn finish_linked(session_keyring_id: i32, desc: &str, key_bytes: usize) -> Result<Self> {
        Self::finish_linked_with(
            session_keyring_id,
            desc,
            key_bytes,
            search_key_in_keyring,
            link_key_to_keyring,
            revoke_and_unlink_key,
        )
    }

    fn finish_linked_with<S, L, C>(
        session_keyring_id: i32,
        desc: &str,
        key_bytes: usize,
        mut search: S,
        mut link: L,
        mut cleanup: C,
    ) -> Result<Self>
    where
        S: FnMut(i32, &str, &str) -> Option<i32>,
        L: FnMut(i32, i32) -> io::Result<()>,
        C: FnMut(i32, Option<i32>),
    {
        // Verify the linked key is searchable BEFORE shrinking Btrfs or calling DM_TABLE_LOAD.
        // Check both `user` and `logon` across `@s`, `@us`, and `@u` to handle every
        // cryptsetup version (2.7.0+); if found only in `@us`/`@u`, require both
        // `KEYCTL_LINK` into `@s` AND a confirmed `@s` lookup before returning Ok.
        for ktype in ["user", "logon"] {
            if let Some(kid) = search(session_keyring_id, ktype, desc) {
                return Ok(Self {
                    key_spec: format!(":{key_bytes}:{ktype}:{desc}"),
                    temp_key_id: Some(kid),
                    fallback_ring: None,
                });
            }
            for fallback_ring in [KEY_SPEC_USER_SESSION_KEYRING, KEY_SPEC_USER_KEYRING] {
                if let Some(kid) = search(fallback_ring, ktype, desc) {
                    if let Err(e) = link(kid, session_keyring_id) {
                        cleanup(kid, Some(fallback_ring));
                        refuse!(
                            "failed to link volume key {desc:?} from keyring {fallback_ring} into session keyring {session_keyring_id}: {e}"
                        );
                    }
                    if search(session_keyring_id, ktype, desc) != Some(kid) {
                        cleanup(kid, Some(fallback_ring));
                        refuse!(
                            "linked volume key {desc:?} into session keyring {session_keyring_id}, but subsequent session lookup failed"
                        );
                    }
                    return Ok(Self {
                        key_spec: format!(":{key_bytes}:{ktype}:{desc}"),
                        temp_key_id: Some(kid),
                        fallback_ring: Some(fallback_ring),
                    });
                }
            }
        }
        refuse!(
            "cryptsetup succeeded but linked volume key {desc:?} is not searchable in session keyring {session_keyring_id}"
        )
    }
}

impl Drop for LinkedVolumeKey {
    fn drop(&mut self) {
        if let Some(kid) = self.temp_key_id.take() {
            revoke_and_unlink_key(kid, self.fallback_ring.take());
        }
    }
}

const KEYCTL_JOIN_SESSION_KEYRING: libc::c_long = 1;
const KEYCTL_REVOKE: libc::c_long = 3;
const KEYCTL_LINK: libc::c_long = 8;
const KEYCTL_UNLINK: libc::c_long = 9;
const KEYCTL_SEARCH: libc::c_long = 10;

const KEY_SPEC_SESSION_KEYRING: i32 = -3;
const KEY_SPEC_USER_KEYRING: i32 = -4;
const KEY_SPEC_USER_SESSION_KEYRING: i32 = -5;

fn join_anonymous_session_keyring() -> Result<i32> {
    // SAFETY: `keyctl(KEYCTL_JOIN_SESSION_KEYRING, NULL)` allocates and attaches
    // a new anonymous session keyring to the current process credentials.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_JOIN_SESSION_KEYRING,
            std::ptr::null::<libc::c_char>(),
        )
    };
    if rc < 0 {
        return Err(Error::Refused(format!(
            "cannot join anonymous session keyring for live LUKS2 move: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(rc as i32)
}

fn search_key_in_keyring(keyring: i32, key_type: &str, desc: &str) -> Option<i32> {
    let c_type = CString::new(key_type).ok()?;
    let c_desc = CString::new(desc).ok()?;
    // SAFETY: valid NUL-terminated C strings passed to `keyctl(KEYCTL_SEARCH, ...)`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_SEARCH,
            keyring as libc::c_long,
            c_type.as_ptr(),
            c_desc.as_ptr(),
            0 as libc::c_long,
        )
    };
    if rc < 0 { None } else { Some(rc as i32) }
}

fn link_key_to_keyring(key_id: i32, keyring: i32) -> io::Result<()> {
    // SAFETY: scalar key serial IDs passed to `keyctl(KEYCTL_LINK, ...)`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_LINK,
            key_id as libc::c_long,
            keyring as libc::c_long,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn revoke_and_unlink_key(key_id: i32, extra_ring: Option<i32>) {
    // SAFETY: scalar key serial IDs passed to `keyctl(KEYCTL_UNLINK / KEYCTL_REVOKE)`.
    unsafe {
        let _ = libc::syscall(
            libc::SYS_keyctl,
            KEYCTL_UNLINK,
            key_id as libc::c_long,
            KEY_SPEC_SESSION_KEYRING as libc::c_long,
        );
        if let Some(ring) = extra_ring {
            let _ = libc::syscall(
                libc::SYS_keyctl,
                KEYCTL_UNLINK,
                key_id as libc::c_long,
                ring as libc::c_long,
            );
        }
        let _ = libc::syscall(libc::SYS_keyctl, KEYCTL_REVOKE, key_id as libc::c_long);
    }
}

fn keyctl_has_key(key_type: &str, desc: &str) -> bool {
    Command::new("keyctl")
        .args(["search", "@s", key_type, desc])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// RAII wrapper for a direct-I/O whole-disk loop device.
struct LoopBacking {
    path: PathBuf,
    detached: bool,
}

impl LoopBacking {
    fn attach_readonly_slice(
        disk: &Path,
        sector_size: u64,
        offset_bytes: u64,
        sizelimit_bytes: u64,
    ) -> Result<Self> {
        let out = Command::new("losetup")
            .args([
                "--show",
                "-f",
                "-r",
                "--sector-size",
                &sector_size.to_string(),
                "--offset",
                &offset_bytes.to_string(),
                "--sizelimit",
                &sizelimit_bytes.to_string(),
                &disk.to_string_lossy(),
            ])
            .output()?;
        if !out.status.success() {
            refuse!(
                "losetup -r slice failed for {}: {}",
                disk.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if path.as_os_str().is_empty() {
            refuse!("losetup returned an empty loop device path");
        }
        Ok(Self {
            path,
            detached: false,
        })
    }

    fn attach(disk: &Path, sector_size: u64) -> Result<Self> {
        let out = Command::new("losetup")
            .args([
                "--show",
                "-f",
                "--direct-io=on",
                "--sector-size",
                &sector_size.to_string(),
                &disk.to_string_lossy(),
            ])
            .output()?;
        if !out.status.success() {
            refuse!(
                "losetup --direct-io=on failed for {}: {}",
                disk.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let path = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if path.as_os_str().is_empty() {
            refuse!("losetup returned an empty loop device path");
        }
        Ok(Self {
            path,
            detached: false,
        })
    }

    fn keep_alive(&mut self) {
        self.detached = true;
    }

    fn detach(mut self) -> Result<()> {
        self.detached = true;
        let out = Command::new("losetup")
            .args(["-d", &self.path.to_string_lossy()])
            .output()?;
        if !out.status.success() {
            refuse!(
                "losetup -d {} failed: {}",
                self.path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }
}

impl Drop for LoopBacking {
    fn drop(&mut self) {
        if !self.detached {
            let _ = Command::new("losetup")
                .args(["-d", &self.path.to_string_lossy()])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// RAII wrapper that unmounts non-root moving partitions (ESP, `/boot`) before
/// relocation and guarantees remounting them afterwards or on error unwind.
struct TemporarilyUnmounted {
    unmounted: Vec<SavedMount>,
}

impl TemporarilyUnmounted {
    fn unmount_all(mounts: &[SavedMount]) -> Result<Self> {
        let mut guard = Self {
            unmounted: Vec::with_capacity(mounts.len()),
        };
        // Unmount deepest mountpoints first (e.g. `/boot/efi` before `/boot`!).
        let mut ordered = mounts.to_vec();
        ordered.sort_by(|a, b| b.mountpoint.as_os_str().len().cmp(&a.mountpoint.as_os_str().len()));
        for m in ordered {
            let out = Command::new("umount")
                .arg(&m.mountpoint)
                .output()?;
            if !out.status.success() {
                refuse!(
                    "cannot unmount {} ({}) before live move: {}",
                    m.mountpoint.display(),
                    m.part_path.display(),
                    String::from_utf8_lossy(&out.stderr).trim()
                );
            }
            guard.unmounted.push(m);
        }
        Ok(guard)
    }

    fn remount_all(mut self) -> Result<()> {
        // Remount shallowest mountpoints first (e.g. `/boot` before `/boot/efi`!).
        let mut ordered = std::mem::take(&mut self.unmounted);
        ordered.sort_by(|a, b| a.mountpoint.as_os_str().len().cmp(&b.mountpoint.as_os_str().len()));
        let mut first_err = None;
        for m in ordered {
            let out = Command::new("mount")
                .args(["-t", &m.fstype])
                .arg(&m.part_path)
                .arg(&m.mountpoint)
                .output();
            match out {
                Ok(o) if o.status.success() => {}
                Ok(o) => {
                    if first_err.is_none() {
                        first_err = Some(Error::Refused(format!(
                            "failed to remount {} at {}: {}",
                            m.part_path.display(),
                            m.mountpoint.display(),
                            String::from_utf8_lossy(&o.stderr).trim()
                        )));
                    }
                }
                Err(e) => {
                    if first_err.is_none() {
                        first_err = Some(e.into());
                    }
                }
            }
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

impl Drop for TemporarilyUnmounted {
    fn drop(&mut self) {
        if self.unmounted.is_empty() {
            return;
        }
        let mut ordered = std::mem::take(&mut self.unmounted);
        ordered.sort_by(|a, b| a.mountpoint.as_os_str().len().cmp(&b.mountpoint.as_os_str().len()));
        for m in ordered {
            let _ = Command::new("mount")
                .args(["-t", &m.fstype])
                .arg(&m.part_path)
                .arg(&m.mountpoint)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Ensure the kernel `dm-mirror` target is loaded and available.
fn ensure_dm_mirror_available() -> Result<()> {
    let has_mirror = || {
        Command::new("dmsetup")
            .arg("targets")
            .output()
            .is_ok_and(|o| {
                o.status.success()
                    && String::from_utf8_lossy(&o.stdout)
                        .lines()
                        .any(|l| l.split_whitespace().next() == Some("mirror"))
            })
    };
    if has_mirror() {
        return Ok(());
    }
    let _ = Command::new("modprobe")
        .arg("dm-mirror")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if has_mirror() {
        return Ok(());
    }
    refuse!(
        "kernel dm-mirror target is unavailable (CONFIG_DM_MIRROR); cannot perform live encrypted root move"
    )
}

/// Inspect the disk layout and classify how to grow `stub_partition` to `target_bytes`
/// without modifying any disk sector.
pub fn plan_live_relocate_grow(opts: &LiveRelocateOptions) -> Result<LiveGrowPlan> {
    let (disk_file, disk_bytes, sector_size) = stub_relocate::open_disk(&opts.disk, false)?;
    let (pri, bak) = stub_relocate::read_and_verify_dual_gpt(&disk_file, disk_bytes, sector_size)?;
    if pri.entry_array != bak.entry_array || pri.disk_guid != bak.disk_guid {
        refuse!("primary and backup GPT copies disagree before live growth");
    }
    let parts = stub_relocate::parse_gpt_entries(&pri)?;
    let stub_num = stub_relocate::parse_part_num_from_device(&opts.disk, &opts.stub_partition)?;
    let Some(stub_part) = parts.iter().find(|p| p.part_num as usize == stub_num) else {
        refuse!(
            "stub partition {} (part {}) not found in GPT on {}",
            opts.stub_partition.display(),
            stub_num,
            opts.disk.display()
        );
    };
    let cur_bytes = stub_part.size_sectors() * sector_size;
    if cur_bytes >= opts.target_bytes {
        return Ok(LiveGrowPlan::AlreadyLargeEnough {
            cur_bytes,
            target_bytes: opts.target_bytes,
        });
    }
    if opts.target_bytes % sector_size != 0 || opts.target_bytes % 4096 != 0 {
        refuse!(
            "target stub size {} bytes must be aligned to sector size ({sector_size}B) and 4096B",
            opts.target_bytes
        );
    }

    let mut ordered = parts.clone();
    ordered.sort_by_key(|p| p.start_lba);
    for w in ordered.windows(2) {
        if w[0].end_lba >= w[1].start_lba {
            refuse!("GPT partitions {} and {} overlap", w[0].part_num, w[1].part_num);
        }
    }
    let ord_stub_pos = ordered
        .iter()
        .position(|p| p.part_num == stub_part.part_num)
        .unwrap();
    let stub_new_sectors = opts.target_bytes / sector_size;
    let needed_extra_sectors = stub_new_sectors - stub_part.size_sectors();
    let next_start_after_stub = ordered
        .get(ord_stub_pos + 1)
        .map_or(pri.last_usable_lba + 1, |p| p.start_lba);
    let immediate_gap = next_start_after_stub.saturating_sub(stub_part.end_lba + 1);
    if immediate_gap >= needed_extra_sectors {
        return Ok(LiveGrowPlan::DirectExtend {
            stub_part_num: stub_part.part_num,
            cur_bytes,
            target_bytes: opts.target_bytes,
        });
    }

    // Collect the movable chain immediately after the stub.
    let mut chain = Vec::new();
    for p in &ordered[(ord_stub_pos + 1)..] {
        if !stub_relocate::is_movable_partition_type(&p.type_guid) {
            break;
        }
        chain.push(p.clone());
    }
    if chain.is_empty() {
        refuse!(
            "partition immediately following stub is protected/non-movable and only {} MiB contiguous space is free",
            (immediate_gap * sector_size) >> 20
        );
    }

    // Check if all partitions in the chain are already offline.
    let mut check_nums = vec![stub_part.part_num];
    check_nums.extend(chain.iter().map(|p| p.part_num));
    if stub_relocate::verify_part_nums_offline(&opts.disk, &check_nums).is_ok() {
        return Ok(LiveGrowPlan::OfflineRelocate {
            stub_part_num: stub_part.part_num,
            cur_bytes,
            target_bytes: opts.target_bytes,
            moving_part_nums: chain.iter().map(|p| p.part_num).collect(),
        });
    }

    // Live path: stub itself must be offline; the last movable partition in the
    // chain must be an active LUKS2+Btrfs root, and all earlier moving
    // partitions must have no DM/swap holders (only unmountable plain mounts).
    stub_relocate::verify_part_nums_offline(&opts.disk, &[stub_part.part_num])?;

    let root_part = chain.last().unwrap();
    let root_idx = ordered
        .iter()
        .position(|p| p.part_num == root_part.part_num)
        .unwrap();
    let next_after_root = ordered
        .get(root_idx + 1)
        .map_or(pri.last_usable_lba + 1, |p| p.start_lba);

    let stub_new_end_excl = stub_part.start_lba + stub_new_sectors;
    let first_moving_start = chain[0].start_lba;
    let required_shift = stub_new_end_excl.saturating_sub(first_moving_start);
    let align_secs = (4096 / sector_size).max(1);
    let shift_sectors = required_shift.div_ceil(align_secs) * align_secs;
    let shift_bytes = shift_sectors * sector_size;
    let journal_reserve_sectors = JOURNAL_TOTAL_BYTES / sector_size;
    let journal_tail_start =
        stub_relocate::align_down_4k_lba(next_after_root.saturating_sub(journal_reserve_sectors), sector_size);
    let max_root_end_excl_after_shift = journal_tail_start
        .checked_sub(shift_sectors)
        .ok_or_else(|| Error::Refused("insufficient disk space before protected tail partition".into()))?;
    let current_root_end_excl = root_part.end_lba + 1;
    let needed_shrink_sectors = current_root_end_excl.saturating_sub(max_root_end_excl_after_shift);
    // Align shrink up to 1 MiB for clean Btrfs/LUKS2 boundaries (or 4 KiB minimum).
    let mib_sectors = (1024 * 1024 / sector_size).max(align_secs);
    let needed_shrink_sectors = if needed_shrink_sectors > 0 {
        needed_shrink_sectors.div_ceil(mib_sectors) * mib_sectors
    } else {
        0
    };
    let root_cur_bytes = root_part.size_sectors() * sector_size;
    let needed_shrink_bytes = needed_shrink_sectors * sector_size;
    let root_target_bytes = root_cur_bytes
        .checked_sub(needed_shrink_bytes)
        .ok_or_else(|| Error::Refused("root partition is too small to shrink for stub growth".into()))?;

    let root_part_path = stub_relocate::partition_node_path(&opts.disk, root_part.part_num as usize);

    // Inspect root partition via luks_shrink planner (read-only!).
    // If needed_shrink_bytes == 0, still validate the LUKS2+Btrfs layout by
    // passing a temporary 4 KiB-smaller probe target.
    let probe_target = if needed_shrink_bytes > 0 {
        root_target_bytes
    } else {
        root_cur_bytes.saturating_sub(4096)
    };
    let shrink_plan = luks_shrink::plan_root_shrink(&ShrinkOptions {
        disk: opts.disk.clone(),
        partition: root_part_path.clone(),
        target_bytes: probe_target,
        mountpoint: None,
        auth_policy: opts.auth_policy,
        dry_run: true,
        commit: false,
    })?;
    let ShrinkLayout::Luks2Btrfs {
        mapper_name,
        mapper_dev,
        payload_offset_bytes,
        current_mapping_bytes,
        has_tokens,
        mountpoint: root_mountpoint,
        btrfs_devid,
        ..
    } = shrink_plan.layout
    else {
        refuse!(
            "live in-place move of a mounted root requires LUKS2+Btrfs (found {}); \
             for an unencrypted boxed-in root without contiguous free space, run offline relocation",
            shrink_plan.layout.kind_name()
        );
    };

    let target_inner_bytes = root_target_bytes
        .checked_sub(payload_offset_bytes)
        .ok_or_else(|| Error::Refused("root target smaller than LUKS2 payload offset".into()))?;
    if target_inner_bytes < luks_shrink::MIN_FILESYSTEM_BYTES {
        refuse!("shrunk root inner size ({} MiB) below minimum", target_inner_bytes >> 20);
    }

    let requested_chunk = opts.chunk_bytes.unwrap_or(DEFAULT_CHUNK_BYTES);
    let chunk_bytes = choose_live_chunk_bytes(
        requested_chunk,
        shift_bytes,
        payload_offset_bytes,
        sector_size,
    )?;

    // Inspect non-root moving partitions: collect their active mounts and reject
    // any active swap or DM/sysfs holders on them.
    let mut non_root_mounts = Vec::new();
    for p in &chain[..chain.len() - 1] {
        let ppath = stub_relocate::partition_node_path(&opts.disk, p.part_num as usize);
        let mounts = inspect_non_root_moving_partition(&ppath, p.part_num)?;
        non_root_mounts.extend(mounts);
    }

    Ok(LiveGrowPlan::LiveLuksRelocate(Box::new(LiveLuksPlan {
        disk: opts.disk.clone(),
        stub_partition: opts.stub_partition.clone(),
        stub_part_num: stub_part.part_num,
        stub_cur_bytes: cur_bytes,
        stub_target_bytes: opts.target_bytes,
        sector_size,
        shift_sectors,
        shift_bytes,
        chunk_bytes,
        moving_part_nums: chain.iter().map(|p| p.part_num).collect(),
        non_root_mounts,
        root_part_num: root_part.part_num,
        root_part_path,
        root_old_start_lba: root_part.start_lba,
        root_cur_bytes,
        root_target_bytes,
        needed_shrink_bytes,
        mapper_name,
        mapper_dev,
        payload_offset_bytes,
        has_tokens,
        root_mountpoint,
        btrfs_devid,
        current_mapping_bytes,
        target_inner_bytes,
    })))
}

fn inspect_non_root_moving_partition(ppath: &Path, part_num: u32) -> Result<Vec<SavedMount>> {
    let pmeta = fs::metadata(ppath)?;
    if !pmeta.file_type().is_block_device() {
        refuse!("{} is not a block device", ppath.display());
    }
    let prdev = pmeta.rdev();
    let maj = stub_relocate::libc_major(prdev);
    let min = stub_relocate::libc_minor(prdev);
    let sys = fs::canonicalize(format!("/sys/dev/block/{maj}:{min}"))?;
    if let Some(h) = fs::read_dir(sys.join("holders"))?.next() {
        refuse!(
            "moving partition {} (part {}) has active holder {}; cannot move live",
            ppath.display(),
            part_num,
            h?.file_name().to_string_lossy()
        );
    }
    let swaps = fs::read_to_string("/proc/swaps")?;
    for line in swaps.lines().skip(1) {
        if let Some(src) = line.split_whitespace().next() {
            if src.starts_with('/') {
                if let Ok(sm) = fs::metadata(src) {
                    if sm.file_type().is_block_device() && sm.rdev() == prdev {
                        refuse!(
                            "moving partition {} (part {}) is active swap; disable swap first",
                            ppath.display(),
                            part_num
                        );
                    }
                }
            }
        }
    }
    let mut found = Vec::new();
    let mounts = fs::read_to_string("/proc/self/mounts")?;
    for line in mounts.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 4 {
            continue;
        }
        let (src, mp, fstype, options) = (toks[0], toks[1], toks[2], toks[3]);
        if !src.starts_with('/') {
            continue;
        }
        if let Ok(sm) = fs::metadata(src) {
            if sm.file_type().is_block_device() && sm.rdev() == prdev {
                found.push(SavedMount {
                    part_num,
                    part_path: ppath.to_path_buf(),
                    mountpoint: PathBuf::from(unescape_mount_path(mp)),
                    fstype: fstype.to_string(),
                    options: options.to_string(),
                });
            }
        }
    }
    Ok(found)
}

fn unescape_mount_path(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

/// Print a human-readable summary of a [`LiveGrowPlan`].
pub fn print_live_grow_plan(plan: &LiveGrowPlan) {
    match plan {
        LiveGrowPlan::AlreadyLargeEnough {
            cur_bytes,
            target_bytes,
        } => {
            println!(
                "live-grow-plan: stub is already {} MiB (>= {} MiB target); skipping growth",
                cur_bytes >> 20,
                target_bytes >> 20
            );
        }
        LiveGrowPlan::DirectExtend {
            stub_part_num,
            cur_bytes,
            target_bytes,
        } => {
            println!(
                "live-grow-plan: mode=direct-extend stub=part{} {} -> {} MiB (contiguous free space available)",
                stub_part_num,
                cur_bytes >> 20,
                target_bytes >> 20
            );
        }
        LiveGrowPlan::OfflineRelocate {
            stub_part_num,
            cur_bytes,
            target_bytes,
            moving_part_nums,
        } => {
            println!(
                "live-grow-plan: mode=offline-relocate stub=part{} {} -> {} MiB moving={:?}",
                stub_part_num,
                cur_bytes >> 20,
                target_bytes >> 20,
                moving_part_nums
            );
        }
        LiveGrowPlan::LiveLuksRelocate(p) => {
            println!(
                "live-grow-plan: mode=live-dm-mirror disk={} sector={}B",
                p.disk.display(),
                p.sector_size
            );
            println!(
                "  stub:  part={} {} -> {} MiB (shift +{} MiB, chunk={} KiB)",
                p.stub_part_num,
                p.stub_cur_bytes >> 20,
                p.stub_target_bytes >> 20,
                p.shift_bytes >> 20,
                p.chunk_bytes >> 10
            );
            println!(
                "  root:  part={} mapper={} mount={} shrink={} MiB ({} -> {} MiB)",
                p.root_part_num,
                p.mapper_name,
                p.root_mountpoint.display(),
                p.needed_shrink_bytes >> 20,
                p.root_cur_bytes >> 20,
                p.root_target_bytes >> 20
            );
            println!("  move:  partitions {:?} (journaled A/B, crash-safe, no reboot)", p.moving_part_nums);
            for m in &p.non_root_mounts {
                println!(
                    "  temp-umount: part={} {} ({})",
                    m.part_num,
                    m.mountpoint.display(),
                    m.fstype
                );
            }
        }
    }
}

/// Top-level entry point for `aurora-stub relocate-grow --live` and integrated
/// `upgrade-stub` automatic growth.
pub fn run_live_relocate_grow(opts: &LiveRelocateOptions) -> Result<()> {
    if opts.dry_run && opts.commit {
        refuse!("live relocate-grow cannot combine --dry-run and --commit");
    }
    check_live_power(opts, None)?;

    let plan = plan_live_relocate_grow(opts)?;
    print_live_grow_plan(&plan);

    if opts.dry_run || !opts.commit {
        if !opts.dry_run {
            println!("dry-run only (pass --commit to execute live stub growth)");
        }
        return Ok(());
    }

    match plan {
        LiveGrowPlan::AlreadyLargeEnough { .. } => Ok(()),
        LiveGrowPlan::DirectExtend { .. } | LiveGrowPlan::OfflineRelocate { .. } => {
            stub_relocate::run_relocate_grow(&RelocateOptions {
                action: RelocateAction::Start,
                disk: opts.disk.clone(),
                stub_partition: Some(opts.stub_partition.clone()),
                target_bytes: Some(opts.target_bytes),
                move_through: None,
                chunk_bytes: opts.chunk_bytes,
                journal_file: None,
                journal_lba: None,
                grow_apfs: opts.grow_apfs,
                dry_run: false,
                commit: true,
                skip_power_check: opts.skip_power_check,
                power_supply_root: opts.power_supply_root.clone(),
                chassis_type: opts.chassis_type.clone(),
            })
        }
        LiveGrowPlan::LiveLuksRelocate(p) => execute_live_luks_relocate(opts, &p),
    }
}

fn check_live_power(opts: &LiveRelocateOptions, require_battery_override: Option<bool>) -> Result<()> {
    if opts.skip_power_check {
        return Ok(());
    }
    let root = opts
        .power_supply_root
        .as_deref()
        .unwrap_or_else(|| Path::new("/sys/class/power_supply"));
    let live_req = detect_chassis_requires_battery(opts.chassis_type.as_deref());
    let require_battery = require_battery_override.unwrap_or(false) || live_req;
    check_growth_power_in(root, require_battery)
}

fn execute_live_luks_relocate(opts: &LiveRelocateOptions, plan: &LiveLuksPlan) -> Result<()> {
    // 1. Refuse before touching anything if dm-mirror is missing or an active
    //    relocation journal already exists on disk.
    ensure_dm_mirror_available()?;
    {
        let (disk_ro, disk_bytes, sector_size) = stub_relocate::open_disk(&opts.disk, false)?;
        let prev = stub_relocate::scan_disk_journals(&disk_ro, disk_bytes, sector_size)?;
        if prev.iter().any(|(j, _)| stub_relocate::is_active(j)) {
            refuse!("an incomplete relocation journal exists on disk; resume or roll it back first");
        }
    }

    let dm = DmControl::open()?;
    let live_targets = dm.table_status(&plan.mapper_name, true)?;
    let crypt_table = parse_crypt_table(&live_targets)?;
    if crypt_table.data_offset_512 * 512 != plan.payload_offset_bytes {
        refuse!(
            "dm-crypt data_offset ({}B) disagrees with LUKS2 payload offset ({}B)",
            crypt_table.data_offset_512 * 512,
            plan.payload_offset_bytes
        );
    }

    // 2. Unmount non-root moving partitions (ESP, /boot) first — fail fast with
    //    zero disk writes if any is busy!
    let unmounted_guard = TemporarilyUnmounted::unmount_all(&plan.non_root_mounts)?;

    // 3. Acquire the LUKS2 volume key into the session keyring BEFORE shrinking
    //    Btrfs so if authentication is cancelled, Btrfs is not even touched!
    let vk = LinkedVolumeKey::acquire(
        &crypt_table,
        &opts.disk,
        plan.root_old_start_lba * plan.sector_size,
        plan.payload_offset_bytes,
        plan.sector_size,
        plan.has_tokens,
        opts.auth_policy,
    )?;

    // 4. Online Btrfs shrink (only if tail space is needed).
    let target_inner_512 = plan.target_inner_bytes / 512;
    if plan.needed_shrink_bytes > 0 {
        resize_btrfs_online(
            &plan.root_mountpoint,
            plan.btrfs_devid,
            plan.target_inner_bytes,
        )?;
    }

    // 5. Attach direct-I/O whole-disk loop device and create `aurora-move-backing`.
    let mut bloop = LoopBacking::attach(&opts.disk, plan.sector_size)?;
    let backing_name = format!("aurora-move-backing-{}", std::process::id());
    let backing_uuid = format!("AURORA-LIVE-MOVE-{}", std::process::id());
    let (backing_maj, backing_min) = dm.create_device(&backing_name, &backing_uuid)?;

    // RAII guard to remove `aurora-move-backing` on drop once dm-crypt no longer holds it.
    struct BackingCleanup<'a> {
        dm: &'a DmControl,
        name: String,
        removed: bool,
    }
    impl BackingCleanup<'_> {
        fn keep_alive(&mut self) {
            self.removed = true;
        }
        fn remove(mut self) -> Result<()> {
            self.removed = true;
            self.dm.remove_device(&self.name)
        }
    }
    impl Drop for BackingCleanup<'_> {
        fn drop(&mut self) {
            if !self.removed {
                let _ = self.dm.remove_device(&self.name);
            }
        }
    }
    let mut backing_cleanup = BackingCleanup {
        dm: &dm,
        name: backing_name.clone(),
        removed: false,
    };

    let scale = plan.sector_size / 512;
    let old_data_lba_512 = plan.root_old_start_lba * scale + crypt_table.data_offset_512;
    let shift_512 = plan.shift_sectors * scale;
    let new_data_lba_512 = old_data_lba_512 + shift_512;
    let bloop_str = bloop.path.to_string_lossy().to_string();

    // Load initial linear table on `aurora-move-backing` covering old root payload
    // at the new shrunk length `target_inner_512`.
    let init_backing = build_backing_targets(
        &bloop_str,
        old_data_lba_512,
        new_data_lba_512,
        target_inner_512,
        target_inner_512,
        None,
        plan.sector_size,
    )?;
    dm.atomic_swap(&backing_name, &init_backing, false)?;

    // 6. Atomically reload `dm-crypt` from `root_part` onto `aurora-move-backing`
    //    (both detaching `root_part` AND applying the shrunk size in one swap!).
    let detached_crypt_target = vec![DmTarget {
        sector_start: 0,
        length: target_inner_512,
        target_type: "crypt".into(),
        params: crypt_table.format_params(&vk.key_spec, backing_maj, backing_min, 0),
    }];
    dm.atomic_swap(&plan.mapper_name, &detached_crypt_target, true)?;

    // Before chunk movement starts, any early error reattaches `dm-crypt` cleanly
    // back onto `root_part` so `backing_cleanup` and `bloop` tear down cleanly.
    // Once chunks start moving, we disarm this guard and keep `aurora-move-backing`
    // alive so `/` remains live and uncorrupted while the A/B journal preserves
    // exact cold-boot resume/rollback state.
    struct PreMoveReattachGuard<'a> {
        dm: &'a DmControl,
        mapper_name: String,
        target: Vec<DmTarget>,
        armed: bool,
    }
    impl Drop for PreMoveReattachGuard<'_> {
        fn drop(&mut self) {
            if self.armed {
                let _ = self.dm.atomic_swap(&self.mapper_name, &self.target, true);
            }
        }
    }
    let mut pre_move_reattach = PreMoveReattachGuard {
        dm: &dm,
        mapper_name: plan.mapper_name.clone(),
        target: vec![DmTarget {
            sector_start: 0,
            length: target_inner_512,
            target_type: "crypt".into(),
            params: crypt_table.format_params(
                &vk.key_spec,
                crypt_table.backing_major,
                crypt_table.backing_minor,
                crypt_table.data_offset_512,
            ),
        }],
        armed: true,
    };

    // Verify `root_part` now has ZERO sysfs holders!
    wait_part_holders_empty(&plan.root_part_path)?;

    // 7. If we shrunk root, update `root_part`'s GPT end LBA + kernel size now
    //    so the freed tail exists cleanly in GPT before building the relocation journal!
    if plan.needed_shrink_bytes > 0 {
        let target_part_sectors = plan.root_target_bytes / plan.sector_size;
        shrink_gpt_and_refresh(&opts.disk, plan.root_part_num as usize, target_part_sectors)?;
    }

    // 8. Build the unified `RelocateJournal` (`live_mode = true`) over the now-shrunk GPT!
    let (disk_file, disk_bytes, sector_size) = stub_relocate::open_disk(&opts.disk, true)?;
    let prev_journals = stub_relocate::scan_disk_journals(&disk_file, disk_bytes, sector_size)?;
    if prev_journals.iter().any(|(j, _)| stub_relocate::is_active(j)) {
        refuse!("an incomplete relocation journal appeared before live move start");
    }

    let mut journal = build_live_journal(
        &disk_file,
        &opts.disk,
        &opts.stub_partition,
        disk_bytes,
        sector_size,
        opts,
        plan,
    )?;
    let store = JournalStore::OnDisk {
        disk: &disk_file,
        base_offset: journal.journal_lba * sector_size,
    };

    // Clear any stale completed/rolled-back journal slots at other locations.
    for (terminal, loc) in prev_journals {
        if terminal.journal_lba != journal.journal_lba {
            let old_store = stub_relocate::open_journal_store_from_loc(&disk_file, loc, true)?;
            stub_relocate::clear_inactive_slots(&old_store)?;
        }
    }
    stub_relocate::clear_inactive_slots(&store)?;

    // Persist generation 1 (`Shifting`, `live_mode = true`).
    journal.generation = 1;
    journal.phase = RelocatePhase::Shifting;
    stub_relocate::persist_journal(&store, &journal)?;
    // From here on, chunks may move to dst; never revert dm-crypt back onto old pR
    // or tear down the live backing on error — keep `/` live and let cold-boot
    // initramfs resume/rollback from the A/B journal.
    pre_move_reattach.armed = false;
    backing_cleanup.keep_alive();
    bloop.keep_alive();
    stub_relocate::maybe_inject_relocate_fault("after-journal-init");

    // 9. Back-to-front chunk copy loop:
    //    - Root ciphertext payload chunks: live `dm-mirror` + atomic journal commit!
    //    - Root LUKS2 header + `/boot` + ESP chunks: raw verified copy + A/B journal commit!
    let root_old_byte_start = plan.root_old_start_lba * sector_size;
    let payload_byte_start = root_old_byte_start + plan.payload_offset_bytes;
    let total_bytes = stub_relocate::tail_bytes(&journal, 0)?;
    let start_instant = Instant::now();
    let mut copied_bytes: u64 = 0;
    let mut session_chunks: u64 = 0;
    let mut copy_buf = vec![0u8; journal.chunk_bytes as usize];
    let mut copy_rb = vec![0u8; journal.chunk_bytes as usize];
    let mut journal_rb = vec![0u8; JOURNAL_SLOT_BYTES as usize];

    while journal.completed_tail_start > 0 {
        check_live_power(opts, Some(journal.require_battery))?;

        let chunk_idx = journal.completed_tail_start - 1;
        let spec = stub_relocate::chunk_spec(&journal, chunk_idx)?;
        if spec.src_offset + spec.len as u64 > spec.dst_offset {
            return Err(Error::Verify(format!(
                "live move overlap invariant violated on chunk {chunk_idx}"
            )));
        }

        let is_live_payload =
            spec.part_num == plan.root_part_num && spec.src_offset >= payload_byte_start;

        if is_live_payload {
            let payload_off_bytes = spec.src_offset - payload_byte_start;
            let cstart_512 = payload_off_bytes / 512;
            let clen_512 = (spec.len as u64) / 512;
            let mirror_targets = build_backing_targets(
                &bloop_str,
                old_data_lba_512,
                new_data_lba_512,
                target_inner_512,
                cstart_512 + clen_512,
                Some((cstart_512, clen_512)),
                sector_size,
            )?;
            dm.atomic_swap(&backing_name, &mirror_targets, false)?;

            session_chunks += 1;
            stub_relocate::maybe_inject_chunk_fault("mid-live-mirror", session_chunks, spec.part_num);

            // Wait for kernel `dm-mirror` (`kcopyd`) to sync 100% with `AA` health.
            wait_mirror_sync(&dm, &backing_name)?;

            // Advance journal state and atomically suspend -> sync -> write A/B journal -> resume linear(dst)!
            journal.completed_tail_start = chunk_idx;
            journal.last_verified_chunk = Some(chunk_idx);
            journal.last_verified_sha256 = [0u8; 32]; // Live payload may receive concurrent writes!
            journal.generation = journal
                .generation
                .checked_add(1)
                .ok_or_else(|| Error::Refused("journal generation overflow".into()))?;
            journal.phase = RelocatePhase::Shifting;
            let slot_bytes = stub_relocate::encode_journal_slot(&journal)?;
            let slot_idx = (journal.generation % 2) as u64;
            let slot_offset = journal.journal_lba * sector_size + slot_idx * JOURNAL_SLOT_BYTES;

            let post_targets = build_backing_targets(
                &bloop_str,
                old_data_lba_512,
                new_data_lba_512,
                target_inner_512,
                cstart_512,
                None,
                sector_size,
            )?;
            let fault_tag = if session_chunks == 1 {
                Some("after-live-chunk-before-resume")
            } else {
                None
            };
            dm.atomic_checkpoint_swap(
                &backing_name,
                &post_targets,
                &disk_file,
                slot_offset,
                &slot_bytes,
                &mut journal_rb,
                fault_tag,
            )?;

            copied_bytes += spec.len as u64;
            let done_chunks = journal.total_chunks - journal.completed_tail_start;
            print_live_progress(&spec, done_chunks, journal.total_chunks, copied_bytes, total_bytes, start_instant);

            stub_relocate::maybe_inject_chunk_fault("after-live-chunk-checkpoint", session_chunks, spec.part_num);
            stub_relocate::maybe_inject_chunk_fault("after-chunk-checkpoint", session_chunks, spec.part_num);
            if done_chunks == journal.total_chunks / 2 && journal.total_chunks >= 2 {
                stub_relocate::maybe_inject_relocate_fault("after-chunk-checkpoint:mid");
            }
        } else {
            // Static chunk: LUKS2 header (`[0..payload_off)`), `/boot`, or ESP (unmounted).
            let data = &mut copy_buf[..spec.len];
            let rb = &mut copy_rb[..spec.len];
            disk_file.read_exact_at(data, spec.src_offset)?;
            let src_digest = sha256(data);
            disk_file.write_all_at(data, spec.dst_offset)?;
            disk_file.sync_data()?;

            session_chunks += 1;
            stub_relocate::maybe_inject_chunk_fault("mid-chunk-before-checkpoint", session_chunks, spec.part_num);

            stub_relocate::drop_page_cache(&disk_file, spec.dst_offset, spec.len as u64);
            disk_file.read_exact_at(rb, spec.dst_offset)?;
            if sha256(rb) != src_digest {
                return Err(Error::Verify(format!(
                    "static chunk {chunk_idx} (part {}) readback SHA-256 mismatch at offset {}",
                    spec.part_num, spec.dst_offset
                )));
            }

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
            stub_relocate::persist_journal(&store, &journal)?;

            copied_bytes += spec.len as u64;
            let done_chunks = journal.total_chunks - journal.completed_tail_start;
            print_live_progress(&spec, done_chunks, journal.total_chunks, copied_bytes, total_bytes, start_instant);

            stub_relocate::maybe_inject_chunk_fault("after-chunk-checkpoint", session_chunks, spec.part_num);
            if done_chunks == journal.total_chunks / 2 && journal.total_chunks >= 2 {
                stub_relocate::maybe_inject_relocate_fault("after-chunk-checkpoint:mid");
            }
        }
    }

    // 10. Verify every moved partition's header prefix (ESP FAT, /boot ext4, root LUKS2) at destination!
    stub_relocate::verify_moving_headers(&disk_file, &journal, true)?;
    journal.phase = RelocatePhase::Copied;
    journal.generation += 1;
    stub_relocate::persist_journal(&store, &journal)?;
    stub_relocate::maybe_inject_relocate_fault("after-copy-complete");

    // 11. Atomic dual primary + backup GPT update.
    check_live_power(opts, Some(journal.require_battery))?;
    journal.phase = RelocatePhase::UpdatingGpt;
    journal.generation += 1;
    stub_relocate::persist_journal(&store, &journal)?;
    stub_relocate::maybe_inject_relocate_fault("before-gpt-update");

    check_live_power(opts, Some(journal.require_battery))?;
    stub_relocate::write_dual_gpt_from_primary(
        &disk_file,
        journal.disk_bytes,
        journal.sector_size,
        &journal.target_gpt_header,
        &journal.target_gpt_array,
        Some("after-primary-gpt-write"),
    )?;
    let gpt = stub_relocate::verify_gpt_matches_snapshot(
        &disk_file,
        journal.disk_bytes,
        journal.sector_size,
        &journal.target_gpt_array,
    )?;
    journal.phase = RelocatePhase::GptUpdated;
    journal.generation += 1;
    stub_relocate::persist_journal(&store, &journal)?;
    stub_relocate::maybe_inject_relocate_fault("after-gpt-update");

    // 12. Refresh kernel partitions LIVE in reverse physical order (`partx -u`)!
    //     Succeeds cleanly because `root_part` has 0 holders (root runs on `aurora-move-backing`).
    stub_relocate::refresh_kernel_partitions(&disk_file, &opts.disk, &journal, &gpt)?;

    // 13. Reattach `dm-crypt` directly back onto the moved `root_part` at its new LBA!
    let new_root_meta = fs::metadata(&plan.root_part_path)?;
    let new_root_maj = stub_relocate::libc_major(new_root_meta.rdev());
    let new_root_min = stub_relocate::libc_minor(new_root_meta.rdev());
    let reattach_target = vec![DmTarget {
        sector_start: 0,
        length: target_inner_512,
        target_type: "crypt".into(),
        params: crypt_table.format_params(
            &vk.key_spec,
            new_root_maj,
            new_root_min,
            crypt_table.data_offset_512,
        ),
    }];
    dm.atomic_swap(&plan.mapper_name, &reattach_target, true)?;

    // Remove temporary backing DM device, detach loop, and purge temporary keyring key!
    backing_cleanup.remove()?;
    bloop.detach()?;
    drop(vk);

    // 14. In-place APFS stub container resize (while ESP and /boot are still unmounted).
    if journal.grow_apfs && journal.stub_container_uuid != [0u8; 16] {
        check_live_power(opts, Some(journal.require_battery))?;
        journal.phase = RelocatePhase::GrowingApfs;
        journal.generation += 1;
        stub_relocate::persist_journal(&store, &journal)?;
        stub_relocate::grow_apfs_container_in_place(
            &opts.stub_partition,
            journal.stub_container_uuid,
            journal.stub_new_sectors * journal.sector_size,
        )?;
        stub_relocate::maybe_inject_relocate_fault("after-apfs-grow");
    }

    // 15. Final verification BEFORE remounting /boot & ESP (mounting vfat/ext4 rw
    //     updates boot-sector/superblock mount flags), then mark Completed!
    let final_gpt = stub_relocate::verify_gpt_matches_snapshot(
        &disk_file,
        journal.disk_bytes,
        journal.sector_size,
        &journal.target_gpt_array,
    )?;
    stub_relocate::verify_moving_headers(&disk_file, &journal, true)?;
    stub_relocate::verify_kernel_partitions(&disk_file, &opts.disk, &journal, &final_gpt)?;

    journal.phase = RelocatePhase::Completed;
    journal.generation += 1;
    stub_relocate::persist_journal(&store, &journal)?;

    // 16. Remount `/boot` and ESP at their original mountpoints!
    unmounted_guard.remount_all()?;

    println!(
        "RELOCATE_OK live=true disk={} stub_part={} stub_bytes={} shift_sectors={} moved_parts={} apfs_grown={} gen={}",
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

fn wait_mirror_sync(dm: &DmControl, backing_name: &str) -> Result<()> {
    let deadline = Instant::now() + MIRROR_SYNC_TIMEOUT;
    loop {
        let statuses = dm.table_status(backing_name, false)?;
        let Some((_, _, _, status_str)) = statuses.iter().find(|(_, _, t, _)| t == "mirror") else {
            return Err(Error::Verify(format!(
                "mirror target disappeared from {backing_name}"
            )));
        };
        match parse_mirror_status(status_str)? {
            MirrorSync::Complete { .. } => return Ok(()),
            MirrorSync::Syncing { .. } => {
                if Instant::now() >= deadline {
                    refuse!("timed out waiting for dm-mirror sync on {backing_name} ({status_str})");
                }
                thread::sleep(MIRROR_POLL_INTERVAL);
            }
        }
    }
}

fn print_live_progress(
    spec: &stub_relocate::ChunkSpec,
    done_chunks: u64,
    total_chunks: u64,
    copied: u64,
    total_bytes: u64,
    start: Instant,
) {
    let rate = copied as f64 / start.elapsed().as_secs_f64().max(1e-6);
    let eta = (total_bytes.saturating_sub(copied) as f64 / rate).ceil() as u64;
    let pct = copied as f64 * 100.0 / (total_bytes.max(1) as f64);
    println!(
        "RELOCATE_PROGRESS live=true part={} chunk={}/{} pct={:.1}% done={}B total={}B rate={:.1}MiB/s eta={}s",
        spec.part_num,
        done_chunks,
        total_chunks,
        pct,
        copied,
        total_bytes,
        rate / (1024.0 * 1024.0),
        eta
    );
    let _ = io::stdout().flush();
}

fn wait_part_holders_empty(part_path: &Path) -> Result<()> {
    let meta = fs::metadata(part_path)?;
    let maj = stub_relocate::libc_major(meta.rdev());
    let min = stub_relocate::libc_minor(meta.rdev());
    let holders = fs::canonicalize(format!("/sys/dev/block/{maj}:{min}"))?.join("holders");
    for _ in 0..50 {
        if fs::read_dir(&holders)?.next().is_none() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(20));
    }
    refuse!(
        "partition {} still has active sysfs holders after detaching dm-crypt",
        part_path.display()
    )
}

fn resize_btrfs_online(mountpoint: &Path, devid: u64, target_bytes: u64) -> Result<()> {
    let spec = format!("{devid}:{target_bytes}");
    let out = Command::new("btrfs")
        .args(["filesystem", "resize", &spec, &mountpoint.to_string_lossy()])
        .output()?;
    if !out.status.success() {
        refuse!(
            "btrfs filesystem resize {spec} {} failed: {}",
            mountpoint.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let sync_out = Command::new("btrfs")
        .args(["filesystem", "sync", &mountpoint.to_string_lossy()])
        .output()?;
    if !sync_out.status.success() {
        refuse!(
            "btrfs filesystem sync {} failed: {}",
            mountpoint.display(),
            String::from_utf8_lossy(&sync_out.stderr).trim()
        );
    }
    // Sync only this filesystem via syncfs(2) rather than host-wide sync().
    let dir = File::open(mountpoint)?;
    // SAFETY: `dir` is a live open fd on the mounted Btrfs filesystem.
    if unsafe { libc::syncfs(dir.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn shrink_gpt_and_refresh(disk: &Path, part_num: usize, target_sectors: u64) -> Result<()> {
    let mut child = Command::new("sfdisk")
        .args([
            "--no-reread",
            "--no-tell-kernel",
            "--wipe",
            "never",
            "--wipe-partitions",
            "never",
            "-N",
            &part_num.to_string(),
            &disk.to_string_lossy(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, ",{target_sectors}")?;
    }
    let out = child.wait_with_output()?;
    if !out.status.success() {
        refuse!(
            "sfdisk shrinking part {part_num} on {} failed: {}",
            disk.display(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let px = Command::new("partx")
        .args(["-u", "--nr", &part_num.to_string(), &disk.to_string_lossy()])
        .output()?;
    if !px.status.success() {
        refuse!(
            "partx -u --nr {part_num} {} failed: {}",
            disk.display(),
            String::from_utf8_lossy(&px.stderr).trim()
        );
    }
    Ok(())
}

fn build_live_journal(
    disk_file: &File,
    disk_path: &Path,
    stub_part_path: &Path,
    disk_bytes: u64,
    sector_size: u64,
    opts: &LiveRelocateOptions,
    plan: &LiveLuksPlan,
) -> Result<RelocateJournal> {
    let (pri, bak) = stub_relocate::read_and_verify_dual_gpt(disk_file, disk_bytes, sector_size)?;
    if pri.entry_array != bak.entry_array || pri.disk_guid != bak.disk_guid {
        refuse!("primary and backup GPT copies disagree after root shrink");
    }
    let parts = stub_relocate::parse_gpt_entries(&pri)?;
    let mut ordered = parts.clone();
    ordered.sort_by_key(|p| p.start_lba);
    let stub_pos = ordered
        .iter()
        .position(|p| p.part_num == plan.stub_part_num)
        .ok_or_else(|| Error::Refused("stub partition missing after shrink".into()))?;
    let stub_part = &ordered[stub_pos];
    let stub_new_sectors = plan.stub_target_bytes / sector_size;
    let needed_extra_sectors = stub_new_sectors - stub_part.size_sectors();
    let journal_reserve_sectors = JOURNAL_TOTAL_BYTES / sector_size;

    let (moving_raw, tail_gap_end, shift_sectors) = stub_relocate::select_moving_chain(
        &ordered,
        stub_pos,
        pri.last_usable_lba + 1,
        needed_extra_sectors,
        journal_reserve_sectors,
        Some(plan.root_part_num as usize),
        sector_size,
    )?;
    if shift_sectors != plan.shift_sectors {
        refuse!(
            "live shift sectors changed unexpectedly ({} -> {})",
            plan.shift_sectors,
            shift_sectors
        );
    }
    let journal_lba =
        stub_relocate::align_down_4k_lba(tail_gap_end - journal_reserve_sectors, sector_size);
    let stub_container_uuid =
        stub_relocate::detect_stub_apfs_uuid(disk_file, stub_part.start_lba * sector_size)?;
    if opts.grow_apfs && stub_container_uuid == [0u8; 16] {
        refuse!(
            "stub partition {} has no valid APFS NXSB superblock",
            stub_part_path.display()
        );
    }

    let mut moving = Vec::with_capacity(moving_raw.len());
    let mut total_chunks = 0u64;
    for p in &moving_raw {
        let size_bytes = p.size_sectors() * sector_size;
        let prefix_len = (64 * 1024u64).min(size_bytes) as usize;
        let mut prefix = vec![0u8; prefix_len];
        disk_file.read_exact_at(&mut prefix, p.start_lba * sector_size)?;
        let header_prefix_sha256 = sha256(&prefix);
        let p_chunks = size_bytes.div_ceil(plan.chunk_bytes);
        total_chunks = total_chunks
            .checked_add(p_chunks)
            .ok_or_else(|| Error::Refused("live chunk count overflow".into()))?;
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

    let (target_gpt_header, target_gpt_array) = stub_relocate::build_target_gpt(
        &pri,
        stub_part.part_num,
        stub_part.start_lba + stub_new_sectors - 1,
        &moving,
    )?;

    let _ = disk_path; // kept for parity/future diagnostics
    Ok(RelocateJournal {
        generation: 0,
        phase: RelocatePhase::Planned,
        grow_apfs: opts.grow_apfs && stub_container_uuid != [0u8; 16],
        require_battery: detect_chassis_requires_battery(opts.chassis_type.as_deref()),
        live_mode: true,
        disk_guid: pri.disk_guid,
        disk_bytes,
        sector_size,
        journal_lba,
        stub_part_num: stub_part.part_num,
        stub_part_guid: stub_part.part_guid,
        stub_start_lba: stub_part.start_lba,
        stub_old_sectors: stub_part.size_sectors(),
        stub_new_sectors,
        stub_container_uuid,
        shift_sectors,
        chunk_bytes: plan.chunk_bytes,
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

/// Silence unused import warning when CString isn't needed on all builds.
#[allow(dead_code)]
fn _keep_cstring(_: CString) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dm_ioctl_abi_sizes_and_dev_decode() {
        assert_eq!(std::mem::size_of::<DmIoctl>(), 312);
        assert_eq!(std::mem::size_of::<DmTargetSpec>(), 40);
        // major 253, minor 1 => (253 << 8) | 1 = 0xfd01
        assert_eq!(decode_dm_dev(0xfd01), (253, 1));
        // major 259, minor 16 => (259 << 8) | 16 = 0x10310
        assert_eq!(decode_dm_dev(0x10310), (259, 16));
        // minor > 255 uses bits 20..31 (new_encode_dev: (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12))
        let encoded = (259u64 << 8) | (0x12u64) | (0x34u64 << 20);
        assert_eq!(decode_dm_dev(encoded), (259, 0x3412));
    }

    #[test]
    fn parse_crypt_table_preserves_optional_params() {
        let targets = vec![(
            0,
            399_333_376,
            "crypt".into(),
            "aes-xts-plain64 :64:logon:cryptsetup:abc-d0 0 259:13 32768 2 allow_discards sector_size:4096"
                .into(),
        )];
        let parsed = parse_crypt_table(&targets).unwrap();
        assert_eq!(parsed.length_512, 399_333_376);
        assert_eq!(parsed.cipher, "aes-xts-plain64");
        assert_eq!(parsed.key_bytes, 64);
        assert_eq!(parsed.backing_major, 259);
        assert_eq!(parsed.backing_minor, 13);
        assert_eq!(parsed.data_offset_512, 32768);
        assert_eq!(parsed.extra_params, "2 allow_discards sector_size:4096");
        assert_eq!(
            parsed.format_params(":64:user:vk", 253, 1, 0),
            "aes-xts-plain64 :64:user:vk 0 253:1 0 2 allow_discards sector_size:4096"
        );
    }

    #[test]
    fn parse_crypt_table_rejects_multi_segment_and_nonzero_iv() {
        let two = vec![
            (0, 100, "crypt".into(), "aes-xts-plain64 :64:logon:k 0 7:1 32768".into()),
            (100, 100, "crypt".into(), "aes-xts-plain64 :64:logon:k 100 7:1 32868".into()),
        ];
        assert!(parse_crypt_table(&two).is_err());

        let nonzero_iv = vec![(
            0,
            100,
            "crypt".into(),
            "aes-xts-plain64 :64:logon:k 8 7:1 32768".into(),
        )];
        assert!(parse_crypt_table(&nonzero_iv).is_err());
    }

    #[test]
    fn parse_mirror_status_handles_syncing_complete_and_degraded() {
        assert_eq!(
            parse_mirror_status("2 7:2 7:2 12/32 1 AA 1 core").unwrap(),
            MirrorSync::Syncing {
                synced: 12,
                total: 32
            }
        );
        assert_eq!(
            parse_mirror_status("2 7:2 7:2 32/32 1 AA 1 core").unwrap(),
            MirrorSync::Complete { total: 32 }
        );
        // Any degraded leg MUST fail closed!
        assert!(parse_mirror_status("2 7:2 7:2 32/32 1 AD 1 core").is_err());
        assert!(parse_mirror_status("2 7:2 7:2 32/32 1 DA 1 core").is_err());
    }

    #[test]
    fn choose_live_chunk_bytes_aligns_to_payload_and_shift() {
        // 16 MiB payload, 4.4 GiB shift, 4 MiB requested -> 4 MiB
        assert_eq!(
            choose_live_chunk_bytes(4 << 20, 4400 << 20, 16 << 20, 4096).unwrap(),
            4 << 20
        );
        // 16 MiB payload, 3 MiB shift, 4 MiB requested -> 2 MiB (largest power of 2 <= 3 MiB dividing 16 MiB)
        assert_eq!(
            choose_live_chunk_bytes(4 << 20, 3 << 20, 16 << 20, 4096).unwrap(),
            2 << 20
        );
        // 16 MiB payload, 16 MiB shift, 16 MiB requested -> 16 MiB
        assert_eq!(
            choose_live_chunk_bytes(16 << 20, 16 << 20, 16 << 20, 512).unwrap(),
            16 << 20
        );
    }

    #[test]
    fn build_backing_targets_covers_entire_inner_range_without_gaps() {
        // Middle chunk mirror
        let t = build_backing_targets("/dev/loop2", 1000, 5000, 10000, 6000, Some((4000, 2000)), 4096).unwrap();
        assert_eq!(t.len(), 3);
        assert_eq!((t[0].sector_start, t[0].length, t[0].target_type.as_str()), (0, 4000, "linear"));
        assert_eq!((t[1].sector_start, t[1].length, t[1].target_type.as_str()), (4000, 2000, "mirror"));
        assert_eq!((t[2].sector_start, t[2].length, t[2].target_type.as_str()), (6000, 4000, "linear"));
        assert!(t[1].params.contains("/dev/loop2 5000 /dev/loop2 9000"));

        // Post-chunk linear table
        let t2 = build_backing_targets("/dev/loop2", 1000, 5000, 10000, 4000, None, 4096).unwrap();
        assert_eq!(t2.len(), 2);
        assert_eq!((t2[0].sector_start, t2[0].length), (0, 4000));
        assert_eq!((t2[1].sector_start, t2[1].length), (4000, 6000));
        assert_eq!(t2[1].params, "/dev/loop2 9000");

        // All moved -> single linear target at new offset
        let t3 = build_backing_targets("/dev/loop2", 1000, 5000, 10000, 0, None, 4096).unwrap();
        assert_eq!(t3.len(), 1);
        assert_eq!((t3[0].sector_start, t3[0].length), (0, 10000));
        assert_eq!(t3[0].params, "/dev/loop2 5000");
    }

    #[test]
    fn finish_linked_rejects_denied_fallback_link_and_cleans_up_key() {
        const SESSION_RING: i32 = 4242;
        const KEY_ID: i32 = 7777;

        // 1. Fallback search hits `@u`, but `KEYCTL_LINK` fails with EDQUOT -> MUST refuse AND clean up key!
        let mut cleaned: Vec<(i32, Option<i32>)> = Vec::new();
        let err = LinkedVolumeKey::finish_linked_with(
            SESSION_RING,
            "aurora-test-vk",
            64,
            |ring, ktype, _| {
                if ring == KEY_SPEC_USER_KEYRING && ktype == "user" {
                    Some(KEY_ID)
                } else {
                    None
                }
            },
            |_, _| Err(io::Error::from_raw_os_error(libc::EDQUOT)),
            |kid, ring| cleaned.push((kid, ring)),
        )
        .err()
        .expect("denied fallback link must fail");
        assert!(err.to_string().contains("failed to link volume key"), "{err}");
        assert_eq!(cleaned, vec![(KEY_ID, Some(KEY_SPEC_USER_KEYRING))]);

        // 2. Fallback link returns Ok, but re-lookup in session keyring still misses -> MUST refuse AND clean up!
        cleaned.clear();
        let err = LinkedVolumeKey::finish_linked_with(
            SESSION_RING,
            "aurora-test-vk",
            64,
            |ring, ktype, _| {
                if ring == KEY_SPEC_USER_KEYRING && ktype == "user" {
                    Some(KEY_ID)
                } else {
                    None
                }
            },
            |_, _| Ok(()),
            |kid, ring| cleaned.push((kid, ring)),
        )
        .err()
        .expect("unverified session lookup after link must fail");
        assert!(err.to_string().contains("subsequent session lookup failed"), "{err}");
        assert_eq!(cleaned, vec![(KEY_ID, Some(KEY_SPEC_USER_KEYRING))]);

        // 3. Fallback link returns Ok AND subsequent session lookup confirms KEY_ID -> returns Ok!
        let linked = std::cell::Cell::new(false);
        cleaned.clear();
        let mut vk = LinkedVolumeKey::finish_linked_with(
            SESSION_RING,
            "aurora-test-vk",
            64,
            |ring, ktype, _| {
                if ktype != "user" {
                    return None;
                }
                if ring == KEY_SPEC_USER_KEYRING || (ring == SESSION_RING && linked.get()) {
                    Some(KEY_ID)
                } else {
                    None
                }
            },
            |kid, dst| {
                assert_eq!((kid, dst), (KEY_ID, SESSION_RING));
                linked.set(true);
                Ok(())
            },
            |kid, ring| cleaned.push((kid, ring)),
        )
        .expect("verified fallback link should succeed");
        assert_eq!(vk.key_spec, ":64:user:aurora-test-vk");
        assert_eq!(vk.temp_key_id, Some(KEY_ID));
        assert_eq!(vk.fallback_ring, Some(KEY_SPEC_USER_KEYRING));
        assert!(cleaned.is_empty());
        // Disarm real kernel Drop cleanup for fake key serial.
        vk.temp_key_id = None;
    }
}
