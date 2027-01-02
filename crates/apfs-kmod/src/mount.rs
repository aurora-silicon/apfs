// SPDX-License-Identifier: GPL-2.0-only
//! A mounted volume: the handle the C side keeps for each superblock.
//!
//! The handle owns the volume's [`Session`]. Every read goes through the
//! session's view of it, which includes the open transaction's work, and
//! every change through the session's `change`. Nothing it hands back borrows
//! from it: results are copied into structures the C side owns.

use alloc::boxed::Box;
use alloc::sync::Arc;
use core::ffi::c_void;

use apfuse_core::integrity::SealStatus;
use apfuse_core::object::Oid;
use apfuse_core::volume_select::{LookupError, VolumeSelector};
use apfuse_core::{Error, Result};
use apfuse_fs::allocator::Allocator;
use apfuse_fs::session::Session;
use apfuse_fs::write::check_no_revert;
use apfuse_fs::{Container, Volume, snapshot};

use crate::crypto::{self, Cipher};
use crate::dev::KernelDevice;
use crate::errno::{Errno, KResult, status};

pub struct Engine {
    pub(crate) session: Session,
    /// The container slot the volume sits in, which a snapshot shares with
    /// the live volume it was taken of.
    slot: usize,
    /// The volume is a snapshot, every block of which the live volume may
    /// still hold.
    pub(crate) snapshot: bool,
    /// The volume's UUID is non-null and unique across every occupied slot.
    unique_uuid: bool,
    /// The container's block size, in bytes.
    pub(crate) block_size: u64,
    /// The keys of an encrypted volume, which the container reads with too.
    pub(crate) cipher: Option<Arc<Cipher>>,
    /// The mount was opened for reading only, asked for or fallen back to.
    read_only: bool,
    /// Require a new SEP key for each newly created regular file.
    pub(crate) own_keys: bool,
}

// Calls arrive from any task at once; the session locks itself.
const _: () = {
    const fn shared<T: Send + Sync>() {}
    shared::<Engine>()
};

/// Which volume to mount, from the mount options.
#[repr(C)]
pub struct MountArgs {
    slot: u32,
    has_slot: bool,
    has_uuid: bool,
    uuid: [u8; 16],
    /// A snapshot to mount instead of the live volume, when not null.
    snapshot: *const u8,
    snapshot_len: usize,
    /// Mount it for writing.
    writable: bool,
    /// What unlocks an encrypted volume, when not null.
    passphrase: *const u8,
    passphrase_len: usize,
    /// Writing an encrypted volume is allowed.
    experiment: bool,
    own_keys: bool,
}

/// Directory entries carry a hash of a normalised name, so names that differ
/// only in their Unicode composition are the same name.
const VOL_HASHED_NAMES: u32 = 1 << 0;
/// Names that differ only in case are the same name.
const VOL_CASE_FOLD: u32 = 1 << 1;
/// A signed system volume, whose file contents must be verified on read.
const VOL_SEALED: u32 = 1 << 2;
/// An encrypted volume, whose extents say which key reads them.
const VOL_ENCRYPTED: u32 = 1 << 3;
/// The volume's UUID is non-null and unique among all occupied slots.
const VOL_UNIQUE_UUID: u32 = 1 << 4;
/// The engine opened the volume for reading only, which the mount must be.
const VOL_READ_ONLY: u32 = 1 << 5;
const VOL_OWN_KEYS: u32 = 1 << 6;

/// What the C side needs to know about the volume it mounted.
#[repr(C)]
pub struct VolumeInfo {
    block_size: u32,
    slot: u32,
    flags: u32,
    uuid: [u8; 16],
    /// The volume's name, NUL-terminated.
    name: [u8; 256],
    /// The transaction the mount reads the volume at.
    xid: u64,
}

/// What `statfs` reports, in blocks of the container's size.
#[repr(C)]
pub struct Statfs {
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
}

impl Engine {
    fn open(
        dev: KernelDevice,
        args: &MountArgs,
        snapshot: Option<&[u8]>,
        passphrase: Option<&[u8]>,
    ) -> KResult<Box<Self>> {
        if args.own_keys && (!cfg!(feature = "own-keys") || !args.experiment || !args.writable) {
            return Err(Errno::OPNOTSUPP);
        }
        let ctx = dev.ctx();
        let dev = Arc::new(dev);
        let mut cx = open_container(dev.clone())?;
        let (slot, oid, unique_uuid) = select(&cx, args)?;
        let cipher = crypto::unlock(&mut cx, ctx, slot, passphrase)?;
        let mut writable = args.writable;
        // A volume this engine may not write is still worth reading: a mount
        // that did not get to write falls back to reading, and says why, rather
        // than failing. Nothing has been written yet, so the device can still
        // refuse every write from here on.
        if writable {
            let sb = Volume::superblock_in_slot(&cx, slot)?;
            let why = if snapshot.is_some() {
                Some("a snapshot cannot be written")
            } else if sb.unsupported_incompat() != 0 {
                // Unreadable even read-only; let open_session return EOPNOTSUPP.
                None
            } else if sb.is_sealed() {
                Some("a sealed system volume cannot be written")
            } else if cipher.is_some() && !args.experiment {
                Some("writing an encrypted volume is experimental (-o experiment)")
            } else if cipher.as_ref().is_some_and(|c| !c.writes()) {
                Some("this machine cannot write with the volume's keys")
            } else if cx.superblock().unsupported_rocompat() != 0 {
                Some("the container carries an unsupported read-only-compatible feature")
            } else if cx.superblock().is_fusion() {
                Some("a Fusion container cannot be written")
            } else if sb.unsupported_rocompat() != 0 {
                Some("the volume carries an unsupported read-only-compatible feature")
            } else if !sb.valid_key_upgrade_layout() {
                Some("the volume's key-upgrade feature layout is not supported for writing")
            } else {
                match check_no_revert(&cx, &sb) {
                    Ok(()) => None,
                    Err(Error::Unsupported { .. }) => {
                        Some("macOS has yet to revert it to a snapshot, which would discard what is written")
                    }
                    Err(e) => return Err(e.into()),
                }
            };
            if let Some(why) = why {
                crate::kwarn!("apfs: volume {slot} mounted read-only: {why}");
                dev.make_read_only();
                writable = false;
            }
        }
        let file_keys = cipher.as_ref().is_some_and(|c| c.file_keys());
        if args.own_keys {
            if !writable || !file_keys || !unique_uuid || snapshot.is_some() {
                return Err(Errno::OPNOTSUPP);
            }
            crate::kwarn!("apfs: volume {slot} will request a SEP key for each new regular file");
        } else if writable && file_keys {
            crate::kwarn!(
                "apfs: volume {slot} supports per-file keys; new files use the volume key"
            );
        }
        let block_size = cx.block_size() as u64;
        let session = open_session(cx.into(), slot, oid, snapshot, writable)?;
        match session.read().published().seal_status() {
            Some(SealStatus::Intact(_)) => {
                crate::kinfo_once!(
                    "apfs: volume {slot} seal verified (SHA-256 catalog tree and file data hashes checked)"
                );
            }
            Some(SealStatus::Broken { broken_xid }) => {
                if broken_xid != 0 {
                    crate::kwarn_once!(
                        "apfs: volume {slot} seal broken at xid {broken_xid}; read-only without seal verification: metadata/omap/fext checksums verified, catalog tree and file data hashes NOT verified"
                    );
                } else {
                    crate::kwarn_once!(
                        "apfs: volume {slot} seal broken; read-only without seal verification: metadata/omap/fext checksums verified, catalog tree and file data hashes NOT verified"
                    );
                }
            }
            None => {}
        }
        let engine = Box::new(Self {
            session,
            slot,
            snapshot: snapshot.is_some(),
            unique_uuid,
            block_size,
            cipher,
            read_only: !writable,
            own_keys: args.own_keys,
        });
        if writable {
            let swept = engine.session.reap_orphans()?;
            if swept != 0 {
                crate::kwarn!("apfs: removed {swept} files left open by an unclean unmount");
            }
        }
        Ok(engine)
    }

    #[inline(never)]
    fn info(&self) -> VolumeInfo {
        let held = self.session.read();
        let vol = held.published();
        let sb = vol.superblock();
        let mut flags = 0;
        if sb.has_hashed_drec() {
            flags |= VOL_HASHED_NAMES;
        }
        if sb.is_case_insensitive() {
            flags |= VOL_CASE_FOLD;
        }
        if sb.is_sealed() {
            flags |= VOL_SEALED;
        }
        if sb.is_encrypted() {
            flags |= VOL_ENCRYPTED;
        }
        if self.read_only {
            flags |= VOL_READ_ONLY;
        }
        if self.own_keys {
            flags |= VOL_OWN_KEYS;
        }
        if self.unique_uuid {
            flags |= VOL_UNIQUE_UUID;
        }
        let mut name = [0; 256];
        let n = sb.name().len().min(name.len() - 1);
        name[..n].copy_from_slice(&sb.name()[..n]);
        VolumeInfo {
            block_size: self.block_size as u32,
            slot: self.slot as u32,
            flags,
            uuid: sb.vol_uuid,
            name,
            xid: vol.xid(),
        }
    }

    /// Space as the session has it: room promised to dirty data and held for
    /// writes in flight is not free.
    fn statfs(&self) -> Result<Statfs> {
        let st = self.session.read().statfs()?;
        Ok(Statfs {
            blocks: st.blocks,
            bfree: st.free,
            bavail: st.available,
            files: st.files,
        })
    }
}

// Each step of a mount keeps its large values, the container and volume
// superblocks among them, in a frame of its own that is gone before the next
// step starts: a mount runs on a kernel stack below the whole of the VFS.

#[inline(never)]
fn open_container(dev: Arc<KernelDevice>) -> KResult<Box<Container>> {
    match Container::open(dev) {
        Ok(cx) => Ok(Box::new(cx)),
        Err(Error::BadMagic { .. }) => {
            crate::kwarn!("apfs: not an APFS container");
            Err(Errno::INVAL)
        }
        Err(e) => Err(e.into()),
    }
}

/// The volume the options name, refusing one this module cannot read.
#[inline(never)]
fn select(cx: &Container, args: &MountArgs) -> KResult<(usize, Oid, bool)> {
    let selector = VolumeSelector {
        slot: args.has_slot.then_some(args.slot as usize),
        uuid: args.has_uuid.then_some(args.uuid),
    };
    let (slot, oid) = selector
        .resolve(cx.superblock(), |slot, _| {
            Volume::superblock_in_slot(cx, slot).map(|sb| sb.vol_uuid)
        })
        .map_err(|e| match e {
            LookupError::NotFound => {
                crate::kwarn!("apfs: no volume matches the mount options");
                Errno::NOENT
            }
            LookupError::DuplicateUuid => {
                crate::kerr!("apfs: two volumes share the requested UUID");
                Errno::FSCORRUPTED
            }
            LookupError::Read(e) => e.into(),
        })?;
    let sb = Volume::superblock_in_slot(cx, slot)?;
    let unique_uuid = if args.has_uuid {
        true
    } else if sb.vol_uuid != [0; 16] {
        // Check whether later mounts may match this superblock by UUID without
        // letting a damaged or duplicate sibling prevent a slot mount.
        VolumeSelector {
            slot: Some(slot),
            uuid: Some(sb.vol_uuid),
        }
        .resolve(cx.superblock(), |s, _| {
            Volume::superblock_in_slot(cx, s).map(|vsb| vsb.vol_uuid)
        })
        .is_ok()
    } else {
        false
    };
    Ok((slot, oid, unique_uuid))
}

/// The session on the live volume or one of its snapshots, refusing to write
/// what this module cannot write.
#[inline(never)]
fn open_session(
    cx: Arc<Container>,
    slot: usize,
    oid: Oid,
    snapshot: Option<&[u8]>,
    writable: bool,
) -> KResult<Session> {
    let snap = match snapshot {
        None => None,
        Some(name) => Some(snapshot::named(&cx, oid, name)?.ok_or_else(|| {
            crate::kwarn!("apfs: volume {slot} has no snapshot by that name");
            Errno::NOENT
        })?),
    };
    if writable {
        if snap.is_some() || Volume::superblock_in_slot(&cx, slot)?.is_sealed() {
            return Err(Errno::ROFS);
        }
        Allocator::verified_reserves(&cx)?;
    }
    Ok(Session::open(cx, oid, snap.as_ref(), !writable)?)
}

/// Mount the volume `args` selects from the container on `dev`.
///
/// # Safety
/// `dev` is a live `struct apfs_dev` that outlives the engine; `args`,
/// `info` and `out` are valid, and `args.snapshot` and `args.passphrase`
/// point to `args.snapshot_len` and `args.passphrase_len` bytes when they are
/// not null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_open(
    dev: *mut c_void,
    size: u64,
    args: *const MountArgs,
    info: *mut VolumeInfo,
    out: *mut *mut Engine,
) -> i32 {
    // SAFETY: per the contract above.
    let args = unsafe { &*args };
    // SAFETY: per the contract above.
    let dev = unsafe { KernelDevice::new(dev, size, !args.writable) };
    let snapshot = (!args.snapshot.is_null())
        // SAFETY: per the contract above.
        .then(|| unsafe { core::slice::from_raw_parts(args.snapshot, args.snapshot_len) });
    let passphrase = (!args.passphrase.is_null())
        // SAFETY: per the contract above.
        .then(|| unsafe { core::slice::from_raw_parts(args.passphrase, args.passphrase_len) });
    status(Engine::open(dev, args, snapshot, passphrase).map(|engine| {
        // SAFETY: per the contract above.
        unsafe {
            info.write(engine.info());
            out.write(Box::into_raw(engine));
        }
    }))
}

/// # Safety
/// `engine` came from `apfs_engine_open`, and nothing uses it afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_close(engine: *mut Engine) {
    // SAFETY: per the contract above.
    drop(unsafe { Box::from_raw(engine) });
}

/// # Safety
/// `engine` is open and `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_statfs(engine: *const Engine, out: *mut Statfs) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    status(engine.statfs().map_err(Errno::from).map(|s| {
        // SAFETY: per the contract above.
        unsafe { out.write(s) }
    }))
}

/// Publish everything the open transaction holds as a checkpoint.
///
/// # Safety
/// `engine` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_sync(engine: *const Engine) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    status(engine.session.sync().map_err(Errno::from))
}

/// Publish the open transaction if it has waited long enough. Returns how many
/// nanoseconds are left until it will have, zero when nothing is open, or a
/// negative errno.
///
/// # Safety
/// `engine` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_flush_idle(engine: *const Engine) -> i64 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    if let Err(e) = engine.session.flush_idle() {
        return i64::from(status(Err(Errno::from(e))));
    }
    engine.session.due_in().map_or(0, |ns| ns.max(1))
}

/// Publish what is open and record a clean unmount in block zero.
///
/// # Safety
/// `engine` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_unmount(engine: *const Engine) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    status(engine.session.unmount().map_err(Errno::from))
}

/// Number of metadata blocks currently resident in the engine's block cache.
/// Lock-free, safe to call from a shrinker's `count_objects` under `GFP_NOFS`.
///
/// # Safety
/// `engine` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_cache_count(engine: *const Engine) -> usize {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    engine.session.cache_resident()
}

/// Drop up to `max` unpinned metadata blocks from the engine's block cache.
///
/// # Safety
/// `engine` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_cache_shrink(engine: *const Engine, max: usize) -> usize {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    engine.session.shrink_cache(max)
}
