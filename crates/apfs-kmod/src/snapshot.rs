// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Snapshot management exported to the kernel ioctl glue.

use crate::errno::{Errno, status};
use crate::mount::Engine;

/// One snapshot entry, mirroring `struct apfs_snap_info` in `kmod/apfs_engine.h`.
#[repr(C)]
pub struct SnapInfo {
    pub xid: u64,
    pub create_time: u64,
    pub change_time: u64,
    pub inum: u64,
    pub flags: u32,
    pub name_len: u32,
    pub name: [u8; 256],
}

/// Create a named snapshot of the mounted volume and publish it.
///
/// # Safety
/// `engine` is open and `name` points to `name_len` valid bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_snapshot_create(
    engine: *const Engine,
    name: *const u8,
    name_len: usize,
) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    // SAFETY: per the contract above.
    let name = unsafe { core::slice::from_raw_parts(name, name_len) };
    status(engine.session.create_snapshot(name).map_err(Errno::from).map(|_| ()))
}

/// Delete a named snapshot of the mounted volume and publish the result.
///
/// # Safety
/// `engine` is open and `name` points to `name_len` valid bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_snapshot_delete(
    engine: *const Engine,
    name: *const u8,
    name_len: usize,
) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    // SAFETY: per the contract above.
    let name = unsafe { core::slice::from_raw_parts(name, name_len) };
    status(engine.session.delete_snapshot(name).map_err(Errno::from))
}

/// List snapshots of the mounted volume, oldest first.
///
/// Up to `cap` entries are written to `out`; `*written_out` receives the count
/// written and `*total_out` receives the total number of snapshots on the volume.
///
/// # Safety
/// `engine` is open; if `cap > 0`, `out` has room for `cap` `SnapInfo` entries;
/// `written_out` and `total_out` are writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_snapshot_list(
    engine: *const Engine,
    out: *mut SnapInfo,
    cap: u32,
    written_out: *mut u32,
    total_out: *mut u32,
) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    status(engine.session.snapshots().map_err(Errno::from).and_then(|snaps| {
        let total = u32::try_from(snaps.len()).map_err(|_| Errno::OVERFLOW)?;
        let to_write = if out.is_null() {
            0
        } else {
            (cap as usize).min(snaps.len())
        };
        for (i, snap) in snaps.iter().take(to_write).enumerate() {
            let mut name = [0u8; 256];
            let len = snap.name.len().min(255);
            name[..len].copy_from_slice(&snap.name[..len]);
            let entry = SnapInfo {
                xid: snap.xid,
                create_time: snap.create_time,
                change_time: snap.change_time,
                inum: snap.inum,
                flags: snap.flags,
                name_len: len as u32,
                name,
            };
            // SAFETY: `i < to_write <= cap` and `out` is valid for `cap` entries.
            unsafe { out.add(i).write(entry) };
        }
        // SAFETY: per the contract above.
        unsafe {
            written_out.write(to_write as u32);
            total_out.write(total);
        }
        Ok(())
    }))
}
