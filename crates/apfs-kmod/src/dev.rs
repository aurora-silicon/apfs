// SPDX-License-Identifier: GPL-2.0-only
//! The container's block device, as the C glue opens it.
//!
//! Every call is synchronous: it returns once the bios it issued have
//! completed. The engine orders its commit as "write the checkpoint's blocks,
//! then the superblock durably behind them", so that is the only ordering the
//! device has to keep, and a block written and then read back is never stale.
//! Offsets and lengths are in bytes; the C side widens a request that does not
//! fall on sector boundaries.
//!
//! The page cache reads and writes file data on the same device itself, which
//! is why data the engine writes goes straight to it.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::sync::atomic::{AtomicBool, Ordering};

use apfuse_fs::Device;
use apfuse_fs::io::{self, Error, ErrorKind};

unsafe extern "C" {
    fn apfs_dev_read(dev: *mut c_void, offset: u64, buf: *mut u8, len: usize) -> i32;
    fn apfs_dev_write(dev: *mut c_void, offset: u64, buf: *const u8, len: usize) -> i32;
    fn apfs_dev_flush(dev: *mut c_void) -> i32;
    fn apfs_dev_write_many(dev: *mut c_void, segs: *const Segment, n: usize) -> i32;
    fn apfs_dev_write_durable(dev: *mut c_void, offset: u64, buf: *const u8, len: usize) -> i32;
}

/// One piece of a gathered write, as `struct apfs_dev_seg` has it.
#[repr(C)]
struct Segment {
    offset: u64,
    buf: *const u8,
    len: usize,
}

/// The C side's `struct apfs_dev`, which owns the block device reference.
pub(crate) struct KernelDevice {
    ctx: *mut c_void,
    size: u64,
    /// Set once, before the volume is opened, by a mount that falls back to
    /// reading; never cleared.
    read_only: AtomicBool,
}

// SAFETY: the C device serialises its own queue and is safe to call from any
// task; the pointer outlives every engine object built over it, because the
// mount drops the engine before the device.
unsafe impl Send for KernelDevice {}
unsafe impl Sync for KernelDevice {}

impl KernelDevice {
    /// # Safety
    /// `ctx` must be a live `struct apfs_dev` that outlives the device.
    pub(crate) unsafe fn new(ctx: *mut c_void, size: u64, read_only: bool) -> Self {
        Self {
            ctx,
            size,
            read_only: AtomicBool::new(read_only),
        }
    }

    /// The `struct apfs_dev`, which an encrypted volume's keys read through.
    pub(crate) fn ctx(&self) -> *mut c_void {
        self.ctx
    }

    /// Refuse every write from now on: a writable mount that falls back to
    /// reading does so before anything is written.
    pub(crate) fn make_read_only(&self) {
        self.read_only.store(true, Ordering::Release);
    }
}

impl KernelDevice {
    /// Whether `[offset, offset + len)` lies on the device, which a sound
    /// engine never asks past; one that does is worth a line in the log.
    fn within(&self, what: &str, offset: u64, len: usize) -> io::Result<()> {
        if offset.checked_add(len as u64).is_some_and(|end| end <= self.size) {
            return Ok(());
        }
        crate::kerr!("apfs: {what} of {len} bytes at {offset} is past the device's {}", self.size);
        Err(Error::new(ErrorKind::UnexpectedEof, "past the device"))
    }

    fn check_write(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        if self.is_read_only() {
            return Err(Error::new(ErrorKind::PermissionDenied, "read-only device"));
        }
        self.within("a write", offset, buf.len())
    }
}

/// A failed request, which the engine reports only as an I/O error, so the
/// log says what it was.
fn check(rc: i32, what: &str, offset: u64, len: usize) -> io::Result<()> {
    if rc == 0 {
        return Ok(());
    }
    crate::kerr!("apfs: {what} of {len} bytes at {offset} failed: {rc}");
    Err(Error::new(ErrorKind::Other, "block I/O"))
}

impl Device for KernelDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.within("a read", offset, buf.len())?;
        // SAFETY: `buf` is valid for writes of its length for the call.
        let rc = unsafe { apfs_dev_read(self.ctx, offset, buf.as_mut_ptr(), buf.len()) };
        check(rc, "a read", offset, buf.len())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.check_write(offset, buf)?;
        // SAFETY: `buf` is valid for reads of its length; the C side copies it.
        let rc = unsafe { apfs_dev_write(self.ctx, offset, buf.as_ptr(), buf.len()) };
        check(rc, "a write", offset, buf.len())
    }

    fn write_durable(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.check_write(offset, buf)?;
        // SAFETY: as in `write_at`.
        let rc = unsafe { apfs_dev_write_durable(self.ctx, offset, buf.as_ptr(), buf.len()) };
        check(rc, "a superblock write", offset, buf.len())
    }

    /// Every piece goes to the device as a request of its own, all of them
    /// before any is waited for; the block layer joins neighbours.
    fn write_gathered(&self, runs: &[(u64, &[&[u8]])]) -> io::Result<()> {
        let mut segs = Vec::new();
        for &(offset, parts) in runs {
            let mut at = offset;
            for part in parts {
                self.check_write(at, part)?;
                segs.push(Segment {
                    offset: at,
                    buf: part.as_ptr(),
                    len: part.len(),
                });
                at += part.len() as u64;
            }
        }
        let bytes: usize = segs.iter().map(|s| s.len).sum();
        // SAFETY: every segment points at a live buffer of its length for the
        // call; the C side copies what it cannot write from where it lies.
        let rc = unsafe { apfs_dev_write_many(self.ctx, segs.as_ptr(), segs.len()) };
        check(rc, "a checkpoint write", runs.first().map_or(0, |r| r.0), bytes)
    }

    fn reads_file_data_directly(&self) -> bool {
        true
    }

    fn flush(&self) -> io::Result<()> {
        // SAFETY: as above.
        check(unsafe { apfs_dev_flush(self.ctx) }, "a cache flush", 0, 0)
    }

    fn size(&self) -> Option<u64> {
        Some(self.size)
    }

    fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Acquire)
    }
}
