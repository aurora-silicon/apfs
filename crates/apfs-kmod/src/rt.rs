// SPDX-License-Identifier: GPL-2.0-only
//! What a freestanding library needs from the kernel: memory, locks, a way to
//! stop on a broken invariant, and a way to say something in the kernel log.
//!
//! The C half of the module (`kmod/rt.c` and `kmod/rt-locks.c`, declared in
//! `kmod/rt.h`) supplies the functions declared here. Every engine call runs inside a `memalloc_nofs_save()` scope that the
//! C side opens, so an allocation made here never recurses into filesystem
//! reclaim, and allocations are made with `__GFP_NOFAIL` the way XFS makes its
//! transaction allocations: an allocation failing midway through a
//! transaction would leave nothing sensible to do but give up the mount.
//! Allocations whose size depends on the disk rather than on the operation use
//! the fallible `try_reserve` paths instead, and fail the call with ENOMEM.

use core::alloc::{GlobalAlloc, Layout};
use core::ffi::c_void;
use core::fmt::{self, Write};

unsafe extern "C" {
    fn apfs_rt_alloc(size: usize, align: usize, zero: bool) -> *mut u8;
    fn apfs_rt_realloc(ptr: *mut u8, size: usize) -> *mut u8;
    fn apfs_rt_free(ptr: *mut u8);
    fn apfs_rt_log(level: u32, msg: *const u8, len: usize);
    fn apfs_rt_bug(msg: *const u8, len: usize) -> !;
}

/// The smallest alignment every kmalloc() allocation already has.
const KMALLOC_MIN_ALIGN: usize = 8;

struct Kernel;

// SAFETY: the C functions implement kvmalloc/kvrealloc/kvfree semantics with
// at least `align` alignment, and never return null (`__GFP_NOFAIL`).
unsafe impl GlobalAlloc for Kernel {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged; see the impl comment.
        unsafe { apfs_rt_alloc(layout.size(), layout.align(), false) }
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: as `alloc`.
        unsafe { apfs_rt_alloc(layout.size(), layout.align(), true) }
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        // SAFETY: `ptr` came from `apfs_rt_alloc` or `apfs_rt_realloc`.
        unsafe { apfs_rt_free(ptr) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if layout.align() <= KMALLOC_MIN_ALIGN {
            // SAFETY: kvrealloc keeps the minimum kmalloc alignment.
            return unsafe { apfs_rt_realloc(ptr, new_size) };
        }
        // kvrealloc promises nothing past the minimum alignment, so move it.
        // SAFETY: the new layout has the old alignment and a non-zero size.
        unsafe {
            let new = self.alloc(Layout::from_size_align_unchecked(new_size, layout.align()));
            if new.is_null() {
                return new;
            }
            core::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size));
            self.dealloc(ptr, layout);
            new
        }
    }
}

#[global_allocator]
static ALLOCATOR: Kernel = Kernel;

/// Formats into a fixed buffer, dropping what does not fit: the log line is
/// for a human, and allocating while reporting a failure is a poor idea.
pub(crate) struct Line {
    buf: [u8; 256],
    len: usize,
}

impl Line {
    pub(crate) const fn new() -> Self {
        Self {
            buf: [0; 256],
            len: 0,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl Write for Line {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let room = self.buf.len() - self.len;
        let n = s.len().min(room);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// Kernel log levels, as printk numbers them.
#[derive(Clone, Copy)]
#[repr(u32)]
pub(crate) enum Level {
    Error = 3,
    Warning = 4,
    Info = 6,
}

/// Not rate limited: for a line said once per mount.
const LOG_ONCE: u32 = 0x100;

pub(crate) fn log(level: Level, args: fmt::Arguments<'_>) {
    log_as(level as u32, args)
}

pub(crate) fn log_once(level: Level, args: fmt::Arguments<'_>) {
    log_as(level as u32 | LOG_ONCE, args)
}

fn log_as(level: u32, args: fmt::Arguments<'_>) {
    let mut line = Line::new();
    let _ = line.write_fmt(args);
    let bytes = line.as_bytes();
    // SAFETY: the slice is valid for the call; the C side copies it.
    unsafe { apfs_rt_log(level, bytes.as_ptr(), bytes.len()) }
}

#[macro_export]
#[doc(hidden)]
macro_rules! kwarn {
    ($($arg:tt)*) => { $crate::rt::log($crate::rt::Level::Warning, format_args!($($arg)*)) };
}

#[macro_export]
#[doc(hidden)]
macro_rules! kwarn_once {
    ($($arg:tt)*) => { $crate::rt::log_once($crate::rt::Level::Warning, format_args!($($arg)*)) };
}

#[macro_export]
#[doc(hidden)]
macro_rules! kinfo_once {
    ($($arg:tt)*) => { $crate::rt::log_once($crate::rt::Level::Info, format_args!($($arg)*)) };
}

#[macro_export]
#[doc(hidden)]
macro_rules! kerr {
    ($($arg:tt)*) => { $crate::rt::log($crate::rt::Level::Error, format_args!($($arg)*)) };
}

/// A broken invariant inside the engine. The C side reports it and BUGs the
/// calling task: nothing it was in the middle of reaches the disk, because no
/// checkpoint is written for a transaction that never finished.
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let mut line = Line::new();
    let _ = write!(line, "apfs rust panic: {}", info.message());
    if let Some(at) = info.location() {
        let _ = write!(line, " at {}:{}", at.file(), at.line());
    }
    let bytes = line.as_bytes();
    // SAFETY: as in `log`.
    unsafe { apfs_rt_bug(bytes.as_ptr(), bytes.len()) }
}

/// The engine's account of why a volume stopped taking changes: an operation
/// failed part-way, or a checkpoint could not be written. The errors callers
/// get after that say only EIO, so this is the line that explains them.
#[unsafe(no_mangle)]
pub extern "C" fn apfuse_fs_report(msg: *const u8, len: usize) {
    // SAFETY: the engine passes a valid UTF-8 slice for the call.
    let msg = unsafe { core::str::from_utf8_unchecked(core::slice::from_raw_parts(msg, len)) };
    log_as(Level::Error as u32 | LOG_ONCE, format_args!("apfs: {msg}"));
}

/// Defines engine hooks, which `apfuse-fs` names `apfuse_fs_*`, as calls to
/// the C runtime functions of the same shape.
macro_rules! forward {
    ($($hook:ident => $c:ident($($arg:ident: $ty:ty),*) $(-> $ret:ty)?;)*) => {
        unsafe extern "C" {
            $(fn $c($($arg: $ty),*) $(-> $ret)?;)*
        }
        $(
            /// # Safety
            /// As for the C function it calls.
            #[unsafe(no_mangle)]
            pub unsafe extern "C" fn $hook($($arg: $ty),*) $(-> $ret)? {
                // SAFETY: the engine keeps the C function's contract.
                unsafe { $c($($arg),*) }
            }
        )*
    };
}

// The engine's clocks: the wall clock its write path stamps records with,
// and the monotonic one it times the open transaction by. Its locks are a
// `struct mutex` and a `struct rw_semaphore`, which sleep, so a task may hold
// one across block I/O. The CPU count sizes the block cache's shards.
forward! {
    apfuse_fs_now_nanos => apfs_rt_now_nanos() -> i64;
    apfuse_fs_monotonic_nanos => apfs_rt_monotonic_nanos() -> i64;
    apfuse_fs_mutex_create => apfs_rt_mutex_create(class: u32) -> *mut c_void;
    apfuse_fs_mutex_destroy => apfs_rt_mutex_destroy(mutex: *mut c_void);
    apfuse_fs_mutex_lock => apfs_rt_mutex_lock(mutex: *mut c_void);
    apfuse_fs_mutex_unlock => apfs_rt_mutex_unlock(mutex: *mut c_void);
    apfuse_fs_rwlock_create => apfs_rt_rwsem_create(class: u32) -> *mut c_void;
    apfuse_fs_rwlock_destroy => apfs_rt_rwsem_destroy(sem: *mut c_void);
    apfuse_fs_rwlock_read => apfs_rt_rwsem_down_read(sem: *mut c_void);
    apfuse_fs_rwlock_read_unlock => apfs_rt_rwsem_up_read(sem: *mut c_void);
    apfuse_fs_rwlock_write => apfs_rt_rwsem_down_write(sem: *mut c_void);
    apfuse_fs_rwlock_write_unlock => apfs_rt_rwsem_up_write(sem: *mut c_void);
    apfuse_fs_cpu_count => apfs_rt_cpu_count() -> u32;
}
