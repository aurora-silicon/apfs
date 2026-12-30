// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! APFS filesystem layer: mounting, tree traversal and record semantics.
//!
//! Two shapes, chosen by feature. `std` (the default) is the whole driver, read
//! and write, as the FUSE mount and the CLI use it. `ro` alone is the read-only
//! traversal with no standard library at all, which is what a bootloader links:
//! it can mount a container, walk the trees and read a file, and it contains
//! none of the allocator, space manager or transaction machinery, because
//! nothing that only reads can need them.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;


#[cfg(not(feature = "ro"))]
compile_error!("feature `ro` is required; it is the read path everything else builds on");

/// `std::sync` under `std`; otherwise sleeping locks the linking binary
/// provides (`host-locks`), or spin locks.
///
/// The guards are exposed with the standard library's shape — `lock()` and
/// `write()` return a `Result` — so that call sites read the same either way.
/// Under `std` this is a re-export and costs nothing. A spin lock is only
/// correct for the bootloader, which is single-threaded and never contends; a
/// kernel can block on I/O while holding these locks, and needs its own. A
/// binary that links the engine locks its own state with the same ones.
pub mod sync {
    /// Lockdep class identifiers for kernel-hosted locks.
    ///
    /// Ignored under `std` and spin locks; passed to `apfuse_fs_*_create`
    /// under `host-locks` so locks that legitimately nest (for instance,
    /// `Session::state` around `Staged`) have distinct lockdep classes.
    pub mod lock_class {
        pub const DEFAULT: u32 = 0;

        // Mutex classes (must match `kmod/rt-locks.c`).
        pub const CACHE_SHARD: u32 = 1;
        pub const OMAP_SHARD: u32 = 2;
        pub const SESSION_PROMISED: u32 = 3;
        pub const FILE_KEYS: u32 = 4;

        // RwLock classes (must match `kmod/rt-locks.c`).
        pub const SESSION_STATE: u32 = 1;
        pub const STAGED_BLOCKS: u32 = 2;
    }

    #[cfg(feature = "std")]
    #[allow(unused_imports)]
    pub use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};

    #[cfg(not(feature = "std"))]
    pub use alloc::sync::Arc;
    #[cfg(all(not(feature = "std"), feature = "host-locks"))]
    #[allow(unused_imports)]
    pub use hosted::*;
    #[cfg(all(not(feature = "std"), not(feature = "host-locks")))]
    #[allow(unused_imports)]
    pub use spun::*;

    #[cfg(any(feature = "std", not(feature = "host-locks")))]
    #[inline]
    pub const fn mutex<T>(v: T, _class: u32) -> Mutex<T> {
        Mutex::new(v)
    }

    #[cfg(any(feature = "std", not(feature = "host-locks")))]
    #[inline]
    pub const fn rwlock<T>(v: T, _class: u32) -> RwLock<T> {
        RwLock::new(v)
    }

    #[cfg(all(not(feature = "std"), feature = "host-locks"))]
    #[inline]
    pub const fn mutex<T>(v: T, class: u32) -> Mutex<T> {
        Mutex::with_class(v, class)
    }

    #[cfg(all(not(feature = "std"), feature = "host-locks"))]
    #[inline]
    pub const fn rwlock<T>(v: T, class: u32) -> RwLock<T> {
        RwLock::with_class(v, class)
    }

    /// How many tasks can be in the engine at once, which is what the block
    /// cache sizes its shards by. A `host-locks` binary defines
    /// `apfuse_fs_cpu_count`, which returns its number of CPUs.
    #[cfg(feature = "std")]
    pub(crate) fn parallelism() -> usize {
        std::thread::available_parallelism().map_or(4, |n| n.get())
    }

    #[cfg(all(not(feature = "std"), feature = "host-locks"))]
    pub(crate) fn parallelism() -> usize {
        unsafe extern "C" {
            fn apfuse_fs_cpu_count() -> u32;
        }
        // SAFETY: a plain function with no preconditions.
        unsafe { apfuse_fs_cpu_count() as usize }
    }

    /// Std's lock methods return a `Result` whose error hands the guard
    /// back, and call sites here use `unwrap_or_else(|e| e.into_inner())`
    /// to carry on through a poisoned lock. Neither lock below can be
    /// poisoned, but wearing the same shape keeps those call sites identical.
    #[cfg(not(feature = "std"))]
    mod poison {
        #[derive(Debug)]
        pub struct PoisonError<G>(G);
        impl<G> PoisonError<G> {
            #[inline]
            pub fn into_inner(self) -> G {
                self.0
            }
        }
        pub type LockResult<G> = Result<G, PoisonError<G>>;
    }

    #[cfg(all(not(feature = "std"), not(feature = "host-locks")))]
    mod spun {
        use super::poison::LockResult;

        pub type MutexGuard<'a, T> = spin::MutexGuard<'a, T>;
        pub type RwLockReadGuard<'a, T> = spin::RwLockReadGuard<'a, T>;
        pub type RwLockWriteGuard<'a, T> = spin::RwLockWriteGuard<'a, T>;

        /// A spin mutex wearing `std::sync::Mutex`'s interface.
        #[derive(Debug, Default)]
        pub struct Mutex<T>(spin::Mutex<T>);

        impl<T> Mutex<T> {
            #[inline]
            pub const fn new(v: T) -> Self {
                Self(spin::Mutex::new(v))
            }
            /// Never fails: a spin lock has no poisoning.
            #[inline]
            pub fn lock(&self) -> LockResult<MutexGuard<'_, T>> {
                Ok(self.0.lock())
            }
        }

        /// A spin rwlock wearing `std::sync::RwLock`'s interface.
        #[derive(Debug, Default)]
        pub struct RwLock<T>(spin::RwLock<T>);

        impl<T> RwLock<T> {
            #[inline]
            pub const fn new(v: T) -> Self {
                Self(spin::RwLock::new(v))
            }
            #[inline]
            pub fn read(&self) -> LockResult<RwLockReadGuard<'_, T>> {
                Ok(self.0.read())
            }
            #[inline]
            pub fn write(&self) -> LockResult<RwLockWriteGuard<'_, T>> {
                Ok(self.0.write())
            }
        }
    }

    /// Locks the linking binary provides: in a kernel, a `struct mutex` and a
    /// `struct rw_semaphore`, which sleep rather than spin.
    ///
    /// The binary defines the `apfuse_fs_mutex_*` and `apfuse_fs_rwlock_*`
    /// functions below. `create` returns a new unlocked lock and cannot fail;
    /// the others take what it returned, and `destroy` is called once, on a
    /// lock nobody holds. A lock is released by the task that took it, so the
    /// guards are neither `Send` nor `Sync`.
    ///
    /// The host object is made the first time a lock is taken. That keeps
    /// `new` a `const fn`, which a `static` needs, and a lock that is never
    /// taken costs no allocation.
    #[cfg(all(not(feature = "std"), feature = "host-locks"))]
    mod hosted {
        use core::cell::UnsafeCell;
        use core::ffi::c_void;
        use core::ops::{Deref, DerefMut};
        use core::ptr;
        use core::sync::atomic::{AtomicPtr, Ordering};

        use super::poison::LockResult;

        unsafe extern "C" {
            fn apfuse_fs_mutex_create(class: u32) -> *mut c_void;
            fn apfuse_fs_mutex_destroy(mutex: *mut c_void);
            fn apfuse_fs_mutex_lock(mutex: *mut c_void);
            fn apfuse_fs_mutex_unlock(mutex: *mut c_void);
            fn apfuse_fs_rwlock_create(class: u32) -> *mut c_void;
            fn apfuse_fs_rwlock_destroy(lock: *mut c_void);
            fn apfuse_fs_rwlock_read(lock: *mut c_void);
            fn apfuse_fs_rwlock_read_unlock(lock: *mut c_void);
            fn apfuse_fs_rwlock_write(lock: *mut c_void);
            fn apfuse_fs_rwlock_write_unlock(lock: *mut c_void);
        }

        type Create = unsafe extern "C" fn(u32) -> *mut c_void;
        type Destroy = unsafe extern "C" fn(*mut c_void);

        /// A host lock object, made on first use.
        struct Host {
            ptr: AtomicPtr<c_void>,
            class: u32,
        }

        impl Host {
            const fn new(class: u32) -> Self {
                Self {
                    ptr: AtomicPtr::new(ptr::null_mut()),
                    class,
                }
            }

            /// The lock object, made now if this is its first use. Two tasks
            /// racing here may both make one; the loser frees its own.
            #[inline]
            fn get(&self, create: Create, destroy: Destroy) -> *mut c_void {
                let made = self.ptr.load(Ordering::Acquire);
                if !made.is_null() {
                    return made;
                }
                // SAFETY: `create` has no preconditions.
                let fresh = unsafe { create(self.class) };
                match self.ptr.compare_exchange(
                    ptr::null_mut(),
                    fresh,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => fresh,
                    Err(won) => {
                        // SAFETY: `fresh` was never published, so nobody holds it.
                        unsafe { destroy(fresh) };
                        won
                    }
                }
            }

            fn free(&mut self, destroy: Destroy) {
                let made = *self.ptr.get_mut();
                if !made.is_null() {
                    // SAFETY: exclusive access means no guard is alive.
                    unsafe { destroy(made) };
                }
            }
        }

        /// A host mutex wearing `std::sync::Mutex`'s interface.
        pub struct Mutex<T> {
            host: Host,
            data: UnsafeCell<T>,
        }

        // SAFETY: the host mutex gives `data` to one task at a time.
        unsafe impl<T: Send> Send for Mutex<T> {}
        // SAFETY: as above.
        unsafe impl<T: Send> Sync for Mutex<T> {}

        impl<T> Mutex<T> {
            #[inline]
            pub const fn new(v: T) -> Self {
                Self::with_class(v, super::lock_class::DEFAULT)
            }

            #[inline]
            pub const fn with_class(v: T, class: u32) -> Self {
                Self {
                    host: Host::new(class),
                    data: UnsafeCell::new(v),
                }
            }

            /// Never fails: a host mutex has no poisoning.
            #[inline]
            pub fn lock(&self) -> LockResult<MutexGuard<'_, T>> {
                let host = self
                    .host
                    .get(apfuse_fs_mutex_create, apfuse_fs_mutex_destroy);
                // SAFETY: `host` is a live mutex from `create`.
                unsafe { apfuse_fs_mutex_lock(host) };
                Ok(MutexGuard { lock: self, host })
            }
        }

        impl<T: Default> Default for Mutex<T> {
            fn default() -> Self {
                Self::new(T::default())
            }
        }

        impl<T> Drop for Mutex<T> {
            fn drop(&mut self) {
                self.host.free(apfuse_fs_mutex_destroy);
            }
        }

        pub struct MutexGuard<'a, T> {
            lock: &'a Mutex<T>,
            /// The locked object. Being a raw pointer, it also keeps the guard
            /// on the task that took the lock.
            host: *mut c_void,
        }

        impl<T> Deref for MutexGuard<'_, T> {
            type Target = T;
            #[inline]
            fn deref(&self) -> &T {
                // SAFETY: the guard holds the mutex.
                unsafe { &*self.lock.data.get() }
            }
        }

        impl<T> DerefMut for MutexGuard<'_, T> {
            #[inline]
            fn deref_mut(&mut self) -> &mut T {
                // SAFETY: the guard holds the mutex.
                unsafe { &mut *self.lock.data.get() }
            }
        }

        impl<T> Drop for MutexGuard<'_, T> {
            #[inline]
            fn drop(&mut self) {
                // SAFETY: this task locked it, in `lock`.
                unsafe { apfuse_fs_mutex_unlock(self.host) }
            }
        }

        /// A host reader-writer lock wearing `std::sync::RwLock`'s interface.
        pub struct RwLock<T> {
            host: Host,
            data: UnsafeCell<T>,
        }

        // SAFETY: the host lock gives `data` to one writer, or shares it
        // between readers.
        unsafe impl<T: Send> Send for RwLock<T> {}
        // SAFETY: as above.
        unsafe impl<T: Send + Sync> Sync for RwLock<T> {}

        impl<T> RwLock<T> {
            #[inline]
            pub const fn new(v: T) -> Self {
                Self::with_class(v, super::lock_class::DEFAULT)
            }

            #[inline]
            pub const fn with_class(v: T, class: u32) -> Self {
                Self {
                    host: Host::new(class),
                    data: UnsafeCell::new(v),
                }
            }

            #[inline]
            fn host(&self) -> *mut c_void {
                self.host
                    .get(apfuse_fs_rwlock_create, apfuse_fs_rwlock_destroy)
            }

            /// Never fails: a host lock has no poisoning.
            #[inline]
            pub fn read(&self) -> LockResult<RwLockReadGuard<'_, T>> {
                let host = self.host();
                // SAFETY: `host` is a live lock from `create`.
                unsafe { apfuse_fs_rwlock_read(host) };
                Ok(RwLockReadGuard { lock: self, host })
            }

            /// Never fails: a host lock has no poisoning.
            #[inline]
            pub fn write(&self) -> LockResult<RwLockWriteGuard<'_, T>> {
                let host = self.host();
                // SAFETY: `host` is a live lock from `create`.
                unsafe { apfuse_fs_rwlock_write(host) };
                Ok(RwLockWriteGuard { lock: self, host })
            }
        }

        impl<T: Default> Default for RwLock<T> {
            fn default() -> Self {
                Self::new(T::default())
            }
        }

        impl<T> Drop for RwLock<T> {
            fn drop(&mut self) {
                self.host.free(apfuse_fs_rwlock_destroy);
            }
        }

        pub struct RwLockReadGuard<'a, T> {
            lock: &'a RwLock<T>,
            host: *mut c_void,
        }

        impl<T> Deref for RwLockReadGuard<'_, T> {
            type Target = T;
            #[inline]
            fn deref(&self) -> &T {
                // SAFETY: the guard holds the lock for reading.
                unsafe { &*self.lock.data.get() }
            }
        }

        impl<T> Drop for RwLockReadGuard<'_, T> {
            #[inline]
            fn drop(&mut self) {
                // SAFETY: this task took it for reading, in `read`.
                unsafe { apfuse_fs_rwlock_read_unlock(self.host) }
            }
        }

        pub struct RwLockWriteGuard<'a, T> {
            lock: &'a RwLock<T>,
            host: *mut c_void,
        }

        impl<T> Deref for RwLockWriteGuard<'_, T> {
            type Target = T;
            #[inline]
            fn deref(&self) -> &T {
                // SAFETY: the guard holds the lock for writing.
                unsafe { &*self.lock.data.get() }
            }
        }

        impl<T> DerefMut for RwLockWriteGuard<'_, T> {
            #[inline]
            fn deref_mut(&mut self) -> &mut T {
                // SAFETY: the guard holds the lock for writing.
                unsafe { &mut *self.lock.data.get() }
            }
        }

        impl<T> Drop for RwLockWriteGuard<'_, T> {
            #[inline]
            fn drop(&mut self) {
                // SAFETY: this task took it for writing, in `write`.
                unsafe { apfuse_fs_rwlock_write_unlock(self.host) }
            }
        }
    }
}

/// The clocks the write path reads: the wall clock for the timestamps it
/// records, and a monotonic one for how long a transaction has been open.
///
/// A freestanding build has no clock of its own. Whatever links its write
/// path defines `apfuse_fs_now_nanos`, nanoseconds since the Unix epoch, and
/// `apfuse_fs_monotonic_nanos`, nanoseconds from any fixed point that never
/// goes backwards.
pub mod clock {
    #[cfg(feature = "std")]
    pub fn now_nanos() -> i128 {
        match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_nanos() as i128,
            Err(e) => -(e.duration().as_nanos() as i128),
        }
    }

    #[cfg(not(feature = "std"))]
    pub fn now_nanos() -> i128 {
        unsafe extern "C" {
            fn apfuse_fs_now_nanos() -> i64;
        }
        // SAFETY: the linking binary provides a plain function with no
        // preconditions; see the module documentation.
        i128::from(unsafe { apfuse_fs_now_nanos() })
    }

    #[cfg(feature = "std")]
    pub fn monotonic_nanos() -> i64 {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START.get_or_init(std::time::Instant::now).elapsed().as_nanos() as i64
    }

    #[cfg(not(feature = "std"))]
    pub fn monotonic_nanos() -> i64 {
        unsafe extern "C" {
            fn apfuse_fs_monotonic_nanos() -> i64;
        }
        // SAFETY: as for `now_nanos`.
        unsafe { apfuse_fs_monotonic_nanos() }
    }
}

/// What the write path has to tell its host that no error number returned to
/// a caller explains: that the volume stopped taking changes, and why.
///
/// A program with a standard library asks the session (`Session::broken_by`)
/// when it wants to know. A freestanding build has nobody to ask, so whatever
/// links its write path defines `apfuse_fs_report`, which takes one line of
/// UTF-8 for its log.
#[cfg(feature = "rw")]
pub(crate) mod report {
    use apfuse_core::Error;

    #[cfg(feature = "std")]
    pub(crate) fn broken(_: &Error) {}

    #[cfg(not(feature = "std"))]
    pub(crate) fn broken(e: &Error) {
        unsafe extern "C" {
            fn apfuse_fs_report(msg: *const u8, len: usize);
        }
        let line = alloc::format!("{e}: the volume takes no more changes until it is mounted again");
        // SAFETY: the linking binary copies `len` bytes from `msg` and keeps
        // nothing; see the module documentation.
        unsafe { apfuse_fs_report(line.as_ptr(), line.len()) }
    }
}

/// `HashMap` from wherever this build gets one.
pub(crate) mod collections {
    #[cfg(not(feature = "std"))]
    #[allow(unused_imports)]
    pub(crate) use hashbrown::{HashMap, HashSet};
    #[cfg(feature = "std")]
    #[allow(unused_imports)]
    pub(crate) use std::collections::{HashMap, HashSet};

    pub(crate) use alloc::collections::BTreeMap;
}

/// Just enough of `std::io` for the `Device` trait to keep one signature in
/// both builds. A no_std caller gets an error it can match on rather than a
/// `std::io::Error` it cannot construct.
pub mod io {
    #[cfg(feature = "std")]
    pub use std::io::{Error, ErrorKind, Result};

    #[cfg(not(feature = "std"))]
    mod bare {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum ErrorKind {
            UnexpectedEof,
            PermissionDenied,
            InvalidData,
            Unsupported,
            Other,
        }

        #[derive(Debug, Clone, Copy)]
        pub struct Error {
            kind: ErrorKind,
        }

        impl Error {
            #[inline]
            pub fn new(kind: ErrorKind, _msg: &'static str) -> Self {
                Self { kind }
            }
            #[inline]
            pub fn kind(&self) -> ErrorKind {
                self.kind
            }
        }

        impl core::fmt::Display for Error {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{:?}", self.kind)
            }
        }

        pub type Result<T> = core::result::Result<T, Error>;
    }
    #[cfg(not(feature = "std"))]
    pub use bare::*;
}

// --- the read path: compiled in every configuration ---
pub mod block;
pub mod cache;
pub mod container;
pub mod data;
pub mod decmpfs;
pub mod device;
pub mod dir;
pub mod file;
pub mod fusion;
pub mod inode;
pub mod keys;
#[cfg(feature = "std")]
pub mod partition;
pub mod snapshot;
pub mod tree;
pub mod volume;
pub mod xattr;

// --- the write path ---
#[cfg(feature = "rw")]
pub mod allocator;
#[cfg(feature = "rw")]
pub mod btree_write;
#[cfg(feature = "rw")]
pub mod manage;
#[cfg(feature = "rw")]
pub mod ops;
#[cfg(feature = "rw")]
pub mod runs;
#[cfg(feature = "rw")]
pub mod session;
#[cfg(feature = "rw")]
pub mod space;
#[cfg(feature = "rw")]
pub mod txn;
#[cfg(feature = "rw")]
pub mod write;

#[cfg(feature = "encryption")]
pub mod keybag;

pub use apfuse_core as core;
pub use container::Container;
pub use device::Device;
pub use volume::Volume;

#[cfg(feature = "std")]
pub use device::FileDevice;
