// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The engine's locks when the binary that links it supplies them, as the
//! kernel module does: each lock is made, taken, released and freed through
//! the hooks, in balanced pairs, and never held by two tasks at once.
//!
//! The default build uses std's locks, so this only runs as
//! `cargo test -p apfuse-fs --no-default-features --features ro,host-locks --test host_locks`.

#![cfg(all(feature = "host-locks", not(feature = "std")))]

use std::ffi::c_void;
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;
use std::sync::atomic::{AtomicBool, AtomicIsize};
use std::thread;

use apfuse_fs::block::Block;
use apfuse_fs::cache::BlockCache;
use apfuse_fs::container::Staged;

/// Locks made and not yet freed.
static LIVE: AtomicIsize = AtomicIsize::new(0);
/// Locks currently held, readers counted one each.
static HELD: AtomicIsize = AtomicIsize::new(0);

// A host mutex here is a flag to spin on, and a host rwlock a count of
// readers, or -1 for a writer.

#[unsafe(no_mangle)]
extern "C" fn apfuse_fs_mutex_create() -> *mut c_void {
    LIVE.fetch_add(1, SeqCst);
    Box::into_raw(Box::new(AtomicBool::new(false))).cast()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn apfuse_fs_mutex_destroy(mutex: *mut c_void) {
    // SAFETY: made by `apfuse_fs_mutex_create`, freed once.
    let mutex = unsafe { Box::from_raw(mutex.cast::<AtomicBool>()) };
    assert!(!mutex.load(SeqCst), "mutex freed while held");
    LIVE.fetch_sub(1, SeqCst);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn apfuse_fs_mutex_lock(mutex: *mut c_void) {
    // SAFETY: a live mutex.
    let mutex = unsafe { &*mutex.cast::<AtomicBool>() };
    while mutex.compare_exchange(false, true, SeqCst, SeqCst).is_err() {
        thread::yield_now();
    }
    HELD.fetch_add(1, SeqCst);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn apfuse_fs_mutex_unlock(mutex: *mut c_void) {
    HELD.fetch_sub(1, SeqCst);
    // SAFETY: a live mutex.
    let mutex = unsafe { &*mutex.cast::<AtomicBool>() };
    assert!(mutex.swap(false, SeqCst), "mutex released while free");
}

#[unsafe(no_mangle)]
extern "C" fn apfuse_fs_rwlock_create() -> *mut c_void {
    LIVE.fetch_add(1, SeqCst);
    Box::into_raw(Box::new(AtomicIsize::new(0))).cast()
}

#[unsafe(no_mangle)]
unsafe extern "C" fn apfuse_fs_rwlock_destroy(lock: *mut c_void) {
    // SAFETY: made by `apfuse_fs_rwlock_create`, freed once.
    let lock = unsafe { Box::from_raw(lock.cast::<AtomicIsize>()) };
    assert_eq!(lock.load(SeqCst), 0, "rwlock freed while held");
    LIVE.fetch_sub(1, SeqCst);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn apfuse_fs_rwlock_read(lock: *mut c_void) {
    // SAFETY: a live rwlock.
    let lock = unsafe { &*lock.cast::<AtomicIsize>() };
    loop {
        let readers = lock.load(SeqCst);
        if readers >= 0
            && lock
                .compare_exchange(readers, readers + 1, SeqCst, SeqCst)
                .is_ok()
        {
            break;
        }
        thread::yield_now();
    }
    HELD.fetch_add(1, SeqCst);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn apfuse_fs_rwlock_read_unlock(lock: *mut c_void) {
    HELD.fetch_sub(1, SeqCst);
    // SAFETY: a live rwlock.
    let lock = unsafe { &*lock.cast::<AtomicIsize>() };
    assert!(
        lock.fetch_sub(1, SeqCst) > 0,
        "read release without a reader"
    );
}

#[unsafe(no_mangle)]
unsafe extern "C" fn apfuse_fs_rwlock_write(lock: *mut c_void) {
    // SAFETY: a live rwlock.
    let lock = unsafe { &*lock.cast::<AtomicIsize>() };
    while lock.compare_exchange(0, -1, SeqCst, SeqCst).is_err() {
        thread::yield_now();
    }
    HELD.fetch_add(1, SeqCst);
}

#[unsafe(no_mangle)]
unsafe extern "C" fn apfuse_fs_rwlock_write_unlock(lock: *mut c_void) {
    HELD.fetch_sub(1, SeqCst);
    // SAFETY: a live rwlock.
    let lock = unsafe { &*lock.cast::<AtomicIsize>() };
    assert_eq!(lock.swap(0, SeqCst), -1, "write release without the writer");
}

#[unsafe(no_mangle)]
extern "C" fn apfuse_fs_cpu_count() -> u32 {
    8
}

#[test]
fn locks_are_made_on_first_use_and_freed_with_their_owner() {
    {
        let cache = Arc::new(BlockCache::new(256));
        let staged = Arc::new(Staged::default());
        assert_eq!(LIVE.load(SeqCst), 0, "no lock is made before it is taken");

        let workers: Vec<_> = (0..8i64)
            .map(|t| {
                let cache = Arc::clone(&cache);
                let staged = Arc::clone(&staged);
                thread::spawn(move || {
                    for i in 0..100 {
                        let paddr = t * 1000 + i;
                        cache.insert(paddr as u64, Arc::new(Block::zeroed(4096)), false);
                        cache.get(paddr as u64);
                        staged.put(paddr, Arc::new(Block::zeroed(4096)));
                        assert!(staged.get(paddr).is_some());
                    }
                })
            })
            .collect();
        for worker in workers {
            worker.join().expect("worker finished");
        }

        // Concurrent inserts that lost none: the writers were kept apart,
        // and draining returns every staged block in ascending address order.
        assert_eq!(staged.len(), 800);
        let drained = staged.drain();
        assert_eq!(drained.len(), 800);
        assert!(drained.windows(2).all(|w| w[0].0 < w[1].0));
        // Sharded by the CPU count: one shard would have held 256 at most.
        assert!(cache.resident() > 256);
        assert_eq!(HELD.load(SeqCst), 0, "every lock taken was released");
        assert!(LIVE.load(SeqCst) > 0);
    }
    assert_eq!(LIVE.load(SeqCst), 0, "every lock made was freed");
}
