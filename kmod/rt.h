/* SPDX-License-Identifier: MIT OR GPL-2.0-only */
/*
 * The runtime the Rust engine is built against: what a freestanding library
 * cannot provide for itself. crates/apfs-kmod/src/rt.rs declares the same
 * functions on its side, and the two must stay in step.
 *
 * Every engine call runs inside a memalloc_nofs_save() scope that the caller
 * opens, so nothing here may recurse into filesystem reclaim.
 */
#ifndef _APFS_RT_H
#define _APFS_RT_H

#include <linux/compiler.h>
#include <linux/types.h>

struct mutex;
struct rw_semaphore;

/*
 * Memory, with kvmalloc(), kvrealloc() and kvfree() semantics. An allocation
 * is aligned to at least @align and never fails (__GFP_NOFAIL).
 */
void *apfs_rt_alloc(size_t size, size_t align, bool zero);
void *apfs_rt_realloc(void *ptr, size_t size);
void apfs_rt_free(void *ptr);

/* A line for the kernel log, at a printk level; @msg is not terminated. */
/* A printk level, with APFS_RT_LOG_ONCE for a line not to rate limit. */
#define APFS_RT_LOG_ONCE	0x100
void apfs_rt_log(u32 level, const char *msg, size_t len);

/* A broken invariant in the engine: report @msg and BUG the calling task. */
void __noreturn apfs_rt_bug(const char *msg, size_t len);

/* Nanoseconds since the Unix epoch, for the timestamps the engine writes. */
s64 apfs_rt_now_nanos(void);

/* Monotonic nanoseconds, for how long the open transaction has been open. */
s64 apfs_rt_monotonic_nanos(void);

/*
 * The engine's locks (rt-locks.c). They sleep, so they may be held across
 * block I/O, and are taken only from process context. A lock is made the
 * first time it is taken, so create runs wherever lock does, a shrinker's
 * scan of the block cache included; it cannot fail. Destroy is called once,
 * on a lock nobody holds. Each lock is released by the task that took it.
 */
struct mutex *apfs_rt_mutex_create(u32 class);
void apfs_rt_mutex_destroy(struct mutex *lock);
void apfs_rt_mutex_lock(struct mutex *lock);
void apfs_rt_mutex_unlock(struct mutex *lock);

struct rw_semaphore *apfs_rt_rwsem_create(u32 class);
void apfs_rt_rwsem_destroy(struct rw_semaphore *sem);
void apfs_rt_rwsem_down_read(struct rw_semaphore *sem);
void apfs_rt_rwsem_up_read(struct rw_semaphore *sem);
void apfs_rt_rwsem_down_write(struct rw_semaphore *sem);
void apfs_rt_rwsem_up_write(struct rw_semaphore *sem);

/* How many CPUs can be in the engine at once; sizes its cache's shards. */
unsigned int apfs_rt_cpu_count(void);

#endif /* _APFS_RT_H */
