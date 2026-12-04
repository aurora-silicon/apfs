// SPDX-License-Identifier: MIT OR GPL-2.0-only
/*
 * Locks for the Rust engine.
 *
 * The engine's mutexes and reader-writer locks are kernel ones, made here and
 * handed to it as opaque pointers. It can block on block I/O while holding
 * one, which a spinning lock does not allow. Each lock is allocated on its own
 * because the engine keeps its locks inside values it moves, and a kernel lock
 * must not move.
 *
 * Each distinct lock role in the engine carries a class ID matching
 * `apfuse_fs::sync::lock_class`, so locks that legitimately nest (for
 * instance `Session::state` around `Staged`, or `Session::state` around
 * omap/block cache shards) get separate lockdep classes instead of firing
 * false recursive-locking warnings that disable lockdep.
 */
#include <linux/array_size.h>
#include <linux/cpumask.h>
#include <linux/mutex.h>
#include <linux/rwsem.h>
#include <linux/slab.h>
#include "rt.h"

#define APFS_RT_MUTEX_CLASSES 5
#define APFS_RT_RWSEM_CLASSES 3

static struct lock_class_key apfs_rt_mutex_keys[APFS_RT_MUTEX_CLASSES];
static const char *const apfs_rt_mutex_names[APFS_RT_MUTEX_CLASSES] = {
	"apfs_engine_mutex",
	"apfs_cache_shard",
	"apfs_omap_shard",
	"apfs_session_promised",
	"apfs_file_keys",
};

static struct lock_class_key apfs_rt_rwsem_keys[APFS_RT_RWSEM_CLASSES];
static const char *const apfs_rt_rwsem_names[APFS_RT_RWSEM_CLASSES] = {
	"apfs_engine_rwsem",
	"apfs_session_state",
	"apfs_staged_blocks",
};

struct mutex *apfs_rt_mutex_create(u32 class)
{
	struct mutex *lock = kmalloc(sizeof(*lock), GFP_KERNEL | __GFP_NOFAIL);

	if (class >= ARRAY_SIZE(apfs_rt_mutex_names))
		class = 0;
	__mutex_init(lock, apfs_rt_mutex_names[class], &apfs_rt_mutex_keys[class]);
	return lock;
}

void apfs_rt_mutex_destroy(struct mutex *lock)
{
	mutex_destroy(lock);
	kfree(lock);
}

void apfs_rt_mutex_lock(struct mutex *lock)
{
	mutex_lock(lock);
}

void apfs_rt_mutex_unlock(struct mutex *lock)
{
	mutex_unlock(lock);
}

struct rw_semaphore *apfs_rt_rwsem_create(u32 class)
{
	struct rw_semaphore *sem = kmalloc(sizeof(*sem),
					   GFP_KERNEL | __GFP_NOFAIL);

	if (class >= ARRAY_SIZE(apfs_rt_rwsem_names))
		class = 0;
	__init_rwsem(sem, apfs_rt_rwsem_names[class], &apfs_rt_rwsem_keys[class]);
	return sem;
}

void apfs_rt_rwsem_destroy(struct rw_semaphore *sem)
{
	kfree(sem);
}

void apfs_rt_rwsem_down_read(struct rw_semaphore *sem)
{
	down_read(sem);
}

void apfs_rt_rwsem_up_read(struct rw_semaphore *sem)
{
	up_read(sem);
}

void apfs_rt_rwsem_down_write(struct rw_semaphore *sem)
{
	down_write(sem);
}

void apfs_rt_rwsem_up_write(struct rw_semaphore *sem)
{
	up_write(sem);
}

unsigned int apfs_rt_cpu_count(void)
{
	return num_online_cpus();
}
