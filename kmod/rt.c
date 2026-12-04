// SPDX-License-Identifier: MIT OR GPL-2.0-only
/*
 * The Rust engine's runtime: memory, the clocks, the log and BUG(). Its locks
 * are in rt-locks.c.
 *
 * Allocations do not fail. Every engine call runs inside memalloc_nofs_save(),
 * so waiting for memory cannot recurse into the filesystem, and a failure
 * halfway through an operation would leave nothing sensible to do. Sizes the
 * disk chooses are bounded by the engine before they get here.
 */
#include <linux/log2.h>
#include <linux/mm.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/timekeeping.h>
#include <linux/vmalloc.h>

#include "rt.h"

void *apfs_rt_alloc(size_t size, size_t align, bool zero)
{
	gfp_t gfp = GFP_KERNEL | __GFP_NOFAIL | (zero ? __GFP_ZERO : 0);

	size = max_t(size_t, size, 1);
	if (align <= ARCH_KMALLOC_MINALIGN)
		return kvmalloc(size, gfp);
	/*
	 * kmalloc() aligns a power-of-two size to itself and vmalloc() hands
	 * out whole pages, which covers every alignment up to a page.
	 */
	if (WARN_ON_ONCE(align > PAGE_SIZE))
		return NULL;
	size = max(size, align);
	if (size <= KMALLOC_MAX_CACHE_SIZE)
		return kmalloc(roundup_pow_of_two(size), gfp);
	return __vmalloc(size, gfp);
}

void *apfs_rt_realloc(void *ptr, size_t size)
{
	return kvrealloc(ptr, max_t(size_t, size, 1), GFP_KERNEL | __GFP_NOFAIL);
}

void apfs_rt_free(void *ptr)
{
	kvfree(ptr);
}

s64 apfs_rt_now_nanos(void)
{
	return ktime_get_real_ns();
}

s64 apfs_rt_monotonic_nanos(void)
{
	return ktime_get_ns();
}

/* A damaged volume can report the same fault for every block it is asked for. */
/*
 * Errors a damaged volume or a failing device repeats are rate limited; a
 * line marked APFS_RT_LOG_ONCE, which the engine says once per mount, is not.
 */
void apfs_rt_log(u32 level, const char *msg, size_t len)
{
	if (level & APFS_RT_LOG_ONCE)
		printk("\001%c%.*s\n", '0' + (level & 7), (int)len, msg);
	else
		printk_ratelimited("\001%c%.*s\n", '0' + (level & 7), (int)len, msg);
}

void __noreturn apfs_rt_bug(const char *msg, size_t len)
{
	pr_emerg("%.*s\n", (int)len, msg);
	BUG();
}
