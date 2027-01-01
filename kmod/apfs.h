/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The Linux half of the APFS module: VFS glue around the Rust engine.
 *
 * The engine (apfs_engine.h) holds every APFS rule. What is kept here is
 * what Linux needs to hold on to between calls: the engine handle per mount,
 * the work a writable mount does in the background, and per inode the
 * attributes the VFS asks for without calling back.
 */
#ifndef _APFS_H
#define _APFS_H

#include <linux/atomic.h>
#include <linux/blk-crypto.h>
#include <linux/cleanup.h>
#include <linux/fs.h>
#include <linux/mutex.h>
#include <linux/percpu-rwsem.h>
#include <linux/rwsem.h>
#include <linux/sched/mm.h>
#include <linux/spinlock.h>
#include <linux/time64.h>
#include <linux/wait.h>
#include <linux/iomap.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "apfs_engine.h"

struct shrinker;

/*
 * Linux 7.4 made the idmap argument const and replaced struct iomap_ops with
 * a function that finishes the last mapping and produces the next one.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 4, 0)
typedef const struct mnt_idmap apfs_idmap_t;
typedef iomap_iter_next_fn apfs_iomap_t;
#define APFS_DEFINE_IOMAP(name, begin, end)				\
	static DEFINE_IOMAP_ITER_NEXT_END(name, begin, end)
#else
typedef struct mnt_idmap apfs_idmap_t;
typedef const struct iomap_ops *apfs_iomap_t;
#define APFS_DEFINE_IOMAP(name, begin, end)				\
	static const struct iomap_ops name##_ops = {			\
		.iomap_begin	= begin,				\
		.iomap_end	= end,					\
	};								\
	static const apfs_iomap_t name = &name##_ops;
#endif

#define APFS_SUPER_MAGIC	0x41504653	/* "APFS" */
#define APFS_ROOT_INO		2
#define EFSCORRUPTED		EUCLEAN

/* The scope every engine call runs in. */
DEFINE_LOCK_GUARD_0(apfs_nofs, _T->flags = memalloc_nofs_save(),
		    memalloc_nofs_restore(_T->flags), unsigned int flags)

struct apfs_sb_info {
	struct apfs_engine *engine;
	struct shrinker *cache_shrinker;
	struct apfs_dev dev;
	u32 block_size;		/* the container's, which may exceed a page */
	u32 slot;
	u32 flags;		/* APFS_VOL_* */
	char *snapshot;		/* the snapshot mounted, or NULL */

	/* A writable mount's background work, on its own workqueue. */
	struct workqueue_struct *wq;
	/* Publishes the open transaction once it is old enough. */
	struct delayed_work flush;
	/* Takes away files whose last name went while they were open. */
	spinlock_t reap_lock;
	struct list_head reaps;
	struct work_struct reap_work;
	/* Serializes swapfile activation with snapshot creation. */
	struct rw_semaphore swap_lock;
	atomic_t swapfiles;
	/* Background reaps and idle flushes are paused while frozen or RO. */
	bool quiesced;
	/*
	 * Held shared by whatever may dirty data, exclusively while a snapshot
	 * is taken: writes and truncation below the inode lock, page faults
	 * below mmap_lock. Two locks, taken in this order, because a write may
	 * fault on its source buffer and so wait for mmap_lock.
	 */
	struct percpu_rw_semaphore dirty_write_sem;
	struct percpu_rw_semaphore dirty_fault_sem;
	/* Quiesces in-place writeback and direct I/O across snapshot creation. */
	struct rw_semaphore snap_rwsem;
	atomic_t inflight_wb;
	wait_queue_head_t inflight_wq;
};

struct apfs_dio_ctx;

struct apfs_inode_info {
	struct inode vfs_inode;
	struct timespec64 btime;
	u32 flags;		/* APFS_INODE_* */
	/* The engine has readied the file to be written: see file.c. */
	bool writable;
	/* Its last name is gone: the engine keeps it until it is evicted. */
	bool parked;
	/* For a file read through the engine: its reader, made on first use. */
	struct mutex reader_lock;
	struct apfs_reader *reader;
	/* Serializes buffered writeback mappings with concurrent writepages/truncate. */
	struct mutex wb_lock;
	/* Serializes reservation cleanup against concurrent reserve-to-dirty paths. */
	struct rw_semaphore resv_rwsem;
	spinlock_t resv_lock;
	struct list_head resv_list;
	/* Writes that have landed, for apfs_end_io() to record. */
	spinlock_t ioend_lock;
	struct list_head ioends;
	struct work_struct ioend_work;
	/* Active synchronous direct-I/O write context (protected by i_rwsem). */
	struct apfs_dio_ctx *dio_ctx;
	/* Bumped whenever the engine records or changes this inode's extents. */
	atomic64_t extent_seq;
	/* Non-zero while this inode is the source of an in-progress remap. */
	atomic_t remapping;
};

static inline struct apfs_sb_info *APFS_SB(const struct super_block *sb)
{
	return sb->s_fs_info;
}

static inline struct apfs_inode_info *APFS_I(const struct inode *inode)
{
	return container_of(inode, struct apfs_inode_info, vfs_inode);
}

static inline const struct apfs_engine *APFS_ENGINE(const struct inode *inode)
{
	return APFS_SB(inode->i_sb)->engine;
}

static inline struct apfs_time apfs_time(struct timespec64 ts)
{
	return (struct apfs_time){ .sec = ts.tv_sec, .nsec = ts.tv_nsec };
}

/* super.c */
void apfs_changed(struct super_block *sb);

/* inode.c */
int apfs_init_inode_cache(void);
void apfs_destroy_inode_cache(void);
struct inode *apfs_alloc_inode(struct super_block *sb);
void apfs_free_inode(struct inode *inode);
void apfs_evict_inode(struct inode *inode);
int apfs_write_inode(struct inode *inode, struct writeback_control *wbc);
void apfs_reap_work(struct work_struct *work);
void apfs_queue_reap(struct super_block *sb, u64 ino);
bool apfs_flush_reaps(struct super_block *sb);
void apfs_free_reaps(struct apfs_sb_info *sbi);

/*
 * A file whose last name went is taken away in the background, so the room
 * it held may be on its way back when an operation finds none. As XFS does
 * with its deferred inode work, such an ENOSPC waits for what is pending to
 * be reaped and tries once more. @call is an engine call, made in an
 * apfs_nofs scope.
 */
#define apfs_retry_nospc(sb, call)						\
({										\
	typeof(call) __ret;							\
										\
	scoped_guard(apfs_nofs)							\
		__ret = (call);							\
	if ((__ret == -ENOSPC || __ret == -EDQUOT) && apfs_flush_reaps(sb)) {				\
		scoped_guard(apfs_nofs)						\
			__ret = (call);						\
	}									\
	__ret;									\
})
struct inode *apfs_iget(struct super_block *sb, u64 ino);
void apfs_fill_inode(struct inode *inode, const struct apfs_inode_attr *attr);
void apfs_refresh(struct inode *inode, const struct apfs_inode_attr *attr);
void apfs_refresh_blocks(struct inode *inode, const struct apfs_inode_attr *attr);
void apfs_clear_no_xattrs(struct inode *inode);
int apfs_getattr(apfs_idmap_t *idmap, const struct path *path,
		 struct kstat *stat, u32 request_mask, unsigned int flags);
int apfs_setattr(apfs_idmap_t *idmap, struct dentry *dentry,
		 struct iattr *iattr);
int apfs_fileattr_get(struct dentry *dentry, struct file_kattr *fa);
int apfs_fileattr_set(apfs_idmap_t *idmap, struct dentry *dentry,
		      struct file_kattr *fa);

/* ioctl.c */
long apfs_ioctl(struct file *file, unsigned int cmd, unsigned long arg);

/* dir.c */
extern const struct dentry_operations apfs_dentry_operations;
extern const struct inode_operations apfs_dir_inode_operations;
extern const struct file_operations apfs_dir_operations;

/* file.c */
extern const struct inode_operations apfs_file_inode_operations;
extern const struct file_operations apfs_file_operations;
extern const struct address_space_operations apfs_aops;
extern const struct address_space_operations apfs_copy_aops;
int apfs_zero_tail(struct inode *inode, loff_t from, loff_t to);
void apfs_hold_readers(struct inode *inode);
void apfs_release_readers(struct inode *inode);
void apfs_after_expand(struct inode *inode, const struct apfs_inode_attr *attr);
void apfs_after_compress(struct inode *inode, const struct apfs_inode_attr *attr);
int apfs_make_writable(struct inode *inode);
int apfs_fsync(struct file *file, loff_t start, loff_t end, int datasync);
void apfs_end_io(struct work_struct *work);

/*
 * crypto.c: a key the engine asked for. A raw key is AES-XTS on the CPU,
 * through the crypto API; one the Secure Enclave unwrapped exists only in a
 * form the storage controller can use, and goes with each bio as inline
 * encryption. Each data unit is encrypted under its own number, its DUN.
 */
struct apfs_key {
	struct block_device *bdev;
	unsigned int unit_bits;			/* log2 of the data unit */
	struct crypto_sync_skcipher *tfm;	/* raw, or NULL ... */
	struct blk_crypto_key blk;		/* ... for an inline key */
};

/*
 * What a read of an encrypted file decrypts its current mapping with. The
 * read hands it to iomap as the iter's private data; iomap_begin fills it in.
 */
struct apfs_crypt_map {
	const struct apfs_key *key;
	u64 dun;			/* at the mapping's start */
};

struct iomap;
struct iomap_iter;
struct iomap_writepage_ctx;

int apfs_crypto_init(void);
int apfs_keys_init(void);
void apfs_keys_exit(void);
void apfs_crypto_exit(void);
int apfs_key_decrypt(const struct apfs_key *key, void *buf, size_t len,
		     u64 dun);
int apfs_key_encrypt(const struct apfs_key *key, void *buf, size_t len,
		     u64 dun);
int apfs_crypt_map(struct iomap *iomap, const struct apfs_key *key, u64 dun);
int apfs_crypt_read_range_sync(const struct iomap_iter *iter,
			       struct folio *folio, loff_t pos, size_t len);
int apfs_crypt_submit_write(struct iomap_writepage_ctx *wpc,
			    const struct apfs_key *key, u64 base_dun);
void apfs_crypt_read_folio(struct folio *folio, apfs_iomap_t map_next);
void apfs_crypt_readahead(struct readahead_control *rac,
			  apfs_iomap_t map_next);

/* xattr.c */
extern const struct xattr_handler * const apfs_xattr_handlers[];
ssize_t apfs_listxattr(struct dentry *dentry, char *buf, size_t size);
struct posix_acl *apfs_get_acl(struct inode *inode, int type, bool rcu);
int apfs_set_acl(apfs_idmap_t *idmap, struct dentry *dentry,
		 struct posix_acl *acl, int type);

#endif /* _APFS_H */
