// SPDX-License-Identifier: GPL-2.0-only
/*
 * Inodes: filling one in from the engine, what every kind answers, and the
 * changes the VFS makes to their attributes.
 */
#include <linux/blk_types.h>
#include <linux/blkdev.h>
#include <linux/capability.h>
#include <linux/fs.h>
#include <linux/fileattr.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <linux/slab.h>
#include <linux/stat.h>

#include "apfs.h"

static struct kmem_cache *apfs_inode_cachep;

static void apfs_inode_init_once(void *p)
{
	struct apfs_inode_info *ai = p;

	inode_init_once(&ai->vfs_inode);
	mutex_init(&ai->reader_lock);
	mutex_init(&ai->wb_lock);
	init_rwsem(&ai->resv_rwsem);
	spin_lock_init(&ai->resv_lock);
	INIT_LIST_HEAD(&ai->resv_list);
	spin_lock_init(&ai->ioend_lock);
	INIT_LIST_HEAD(&ai->ioends);
}

int apfs_init_inode_cache(void)
{
	apfs_inode_cachep = kmem_cache_create("apfs_inode_cache",
					      sizeof(struct apfs_inode_info), 0,
					      SLAB_RECLAIM_ACCOUNT | SLAB_ACCOUNT,
					      apfs_inode_init_once);
	return apfs_inode_cachep ? 0 : -ENOMEM;
}

void apfs_destroy_inode_cache(void)
{
	/* Inodes are freed after an RCU grace period; let them all go first. */
	rcu_barrier();
	kmem_cache_destroy(apfs_inode_cachep);
}

struct inode *apfs_alloc_inode(struct super_block *sb)
{
	struct apfs_inode_info *ai;

	ai = alloc_inode_sb(sb, apfs_inode_cachep, GFP_KERNEL);
	if (!ai)
		return NULL;
	ai->reader = NULL;
	ai->writable = false;
	ai->parked = false;
	ai->dio_ctx = NULL;
	/* Not in the constructor: debugobjects forgets the work on free. */
	INIT_WORK(&ai->ioend_work, apfs_end_io);
	atomic64_set(&ai->extent_seq, 0);
	atomic_set(&ai->remapping, 0);
	return &ai->vfs_inode;
}

void apfs_free_inode(struct inode *inode)
{
	kmem_cache_free(apfs_inode_cachep, APFS_I(inode));
}

/*
 * Files whose last name went while they were open are taken away once the
 * last of them is evicted. That is done here, on the mount's workqueue,
 * rather than in eviction, which reclaim can run.
 */
struct apfs_reap {
	struct list_head list;
	u64 ino;
};

void apfs_queue_reap(struct super_block *sb, u64 ino)
{
	struct apfs_sb_info *sbi = APFS_SB(sb);
	struct apfs_reap *reap;
	bool queue;

	/* Not now, then at the next mount, which sweeps up what is left. */
	reap = kmalloc_obj(*reap, GFP_NOFS);
	if (!reap)
		return;
	reap->ino = ino;
	spin_lock(&sbi->reap_lock);
	list_add_tail(&reap->list, &sbi->reaps);
	queue = !sbi->quiesced;
	spin_unlock(&sbi->reap_lock);
	if (queue)
		queue_work(sbi->wq, &sbi->reap_work);
}

/*
 * Wait for the files queued to be taken away, returning whether there were
 * any, which is when an operation refused for want of room may now fit.
 */
bool apfs_flush_reaps(struct super_block *sb)
{
	struct apfs_sb_info *sbi = APFS_SB(sb);

	return sbi->wq && flush_work(&sbi->reap_work);
}

void apfs_free_reaps(struct apfs_sb_info *sbi)
{
	struct apfs_reap *reap, *next;

	list_for_each_entry_safe(reap, next, &sbi->reaps, list) {
		list_del(&reap->list);
		kfree(reap);
	}
}

void apfs_reap_work(struct work_struct *work)
{
	struct apfs_sb_info *sbi = container_of(work, struct apfs_sb_info,
						reap_work);
	struct apfs_reap *reap, *next;
	LIST_HEAD(reaps);
	int err;

	spin_lock(&sbi->reap_lock);
	if (sbi->quiesced) {
		spin_unlock(&sbi->reap_lock);
		return;
	}
	list_splice_init(&sbi->reaps, &reaps);
	spin_unlock(&sbi->reap_lock);
	if (list_empty(&reaps))
		return;
	list_for_each_entry_safe(reap, next, &reaps, list) {
		do {
			scoped_guard(apfs_nofs)
				err = apfs_engine_reap(sbi->engine, reap->ino);
			cond_resched();
		} while (err == -EAGAIN);
		if (err)
			pr_err_ratelimited("apfs: inode %llu was not reaped: %d\n",
					   reap->ino, err);
		kfree(reap);
	}
	if (!READ_ONCE(sbi->quiesced))
		queue_delayed_work(sbi->wq, &sbi->flush, 0);
}

void apfs_evict_inode(struct inode *inode)
{
	struct apfs_inode_info *ai = APFS_I(inode);

	truncate_inode_pages_final(&inode->i_data);
	if (!sb_rdonly(inode->i_sb)) {
		scoped_guard(apfs_nofs)
			apfs_engine_unreserve(APFS_ENGINE(inode), inode->i_ino,
					      0, U64_MAX);
	}
	clear_inode(inode);
	if (ai->reader) {
		scoped_guard(apfs_nofs)
			apfs_engine_reader_close(ai->reader);
	}
	if (ai->parked && !is_bad_inode(inode) && !sb_rdonly(inode->i_sb))
		apfs_queue_reap(inode->i_sb, inode->i_ino);
}

static struct timespec64 apfs_timespec(struct apfs_time t)
{
	return (struct timespec64){ .tv_sec = t.sec, .tv_nsec = t.nsec };
}

/* The times the VFS keeps in the inode, which it marks dirty to have kept. */
int apfs_write_inode(struct inode *inode, struct writeback_control *wbc)
{
	struct apfs_setattr attr = {
		.valid = APFS_SET_ATIME | APFS_SET_MTIME | APFS_SET_CTIME,
		.atime = apfs_time(inode_get_atime(inode)),
		.mtime = apfs_time(inode_get_mtime(inode)),
		.ctime = apfs_time(inode_get_ctime(inode)),
	};
	struct apfs_inode_attr out;
	int err;

	scoped_guard(apfs_nofs)
		err = apfs_engine_setattr(APFS_ENGINE(inode), inode->i_ino,
					  &attr, &out);
	if (!err)
		apfs_changed(inode->i_sb);
	return err;
}

/* `statx` can report when a file was made, and APFS records it in every inode. */
int apfs_getattr(apfs_idmap_t *idmap, const struct path *path,
		 struct kstat *stat, u32 request_mask, unsigned int flags)
{
	struct inode *inode = d_inode(path->dentry);
	struct apfs_inode_info *ai = APFS_I(inode);
	u32 aflags = READ_ONCE(ai->flags);

	generic_fillattr(idmap, request_mask, inode, stat);
	/*
	 * Dirty data counts from when it is written, as it does elsewhere. The
	 * blocks promised to it are given up once writeback has mapped it, so a
	 * file with nothing dirty or on its way has none to ask the engine for.
	 */
	if (S_ISREG(inode->i_mode) && !sb_rdonly(inode->i_sb) &&
	    (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
	     mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))) {
		scoped_guard(apfs_nofs)
			stat->blocks += apfs_engine_promised(APFS_ENGINE(inode),
							     inode->i_ino) <<
					(inode->i_blkbits - SECTOR_SHIFT);
	}
	stat->result_mask |= STATX_BTIME;
	stat->btime = ai->btime;
	if (aflags & APFS_INODE_COMPRESSED)
		stat->attributes |= STATX_ATTR_COMPRESSED;
	if (aflags & APFS_INODE_IMMUTABLE)
		stat->attributes |= STATX_ATTR_IMMUTABLE;
	if (aflags & APFS_INODE_APPEND)
		stat->attributes |= STATX_ATTR_APPEND;
	if (aflags & APFS_INODE_NODUMP)
		stat->attributes |= STATX_ATTR_NODUMP;
	stat->attributes_mask |= STATX_ATTR_COMPRESSED | STATX_ATTR_IMMUTABLE |
				 STATX_ATTR_APPEND | STATX_ATTR_NODUMP;
	if ((request_mask & (STATX_DIOALIGN | STATX_DIO_READ_ALIGN)) &&
	    S_ISREG(inode->i_mode)) {
		struct block_device *bdev = inode->i_sb->s_bdev;

		stat->result_mask |= STATX_DIOALIGN | STATX_DIO_READ_ALIGN;
		if (!(APFS_SB(inode->i_sb)->flags &
		      (APFS_VOL_ENCRYPTED | APFS_VOL_SEALED)) &&
		    !(aflags & APFS_INODE_COMPRESSED)) {
			stat->dio_mem_align = bdev_dma_alignment(bdev) + 1;
			stat->dio_offset_align =
				max_t(u32, i_blocksize(inode),
				      bdev_logical_block_size(bdev));
			stat->dio_read_offset_align =
				bdev_logical_block_size(bdev);
		}
	}
	return 0;
}

/* The same flags, for `lsattr` and FS_IOC_GETFLAGS. */
int apfs_fileattr_get(struct dentry *dentry, struct file_kattr *fa)
{
	u32 flags = READ_ONCE(APFS_I(d_inode(dentry))->flags);
	u32 fl = 0;

	if (flags & APFS_INODE_COMPRESSED)
		fl |= FS_COMPR_FL;
	if (flags & APFS_INODE_IMMUTABLE)
		fl |= FS_IMMUTABLE_FL;
	if (flags & APFS_INODE_APPEND)
		fl |= FS_APPEND_FL;
	if (flags & APFS_INODE_NODUMP)
		fl |= FS_NODUMP_FL;
	fileattr_fill_flags(fa, fl);
	return 0;
}

/*
 * `chattr`: the immutable, append-only and no-dump flags (stored as APFS BSD
 * flags), plus `FS_COMPR_FL` to compress or decompress a regular file using
 * APFS `decmpfs` LZVN.
 */
int apfs_fileattr_set(apfs_idmap_t *idmap, struct dentry *dentry,
		      struct file_kattr *fa)
{
	struct inode *inode = d_inode(dentry);
	struct apfs_inode_info *ai = APFS_I(inode);
	u32 cur_flags = READ_ONCE(ai->flags);
	bool compressed = cur_flags & APFS_INODE_COMPRESSED;
	bool want_compr = fa->flags & FS_COMPR_FL;
	struct apfs_setattr attr = { .valid = APFS_SET_FLAGS | APFS_SET_CTIME };
	struct apfs_inode_attr out;
	struct apfs_time now;
	u32 cur_other = cur_flags & (APFS_INODE_IMMUTABLE |
				     APFS_INODE_APPEND |
				     APFS_INODE_NODUMP);
	int err = 0;

	if (fileattr_has_fsx(fa) ||
	    fa->flags & ~(FS_IMMUTABLE_FL | FS_APPEND_FL | FS_NODUMP_FL | FS_COMPR_FL))
		return -EOPNOTSUPP;
	if (fa->flags & FS_IMMUTABLE_FL)
		attr.flags |= APFS_INODE_IMMUTABLE;
	if (fa->flags & FS_APPEND_FL)
		attr.flags |= APFS_INODE_APPEND;
	if (fa->flags & FS_NODUMP_FL)
		attr.flags |= APFS_INODE_NODUMP;

	if (IS_IMMUTABLE(inode) || IS_APPEND(inode)) {
		if (!capable(CAP_LINUX_IMMUTABLE))
			return -EPERM;
		if (want_compr != compressed &&
		    (attr.flags & (APFS_INODE_IMMUTABLE | APFS_INODE_APPEND)))
			return -EPERM;
	}

	now = apfs_time(current_time(inode));

	if (want_compr != compressed) {
		bool denied = false;

		if (!S_ISREG(inode->i_mode))
			return -EOPNOTSUPP;
		if (want_compr) {
			if (IS_SWAPFILE(inode))
				return -EBUSY;
			if (mapping_deny_writable(inode->i_mapping))
				return -EBUSY;
			denied = true;
		}
		inode_dio_wait(inode);
		apfs_hold_readers(inode);
		if (want_compr) {
			err = filemap_write_and_wait(inode->i_mapping);
			/*
			 * Drop all iomap-owned folios (which carry
			 * iomap_folio_state in folio->private on
			 * 16K-page kernels) while apfs_aops is still
			 * active, before switching mapping->a_ops to
			 * apfs_copy_aops.
			 */
			if (!err)
				err = invalidate_inode_pages2(inode->i_mapping);
		}
		if (!err)
			err = apfs_retry_nospc(inode->i_sb,
				apfs_engine_set_compressed(APFS_ENGINE(inode),
							   inode->i_ino,
							   want_compr, now,
							   &out));
		if (!err) {
			atomic64_inc_return(&ai->extent_seq);
			if (want_compr) {
				apfs_after_compress(inode, &out);
			} else {
				apfs_after_expand(inode, &out);
				if (out.flags & APFS_INODE_WRITABLE)
					WRITE_ONCE(ai->writable, true);
			}
			apfs_refresh(inode, &out);
			inode_set_ctime_to_ts(inode, apfs_timespec(out.ctime));
			apfs_changed(inode->i_sb);
		}
		apfs_release_readers(inode);
		if (denied) {
			smp_mb__before_atomic();
			mapping_allow_writable(inode->i_mapping);
		}
		if (err)
			return err;
		if (attr.flags == cur_other)
			return 0;
	}

	attr.ctime = now;
	scoped_guard(apfs_nofs)
		err = apfs_engine_setattr(APFS_ENGINE(inode), inode->i_ino,
					  &attr, &out);
	if (err)
		return err;
	apfs_refresh(inode, &out);
	inode_set_ctime_to_ts(inode, apfs_timespec(out.ctime));
	apfs_changed(inode->i_sb);
	return 0;
}

/*
 * A new length. The engine only records it: it writes nothing the page cache
 * might still hold. The tail of the block the file ends in is cleared through
 * the page cache, before the file grows over it, or once it has been cut.
 */
static int apfs_resize(struct inode *inode, struct iattr *iattr,
		       struct apfs_setattr *attr, struct apfs_inode_attr *out)
{
	const struct apfs_engine *engine = APFS_ENGINE(inode);
	loff_t oldsize = i_size_read(inode), newsize = iattr->ia_size;
	loff_t bs = i_blocksize(inode);
	bool progressed = false;
	int err;

	if (newsize > oldsize) {
		err = apfs_zero_tail(inode, oldsize, newsize);
		if (err)
			return err;
	}
	if (newsize < oldsize) {
		/*
		 * No writeback may start between the wait and the new length: it
		 * would record the old one after the engine has cut the file.
		 * Nor before the engine has agreed: it would drop the dirty data
		 * past the new length, which a refusal brings back.
		 */
		mutex_lock(&APFS_I(inode)->wb_lock);
		err = filemap_fdatawait_range(inode->i_mapping,
					      round_down(newsize, bs),
					      oldsize - 1);
		if (err) {
			mutex_unlock(&APFS_I(inode)->wb_lock);
			return err;
		}
		i_size_write(inode, newsize);
	}
	attr->valid |= APFS_SET_SIZE;
	attr->size = newsize;
	do {
		err = apfs_retry_nospc(inode->i_sb,
				       apfs_engine_setattr(engine, inode->i_ino,
							   attr, out));
		if (!progressed && newsize < oldsize) {
			if (err && err != -EAGAIN)
				i_size_write(inode, oldsize);
			mutex_unlock(&APFS_I(inode)->wb_lock);
		}
		if (!err || err == -EAGAIN) {
			progressed = true;
			atomic64_inc_return(&APFS_I(inode)->extent_seq);
		}
		if (err != -EAGAIN)
			break;
		apfs_changed(inode->i_sb);
		cond_resched();
	} while (true);
	if (progressed && newsize < oldsize) {
		mutex_lock(&APFS_I(inode)->wb_lock);
		truncate_pagecache(inode, newsize);
		scoped_guard(apfs_nofs)
			apfs_engine_unreserve(engine, inode->i_ino,
					      round_up(newsize, bs), U64_MAX);
		mutex_unlock(&APFS_I(inode)->wb_lock);
	}
	if (err)
		return err;
	if (newsize >= oldsize)
		truncate_setsize(inode, newsize);
	else
		/*
		 * Not sooner, as a refusal brings these bytes back. The file is
		 * cut now, so a failure here is none of the caller's: whatever
		 * makes the file longer clears the tail first, or drops it.
		 */
		apfs_zero_tail(inode, newsize, oldsize);
	return 0;
}

/*
 * A new mode, and with it the access control list's entries for the owner,
 * group and others, which mirror the mode's bits: both change in one engine
 * operation, so that a volume with no room for the list's new stream keeps
 * the mode it had, and the list.
 */
static int apfs_chmod(apfs_idmap_t *idmap, struct dentry *dentry,
		      struct iattr *iattr, struct apfs_setattr *attr)
{
	const char *name = XATTR_NAME_POSIX_ACL_ACCESS;
	struct inode *inode = d_inode(dentry);
	struct apfs_inode_attr out;
	struct posix_acl *acl = NULL;
	void *value = NULL;
	size_t len = 0;
	int err;

	if (IS_POSIXACL(inode) && !S_ISLNK(inode->i_mode)) {
		acl = get_inode_acl(inode, ACL_TYPE_ACCESS);
		if (IS_ERR(acl))
			return PTR_ERR(acl);
	}
	if (acl) {
		err = __posix_acl_chmod(&acl, GFP_KERNEL, attr->mode);
		if (err)
			return err;
		value = posix_acl_to_xattr(&init_user_ns, acl, &len, GFP_KERNEL);
		if (!value) {
			posix_acl_release(acl);
			return -ENOMEM;
		}
	}
	if (acl) {
		apfs_clear_no_xattrs(inode);
		err = apfs_retry_nospc(inode->i_sb,
				       apfs_engine_set_acl(APFS_ENGINE(inode),
							   inode->i_ino, name,
							   strlen(name), value,
							   len, attr));
	} else
		scoped_guard(apfs_nofs)
			err = apfs_engine_setattr(APFS_ENGINE(inode),
						  inode->i_ino, attr, &out);
	kfree(value);
	if (!err) {
		apfs_changed(inode->i_sb);
		setattr_copy(idmap, inode, iattr);
		if (acl)
			set_cached_acl(inode, ACL_TYPE_ACCESS, acl);
		else
			apfs_refresh(inode, &out);
	}
	posix_acl_release(acl);
	return err;
}

int apfs_setattr(apfs_idmap_t *idmap, struct dentry *dentry,
		 struct iattr *iattr)
{
	struct inode *inode = d_inode(dentry);
	unsigned int valid = iattr->ia_valid;
	struct apfs_setattr attr = { .valid = APFS_SET_CTIME };
	struct apfs_inode_attr out;
	int err;

	err = setattr_prepare(idmap, dentry, iattr);
	if (err)
		return err;
	if ((valid & ATTR_SIZE) && !S_ISREG(inode->i_mode))
		return -EINVAL;
	/*
	 * truncate(2) calls do_truncate() without ATTR_CTIME or ATTR_MTIME,
	 * leaving the filesystem to update both when the length changes
	 * (ftruncate(2) sets them in the VFS).
	 */
	if ((valid & ATTR_SIZE) && iattr->ia_size != i_size_read(inode) &&
	    !(valid & (ATTR_CTIME | ATTR_MTIME))) {
		iattr->ia_ctime = iattr->ia_mtime = current_time(inode);
		valid = iattr->ia_valid |= ATTR_CTIME | ATTR_MTIME;
	}
	if (valid & ATTR_MODE) {
		/* The mode setattr_copy() will give the inode. */
		vfsgid_t gid = valid & ATTR_GID ? iattr->ia_vfsgid :
						  i_gid_into_vfsgid(idmap, inode);

		attr.valid |= APFS_SET_MODE;
		attr.mode = iattr->ia_mode;
		if (!in_group_or_capable(idmap, inode, gid))
			attr.mode &= ~S_ISGID;
	}
	if (valid & ATTR_UID) {
		attr.valid |= APFS_SET_UID;
		attr.uid = from_kuid(&init_user_ns,
				     from_vfsuid(idmap, i_user_ns(inode), iattr->ia_vfsuid));
	}
	if (valid & ATTR_GID) {
		attr.valid |= APFS_SET_GID;
		attr.gid = from_kgid(&init_user_ns,
				     from_vfsgid(idmap, i_user_ns(inode), iattr->ia_vfsgid));
	}
	if (valid & ATTR_ATIME) {
		attr.valid |= APFS_SET_ATIME;
		attr.atime = apfs_time(iattr->ia_atime);
	}
	if (valid & ATTR_MTIME) {
		attr.valid |= APFS_SET_MTIME;
		attr.mtime = apfs_time(iattr->ia_mtime);
	}
	attr.ctime = apfs_time(valid & ATTR_CTIME ? iattr->ia_ctime :
						     current_time(inode));

	if (valid & ATTR_SIZE) {
		loff_t oldsize = i_size_read(inode);
		bool compressed;
		bool tail_write = iattr->ia_size != oldsize &&
				  !IS_ALIGNED(min(iattr->ia_size, oldsize),
					      i_blocksize(inode));

		/*
		 * Clearing the tail dirties data. Before the invalidate lock,
		 * which a write's source buffer may fault on.
		 */
		guard(percpu_read)(&APFS_SB(inode->i_sb)->dirty_write_sem);
		if (tail_write ||
		    (iattr->ia_size &&
		     (READ_ONCE(APFS_I(inode)->flags) & APFS_INODE_COMPRESSED))) {
			err = apfs_make_writable(inode);
			if (err)
				return err;
		}
		inode_dio_wait(inode);
		compressed = READ_ONCE(APFS_I(inode)->flags) &
			     APFS_INODE_COMPRESSED;
		if (compressed)
			apfs_hold_readers(inode);
		else
			filemap_invalidate_lock(inode->i_mapping);
		err = apfs_resize(inode, iattr, &attr, &out);
		if (compressed) {
			if (!err)
				apfs_after_expand(inode, &out);
			apfs_release_readers(inode);
		} else {
			filemap_invalidate_unlock(inode->i_mapping);
		}
	} else if (valid & ATTR_MODE) {
		return apfs_chmod(idmap, dentry, iattr, &attr);
	} else {
		scoped_guard(apfs_nofs)
			err = apfs_engine_setattr(APFS_ENGINE(inode), inode->i_ino,
						  &attr, &out);
	}
	if (err)
		return err;
	apfs_changed(inode->i_sb);
	setattr_copy(idmap, inode, iattr);
	apfs_refresh(inode, &out);
	if (valid & ATTR_MODE)
		return posix_acl_chmod(idmap, dentry, inode->i_mode);
	return 0;
}

/* A symbolic link keeps its target in an attribute; `i_size` is its length. */
static const char *apfs_get_link(struct dentry *dentry, struct inode *inode,
				 struct delayed_call *done)
{
	char *target;
	ssize_t len;

	if (!dentry)
		return ERR_PTR(-ECHILD);
	target = kmalloc(inode->i_size + 1, GFP_KERNEL);
	if (!target)
		return ERR_PTR(-ENOMEM);
	scoped_guard(apfs_nofs)
		len = apfs_engine_readlink(APFS_ENGINE(inode), inode->i_ino,
					   target, inode->i_size);
	if (len != inode->i_size) {
		kfree(target);
		return ERR_PTR(len < 0 ? len : -EFSCORRUPTED);
	}
	target[len] = '\0';
	set_delayed_call(done, kfree_link, target);
	return target;
}

static const struct inode_operations apfs_symlink_inode_operations = {
	.get_link	= apfs_get_link,
	.getattr	= apfs_getattr,
	.setattr	= apfs_setattr,
	.listxattr	= apfs_listxattr,
	.fileattr_get	= apfs_fileattr_get,
	.fileattr_set	= apfs_fileattr_set,
};

static const struct inode_operations apfs_special_inode_operations = {
	.getattr	= apfs_getattr,
	.setattr	= apfs_setattr,
	.listxattr	= apfs_listxattr,
	.get_inode_acl	= apfs_get_acl,
	.set_acl	= apfs_set_acl,
	.fileattr_get	= apfs_fileattr_get,
	.fileattr_set	= apfs_fileattr_set,
};

/*
 * What can change about an inode behind the VFS's back: the engine expands a
 * compressed file before it is written, and keeps the count of blocks.
 * Callers hold the inode lock (or I_NEW), so flag updates serialize against
 * concurrent xattr/fileattr changes.
 */
void apfs_refresh(struct inode *inode, const struct apfs_inode_attr *attr)
{
	struct apfs_inode_info *ai = APFS_I(inode);

	spin_lock(&inode->i_lock);
	WRITE_ONCE(ai->flags, attr->flags);
	inode->i_blocks = attr->blocks;
	spin_unlock(&inode->i_lock);
	inode_set_flags(inode,
			(attr->flags & APFS_INODE_IMMUTABLE ? S_IMMUTABLE : 0) |
			(attr->flags & APFS_INODE_APPEND ? S_APPEND : 0),
			S_IMMUTABLE | S_APPEND);
}

/*
 * Writeback and direct-I/O completions run without the exclusive inode lock:
 * update only the block count so stale snapshots never overwrite xattr or
 * immutable/append flags set concurrently.
 */
void apfs_refresh_blocks(struct inode *inode, const struct apfs_inode_attr *attr)
{
	spin_lock(&inode->i_lock);
	inode->i_blocks = attr->blocks;
	spin_unlock(&inode->i_lock);
}

void apfs_clear_no_xattrs(struct inode *inode)
{
	struct apfs_inode_info *ai = APFS_I(inode);

	spin_lock(&inode->i_lock);
	WRITE_ONCE(ai->flags, ai->flags & ~APFS_INODE_NO_XATTRS);
	spin_unlock(&inode->i_lock);
}

/* Fill a new VFS inode from the engine's attributes. */
void apfs_fill_inode(struct inode *inode, const struct apfs_inode_attr *attr)
{
	struct apfs_sb_info *sbi = APFS_SB(inode->i_sb);
	struct apfs_inode_info *ai = APFS_I(inode);

	ai->btime = apfs_timespec(attr->btime);
	inode->i_mode = attr->mode;
	i_uid_write(inode, attr->uid);
	i_gid_write(inode, attr->gid);
	set_nlink(inode, attr->nlink);
	inode->i_size = attr->size;
	inode->i_generation = attr->generation;
	inode_set_atime_to_ts(inode, apfs_timespec(attr->atime));
	inode_set_mtime_to_ts(inode, apfs_timespec(attr->mtime));
	inode_set_ctime_to_ts(inode, apfs_timespec(attr->ctime));
	ai->writable = !!(attr->flags & APFS_INODE_WRITABLE);
	apfs_refresh(inode, attr);

	switch (inode->i_mode & S_IFMT) {
	case S_IFREG:
		inode->i_op = &apfs_file_inode_operations;
		inode->i_fop = &apfs_file_operations;
		if ((attr->flags & APFS_INODE_COMPRESSED) ||
		    (sbi->flags & APFS_VOL_SEALED))
			inode->i_mapping->a_ops = &apfs_copy_aops;
		else
			inode->i_mapping->a_ops = &apfs_aops;
		mapping_set_large_folios(inode->i_mapping);
		break;
	case S_IFDIR:
		inode->i_op = &apfs_dir_inode_operations;
		inode->i_fop = &apfs_dir_operations;
		break;
	case S_IFLNK:
		inode->i_op = &apfs_symlink_inode_operations;
		break;
	default:
		inode->i_op = &apfs_special_inode_operations;
		init_special_inode(inode, inode->i_mode,
				   new_decode_dev(attr->rdev));
		break;
	}
}

struct inode *apfs_iget(struct super_block *sb, u64 ino)
{
	struct apfs_inode_attr attr;
	struct inode *inode;
	int err;

	inode = iget_locked(sb, ino);
	if (!inode)
		return ERR_PTR(-ENOMEM);
	if (!(inode_state_read_once(inode) & I_NEW))
		return inode;

	scoped_guard(apfs_nofs)
		err = apfs_engine_inode(APFS_SB(sb)->engine, ino, &attr);
	if (err) {
		iget_failed(inode);
		/* Only a directory entry names an inode, and it must exist. */
		return ERR_PTR(err == -ENOENT ? -EFSCORRUPTED : err);
	}
	apfs_fill_inode(inode, &attr);
	unlock_new_inode(inode);
	return inode;
}
