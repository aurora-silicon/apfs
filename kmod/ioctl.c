// SPDX-License-Identifier: MIT OR GPL-2.0-only
/*
 * Volume-level ioctls: APFS snapshot create, delete, and list.
 */
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/mount.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "apfs.h"
#include "apfs_uapi.h"

#define APFS_SNAP_LIST_MAX	4096U

static int apfs_ioctl_snap_create(struct file *file, void __user *argp)
{
	struct super_block *sb = file_inode(file)->i_sb;
	struct apfs_sb_info *sbi = APFS_SB(sb);
	struct apfs_ioctl_snap_name req;
	size_t name_len;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if (req.flags || req.reserved)
		return -EINVAL;
	name_len = strnlen(req.name, sizeof(req.name));
	if (!name_len || name_len > APFS_SNAP_NAME_MAX)
		return -EINVAL;

	if (sb_rdonly(sb))
		return -EROFS;

	/* Flush all dirty page cache data before freezing the snapshot. */
	down_read(&sb->s_umount);
	err = sync_filesystem(sb);
	up_read(&sb->s_umount);
	if (err)
		return err;

	err = mnt_want_write_file(file);
	if (err)
		return err;

	scoped_guard(rwsem_write, &sbi->swap_lock) {
		if (atomic_read(&sbi->swapfiles) > 0) {
			err = -ETXTBSY;
		} else {
			/*
			 * Block new writeback/direct-I/O mappings and drain any
			 * in-flight writeback or direct-I/O writes and their
			 * completions so an in-place overwrite cannot land on a
			 * block after the snapshot freezes it.
			 */
			down_write(&sbi->snap_rwsem);
			wait_event(sbi->inflight_wq,
				   !atomic_read(&sbi->inflight_wb));
			if (sbi->wq)
				flush_workqueue(sbi->wq);
			scoped_guard(apfs_nofs)
				err = apfs_engine_snapshot_create(sbi->engine,
								  req.name,
								  name_len);
			up_write(&sbi->snap_rwsem);
		}
	}
	mnt_drop_write_file(file);
	return err;
}

static int apfs_ioctl_snap_delete(struct file *file, void __user *argp)
{
	struct super_block *sb = file_inode(file)->i_sb;
	struct apfs_ioctl_snap_name req;
	size_t name_len;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (copy_from_user(&req, argp, sizeof(req)))
		return -EFAULT;
	if (req.flags || req.reserved)
		return -EINVAL;
	name_len = strnlen(req.name, sizeof(req.name));
	if (!name_len || name_len > APFS_SNAP_NAME_MAX)
		return -EINVAL;

	err = mnt_want_write_file(file);
	if (err)
		return err;

	scoped_guard(apfs_nofs)
		err = apfs_engine_snapshot_delete(APFS_SB(sb)->engine,
						  req.name, name_len);
	mnt_drop_write_file(file);
	return err;
}

static int apfs_ioctl_snap_list(struct file *file, void __user *argp)
{
	struct super_block *sb = file_inode(file)->i_sb;
	struct apfs_ioctl_snap_list __user *ureq = argp;
	struct apfs_ioctl_snap_list hdr;
	struct apfs_snap_info *kbuf = NULL;
	struct apfs_ioctl_snap_info *ubuf = NULL;
	u32 cap, written = 0, total = 0, i;
	int err;

	if (copy_from_user(&hdr, ureq, sizeof(hdr)))
		return -EFAULT;
	if (hdr.reserved)
		return -EINVAL;

	/* First query total count when caller asks for zero entries or to bound alloc. */
	scoped_guard(apfs_nofs)
		err = apfs_engine_snapshot_list(APFS_SB(sb)->engine, NULL, 0,
						&written, &total);
	if (err)
		return err;

	cap = min3(hdr.count, total, APFS_SNAP_LIST_MAX);
	if (cap > 0) {
		kbuf = kvcalloc(cap, sizeof(*kbuf), GFP_KERNEL);
		ubuf = kvcalloc(cap, sizeof(*ubuf), GFP_KERNEL);
		if (!kbuf || !ubuf) {
			err = -ENOMEM;
			goto out;
		}
		scoped_guard(apfs_nofs)
			err = apfs_engine_snapshot_list(APFS_SB(sb)->engine,
							kbuf, cap,
							&written, &total);
		if (err)
			goto out;
		for (i = 0; i < written; i++) {
			ubuf[i].xid = kbuf[i].xid;
			ubuf[i].create_time = kbuf[i].create_time;
			ubuf[i].change_time = kbuf[i].change_time;
			ubuf[i].inum = kbuf[i].inum;
			ubuf[i].flags = kbuf[i].flags;
			ubuf[i].reserved = 0;
			memcpy(ubuf[i].name, kbuf[i].name, sizeof(ubuf[i].name));
		}
		if (written && copy_to_user(ureq->entries, ubuf,
					    written * sizeof(*ubuf))) {
			err = -EFAULT;
			goto out;
		}
	}

	hdr.count = written;
	hdr.total = total;
	if (copy_to_user(ureq, &hdr, sizeof(hdr)))
		err = -EFAULT;
out:
	kvfree(ubuf);
	kvfree(kbuf);
	return err;
}

long apfs_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *argp = (void __user *)arg;

	switch (cmd) {
	case APFS_IOC_SNAP_CREATE:
		return apfs_ioctl_snap_create(file, argp);
	case APFS_IOC_SNAP_DELETE:
		return apfs_ioctl_snap_delete(file, argp);
	case APFS_IOC_SNAP_LIST:
		return apfs_ioctl_snap_list(file, argp);
	default:
		return -ENOTTY;
	}
}
