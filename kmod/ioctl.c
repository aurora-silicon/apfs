// SPDX-License-Identifier: GPL-2.0-only
/*
 * Volume-level ioctls: APFS snapshot create, delete, and list, and the owner
 * records a new stub's boot policy is created with.
 */
#include <linux/capability.h>
#include <linux/compat.h>
#include <linux/cred.h>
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

	/* Write most of the dirty data now, so writers wait only briefly below. */
	down_read(&sb->s_umount);
	err = sync_filesystem(sb);
	up_read(&sb->s_umount);
	if (err)
		return err;

	err = mnt_want_write_file(file);
	if (err)
		return err;

	/*
	 * Data dirtied over blocks the file owns alone was promised no room, but
	 * needs some once a snapshot holds those blocks. So nothing may be dirty
	 * when the snapshot is taken: keep writers out and sync again.
	 *
	 * s_umount comes after the first lock, as writeback skips the volume
	 * while someone waits for s_umount, and a throttled writer needs it.
	 * It comes before the second, as a freeze waits for faults under it.
	 */
	percpu_down_write(&sbi->dirty_write_sem);
	down_read(&sb->s_umount);
	percpu_down_write(&sbi->dirty_fault_sem);
	err = sync_filesystem(sb);
	up_read(&sb->s_umount);
	if (err)
		goto unlock;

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
unlock:
	percpu_up_write(&sbi->dirty_fault_sem);
	percpu_up_write(&sbi->dirty_write_sem);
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

static int apfs_ioctl_owner_records(struct file *file, void __user *argp)
{
	struct apfs_ioctl_owner_records __user *ureq = argp;
	struct super_block *sb = file_inode(file)->i_sb;
	struct apfs_sb_info *sbi = APFS_SB(sb);
	static const u8 none[16];
	struct apfs_ioctl_owner_records req;
	size_t unlock_len, key_len;
	u8 *unlock = NULL, *key = NULL;
	int err;

	/*
	 * Root only: effective uid 0 and CAP_SYS_ADMIN in the initial user
	 * namespace, not a namespace root's.
	 */
	if (!uid_eq(current_euid(), GLOBAL_ROOT_UID) || !capable(CAP_SYS_ADMIN))
		return -EPERM;
	if (copy_from_user(&req, ureq, sizeof(req)))
		return -EFAULT;
	if (req.flags || req.reserved)
		return -EINVAL;
	unlock_len = min(req.unlock_len, APFS_OWNER_RECORD_MAX);
	key_len = min(req.key_len, APFS_OWNER_RECORD_MAX);
	/* On the heap: the module's stack has little room to spare. */
	unlock = kzalloc(unlock_len ?: 1, GFP_KERNEL);
	key = kzalloc(key_len ?: 1, GFP_KERNEL);
	if (!unlock || !key) {
		err = -ENOMEM;
		goto out;
	}

	/*
	 * The open file pins the mount, so the engine and sbi->dev stay for the
	 * whole call. Nothing here writes: no transaction, no device write.
	 */
	scoped_guard(apfs_nofs)
		err = apfs_engine_owner_records(sbi->engine, &sbi->dev,
						req.volume,
						memcmp(req.group, none, 16) ?
							req.group : NULL,
						req.user, unlock, &unlock_len,
						key, &key_len);
	if (err && err != -EOVERFLOW)
		goto out;
	if (!err && (copy_to_user(u64_to_user_ptr(req.unlock), unlock, unlock_len) ||
		     copy_to_user(u64_to_user_ptr(req.key), key, key_len))) {
		err = -EFAULT;
		goto out;
	}
	/* The lengths: what was copied, or what is needed. */
	if (put_user((u32)unlock_len, &ureq->unlock_len) ||
	    put_user((u32)key_len, &ureq->key_len))
		err = -EFAULT;
out:
	kfree_sensitive(key);
	kfree_sensitive(unlock);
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
	case APFS_IOC_OWNER_RECORDS:
		return apfs_ioctl_owner_records(file, argp);
	default:
		return -ENOTTY;
	}
}
