// SPDX-License-Identifier: GPL-2.0-only
/*
 * /dev/apfs-keys: Secure Enclave keys for a container made on Linux.
 *
 * A Data volume on Apple-silicon storage is encrypted even without FileVault:
 * its nodes under its own key, and the container's keybag, which holds that
 * key wrapped, under the container's media key. Both keys exist only inside
 * the Secure Enclave and the storage controller. Userspace builds every APFS
 * structure itself (aurora-stub create); what it cannot do is make those keys
 * or put a block through one, which is all this device does. See
 * apfs_uapi.h for the calls.
 */
#include <linux/apple-sep-fv.h>
#include <linux/blkdev.h>
#include <linux/capability.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/uaccess.h>

#include "apfs.h"
#include "apfs_uapi.h"

#define APFS_KEYS_BLOCK	4096U

#if IS_REACHABLE(CONFIG_APPLE_SEP_FV_INTERFACE) && defined(APPLE_SEP_FV_MEDIA_KEY_SIZE)

static int apfs_keys_new(void __user *argp, bool retire)
{
	struct apfs_ioctl_keys_new *req;
	size_t len = APFS_KEYS_KEY_MAX;
	int err;

	req = kzalloc_obj(*req, GFP_KERNEL);
	if (!req)
		return -ENOMEM;
	err = -EFAULT;
	if (copy_from_user(req, argp, sizeof(*req)))
		goto out;
	err = -EINVAL;
	if (retire) {
		if (req->kind == APFS_KEYS_VOLUME && req->len &&
		    req->len <= APPLE_SEP_FV_MAX_VOLUME_KEY_RECORD_SIZE)
			err = apple_sep_fv_retire_volume_key(req->uuid, req->key,
							     req->len);
		goto out;
	}
	switch (req->kind) {
	case APFS_KEYS_VOLUME:
		memset(req->key, 0, sizeof(req->key));
		err = apple_sep_fv_new_volume_key(req->uuid, req->key, &len);
		break;
	case APFS_KEYS_MEDIA:
		memset(req->key, 0, sizeof(req->key));
		err = apple_sep_fv_new_media_key(req->uuid, req->key);
		len = APPLE_SEP_FV_MEDIA_KEY_SIZE;
		break;
	default:
		goto out;
	}
	if (err)
		goto out;
	req->len = len;
	if (copy_to_user(argp, req, sizeof(*req))) {
		/*
		 * The enclave has registered a new volume key by now, and this
		 * is its only copy: retire it rather than lose it.
		 */
		if (req->kind == APFS_KEYS_VOLUME)
			apple_sep_fv_retire_volume_key(req->uuid, req->key,
						       len);
		err = -EFAULT;
	}
out:
	kfree_sensitive(req);
	return err;
}

/*
 * The key named by @io, made ready for the controller. A volume's key is
 * unwrapped between loading and unloading its class keys, as a mount does.
 */
static int apfs_keys_key(struct apfs_dev *dev,
			 const struct apfs_ioctl_keys_io *io, const u8 *key,
			 struct apfs_key **out)
{
	int err, unload;

	switch (io->kind) {
	case APFS_KEYS_MEDIA:
		if (io->key_len != APPLE_SEP_FV_MEDIA_KEY_SIZE)
			return -EINVAL;
		return apfs_sep_media_key(dev, key, io->key_len,
					  APPLE_SEP_FV_MEDIA_KEY_CLASS,
					  APFS_KEYS_BLOCK, out);
	case APFS_KEYS_VOLUME:
		err = apfs_sep_load_class_keys(io->uuid, NULL, 0, NULL, 0, key,
					       io->key_len);
		if (err)
			return err;
		err = apfs_sep_volume_key(dev, NULL, 0, NULL, 0, key,
					  io->key_len, APFS_KEYS_BLOCK, out);
		unload = apfs_sep_unload_class_keys(io->uuid, key, io->key_len);
		if (!err && unload) {
			apfs_key_free(*out);
			err = unload;
		}
		return err;
	}
	return -EINVAL;
}

static int apfs_keys_io(void __user *argp, bool write)
{
	struct apfs_ioctl_keys_io io;
	struct apfs_key *key = NULL;
	struct apfs_dev dev;
	u8 *wrapped = NULL;
	void *buf = NULL;
	struct file *file;
	int err;

	if (copy_from_user(&io, argp, sizeof(io)))
		return -EFAULT;
	if (io.flags || !io.len || io.len > APFS_KEYS_IO_MAX ||
	    !IS_ALIGNED(io.offset | io.len, APFS_KEYS_BLOCK) || !io.key_len ||
	    io.key_len > APFS_KEYS_KEY_MAX)
		return -EINVAL;

	CLASS(fd, f)(io.fd);
	if (fd_empty(f))
		return -EBADF;
	file = fd_file(f);
	if (!S_ISBLK(file_inode(file)->i_mode))
		return -ENOTBLK;
	/*
	 * Only through a descriptor that holds the device exclusively, as
	 * O_EXCL does (blkdev_open() keeps that as the file being its own
	 * holder): then nothing has it mounted and no other exclusive holder
	 * claims it. A plain, non-exclusive opener can still write it.
	 */
	if (file->private_data != file || !(file->f_mode & FMODE_READ) ||
	    (write && !(file->f_mode & FMODE_WRITE)))
		return -EBADF;
	dev.bdev = file_bdev(file);
	if (io.offset + io.len < io.offset ||
	    io.offset + io.len > bdev_nr_bytes(dev.bdev))
		return -EINVAL;

	err = -ENOMEM;
	wrapped = kmalloc(io.key_len, GFP_KERNEL);
	buf = kvmalloc(io.len, GFP_KERNEL);
	if (!wrapped || !buf)
		goto out;
	err = -EFAULT;
	if (copy_from_user(wrapped, u64_to_user_ptr(io.key), io.key_len))
		goto out;
	if (write && copy_from_user(buf, u64_to_user_ptr(io.buf), io.len))
		goto out;

	err = apfs_keys_key(&dev, &io, wrapped, &key);
	if (err)
		goto out;
	if (write) {
		/* Drop cached copies of the blocks just written. */
		err = apfs_dev_write_crypt(&dev, key, io.offset, buf, io.len,
					   io.offset / APFS_KEYS_BLOCK);
		if (!err)
			err = apfs_dev_flush(&dev);
		/*
		 * This can fail with -EBUSY after the blocks have landed: the
		 * caller then sees a failed write that is on the disk. Nothing
		 * names these blocks until the caller commits, so a retry or a
		 * give-up is safe.
		 */
		if (!err)
			err = invalidate_inode_pages2_range(file->f_mapping,
				io.offset >> PAGE_SHIFT,
				(io.offset + io.len - 1) >> PAGE_SHIFT);
	} else {
		err = apfs_dev_read_crypt(&dev, key, io.offset, buf, io.len,
					  io.offset / APFS_KEYS_BLOCK);
		if (!err && copy_to_user(u64_to_user_ptr(io.buf), buf, io.len))
			err = -EFAULT;
	}
	apfs_key_free(key);
out:
	kfree_sensitive(wrapped);
	kvfree_sensitive(buf, io.len);
	return err;
}
#else
static int apfs_keys_new(void __user *argp, bool retire)
{
	return -EOPNOTSUPP;
}

static int apfs_keys_io(void __user *argp, bool write)
{
	return -EOPNOTSUPP;
}
#endif

static long apfs_keys_ioctl(struct file *file, unsigned int cmd,
			    unsigned long arg)
{
	void __user *argp = (void __user *)arg;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;
	switch (cmd) {
	case APFS_IOC_KEYS_NEW:
		return apfs_keys_new(argp, false);
	case APFS_IOC_KEYS_RETIRE:
		return apfs_keys_new(argp, true);
	case APFS_IOC_KEYS_READ:
		return apfs_keys_io(argp, false);
	case APFS_IOC_KEYS_WRITE:
		return apfs_keys_io(argp, true);
	}
	return -ENOTTY;
}

static const struct file_operations apfs_keys_fops = {
	.owner		= THIS_MODULE,
	.unlocked_ioctl	= apfs_keys_ioctl,
	.compat_ioctl	= compat_ptr_ioctl,
};

static struct miscdevice apfs_keys_dev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "apfs-keys",
	.fops	= &apfs_keys_fops,
	.mode	= 0600,
};

int apfs_keys_init(void)
{
	return misc_register(&apfs_keys_dev);
}

void apfs_keys_exit(void)
{
	misc_deregister(&apfs_keys_dev);
}
