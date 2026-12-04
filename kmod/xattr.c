// SPDX-License-Identifier: MIT OR GPL-2.0-only
/*
 * Extended attributes, and the POSIX ACLs Linux keeps in two of them.
 *
 * Attributes go by the names they are stored under: macOS's com.apple.*
 * ones, and whatever Linux stored (user.*, security.*, trusted.*), so one
 * handler takes every name. Which of them anyone may see or change is the
 * engine's decision, made the way macOS makes it.
 *
 * An ACL is kept under the name Linux gives it, in the form the kernel hands
 * over. macOS keeps its own kind in com.apple.system.Security, a different
 * model with a different meaning, and sees this as an attribute it does not
 * recognise and leaves alone.
 */
#include <linux/fs.h>
#include <linux/posix_acl_xattr.h>
#include <linux/slab.h>
#include <linux/xattr.h>

#include "apfs.h"

static ssize_t apfs_getxattr(struct inode *inode, const char *name, void *buf,
			     size_t size)
{
	/* An inode read with no attributes has none until one is set here. */
	if (READ_ONCE(APFS_I(inode)->flags) & APFS_INODE_NO_XATTRS)
		return -ENODATA;
	guard(apfs_nofs)();
	return apfs_engine_getxattr(APFS_ENGINE(inode), inode->i_ino, name,
				    strlen(name), buf, size);
}

static int apfs_xattr_get(const struct xattr_handler *handler,
			  struct dentry *unused, struct inode *inode,
			  const char *name, void *buf, size_t size)
{
	return apfs_getxattr(inode, name, buf, size);
}

/*
 * Setting an attribute that holds a compressed file's contents expands the
 * file first, which changes how its folios are read: its readers are held
 * off while that may happen.
 */
static int apfs_xattr_set(const struct xattr_handler *handler,
			  struct mnt_idmap *idmap, struct dentry *unused,
			  struct inode *inode, const char *name,
			  const void *value, size_t size, int flags)
{
	bool compressed = READ_ONCE(APFS_I(inode)->flags) & APFS_INODE_COMPRESSED;
	struct timespec64 now = current_time(inode);
	struct apfs_inode_attr attr;
	int err;

	if (compressed)
		apfs_hold_readers(inode);
	/*
	 * The inode is about to have an attribute: stop answering that it has
	 * none before the engine is asked, so that no list made after this
	 * returns misses it. Attributes read back later say it again if so.
	 */
	if (value)
		apfs_clear_no_xattrs(inode);
	if (value)
		err = apfs_retry_nospc(inode->i_sb,
				       apfs_engine_setxattr(APFS_ENGINE(inode),
							    inode->i_ino, name,
							    strlen(name), value,
							    size, flags,
							    apfs_time(now), &attr));
	else
		scoped_guard(apfs_nofs)
			err = apfs_engine_removexattr(APFS_ENGINE(inode),
						      inode->i_ino, name,
						      strlen(name), apfs_time(now),
						      &attr);
	if (!err) {
		apfs_changed(inode->i_sb);
		inode_set_ctime_to_ts(inode, now);
		if (value)
			apfs_after_expand(inode, &attr);
		else
			apfs_refresh(inode, &attr);
	}
	if (compressed)
		apfs_release_readers(inode);
	return err;
}

static const struct xattr_handler apfs_xattr_handler = {
	.prefix	= "",
	.get	= apfs_xattr_get,
	.set	= apfs_xattr_set,
};

const struct xattr_handler * const apfs_xattr_handlers[] = {
	&apfs_xattr_handler,
	NULL
};

ssize_t apfs_listxattr(struct dentry *dentry, char *buf, size_t size)
{
	struct inode *inode = d_inode(dentry);

	u32 flags = READ_ONCE(APFS_I(inode)->flags);
	bool hides = flags & APFS_INODE_HIDES_CONTENTS;

	if (flags & APFS_INODE_NO_XATTRS)
		return 0;
	guard(apfs_nofs)();
	return apfs_engine_listxattr(APFS_ENGINE(inode), inode->i_ino, hides,
				     buf, size);
}

struct posix_acl *apfs_get_acl(struct inode *inode, int type, bool rcu)
{
	const char *name = posix_acl_xattr_name(type);
	struct posix_acl *acl;
	ssize_t len;
	void *value;
	int retries;

	if (rcu)
		return ERR_PTR(-ECHILD);
	for (retries = 0; retries < 4; retries++) {
		len = apfs_getxattr(inode, name, NULL, 0);
		if (len == -ENODATA || len == 0)
			return NULL;
		if (len < 0)
			return ERR_PTR(len);
		if (len > XATTR_SIZE_MAX)
			return ERR_PTR(-EFSCORRUPTED);
		value = kmalloc(len, GFP_KERNEL);
		if (!value)
			return ERR_PTR(-ENOMEM);
		len = apfs_getxattr(inode, name, value, len);
		if (len == -ERANGE) {
			kfree(value);
			continue;
		}
		if (len == -ENODATA || len == 0) {
			kfree(value);
			return NULL;
		}
		acl = len < 0 ? ERR_PTR(len) :
				posix_acl_from_xattr(&init_user_ns, value, len);
		kfree(value);
		return acl;
	}
	return ERR_PTR(-ERANGE);
}

/*
 * A new access ACL can change the mode, and the two are stored in one
 * change, so neither is ever seen without the other.
 */
int apfs_set_acl(struct mnt_idmap *idmap, struct dentry *dentry,
		 struct posix_acl *acl, int type)
{
	struct inode *inode = d_inode(dentry);
	const char *name = posix_acl_xattr_name(type);
	struct timespec64 now = current_time(inode);
	struct apfs_setattr attr = {
		.valid = APFS_SET_CTIME,
		.ctime = apfs_time(now),
	};
	umode_t mode = inode->i_mode;
	void *value = NULL;
	size_t len = 0;
	int err;

	if (type == ACL_TYPE_ACCESS && acl) {
		err = posix_acl_update_mode(idmap, inode, &mode, &acl);
		if (err)
			return err;
		attr.valid |= APFS_SET_MODE;
		attr.mode = mode;
	}
	if (acl) {
		value = posix_acl_to_xattr(&init_user_ns, acl, &len, GFP_KERNEL);
		if (!value)
			return -ENOMEM;
		apfs_clear_no_xattrs(inode);
	}
	err = apfs_retry_nospc(inode->i_sb,
			       apfs_engine_set_acl(APFS_ENGINE(inode), inode->i_ino,
						   name, strlen(name), value, len,
						   &attr));
	kfree(value);
	if (err)
		return err;
	apfs_changed(inode->i_sb);
	inode->i_mode = mode;
	inode_set_ctime_to_ts(inode, now);
	set_cached_acl(inode, type, acl);
	return 0;
}
