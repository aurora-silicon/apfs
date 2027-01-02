// SPDX-License-Identifier: GPL-2.0-only
/*
 * Directories: lookup, listing, the dentry cache's idea of a name, and the
 * operations that make, move and remove names.
 */
#include <linux/dcache.h>
#include <linux/namei.h>
#include <linux/overflow.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <linux/security.h>
#include <linux/slab.h>
#include <linux/stringhash.h>
#include <linux/xattr.h>

#include "apfs.h"

/*
 * Most volumes compare names in a normal form: "Café" with a precomposed é
 * and with an e and a combining accent are one name, and on a
 * case-insensitive volume so is "CAFÉ". The dentry cache has to agree with
 * the volume, or it would keep a dentry per spelling and answer a miss for a
 * spelling the volume would have found. It hashes and compares through the
 * engine's normaliser, the one lookups use on disk. A name that is not UTF-8
 * has no normal form and is only ever itself.
 */
static int apfs_d_hash(const struct dentry *dentry, struct qstr *str)
{
	bool fold = APFS_SB(dentry->d_sb)->flags & APFS_VOL_CASE_FOLD;
	bool normal;
	u32 hash;

	scoped_guard(apfs_nofs)
		normal = apfs_engine_name_hash(str->name, str->len, fold, &hash);
	if (normal)
		str->hash = full_name_hash(dentry, (const char *)&hash, sizeof(hash));
	else
		str->hash = full_name_hash(dentry, str->name, str->len);
	return 0;
}

static int apfs_d_compare(const struct dentry *dentry, unsigned int len,
			  const char *str, const struct qstr *name)
{
	bool fold = APFS_SB(dentry->d_sb)->flags & APFS_VOL_CASE_FOLD;
	char copy[DNAME_INLINE_LEN];
	bool same;

	/* The same bytes are the same name whatever the volume's form. */
	if (len == name->len && !memcmp(str, name->name, len))
		return 0;
	/*
	 * A name held inside the dentry can be rewritten by a rename while an
	 * RCU walk compares it. The walk notices and retries, so the answer
	 * does not matter, but the normaliser must not see the bytes move.
	 */
	if (len < DNAME_INLINE_LEN) {
		memcpy(copy, str, len);
		str = copy;
		barrier();
	}
	scoped_guard(apfs_nofs)
		same = apfs_engine_name_eq(str, len, name->name, name->len, fold);
	return !same;
}

/*
 * One dentry stands for every spelling of a name, which takes care with
 * what the cache remembers:
 *
 * - A negative dentry is never trusted. The name may since have been made
 *   under another spelling, which the dentry would match and hide.
 * - A dentry whose inode lost its last name is stale: a rename replaced it
 *   through another spelling, which the VFS took for a new name.
 * - The target of a rename that is another spelling of the name the volume
 *   stores is looked up again, so that apfs_lookup() can let the rename
 *   through to change the spelling.
 */
static int apfs_d_revalidate(struct inode *dir, const struct qstr *name,
			     struct dentry *dentry, unsigned int flags)
{
	struct inode *inode = d_inode_rcu(dentry);
	bool exact;
	u64 ino;
	int err;

	if (!inode || !READ_ONCE(inode->i_nlink))
		return 0;
	if (!(flags & LOOKUP_RENAME_TARGET) || (flags & LOOKUP_EXCL))
		return 1;
	if (flags & LOOKUP_RCU)
		return -ECHILD;
	scoped_guard(apfs_nofs)
		err = apfs_engine_lookup(APFS_ENGINE(dir), dir->i_ino, name->name,
					 name->len, &ino, &exact);
	if (err)
		return err == -ENOENT ? 0 : err;
	return exact && ino == inode->i_ino;
}

const struct dentry_operations apfs_dentry_operations = {
	.d_revalidate	= apfs_d_revalidate,
	.d_hash		= apfs_d_hash,
	.d_compare	= apfs_d_compare,
};

/*
 * A rename to another spelling of a name the volume stores finds the entry
 * stored under it, and the VFS would take the two names for one file and do
 * nothing. Answering that the target is not there lets the rename through,
 * to apfs_rename(), which changes the spelling.
 */
static struct dentry *apfs_lookup(struct inode *dir, struct dentry *dentry,
				  unsigned int flags)
{
	struct inode *inode = NULL;
	bool exact;
	u64 ino;
	int err;

	scoped_guard(apfs_nofs)
		err = apfs_engine_lookup(APFS_ENGINE(dir), dir->i_ino,
					 dentry->d_name.name, dentry->d_name.len,
					 &ino, &exact);
	if (!err && (exact || !(flags & LOOKUP_RENAME_TARGET) ||
		     (flags & LOOKUP_EXCL)))
		inode = apfs_iget(dir->i_sb, ino);
	else if (err && err != -ENOENT)
		inode = ERR_PTR(err);
	return d_splice_alias(inode, dentry);
}

/*
 * Listing a directory.
 *
 * The engine gives each entry a cookie that resumes the listing after it,
 * which becomes the entry's position past "." and "..": a listing carries on
 * from wherever the last call or a seekdir() left it, without counting from
 * the start. Entries are gathered a batch at a time and handed out once the
 * engine has returned, because the caller's buffer may be a mapping of a
 * file on this volume, and a fault there must not happen inside an engine
 * call.
 *
 * A cookie counts the entries that sort alike, which on a byte-exact volume
 * is every name with the same first bytes, so it loses its place once some of
 * them are removed. The open directory therefore remembers the last name it
 * handed out, and a listing that carries on from there resumes after the name.
 * The VFS holds the file's position lock over a listing, which covers this too.
 */
#define APFS_READDIR_BATCH	PAGE_SIZE

/* Positions 0 and 1 are "." and ".."; the engine's cookies follow. */
#define APFS_DOTS		2

struct apfs_dirent {
	u64 ino;
	u64 cookie;
	u16 len;
	u8 type;
	char name[];
};

struct apfs_dir_batch {
	void *buf;
	size_t used;
	bool full;
};

/* A directory key gives a name and its NUL ten bits of length. */
#define APFS_NAME_BYTES		1022

struct apfs_dir_place {
	loff_t pos;
	size_t len;
	char name[APFS_NAME_BYTES];
};

static size_t apfs_dirent_size(size_t len)
{
	return ALIGN(struct_size_t(struct apfs_dirent, name, len), 8);
}

static bool apfs_gather(void *ctx, const char *name, size_t len, u64 ino,
			unsigned int type, u64 cookie)
{
	struct apfs_dir_batch *batch = ctx;
	size_t size = apfs_dirent_size(len);
	struct apfs_dirent *de = batch->buf + batch->used;

	if (size > APFS_READDIR_BATCH - batch->used) {
		batch->full = true;
		return false;
	}
	de->ino = ino;
	de->cookie = cookie;
	de->len = len;
	de->type = type;
	memcpy(de->name, name, len);
	batch->used += size;
	return true;
}

static int apfs_dir_release(struct inode *inode, struct file *file)
{
	kfree(file->private_data);
	return 0;
}

static int apfs_readdir(struct file *file, struct dir_context *ctx)
{
	struct apfs_dir_place *place = file->private_data;
	struct inode *dir = file_inode(file);
	struct apfs_dir_batch batch;
	int err = 0;

	if (!dir_emit_dots(file, ctx))
		return 0;
	if (!place) {
		place = kzalloc_obj(*place, GFP_KERNEL);
		if (!place)
			return -ENOMEM;
		file->private_data = place;
	}
	batch.buf = kmalloc(APFS_READDIR_BATCH, GFP_KERNEL);
	if (!batch.buf)
		return -ENOMEM;
	do {
		bool known = place->len && place->pos == ctx->pos;
		size_t at = 0;

		batch.used = 0;
		batch.full = false;
		scoped_guard(apfs_nofs)
			err = apfs_engine_readdir(APFS_ENGINE(dir), dir->i_ino,
						  ctx->pos - APFS_DOTS,
						  known ? place->name : NULL,
						  place->len, apfs_gather, &batch);
		while (at < batch.used) {
			struct apfs_dirent *de = batch.buf + at;

			/* Only a name no valid volume holds sorts this late. */
			if (de->cookie > LLONG_MAX - APFS_DOTS) {
				err = -EOVERFLOW;
				break;
			}
			if (!dir_emit(ctx, de->name, de->len, de->ino, de->type))
				goto out;
			ctx->pos = de->cookie + APFS_DOTS;
			place->pos = ctx->pos;
			place->len = de->len;
			memcpy(place->name, de->name, de->len);
			at += apfs_dirent_size(de->len);
		}
	} while (!err && batch.full);
out:
	kfree(batch.buf);
	return err;
}

/*
 * The attributes a new inode is made with: the ACLs it inherits and the
 * labels the security modules give it. The engine writes them in the change
 * that makes the inode, so nothing ever sees it without them.
 */
#define APFS_NEW_XATTRS		4

struct apfs_new_xattrs {
	struct apfs_xattr list[APFS_NEW_XATTRS];
	unsigned int nr;
};

static int apfs_add_xattr(struct apfs_new_xattrs *x, char *name, void *value,
			  size_t len)
{
	if (!name || !value) {
		kfree(name);
		kfree(value);
		return -ENOMEM;
	}
	if (x->nr == APFS_NEW_XATTRS) {
		kfree(name);
		kfree(value);
		return -EOPNOTSUPP;
	}
	x->list[x->nr++] = (struct apfs_xattr){
		.name = name, .name_len = strlen(name), .value = value, .len = len,
	};
	return 0;
}

static int apfs_add_acl(struct apfs_new_xattrs *x, const char *name,
			const struct posix_acl *acl)
{
	size_t len;
	void *value;

	if (!acl)
		return 0;
	value = posix_acl_to_xattr(&init_user_ns, acl, &len, GFP_KERNEL);
	return apfs_add_xattr(x, kstrdup(name, GFP_KERNEL), value, len);
}

/* security_inode_init_security() frees what it hands over, so keep copies. */
static int apfs_add_security(struct inode *inode, const struct xattr *xattrs,
			     void *fs_data)
{
	int err = 0;

	for (; xattrs->name && !err; xattrs++)
		err = apfs_add_xattr(fs_data,
				     kasprintf(GFP_KERNEL, XATTR_SECURITY_PREFIX "%s",
					       xattrs->name),
				     kmemdup(xattrs->value, xattrs->value_len, GFP_KERNEL),
				     xattrs->value_len);
	return err;
}

static void apfs_free_xattrs(struct apfs_new_xattrs *x)
{
	while (x->nr--) {
		kfree(x->list[x->nr].name);
		kfree(x->list[x->nr].value);
	}
}

/* The directory gained or lost an entry, which its link count counts. */
static void apfs_dir_changed(struct inode *dir, struct timespec64 now, int entries)
{
	inode_set_mtime_to_ts(dir, inode_set_ctime_to_ts(dir, now));
	if (entries > 0)
		inc_nlink(dir);
	else if (entries < 0)
		drop_nlink(dir);
}

/*
 * Make a file, directory, device, socket or FIFO, or, with a target, a
 * symbolic link. The VFS inode is set up first, so the ACLs and security
 * labels it inherits are known when the engine makes it.
 */
static int apfs_make(struct inode *dir, struct dentry *dentry, umode_t mode,
		     dev_t rdev, const char *target)
{
	struct super_block *sb = dir->i_sb;
	struct posix_acl *default_acl = NULL, *acl = NULL;
	struct apfs_new_xattrs x = {};
	struct apfs_new_inode new;
	struct apfs_inode_attr attr;
	struct timespec64 now;
	struct inode *inode;
	int err;

	inode = new_inode(sb);
	if (!inode)
		return -ENOMEM;
	inode_init_owner(&nop_mnt_idmap, inode, dir, mode);
	err = posix_acl_create(dir, &inode->i_mode, &default_acl, &acl);
	if (!err)
		err = apfs_add_acl(&x, XATTR_NAME_POSIX_ACL_DEFAULT, default_acl);
	if (!err)
		err = apfs_add_acl(&x, XATTR_NAME_POSIX_ACL_ACCESS, acl);
	if (!err)
		err = security_inode_init_security(inode, dir, &dentry->d_name,
						   apfs_add_security, &x);
	if (err)
		goto out;

	now = current_time(dir);
	new = (struct apfs_new_inode){
		.mode = inode->i_mode,
		.uid = i_uid_read(inode),
		.gid = i_gid_read(inode),
		.rdev = new_encode_dev(rdev),
		.time = apfs_time(now),
		.xattrs = x.list,
		.nr_xattrs = x.nr,
	};
	err = apfs_retry_nospc(sb, apfs_engine_create(APFS_ENGINE(dir), dir->i_ino,
						      dentry->d_name.name,
						      dentry->d_name.len, target,
						      target ? strlen(target) : 0,
						      &new, &attr));
	if (err)
		goto out;
	apfs_changed(sb);
	apfs_dir_changed(dir, now, 1);

	inode->i_ino = attr.ino;
	apfs_fill_inode(inode, &attr);
	set_cached_acl(inode, ACL_TYPE_ACCESS, acl);
	set_cached_acl(inode, ACL_TYPE_DEFAULT, default_acl);
	err = insert_inode_locked(inode);
	if (err)
		goto out;
	d_instantiate_new(dentry, inode);
	inode = NULL;
out:
	if (inode)
		iput(inode);
	apfs_free_xattrs(&x);
	posix_acl_release(default_acl);
	posix_acl_release(acl);
	return err;
}

static int apfs_create(apfs_idmap_t *idmap, struct inode *dir,
		       struct dentry *dentry, umode_t mode)
{
	return apfs_make(dir, dentry, mode | S_IFREG, 0, NULL);
}

static struct dentry *apfs_mkdir(apfs_idmap_t *idmap, struct inode *dir,
				 struct dentry *dentry, umode_t mode)
{
	return ERR_PTR(apfs_make(dir, dentry, mode | S_IFDIR, 0, NULL));
}

static int apfs_mknod(apfs_idmap_t *idmap, struct inode *dir,
		      struct dentry *dentry, umode_t mode, dev_t rdev)
{
	return apfs_make(dir, dentry, mode, rdev, NULL);
}

static int apfs_symlink(apfs_idmap_t *idmap, struct inode *dir,
			struct dentry *dentry, const char *target)
{
	return apfs_make(dir, dentry, S_IFLNK | 0777, 0, target);
}

static int apfs_link(struct dentry *old_dentry, struct inode *dir,
		     struct dentry *dentry)
{
	struct inode *inode = d_inode(old_dentry);
	struct timespec64 now = current_time(dir);
	int err;

	err = apfs_retry_nospc(dir->i_sb,
			       apfs_engine_link(APFS_ENGINE(dir), inode->i_ino,
						dir->i_ino, dentry->d_name.name,
						dentry->d_name.len, apfs_time(now)));
	if (err)
		return err;
	apfs_changed(dir->i_sb);
	apfs_dir_changed(dir, now, 1);
	inode_set_ctime_to_ts(inode, now);
	inc_nlink(inode);
	ihold(inode);
	d_instantiate(dentry, inode);
	return 0;
}

/*
 * A name the engine took away from an inode. Losing its last name leaves it
 * kept, if the engine says so, for whoever has it open: eviction has it
 * reaped.
 */
static void apfs_name_gone(struct inode *inode, struct timespec64 now,
			   bool parked)
{
	inode_set_ctime_to_ts(inode, now);
	if (S_ISDIR(inode->i_mode))
		clear_nlink(inode);
	else
		drop_nlink(inode);
	if (parked)
		APFS_I(inode)->parked = true;
}

static int apfs_remove(struct inode *dir, struct dentry *dentry, bool is_dir)
{
	struct timespec64 now = current_time(dir);
	bool parked;
	int err;

	scoped_guard(apfs_nofs)
		err = apfs_engine_unlink(APFS_ENGINE(dir), dir->i_ino,
					 dentry->d_name.name, dentry->d_name.len,
					 is_dir, apfs_time(now), &parked);
	if (err)
		return err;
	apfs_changed(dir->i_sb);
	apfs_dir_changed(dir, now, -1);
	apfs_name_gone(d_inode(dentry), now, parked);
	return 0;
}

static int apfs_unlink(struct inode *dir, struct dentry *dentry)
{
	return apfs_remove(dir, dentry, false);
}

static int apfs_rmdir(struct inode *dir, struct dentry *dentry)
{
	return apfs_remove(dir, dentry, true);
}

/*
 * The inode a rename replaces when the VFS saw no target: another spelling
 * of the target name names it, and apfs_lookup() said the name was not
 * there. The VFS made none of its checks on it, so they are made here. Its
 * lock is not taken, as the VFS would have: taking it after the source's
 * could deadlock against a task taking the two in the other order, and the
 * engine orders what changes it.
 */
static struct inode *apfs_respelled_victim(apfs_idmap_t *idmap,
					   struct inode *dir,
					   struct dentry *dentry,
					   struct inode *source,
					   bool *same_inode)
{
	struct inode *victim;
	bool exact;
	u64 ino;
	int err;

	*same_inode = false;
	scoped_guard(apfs_nofs)
		err = apfs_engine_lookup(APFS_ENGINE(dir), dir->i_ino,
					 dentry->d_name.name, dentry->d_name.len,
					 &ino, &exact);
	if (err == -ENOENT)
		return NULL;
	if (!err && ino == source->i_ino) {
		*same_inode = true;
		return NULL;
	}
	if (err)
		return ERR_PTR(err);
	victim = apfs_iget(dir->i_sb, ino);
	if (IS_ERR(victim))
		return victim;
	if (IS_SWAPFILE(victim) || IS_APPEND(victim) || IS_IMMUTABLE(victim) ||
	    __check_sticky(idmap, dir, victim)) {
		iput(victim);
		return ERR_PTR(-EPERM);
	}
	return victim;
}

static bool apfs_same_entry(struct inode *old_dir, struct dentry *old_dentry,
			    struct inode *new_dir, struct dentry *new_dentry)
{
	u32 flags = APFS_SB(old_dir->i_sb)->flags;

	if (old_dir != new_dir)
		return false;
	if (flags & APFS_VOL_HASHED_NAMES) {
		bool same;

		scoped_guard(apfs_nofs)
			same = apfs_engine_name_eq(old_dentry->d_name.name,
						   old_dentry->d_name.len,
						   new_dentry->d_name.name,
						   new_dentry->d_name.len,
						   flags & APFS_VOL_CASE_FOLD);
		return same;
	}
	return old_dentry->d_name.len == new_dentry->d_name.len &&
	       !memcmp(old_dentry->d_name.name, new_dentry->d_name.name,
		       old_dentry->d_name.len);
}

static int apfs_rename(apfs_idmap_t *idmap, struct inode *old_dir,
		       struct dentry *old_dentry, struct inode *new_dir,
		       struct dentry *new_dentry, unsigned int flags)
{
	struct inode *inode = d_inode(old_dentry);
	struct inode *victim = d_inode(new_dentry);
	struct timespec64 now = current_time(old_dir);
	bool respelled = !victim;
	bool same_inode = false;
	u64 replaced = 0;
	bool parked;
	int err;

	if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE))
		return -EINVAL;
	if (respelled && !(flags & RENAME_NOREPLACE)) {
		victim = apfs_respelled_victim(idmap, new_dir, new_dentry,
					       inode, &same_inode);
		if (IS_ERR(victim))
			return PTR_ERR(victim);
		/*
		 * A respelled target that names the same inode via a different
		 * directory entry is another hard link to the same file, not a
		 * case-only rename of old_dentry. POSIX requires rename() to
		 * succeed as a no-op without moving the dentry or changing
		 * directory link counts. RENAME_NOREPLACE bypasses victim
		 * checks so the engine returns -EEXIST for any existing target
		 * rather than -EPERM on an immutable or sticky victim.
		 */
		if (same_inode &&
		    !apfs_same_entry(old_dir, old_dentry, new_dir, new_dentry))
			return 0;
	}
	err = apfs_retry_nospc(old_dir->i_sb,
			       apfs_engine_rename(APFS_ENGINE(old_dir),
						  old_dir->i_ino,
						  old_dentry->d_name.name,
						  old_dentry->d_name.len,
						  new_dir->i_ino,
						  new_dentry->d_name.name,
						  new_dentry->d_name.len, flags,
						  apfs_time(now), &replaced,
						  &parked));
	if (err)
		goto out;
	apfs_changed(old_dir->i_sb);
	inode_set_ctime_to_ts(inode, now);
	if (flags & RENAME_EXCHANGE) {
		inode_set_ctime_to_ts(victim, now);
		apfs_dir_changed(old_dir, now, 0);
		apfs_dir_changed(new_dir, now, 0);
		d_exchange(old_dentry, new_dentry);
		goto out;
	}
	if (replaced && victim && victim->i_ino == replaced) {
		apfs_name_gone(victim, now, parked);
		if (respelled && S_ISDIR(victim->i_mode))
			inode_set_flags(victim, S_DEAD, S_DEAD);
	}
	if (old_dir != new_dir) {
		apfs_dir_changed(old_dir, now, -1);
		apfs_dir_changed(new_dir, now, replaced ? 0 : 1);
	} else {
		apfs_dir_changed(old_dir, now, replaced ? -1 : 0);
	}
	d_move(old_dentry, new_dentry);
out:
	if (respelled && victim)
		iput(victim);
	return err;
}

const struct file_operations apfs_dir_operations = {
	.llseek		= generic_file_llseek,
	.read		= generic_read_dir,
	.iterate_shared	= apfs_readdir,
	.release	= apfs_dir_release,
	.fsync		= apfs_fsync,
	.unlocked_ioctl	= apfs_ioctl,
	.compat_ioctl	= compat_ptr_ioctl,
};

const struct inode_operations apfs_dir_inode_operations = {
	.lookup		= apfs_lookup,
	.create		= apfs_create,
	.link		= apfs_link,
	.unlink		= apfs_unlink,
	.symlink	= apfs_symlink,
	.mkdir		= apfs_mkdir,
	.rmdir		= apfs_rmdir,
	.mknod		= apfs_mknod,
	.rename		= apfs_rename,
	.setattr	= apfs_setattr,
	.getattr	= apfs_getattr,
	.listxattr	= apfs_listxattr,
	.get_inode_acl	= apfs_get_acl,
	.set_acl	= apfs_set_acl,
	.fileattr_get	= apfs_fileattr_get,
	.fileattr_set	= apfs_fileattr_set,
};
