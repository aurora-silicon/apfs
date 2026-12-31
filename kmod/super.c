// SPDX-License-Identifier: GPL-2.0-only
/*
 * The apfs filesystem type: mount options, the superblock and the module.
 *
 * A container holds several volumes; the options choose one, or one of its
 * snapshots. A volume without encryption mounts for writing unless `ro` is
 * given. Writing an encrypted volume takes the `experiment` option; without
 * it, the volume mounts read-only and the log says so. A volume that carries
 * a feature or key-upgrade layout the engine cannot write also falls back to
 * read-only. An encrypted volume takes its passphrase from a file descriptor,
 * which mount.apfs passes as passphrase_fd, and so do its snapshots.
 *
 * A writable mount does some of its work in the background, on a workqueue
 * of its own: it records data writes as they complete, takes away files
 * whose last name went while they were open, and publishes the open
 * transaction once it has waited long enough.
 */
#include <linux/blkdev.h>
#include <linux/file.h>
#include <linux/fs_context.h>
#include <linux/fs_parser.h>
#include <linux/module.h>
#include <linux/seq_file.h>
#include <linux/shrinker.h>
#include <linux/slab.h>
#include <linux/statfs.h>
#include <linux/uuid.h>

#include "apfs.h"

/* The longest passphrase mount.apfs sends, and the Secure Enclave takes. */
#define APFS_PASSPHRASE_MAX	1024

static void apfs_flush_work(struct work_struct *work)
{
	struct apfs_sb_info *sbi = container_of(to_delayed_work(work),
						struct apfs_sb_info, flush);
	s64 due;

	if (READ_ONCE(sbi->quiesced))
		return;
	scoped_guard(apfs_nofs)
		due = apfs_engine_flush_idle(sbi->engine);
	if (due > 0 && !READ_ONCE(sbi->quiesced))
		queue_delayed_work(sbi->wq, &sbi->flush, nsecs_to_jiffies(due));
}

/*
 * Something went into the open transaction: see that it is published once it
 * is old enough, however quiet the mount goes. The flush work learns from the
 * engine how long that is, and comes back then.
 */
void apfs_changed(struct super_block *sb)
{
	struct apfs_sb_info *sbi = APFS_SB(sb);

	if (!READ_ONCE(sbi->quiesced))
		queue_delayed_work(sbi->wq, &sbi->flush, 0);
}

static unsigned long apfs_cache_count(struct shrinker *shrinker,
				      struct shrink_control *sc)
{
	struct apfs_sb_info *sbi = shrinker->private_data;
	size_t n = apfs_engine_cache_count(sbi->engine);

	return n ?: SHRINK_EMPTY;
}

static unsigned long apfs_cache_scan(struct shrinker *shrinker,
				     struct shrink_control *sc)
{
	struct apfs_sb_info *sbi = shrinker->private_data;
	size_t freed;

	/*
	 * BlockCache allocates while holding a shard lock under apfs_nofs;
	 * refuse reclaim without __GFP_FS so we cannot re-enter a held shard.
	 */
	if (!(sc->gfp_mask & __GFP_FS))
		return SHRINK_STOP;
	scoped_guard(apfs_nofs)
		freed = apfs_engine_cache_shrink(sbi->engine, sc->nr_to_scan);
	return freed ?: SHRINK_STOP;
}

/*
 * The engine goes once the inodes have, since evicting them closes their
 * readers, and while the device is still held: an encrypted volume's keys
 * are evicted from it. From put_super, or from a mount that failed.
 */
static void apfs_teardown(struct apfs_sb_info *sbi)
{
	if (!sbi)
		return;
	if (sbi->cache_shrinker) {
		shrinker_free(sbi->cache_shrinker);
		sbi->cache_shrinker = NULL;
	}
	if (sbi->wq) {
		/* What ran last may have asked for a flush; there is none to make. */
		flush_workqueue(sbi->wq);
		cancel_delayed_work_sync(&sbi->flush);
		destroy_workqueue(sbi->wq);
		apfs_free_reaps(sbi);
		sbi->wq = NULL;
	}
	if (sbi->engine) {
		scoped_guard(apfs_nofs)
			apfs_engine_close(sbi->engine);
		sbi->engine = NULL;
	}
}

static void apfs_kill_sb(struct super_block *sb)
{
	struct apfs_sb_info *sbi = APFS_SB(sb);

	kill_block_super(sb);
	if (sbi) {
		apfs_teardown(sbi);
		kfree(sbi->snapshot);
		percpu_free_rwsem(&sbi->dirty_fault_sem);
		percpu_free_rwsem(&sbi->dirty_write_sem);
		kfree(sbi);
	}
}

static void apfs_resume(struct super_block *sb)
{
	struct apfs_sb_info *sbi = APFS_SB(sb);
	bool has_reaps;

	if (!sbi->wq)
		return;
	spin_lock(&sbi->reap_lock);
	WRITE_ONCE(sbi->quiesced, false);
	has_reaps = !list_empty(&sbi->reaps);
	spin_unlock(&sbi->reap_lock);
	if (has_reaps)
		queue_work(sbi->wq, &sbi->reap_work);
}

/*
 * Drain pending background work, pause future reaps and idle flushes, and
 * publish the open transaction (plus the clean-unmount marker when going RO)
 * so nothing writes to the device while frozen or read-only.
 */
static int apfs_quiesce(struct super_block *sb, bool unmount)
{
	struct apfs_sb_info *sbi = APFS_SB(sb);
	int err;

	if (!sbi->wq)
		return 0;
	flush_work(&sbi->reap_work);
	spin_lock(&sbi->reap_lock);
	WRITE_ONCE(sbi->quiesced, true);
	spin_unlock(&sbi->reap_lock);
	flush_work(&sbi->reap_work);
	cancel_delayed_work_sync(&sbi->flush);
	scoped_guard(apfs_nofs)
		err = unmount ? apfs_engine_unmount(sbi->engine) :
				apfs_engine_sync(sbi->engine);
	if (err)
		apfs_resume(sb);
	return err;
}

/*
 * The last of a mount: the inodes are evicted, so every file that was
 * waiting to be taken away is queued. A writable mount takes them, then
 * publishes and records the clean unmount; then the engine goes.
 */
static void apfs_put_super(struct super_block *sb)
{
	struct apfs_sb_info *sbi = APFS_SB(sb);
	int err = 0;

	if (sbi->wq && !sb_rdonly(sb)) {
		flush_workqueue(sbi->wq);
		cancel_delayed_work_sync(&sbi->flush);
		scoped_guard(apfs_nofs)
			err = apfs_engine_unmount(sbi->engine);
	}
	if (err)
		pr_err("apfs: volume %u was not unmounted cleanly: %d\n", sbi->slot, err);
	apfs_teardown(sbi);
}

static int apfs_sync_fs(struct super_block *sb, int wait)
{
	int err;

	if (!wait || sb_rdonly(sb))
		return 0;
	flush_work(&APFS_SB(sb)->reap_work);
	scoped_guard(apfs_nofs)
		err = apfs_engine_sync(APFS_SB(sb)->engine);
	return err;
}

/* freeze_super() has synced already; nothing changes until thawed. */
static int apfs_freeze_fs(struct super_block *sb)
{
	return apfs_quiesce(sb, false);
}

static int apfs_unfreeze_fs(struct super_block *sb)
{
	apfs_resume(sb);
	return 0;
}

/*
 * Files whose last name went are taken away in the background; wait for
 * those queued, as XFS does for its deferred inode work, so the free space
 * reported counts what they held.
 */
static int apfs_statfs(struct dentry *dentry, struct kstatfs *buf)
{
	struct super_block *sb = dentry->d_sb;
	struct apfs_statfs st;
	int err;

	apfs_flush_reaps(sb);
	scoped_guard(apfs_nofs)
		err = apfs_engine_statfs(APFS_SB(sb)->engine, &st);
	if (err)
		return err;
	buf->f_type = APFS_SUPER_MAGIC;
	buf->f_bsize = APFS_SB(sb)->block_size;
	buf->f_frsize = APFS_SB(sb)->block_size;
	buf->f_blocks = st.blocks;
	buf->f_bfree = st.bfree;
	buf->f_bavail = st.bavail;
	buf->f_files = st.files;
	buf->f_namelen = NAME_MAX;
	buf->f_fsid = uuid_to_fsid(sb->s_uuid.b);
	return 0;
}

static int apfs_show_options(struct seq_file *seq, struct dentry *root)
{
	struct super_block *sb = root->d_sb;
	struct apfs_sb_info *sbi = APFS_SB(sb);

	if (sbi->slot)
		seq_printf(seq, ",volume=%u", sbi->slot);
	if (sbi->flags & APFS_VOL_UNIQUE_UUID)
		seq_printf(seq, ",volume_uuid=%pUb", &sb->s_uuid);
	if (sbi->snapshot) {
		seq_puts(seq, ",snapshot=");
		seq_escape(seq, sbi->snapshot, ", \t\n\\");
	}
	/* Only an encrypted volume needs it to be written. */
	if (!sb_rdonly(sb) && (sbi->flags & APFS_VOL_ENCRYPTED))
		seq_puts(seq, ",experiment");
	if (sbi->flags & APFS_VOL_OWN_KEYS)
		seq_puts(seq, ",own_keys");
	return 0;
}

static const struct super_operations apfs_sops = {
	.alloc_inode	= apfs_alloc_inode,
	.free_inode	= apfs_free_inode,
	.write_inode	= apfs_write_inode,
	.evict_inode	= apfs_evict_inode,
	.put_super	= apfs_put_super,
	.sync_fs	= apfs_sync_fs,
	.freeze_fs	= apfs_freeze_fs,
	.unfreeze_fs	= apfs_unfreeze_fs,
	.statfs		= apfs_statfs,
	.show_options	= apfs_show_options,
};

struct apfs_fs_context {
	u32 slot;
	bool slot_set;
	bool uuid_set;
	bool experiment;
	bool own_keys;
	uuid_t uuid;
	char *snapshot;
	u8 *passphrase;
	size_t passphrase_len;
};

/* The passphrase, which the caller wipes and frees once it has been used. */
static int apfs_read_passphrase(struct fs_context *fc, struct file *file,
				u8 **out, size_t *len)
{
	loff_t pos = 0;
	ssize_t n;
	u8 *buf;

	if (!(file->f_mode & FMODE_READ))
		return invalfc(fc, "passphrase_fd= is not open for reading");
	buf = kmalloc(APFS_PASSPHRASE_MAX + 1, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;
	n = kernel_read(file, buf, APFS_PASSPHRASE_MAX + 1, &pos);
	if (n <= 0 || n > APFS_PASSPHRASE_MAX) {
		kfree_sensitive(buf);
		if (n < 0)
			return n;
		return invalfc(fc, "the passphrase is empty or too long");
	}
	*out = buf;
	*len = n;
	return 0;
}

enum { Opt_volume, Opt_volume_uuid, Opt_snapshot, Opt_experiment, Opt_own_keys, Opt_passphrase_fd };

static const struct fs_parameter_spec apfs_param_spec[] = {
	fsparam_u32("vol", Opt_volume),
	fsparam_u32("volume", Opt_volume),
	fsparam_string("volume_uuid", Opt_volume_uuid),
	fsparam_string("snapshot", Opt_snapshot),
	/*
	 * Writing an encrypted volume has no hardware coverage yet: a writable
	 * mount of one takes this flag, and falls back to read-only without it.
	 */
	fsparam_flag("experiment", Opt_experiment),
	fsparam_flag("own_keys", Opt_own_keys),
	fsparam_fd("passphrase_fd", Opt_passphrase_fd),
	{}
};

static int apfs_parse_param(struct fs_context *fc, struct fs_parameter *param)
{
	struct apfs_fs_context *ctx = fc->fs_private;
	struct fs_parse_result result;
	int opt;

	opt = fs_parse(fc, apfs_param_spec, param, &result);
	if (opt < 0)
		return opt;
	switch (opt) {
	case Opt_volume:
		if (ctx->slot_set &&
		    (ctx->slot != result.uint_32 ||
		     fc->purpose != FS_CONTEXT_FOR_RECONFIGURE))
			return invalfc(fc, "duplicate or conflicting volume option");
		ctx->slot = result.uint_32;
		ctx->slot_set = true;
		break;
	case Opt_volume_uuid: {
		uuid_t uuid;

		if (uuid_parse(param->string, &uuid) || uuid_is_null(&uuid))
			return invalfc(fc, "volume_uuid=%s is not a volume UUID",
				       param->string);
		if (ctx->uuid_set &&
		    (!uuid_equal(&ctx->uuid, &uuid) ||
		     fc->purpose != FS_CONTEXT_FOR_RECONFIGURE))
			return invalfc(fc, "duplicate or conflicting volume_uuid option");
		ctx->uuid = uuid;
		ctx->uuid_set = true;
		break;
	}
	case Opt_snapshot:
		if (!*param->string)
			return invalfc(fc, "snapshot= needs a name");
		if (ctx->snapshot) {
			if (strcmp(ctx->snapshot, param->string) ||
			    fc->purpose != FS_CONTEXT_FOR_RECONFIGURE)
				return invalfc(fc, "duplicate or conflicting snapshot option");
			break;
		}
		ctx->snapshot = param->string;
		param->string = NULL;
		break;
	case Opt_experiment:
		ctx->experiment = true;
		break;
	case Opt_own_keys:
		ctx->own_keys = true;
		break;
	case Opt_passphrase_fd: {
		struct file *file;
		bool owned = false;
		u8 *buf = NULL;
		size_t len = 0;
		int err;

		if (ctx->passphrase)
			return invalfc(fc, "duplicate passphrase_fd option");

		/*
		 * Read the passphrase now and drop the file reference instead
		 * of pinning it in @ctx: storing a struct file * here allows
		 * a caller to pass the fscontext fd itself (or a cycle of two
		 * fscontext fds), permanently pinning the context and module.
		 */
		if (param->type == fs_value_is_file) {
			file = param->file;
		} else {
			file = fget(result.uint_32);
			owned = true;
		}
		if (!file)
			return invalfc(fc, "passphrase_fd= is not an open file");
		err = apfs_read_passphrase(fc, file, &buf, &len);
		if (owned)
			fput(file);
		if (err)
			return err;
		kfree_sensitive(ctx->passphrase);
		ctx->passphrase = buf;
		ctx->passphrase_len = len;
		break;
	}
	}
	return 0;
}

/* A writable mount's background work, which a read-only one has none of. */
static int apfs_start_writing(struct super_block *sb)
{
	struct apfs_sb_info *sbi = APFS_SB(sb);

	/* Data completions free memory under reclaim, so they need a rescuer. */
	sbi->wq = alloc_workqueue("apfs-%s", WQ_MEM_RECLAIM | WQ_UNBOUND, 0,
				  sb->s_id);
	if (!sbi->wq)
		return -ENOMEM;
	INIT_DELAYED_WORK(&sbi->flush, apfs_flush_work);
	spin_lock_init(&sbi->reap_lock);
	INIT_LIST_HEAD(&sbi->reaps);
	INIT_WORK(&sbi->reap_work, apfs_reap_work);
	return 0;
}

static int apfs_fill_volume(struct super_block *sb, struct fs_context *fc)
{
	struct apfs_fs_context *ctx = fc->fs_private;
	struct apfs_mount_args args = {
		.slot = ctx->slot,
		.has_slot = ctx->slot_set,
		.has_uuid = ctx->uuid_set,
		.snapshot = ctx->snapshot,
		.snapshot_len = ctx->snapshot ? strlen(ctx->snapshot) : 0,
		.writable = !(fc->sb_flags & SB_RDONLY),
		.experiment = ctx->experiment,
		.own_keys = ctx->own_keys,
	};
	struct apfs_volume_info info;
	struct apfs_sb_info *sbi;
	struct inode *root;
	int err;

	sbi = kzalloc_obj(*sbi, GFP_KERNEL);
	if (!sbi)
		return -ENOMEM;
	sb->s_fs_info = sbi;
	init_rwsem(&sbi->swap_lock);
	atomic_set(&sbi->swapfiles, 0);
	init_rwsem(&sbi->snap_rwsem);
	atomic_set(&sbi->inflight_wb, 0);
	init_waitqueue_head(&sbi->inflight_wq);
	err = percpu_init_rwsem(&sbi->dirty_write_sem);
	if (err)
		return err;
	err = percpu_init_rwsem(&sbi->dirty_fault_sem);
	if (err)
		return err;
	sbi->dev.bdev = sb->s_bdev;
	if (ctx->snapshot) {
		sbi->snapshot = kstrdup(ctx->snapshot, GFP_KERNEL);
		if (!sbi->snapshot)
			return -ENOMEM;
	}
	memcpy(args.uuid, ctx->uuid.b, sizeof(args.uuid));
	if (ctx->passphrase) {
		args.passphrase = ctx->passphrase;
		args.passphrase_len = ctx->passphrase_len;
	}

	scoped_guard(apfs_nofs)
		err = apfs_engine_open(&sbi->dev, bdev_nr_bytes(sb->s_bdev),
				       &args, &info, &sbi->engine);
	kfree_sensitive(ctx->passphrase);
	ctx->passphrase = NULL;
	ctx->passphrase_len = 0;
	if (err)
		return err;
	sbi->block_size = info.block_size;
	sbi->slot = info.slot;
	sbi->flags = info.flags;
	/* The engine has said why in the log. */
	if (args.writable && (info.flags & APFS_VOL_READ_ONLY)) {
		args.writable = false;
		sb->s_flags |= SB_RDONLY;
	}

	/*
	 * iomap tracks a folio's blocks in units of the filesystem block, and
	 * writes back no less than one; a block that spans pages would be
	 * written back a piece at a time.
	 */
	if (args.writable && info.block_size > PAGE_SIZE)
		return invalfc(fc, "blocks of %u bytes are larger than a page; mount with -o ro",
			       info.block_size);
	if (!sb_set_blocksize(sb, min_t(u32, info.block_size, PAGE_SIZE)))
		return invalfc(fc, "block size %u is not usable on this device",
			       info.block_size);
	if (args.writable) {
		err = apfs_start_writing(sb);
		if (err)
			return err;
	}
	sbi->cache_shrinker = shrinker_alloc(0, "apfs-cache:%s", sb->s_id);
	if (!sbi->cache_shrinker)
		return -ENOMEM;
	sbi->cache_shrinker->count_objects = apfs_cache_count;
	sbi->cache_shrinker->scan_objects = apfs_cache_scan;
	sbi->cache_shrinker->private_data = sbi;
	shrinker_register(sbi->cache_shrinker);
	sb->s_magic = APFS_SUPER_MAGIC;
	sb->s_op = &apfs_sops;
	sb->s_xattr = apfs_xattr_handlers;
	sb->s_flags |= SB_POSIXACL;
	sb->s_iflags |= SB_I_CGROUPWB;
	sb->s_time_gran = 1;
	sb->s_time_min = S64_MIN / NSEC_PER_SEC;
	sb->s_time_max = S64_MAX / NSEC_PER_SEC;
	sb->s_maxbytes = MAX_LFS_FILESIZE;
	super_set_uuid(sb, info.uuid, sizeof(info.uuid));
	super_set_sysfs_name_bdev(sb);
	if (info.flags & APFS_VOL_HASHED_NAMES)
		set_default_d_op(sb, &apfs_dentry_operations);

	root = apfs_iget(sb, APFS_ROOT_INO);
	if (IS_ERR(root))
		return PTR_ERR(root);
	if (!S_ISDIR(root->i_mode)) {
		iput(root);
		return -EFSCORRUPTED;
	}
	sb->s_root = d_make_root(root);
	if (!sb->s_root)
		return -ENOMEM;
	pr_info("apfs: mounted volume %u \"%s\"%s%s at transaction %llu%s\n",
		info.slot, info.name, sbi->snapshot ? ", snapshot " : "",
		sbi->snapshot ?: "", info.xid,
		args.writable ? " for writing" : "");
	return 0;
}

/* A mount that fails gives its engine up while it still holds the device. */
static int apfs_fill_super(struct super_block *sb, struct fs_context *fc)
{
	int err = apfs_fill_volume(sb, fc);

	if (err)
		apfs_teardown(APFS_SB(sb));
	return err;
}

/*
 * A block device has one superblock, so a second mount of the device shares
 * the first one's volume. Asking it for a different one is refused rather
 * than answered with the wrong volume. A new mount that names no volume
 * means slot 0 as it is now; a remount keeps whatever it does not name.
 */
static bool apfs_same_volume(struct super_block *sb,
			     const struct apfs_fs_context *ctx, bool remount)
{
	struct apfs_sb_info *sbi = APFS_SB(sb);

	/* A shared superblock cannot silently change the create policy. */
	if ((!remount || ctx->own_keys) &&
	    ctx->own_keys != !!(sbi->flags & APFS_VOL_OWN_KEYS))
		return false;
	if (ctx->uuid_set &&
	    (!(sbi->flags & APFS_VOL_UNIQUE_UUID) ||
	     !uuid_equal(&ctx->uuid, &sb->s_uuid)))
		return false;
	if (ctx->slot_set ? sbi->slot != ctx->slot :
			    !ctx->uuid_set && !remount && sbi->slot)
		return false;
	if (ctx->snapshot)
		return sbi->snapshot && !strcmp(ctx->snapshot, sbi->snapshot);
	return remount || !sbi->snapshot;
}

static int apfs_get_tree(struct fs_context *fc)
{
	struct apfs_fs_context *ctx = fc->fs_private;
	int err;

	if (ctx->own_keys && (!ctx->experiment || fc->sb_flags & SB_RDONLY))
		return invalfc(fc, "own_keys requires rw,experiment");
	err = get_tree_bdev(fc, apfs_fill_super);
	if (err)
		return err;
	if (!apfs_same_volume(fc->root->d_sb, fc->fs_private, false)) {
		struct super_block *sb = fc->root->d_sb;

		errorfc(fc, "the device is already mounted with a different volume or key policy");
		dput(fc->root);
		fc->root = NULL;
		deactivate_locked_super(sb);
		return -EBUSY;
	}
	return 0;
}

/*
 * A remount may make a writable mount read-only, which syncs it, but not the
 * other way: a mount opened read-only has nothing set up to write with.
 */
static int apfs_reconfigure(struct fs_context *fc)
{
	struct super_block *sb = fc->root->d_sb;
	bool want_ro;
	int err;

	if (!apfs_same_volume(sb, fc->fs_private, true))
		return invalfc(fc, "a remount cannot change the volume or key policy");
	if (!(fc->sb_flags_mask & SB_RDONLY))
		return 0;
	want_ro = !!(fc->sb_flags & SB_RDONLY);
	if (!want_ro && !APFS_SB(sb)->wq) {
		errorfc(fc, "a read-only mount cannot become writable");
		return -EROFS;
	}
	if (want_ro && !sb_rdonly(sb)) {
		err = sync_filesystem(sb);
		if (err)
			return err;
		return apfs_quiesce(sb, true);
	}
	if (!want_ro && sb_rdonly(sb))
		apfs_resume(sb);
	return 0;
}

static void apfs_free_fc(struct fs_context *fc)
{
	struct apfs_fs_context *ctx = fc->fs_private;

	if (ctx) {
		kfree(ctx->snapshot);
		kfree_sensitive(ctx->passphrase);
	}
	kfree(ctx);
}

static const struct fs_context_operations apfs_context_ops = {
	.parse_param	= apfs_parse_param,
	.get_tree	= apfs_get_tree,
	.reconfigure	= apfs_reconfigure,
	.free		= apfs_free_fc,
};

static int apfs_init_fs_context(struct fs_context *fc)
{
	struct apfs_fs_context *ctx;

	ctx = kzalloc_obj(*ctx, GFP_KERNEL);
	if (!ctx)
		return -ENOMEM;
	fc->fs_private = ctx;
	fc->ops = &apfs_context_ops;
	return 0;
}

static struct file_system_type apfs_fs_type = {
	.owner			= THIS_MODULE,
	.name			= "apfs",
	.init_fs_context	= apfs_init_fs_context,
	.parameters		= apfs_param_spec,
	.kill_sb		= apfs_kill_sb,
	.fs_flags		= FS_REQUIRES_DEV | FS_RENAME_DOES_D_MOVE,
};
MODULE_ALIAS_FS("apfs");

static int __init apfs_init(void)
{
	int err = apfs_init_inode_cache();

	if (err)
		return err;
	err = apfs_crypto_init();
	if (err)
		goto inodes;
	err = apfs_keys_init();
	if (err)
		goto crypto;
	err = register_filesystem(&apfs_fs_type);
	if (err)
		goto keys;
	return 0;
keys:
	apfs_keys_exit();
crypto:
	apfs_crypto_exit();
inodes:
	apfs_destroy_inode_cache();
	return err;
}

static void __exit apfs_exit(void)
{
	unregister_filesystem(&apfs_fs_type);
	apfs_keys_exit();
	apfs_crypto_exit();
	apfs_destroy_inode_cache();
}

module_init(apfs_init);
module_exit(apfs_exit);
MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Apple File System");
