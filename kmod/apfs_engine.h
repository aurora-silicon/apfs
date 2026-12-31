/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * The interface between the module's C glue and the APFS engine, the Rust
 * library in crates/apfs-kmod that holds all of the filesystem's logic.
 *
 * The structures mirror the engine's #[repr(C)] ones field for field, so a
 * change on either side is a change on both. Functions return zero or a
 * negative errno, or a byte count. Each runs inside a memalloc_nofs_save()
 * scope: the engine allocates with GFP_KERNEL and must not recurse into
 * filesystem reclaim.
 *
 * Changes go to the volume's open transaction, which the engine publishes as
 * a checkpoint when it is full or old, or when apfs_engine_sync() asks. File
 * data goes through the page cache in three steps: apfs_engine_reserve()
 * promises room for it as it is dirtied, apfs_engine_writeback_map() says
 * where each dirty run goes, and apfs_engine_written() records what landed.
 */
#ifndef _APFS_ENGINE_H
#define _APFS_ENGINE_H

#include <linux/bits.h>
#include <linux/types.h>

struct block_device;

/* The block device the engine reads, as the glue opened it. */
struct apfs_dev {
	struct block_device *bdev;
};

struct apfs_engine;	/* one mounted volume */
struct apfs_reader;	/* one file whose contents are read through the engine */
struct apfs_key;	/* a key an encrypted volume is read with: crypto.c */

/* Which volume of the container to mount. */
struct apfs_mount_args {
	u32 slot;
	bool has_slot;
	bool has_uuid;
	u8 uuid[16];
	const char *snapshot;	/* a snapshot's name, or NULL for the live volume */
	size_t snapshot_len;
	bool writable;
	const u8 *passphrase;	/* what unlocks an encrypted volume, or NULL */
	size_t passphrase_len;
	bool experiment;	/* writing an encrypted volume is allowed */
	bool own_keys;		/* require SEP keys for new regular files */
};

/* Names are compared in a normal form, so the dcache must compare them too. */
#define APFS_VOL_HASHED_NAMES	BIT(0)
/* ... and that form ignores case. */
#define APFS_VOL_CASE_FOLD	BIT(1)
/* A signed system volume: every file is read through the engine. */
#define APFS_VOL_SEALED		BIT(2)
/* The volume's blocks are encrypted; its extents say with which key. */
#define APFS_VOL_ENCRYPTED	BIT(3)
/* The volume's UUID is non-null and unique among all occupied slots. */
#define APFS_VOL_UNIQUE_UUID	BIT(4)
/* The engine fell back to reading: the mount must be read-only. */
#define APFS_VOL_READ_ONLY	BIT(5)
#define APFS_VOL_OWN_KEYS	BIT(6)

struct apfs_volume_info {
	u32 block_size;
	u32 slot;
	u32 flags;		/* APFS_VOL_* */
	u8 uuid[16];
	char name[256];
	u64 xid;		/* the transaction the mount reads */
};

/* In blocks of the container's size. */
struct apfs_statfs {
	u64 blocks;
	u64 bfree;
	u64 bavail;
	u64 files;
};

struct apfs_time {
	s64 sec;
	u32 nsec;
};

/* The contents are compressed into an attribute: read through the engine. */
#define APFS_INODE_COMPRESSED	BIT(0)
#define APFS_INODE_IMMUTABLE	BIT(1)
#define APFS_INODE_APPEND	BIT(2)
#define APFS_INODE_NODUMP	BIT(3)
/* UF_COMPRESSED: listing attributes leaves out the ones holding the contents. */
#define APFS_INODE_HIDES_CONTENTS	BIT(4)
/* No extended attributes at all: listing or reading one asks nothing. */
#define APFS_INODE_NO_XATTRS	BIT(5)
/* Regular file is uncompressed and owns its data stream exclusively. */
#define APFS_INODE_WRITABLE	BIT(6)

struct apfs_inode_attr {
	u64 ino;
	u64 stream;		/* the data stream; hard links and clones share it */
	u64 size;
	u64 blocks;		/* in 512-byte units */
	struct apfs_time atime;
	struct apfs_time mtime;
	struct apfs_time ctime;
	struct apfs_time btime;
	u32 mode;
	u32 nlink;
	u32 uid;
	u32 gid;
	u32 rdev;		/* new_encode_dev() form */
	u32 generation;
	u32 flags;		/* APFS_INODE_* */
};

/* Which fields of struct apfs_setattr to apply. */
#define APFS_SET_MODE	BIT(0)
#define APFS_SET_UID	BIT(1)
#define APFS_SET_GID	BIT(2)
#define APFS_SET_FLAGS	BIT(3)
#define APFS_SET_ATIME	BIT(4)
#define APFS_SET_MTIME	BIT(5)
#define APFS_SET_CTIME	BIT(6)	/* required: the time the change happens */
#define APFS_SET_SIZE	BIT(7)

struct apfs_setattr {
	u32 valid;		/* APFS_SET_* */
	u64 size;
	u32 mode;
	u32 uid;
	u32 gid;
	u32 flags;		/* APFS_INODE_IMMUTABLE, _APPEND and _NODUMP */
	struct apfs_time atime;
	struct apfs_time mtime;
	struct apfs_time ctime;
};

/* An attribute a new inode is made with: an inherited ACL, a security label. */
struct apfs_xattr {
	const char *name;
	size_t name_len;
	const void *value;
	size_t len;
};

struct apfs_new_inode {
	u32 mode;
	u32 uid;
	u32 gid;
	u32 rdev;		/* new_encode_dev() form, for a device */
	struct apfs_time time;	/* its times, and its directory's mtime and ctime */
	const struct apfs_xattr *xattrs;
	size_t nr_xattrs;
};

/* Another file, or a snapshot, holds the same blocks. */
#define APFS_EXTENT_SHARED	BIT(0)
/* Blocks held for a write: the file names them once the write lands. */
#define APFS_EXTENT_HELD	BIT(1)

/*
 * A stretch of a data stream, or of the hole before the next one. Unless
 * asked for with report, a mapped stretch of an encrypted volume names the
 * key it is read with and the number of the key's data unit at @logical.
 */
struct apfs_extent {
	u64 logical;
	u64 len;
	u64 addr;		/* device byte address, 0 for a hole */
	const struct apfs_key *key;	/* NULL for plaintext */
	u64 dun;
	u32 flags;		/* APFS_EXTENT_* */
};

/*
 * One directory entry, and the cookie that resumes the listing after it.
 * Returning false stops the listing.
 */
typedef bool (*apfs_dirent_fn)(void *ctx, const char *name, size_t len,
			       u64 ino, unsigned int type, u64 cookie);

int apfs_engine_open(struct apfs_dev *dev, u64 size,
		     const struct apfs_mount_args *args,
		     struct apfs_volume_info *info, struct apfs_engine **out);
void apfs_engine_close(struct apfs_engine *engine);
int apfs_engine_statfs(const struct apfs_engine *engine,
		       struct apfs_statfs *out);
int apfs_engine_sync(const struct apfs_engine *engine);
s64 apfs_engine_flush_idle(const struct apfs_engine *engine);
int apfs_engine_unmount(const struct apfs_engine *engine);
size_t apfs_engine_cache_count(const struct apfs_engine *engine);
size_t apfs_engine_cache_shrink(const struct apfs_engine *engine, size_t max);

int apfs_engine_inode(const struct apfs_engine *engine, u64 ino,
		      struct apfs_inode_attr *out);
ssize_t apfs_engine_readlink(const struct apfs_engine *engine, u64 ino,
			     char *buf, size_t len);
ssize_t apfs_engine_listxattr(const struct apfs_engine *engine, u64 ino,
			      bool hides_contents, bool include_trusted,
			      char *buf, size_t len);
ssize_t apfs_engine_getxattr(const struct apfs_engine *engine, u64 ino,
			     const char *name, size_t name_len,
			     void *buf, size_t len);
int apfs_engine_setattr(const struct apfs_engine *engine, u64 ino,
			const struct apfs_setattr *attr,
			struct apfs_inode_attr *out);
int apfs_engine_set_compressed(const struct apfs_engine *engine, u64 ino,
			       bool compress, struct apfs_time ctime,
			       struct apfs_inode_attr *out);
int apfs_engine_setxattr(const struct apfs_engine *engine, u64 ino,
			 const char *name, size_t name_len, const void *value,
			 size_t len, u32 flags, struct apfs_time ctime,
			 struct apfs_inode_attr *out);
int apfs_engine_removexattr(const struct apfs_engine *engine, u64 ino,
			    const char *name, size_t name_len,
			    struct apfs_time ctime,
			    struct apfs_inode_attr *out);
int apfs_engine_set_acl(const struct apfs_engine *engine, u64 ino,
			const char *name, size_t name_len, const void *value,
			size_t len, const struct apfs_setattr *attr);

int apfs_engine_lookup(const struct apfs_engine *engine, u64 dir,
		       const char *name, size_t len, u64 *ino, bool *exact);
int apfs_engine_readdir(const struct apfs_engine *engine, u64 dir, u64 cookie,
			const char *after, size_t after_len,
			apfs_dirent_fn emit, void *ctx);
bool apfs_engine_name_hash(const char *name, size_t len, bool fold, u32 *hash);
bool apfs_engine_name_eq(const char *a, size_t a_len, const char *b,
			 size_t b_len, bool fold);
int apfs_engine_create(const struct apfs_engine *engine, u64 dir,
		       const char *name, size_t len, const char *target,
		       size_t target_len, const struct apfs_new_inode *new,
		       struct apfs_inode_attr *out);
int apfs_engine_link(const struct apfs_engine *engine, u64 ino, u64 dir,
		     const char *name, size_t len, struct apfs_time time);
int apfs_engine_unlink(const struct apfs_engine *engine, u64 dir,
		       const char *name, size_t len, bool is_dir,
		       struct apfs_time time, bool *parked);
int apfs_engine_rename(const struct apfs_engine *engine, u64 from,
		       const char *from_name, size_t from_len, u64 to,
		       const char *to_name, size_t to_len, u32 flags,
		       struct apfs_time time, u64 *replaced, bool *parked);
int apfs_engine_reap(const struct apfs_engine *engine, u64 ino);

int apfs_engine_map(const struct apfs_engine *engine, u64 ino, u64 pos,
		    bool report, struct apfs_extent *out);
int apfs_engine_reader_open(const struct apfs_engine *engine, u64 ino,
			    struct apfs_reader **out);
ssize_t apfs_engine_reader_read(const struct apfs_engine *engine,
				struct apfs_reader *reader, u64 pos,
				void *buf, size_t len);
void apfs_engine_reader_close(struct apfs_reader *reader);

int apfs_engine_make_writable(const struct apfs_engine *engine, u64 ino,
			      struct apfs_inode_attr *out);
int apfs_engine_reserve(const struct apfs_engine *engine, u64 ino, u64 pos,
			u64 len);
void apfs_engine_unreserve(const struct apfs_engine *engine, u64 ino, u64 pos,
			   u64 len);
u64 apfs_engine_promised(const struct apfs_engine *engine, u64 ino);
int apfs_engine_writeback_map(const struct apfs_engine *engine, u64 ino,
			      u64 pos, u64 len, u64 limit,
			      struct apfs_extent *out);
int apfs_engine_written(const struct apfs_engine *engine, u64 ino, u64 pos,
			u64 len, u64 addr, u64 size,
			struct apfs_inode_attr *out);
void apfs_engine_release(const struct apfs_engine *engine, u64 addr, u64 len);
void apfs_engine_release_unused(const struct apfs_engine *engine, u64 ino,
				u64 pos, u64 addr, u64 len,
				bool restore_promised);
int apfs_engine_fallocate(const struct apfs_engine *engine, u64 ino, u32 mode,
			  u64 pos, u64 len, struct apfs_time time,
			  struct apfs_inode_attr *out);
s64 apfs_engine_clone(const struct apfs_engine *engine, u64 src, u64 src_pos,
		      u64 dst, u64 dst_pos, u64 len, struct apfs_time time,
		      struct apfs_inode_attr *out);

struct apfs_snap_info {
	u64 xid;
	u64 create_time;
	u64 change_time;
	u64 inum;
	u32 flags;
	u32 name_len;
	char name[256];
};

int apfs_engine_snapshot_create(const struct apfs_engine *engine,
				const char *name, size_t name_len);
int apfs_engine_snapshot_delete(const struct apfs_engine *engine,
				const char *name, size_t name_len);
int apfs_engine_snapshot_list(const struct apfs_engine *engine,
			      struct apfs_snap_info *out, u32 cap,
			      u32 *written_out, u32 *total_out);

int apfs_engine_owner_records(const struct apfs_engine *engine,
			      struct apfs_dev *dev, const u8 *volume,
			      const u8 *group, const u8 *user,
			      u8 *unlock, size_t *unlock_len,
			      u8 *key, size_t *key_len);

/* What the engine calls back into: dev.c. */
int apfs_dev_read(struct apfs_dev *dev, u64 offset, void *buf, size_t len);
int apfs_dev_write(struct apfs_dev *dev, u64 offset, const void *buf,
		   size_t len);
int apfs_dev_write_durable(struct apfs_dev *dev, u64 offset, const void *buf,
			   size_t len);
int apfs_dev_flush(struct apfs_dev *dev);
/* Many writes, all in flight at once; returns when every one has landed. */
struct apfs_dev_seg {
	u64 offset;
	const void *buf;
	size_t len;
};
int apfs_dev_write_many(struct apfs_dev *dev, const struct apfs_dev_seg *segs,
			size_t n);
/* Whole data units of @key, the first numbered @dun. */
int apfs_dev_read_crypt(struct apfs_dev *dev, const struct apfs_key *key,
			u64 offset, void *buf, size_t len, u64 dun);
int apfs_dev_write_crypt(struct apfs_dev *dev, const struct apfs_key *key,
			 u64 offset, const void *buf, size_t len, u64 dun);

/*
 * ... and crypto.c. The engine decides which key reads what and how its data
 * units are numbered; @unit is the size of the data unit each DUN counts. A
 * raw key is AES-XTS on the CPU. The Secure Enclave unwraps the others into
 * keys only the storage controller can use, and refuses a wrong secret with
 * -EACCES, -EPERM or -EKEYREJECTED.
 */
int apfs_key_raw(struct apfs_dev *dev, const u8 *bytes, size_t len, u32 unit,
		 struct apfs_key **out);
int apfs_sep_media_key(struct apfs_dev *dev, const u8 *wrapped, size_t len,
		       u32 class, u32 unit, struct apfs_key **out);
int apfs_sep_volume_key(struct apfs_dev *dev, const u8 *secret,
			size_t secret_len, const u8 *record, size_t record_len,
			const u8 *wrapped, size_t wrapped_len, u32 unit,
			struct apfs_key **out);
int apfs_sep_file_key(struct apfs_dev *dev, const u8 *volume_uuid, u32 class,
		      const u8 *ekwk, size_t ekwk_len, const u8 *ek,
		      size_t ek_len, u32 unit, struct apfs_key **out);
int apfs_sep_new_file_key(struct apfs_dev *dev, const u8 *volume_uuid,
			  u32 class, u64 crypto_id, u16 key_revision, u32 unit,
			  u8 *ekwk, size_t *ekwk_len, u8 *ek, size_t *ek_len,
			  struct apfs_key **out);
int apfs_sep_load_class_keys(const u8 *volume_uuid, const u8 *secret,
			     size_t secret_len, const u8 *record,
			     size_t record_len, const u8 *wrapped,
			     size_t wrapped_len);
int apfs_sep_unload_class_keys(const u8 *volume_uuid, const u8 *wrapped,
			       size_t wrapped_len);
void apfs_key_free(struct apfs_key *key);

#endif /* _APFS_ENGINE_H */
