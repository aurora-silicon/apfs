/* SPDX-License-Identifier: GPL-2.0-only WITH Linux-syscall-note */
/*
 * Userspace ioctl interface for the APFS filesystem.
 */
#ifndef _APFS_UAPI_H
#define _APFS_UAPI_H

#include <linux/ioctl.h>
#include <linux/types.h>

#define APFS_IOCTL_MAGIC	'A'
#define APFS_SNAP_NAME_MAX	255

struct apfs_ioctl_snap_name {
	__u32 flags;		/* must be 0 */
	__u32 reserved;		/* must be 0 */
	char name[APFS_SNAP_NAME_MAX + 1];	/* NUL-terminated UTF-8 */
};

struct apfs_ioctl_snap_info {
	__u64 xid;
	__u64 create_time;	/* nanoseconds since Unix epoch */
	__u64 change_time;	/* nanoseconds since Unix epoch */
	__u64 inum;
	__u32 flags;
	__u32 reserved;
	char name[APFS_SNAP_NAME_MAX + 1];	/* NUL-terminated UTF-8 */
};

struct apfs_ioctl_snap_list {
	__u32 count;		/* in: capacity of entries[]; out: written */
	__u32 total;		/* out: total snapshots on the volume */
	__u64 reserved;		/* must be 0 */
	struct apfs_ioctl_snap_info entries[];
};

/*
 * APFS_IOC_SNAP_CREATE and APFS_IOC_SNAP_DELETE are input-only: failures
 * before checkpoint publication leave no snapshot created or deleted. If a
 * read error occurs while adopting a just-published checkpoint, remount
 * (reopen) the volume before calling APFS_IOC_SNAP_LIST to observe the
 * committed state; APFS_IOC_SNAP_LIST also returns snapshot XIDs.
 */
#define APFS_IOC_SNAP_CREATE	_IOW(APFS_IOCTL_MAGIC, 1, struct apfs_ioctl_snap_name)
#define APFS_IOC_SNAP_DELETE	_IOW(APFS_IOCTL_MAGIC, 2, struct apfs_ioctl_snap_name)
#define APFS_IOC_SNAP_LIST	_IOWR(APFS_IOCTL_MAGIC, 3, struct apfs_ioctl_snap_list)

/*
 * APFS_IOC_OWNER_RECORDS: for the Linux owner proof that creates a new stub's
 * boot policy (apple-sep's /dev/sep-pnon). On a file of any mounted volume of a
 * container with the Secure Enclave's keybag, read one user's unlock record and
 * the wrapped key of a volume of that container, both still wrapped. No password
 * is sent and nothing a password protects is unwrapped. Root only (effective
 * uid 0 and CAP_SYS_ADMIN); works on a read-only mount and writes nothing.
 *
 * group must be the volume's own volume group, all zero for a volume in none. unlock_len and
 * key_len give the room at unlock and key; on return they hold the lengths.
 * When either room is too small nothing is copied and the call fails with
 * EOVERFLOW, the needed lengths written back. A volume, group or user this
 * container does not hold, or a volume no password protects, is ENOKEY,
 * whichever it was. Any other error says the records could not be read, not
 * that there are none. flags and reserved must be 0.
 */
#define APFS_OWNER_RECORD_MAX	4096U

struct apfs_ioctl_owner_records {
	__u8 volume[16];
	__u8 group[16];
	__u8 user[16];
	__u32 flags;		/* must be 0 */
	__u32 reserved;		/* must be 0 */
	__u32 unlock_len;	/* in: room at unlock; out: length */
	__u32 key_len;		/* in: room at key; out: length */
	__u64 unlock;		/* user pointer */
	__u64 key;		/* user pointer */
};

#define APFS_IOC_OWNER_RECORDS	_IOWR(APFS_IOCTL_MAGIC, 4, struct apfs_ioctl_owner_records)

/*
 * /dev/apfs-keys: the Secure Enclave steps of giving a container made on
 * Linux an encrypted volume. The APFS structures are the caller's to build;
 * this device only makes keys and moves whole blocks through them. Root only
 * (CAP_SYS_ADMIN).
 *
 * APFS_IOC_KEYS_NEW makes a key: kind VOLUME, the key of a new volume with
 * no FileVault user, bound to uuid (the volume's), returned as the record its
 * container keybag keeps (tag 2); kind MEDIA, the media key of a new
 * container (uuid = the container's), returned wrapped as its media keybag
 * keeps it (40 bytes). APFS_IOC_KEYS_RETIRE retires the key of a volume that
 * is not made after all or is deleted (kind VOLUME, uuid = the volume's,
 * key/len = its record). It fails with ENOENT when the enclave no longer
 * knows the record and with EBUSY while the volume is mounted.
 *
 * APFS_IOC_KEYS_READ and APFS_IOC_KEYS_WRITE read or write len bytes at
 * offset of the block device fd through a key: kind MEDIA (key = the 40-byte
 * wrapped media key) or VOLUME (key = the volume key record, uuid = the
 * volume's). Every 4096-byte block is ciphered under its own block number,
 * as APFS does for keybags and nodes. offset and len are multiples of 4096,
 * len at most 1 MiB. fd must hold the device exclusively (opened with
 * O_EXCL), so that nothing has it mounted. flags must be 0.
 */
#define APFS_KEYS_VOLUME	1
#define APFS_KEYS_MEDIA		2
#define APFS_KEYS_KEY_MAX	528U
#define APFS_KEYS_IO_MAX	(1U << 20)

struct apfs_ioctl_keys_new {
	__u32 kind;
	__u32 len;		/* out for NEW, in for RETIRE */
	__u8 uuid[16];
	__u8 key[APFS_KEYS_KEY_MAX];
};

struct apfs_ioctl_keys_io {
	__s32 fd;
	__u32 kind;
	__u32 key_len;
	__u32 flags;		/* must be 0 */
	__u8 uuid[16];
	__u64 key;		/* user pointer */
	__u64 offset;		/* bytes */
	__u64 len;		/* bytes */
	__u64 buf;		/* user pointer */
};

#define APFS_IOC_KEYS_NEW	_IOWR(APFS_IOCTL_MAGIC, 0x20, struct apfs_ioctl_keys_new)
#define APFS_IOC_KEYS_RETIRE	_IOW(APFS_IOCTL_MAGIC, 0x21, struct apfs_ioctl_keys_new)
#define APFS_IOC_KEYS_READ	_IOW(APFS_IOCTL_MAGIC, 0x22, struct apfs_ioctl_keys_io)
#define APFS_IOC_KEYS_WRITE	_IOW(APFS_IOCTL_MAGIC, 0x23, struct apfs_ioctl_keys_io)

#endif /* _APFS_UAPI_H */
