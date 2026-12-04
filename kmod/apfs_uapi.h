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

#endif /* _APFS_UAPI_H */
