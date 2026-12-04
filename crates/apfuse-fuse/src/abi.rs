// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The `/dev/fuse` wire format.
//!
//! Structures mirror `include/uapi/linux/fuse.h`. Only the parts this server
//! uses are declared, and each is fixed-size and little-endian on every
//! architecture Linux supports FUSE on, so they are read and written in place.

#![allow(dead_code)]

pub const FUSE_KERNEL_VERSION: u32 = 7;
/// Highest minor this server implements. The kernel negotiates down.
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 45;

pub const FUSE_ROOT_ID: u64 = 1;

pub mod opcode {
    pub const LOOKUP: u32 = 1;
    pub const FORGET: u32 = 2;
    pub const GETATTR: u32 = 3;
    pub const SETATTR: u32 = 4;
    pub const READLINK: u32 = 5;
    pub const SYMLINK: u32 = 6;
    pub const MKNOD: u32 = 8;
    pub const MKDIR: u32 = 9;
    pub const UNLINK: u32 = 10;
    pub const RMDIR: u32 = 11;
    pub const RENAME: u32 = 12;
    pub const LINK: u32 = 13;
    pub const OPEN: u32 = 14;
    pub const READ: u32 = 15;
    pub const WRITE: u32 = 16;
    pub const STATFS: u32 = 17;
    pub const RELEASE: u32 = 18;
    pub const FSYNC: u32 = 20;
    pub const SETXATTR: u32 = 21;
    pub const GETXATTR: u32 = 22;
    pub const LISTXATTR: u32 = 23;
    pub const REMOVEXATTR: u32 = 24;
    pub const FLUSH: u32 = 25;
    pub const INIT: u32 = 26;
    pub const OPENDIR: u32 = 27;
    pub const READDIR: u32 = 28;
    pub const RELEASEDIR: u32 = 29;
    pub const FSYNCDIR: u32 = 30;
    pub const ACCESS: u32 = 34;
    pub const CREATE: u32 = 35;
    pub const INTERRUPT: u32 = 36;
    pub const DESTROY: u32 = 38;
    pub const BATCH_FORGET: u32 = 42;
    pub const FALLOCATE: u32 = 43;
    pub const READDIRPLUS: u32 = 44;
    pub const RENAME2: u32 = 45;
    pub const LSEEK: u32 = 46;
    pub const COPY_FILE_RANGE: u32 = 47;
    pub const SYNCFS: u32 = 50;
    pub const STATX: u32 = 52;

    /// Name for a histogram; unknown numbers print as themselves.
    pub fn name(op: u32) -> String {
        match op {
            LOOKUP => "lookup".into(),
            FORGET => "forget".into(),
            GETATTR => "getattr".into(),
            SETATTR => "setattr".into(),
            READLINK => "readlink".into(),
            OPEN => "open".into(),
            READ => "read".into(),
            WRITE => "write".into(),
            STATFS => "statfs".into(),
            RELEASE => "release".into(),
            FSYNC => "fsync".into(),
            GETXATTR => "getxattr".into(),
            LISTXATTR => "listxattr".into(),
            FLUSH => "flush".into(),
            INIT => "init".into(),
            OPENDIR => "opendir".into(),
            READDIR => "readdir".into(),
            RELEASEDIR => "releasedir".into(),
            ACCESS => "access".into(),
            INTERRUPT => "interrupt".into(),
            BATCH_FORGET => "batch_forget".into(),
            READDIRPLUS => "readdirplus".into(),
            LSEEK => "lseek".into(),
            STATX => "statx".into(),
            other => format!("op{other}"),
        }
    }
}

pub mod init_flag {
    pub const ASYNC_READ: u32 = 1 << 0;
    pub const POSIX_LOCKS: u32 = 1 << 1;
    pub const ATOMIC_O_TRUNC: u32 = 1 << 3;
    pub const EXPORT_SUPPORT: u32 = 1 << 4;
    pub const BIG_WRITES: u32 = 1 << 5;
    pub const DONT_MASK: u32 = 1 << 6;
    pub const SPLICE_WRITE: u32 = 1 << 7;
    pub const SPLICE_MOVE: u32 = 1 << 8;
    pub const SPLICE_READ: u32 = 1 << 9;
    pub const AUTO_INVAL_DATA: u32 = 1 << 12;
    pub const DO_READDIRPLUS: u32 = 1 << 13;
    pub const READDIRPLUS_AUTO: u32 = 1 << 14;
    pub const ASYNC_DIO: u32 = 1 << 15;
    pub const WRITEBACK_CACHE: u32 = 1 << 16;
    pub const NO_OPEN_SUPPORT: u32 = 1 << 17;
    pub const PARALLEL_DIROPS: u32 = 1 << 18;
    pub const HANDLE_KILLPRIV: u32 = 1 << 19;
    pub const HANDLE_KILLPRIV_V2: u32 = 1 << 28;
    pub const POSIX_ACL: u32 = 1 << 20;
    pub const CACHE_SYMLINKS: u32 = 1 << 23;
    pub const NO_OPENDIR_SUPPORT: u32 = 1 << 24;
    pub const EXPLICIT_INVAL_DATA: u32 = 1 << 25;
    pub const MAX_PAGES: u32 = 1 << 22;
}

pub mod open_flag {
    pub const DIRECT_IO: u32 = 1;
    /// Serve reads from the page cache rather than calling through each time.
    pub const KEEP_CACHE: u32 = 1 << 1;
    pub const CACHE_DIR: u32 = 1 << 3;
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct InHeader {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub total_extlen: u16,
    pub padding: u16,
}
pub const IN_HEADER_LEN: usize = 40;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct OutHeader {
    pub len: u32,
    pub error: i32,
    pub unique: u64,
}
pub const OUT_HEADER_LEN: usize = 16;

/// The smallest buffer the kernel will accept for a request, and the floor on
/// a ring entry's payload.
pub const FUSE_MIN_READ_BUFFER: usize = 8192;

/// Bit 41 of the negotiated flags, which is bit 9 of the second word: the
/// filesystem can take its requests through an io_uring.
pub const DIRECT_IO_ALLOW_MMAP_2: u32 = 1 << 4;
pub const OVER_IO_URING_2: u32 = 1 << 9;

/// Says the second word of flags means something, without which the kernel
/// does not read it.
pub const INIT_EXT: u32 = 1 << 30;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct Attr {
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atimensec: u32,
    pub mtimensec: u32,
    pub ctimensec: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub blksize: u32,
    pub flags: u32,
}
pub const ATTR_LEN: usize = 88;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct EntryOut {
    pub nodeid: u64,
    pub generation: u64,
    pub entry_valid: u64,
    pub attr_valid: u64,
    pub entry_valid_nsec: u32,
    pub attr_valid_nsec: u32,
    pub attr: Attr,
}
pub const ENTRY_OUT_LEN: usize = 128;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct AttrOut {
    pub attr_valid: u64,
    pub attr_valid_nsec: u32,
    pub dummy: u32,
    pub attr: Attr,
}
pub const ATTR_OUT_LEN: usize = 104;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct InitIn {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct InitOut {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
    pub max_background: u16,
    pub congestion_threshold: u16,
    pub max_write: u32,
    pub time_gran: u32,
    pub max_pages: u16,
    pub map_alignment: u16,
    pub flags2: u32,
    pub unused: [u32; 7],
}
pub const INIT_OUT_LEN: usize = 64;

/// A time as `statx` carries it.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct SxTime {
    pub sec: i64,
    pub nsec: u32,
    pub reserved: i32,
}

/// What `statx(2)` asks for and this answers with.
///
/// The one thing it carries that `fuse_attr` cannot is the time the file was
/// made, which macOS records in every inode and this driver keeps.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct Statx {
    pub mask: u32,
    pub blksize: u32,
    pub attributes: u64,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub spare0: u16,
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub attributes_mask: u64,
    pub atime: SxTime,
    pub btime: SxTime,
    pub ctime: SxTime,
    pub mtime: SxTime,
    pub rdev_major: u32,
    pub rdev_minor: u32,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub spare2: [u64; 14],
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct StatxIn {
    pub getattr_flags: u32,
    pub reserved: u32,
    pub fh: u64,
    pub sx_flags: u32,
    pub sx_mask: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct StatxOut {
    pub attr_valid: u64,
    pub attr_valid_nsec: u32,
    pub flags: u32,
    pub spare: [u64; 2],
    pub stat: Statx,
}

/// The fields `statx` names, of which this can answer all the basic ones and
/// the creation time.
pub mod statx {
    pub const TYPE: u32 = 0x0001;
    pub const MODE: u32 = 0x0002;
    pub const NLINK: u32 = 0x0004;
    pub const UID: u32 = 0x0008;
    pub const GID: u32 = 0x0010;
    pub const ATIME: u32 = 0x0020;
    pub const MTIME: u32 = 0x0040;
    pub const CTIME: u32 = 0x0080;
    pub const INO: u32 = 0x0100;
    pub const SIZE: u32 = 0x0200;
    pub const BLOCKS: u32 = 0x0400;
    pub const BASIC_STATS: u32 = 0x07ff;
    pub const BTIME: u32 = 0x0800;
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct OpenIn {
    pub flags: u32,
    pub open_flags: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct OpenOut {
    pub fh: u64,
    pub open_flags: u32,
    pub backing_id: i32,
}
pub const OPEN_OUT_LEN: usize = 16;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct ReadIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub read_flags: u32,
    pub lock_owner: u64,
    pub flags: u32,
    pub padding: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct ReleaseIn {
    pub fh: u64,
    pub flags: u32,
    pub release_flags: u32,
    pub lock_owner: u64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct GetattrIn {
    pub getattr_flags: u32,
    pub dummy: u32,
    pub fh: u64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct GetxattrIn {
    pub size: u32,
    pub padding: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct GetxattrOut {
    pub size: u32,
    pub padding: u32,
}
pub const GETXATTR_OUT_LEN: usize = 8;

/// Which fields of a `setattr` the kernel actually set.
pub mod fattr {
    pub const MODE: u32 = 1 << 0;
    pub const UID: u32 = 1 << 1;
    pub const GID: u32 = 1 << 2;
    pub const SIZE: u32 = 1 << 3;
    pub const ATIME: u32 = 1 << 4;
    pub const MTIME: u32 = 1 << 5;
    pub const ATIME_NOW: u32 = 1 << 7;
    pub const MTIME_NOW: u32 = 1 << 8;
    pub const CTIME: u32 = 1 << 10;
    /// Set alongside a change that has to drop set-user-ID and set-group-ID,
    /// when the filesystem said it would do that itself.
    pub const KILL_SUIDGID: u32 = 1 << 11;
}

/// Flags on a write request.
pub mod write_flag {
    /// The write has to drop set-user-ID and set-group-ID from the file.
    ///
    /// Only sent once the filesystem has agreed to `HANDLE_KILLPRIV_V2`;
    /// without that the kernel asks for `security.capability` before every
    /// write instead, which is a round trip per file written.
    pub const KILL_SUIDGID: u32 = 1 << 2;
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct SetattrIn {
    pub valid: u32,
    pub padding: u32,
    pub fh: u64,
    pub size: u64,
    pub lock_owner: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atimensec: u32,
    pub mtimensec: u32,
    pub ctimensec: u32,
    pub mode: u32,
    pub unused4: u32,
    pub uid: u32,
    pub gid: u32,
    pub unused5: u32,
}
pub const SETATTR_IN_LEN: usize = 88;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct MknodIn {
    pub mode: u32,
    pub rdev: u32,
    pub umask: u32,
    pub padding: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct MkdirIn {
    pub mode: u32,
    pub umask: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct RenameIn {
    pub newdir: u64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct Rename2In {
    pub newdir: u64,
    pub flags: u32,
    pub padding: u32,
}

/// `renameat2` flags the kernel may pass through.
pub mod rename_flag {
    pub const NOREPLACE: u32 = 1 << 0;
    pub const EXCHANGE: u32 = 1 << 1;
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct LinkIn {
    pub oldnodeid: u64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct WriteIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub write_flags: u32,
    pub lock_owner: u64,
    pub flags: u32,
    pub padding: u32,
}
pub const WRITE_IN_LEN: usize = 40;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct WriteOut {
    pub size: u32,
    pub padding: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct CreateIn {
    pub flags: u32,
    pub mode: u32,
    pub umask: u32,
    pub padding: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct SetxattrIn {
    pub size: u32,
    pub flags: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct CopyFileRangeIn {
    pub fh_in: u64,
    pub off_in: u64,
    pub nodeid_out: u64,
    pub fh_out: u64,
    pub off_out: u64,
    pub len: u64,
    pub flags: u64,
}
pub const COPY_FILE_RANGE_IN_LEN: usize = 56;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct FallocateIn {
    pub fh: u64,
    pub offset: u64,
    pub length: u64,
    pub mode: u32,
    pub padding: u32,
}

/// `fallocate` modes the kernel may ask for.
pub mod falloc {
    pub const KEEP_SIZE: u32 = 0x01;
    pub const PUNCH_HOLE: u32 = 0x02;
    pub const ZERO_RANGE: u32 = 0x10;
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct LseekIn {
    pub fh: u64,
    pub offset: u64,
    pub whence: u32,
    pub padding: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct LseekOut {
    pub offset: u64,
}

/// The two `lseek(2)` whences a filesystem has to answer for itself.
pub mod seek {
    pub const DATA: u32 = 3;
    pub const HOLE: u32 = 4;
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct ForgetIn {
    pub nlookup: u64,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct AccessIn {
    pub mask: u32,
    pub padding: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct Kstatfs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub frsize: u32,
    pub padding: u32,
    pub spare: [u32; 6],
}
pub const KSTATFS_LEN: usize = 80;

/// Header of one `readdir` entry; the name follows, padded to eight bytes.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct Dirent {
    pub ino: u64,
    pub off: u64,
    pub namelen: u32,
    pub ty: u32,
}
pub const DIRENT_LEN: usize = 24;

#[inline]
pub const fn dirent_size(namelen: usize) -> usize {
    (DIRENT_LEN + namelen).next_multiple_of(8)
}

/// The kernel lays these out; a mismatch would silently misread every request.
const _: () = {
    assert!(size_of::<InHeader>() == IN_HEADER_LEN);
    assert!(size_of::<OutHeader>() == OUT_HEADER_LEN);
    assert!(size_of::<Attr>() == ATTR_LEN);
    assert!(size_of::<EntryOut>() == ENTRY_OUT_LEN);
    assert!(size_of::<AttrOut>() == ATTR_OUT_LEN);
    assert!(size_of::<InitOut>() == INIT_OUT_LEN);
    assert!(size_of::<OpenOut>() == OPEN_OUT_LEN);
    assert!(size_of::<GetxattrOut>() == GETXATTR_OUT_LEN);
    assert!(size_of::<Kstatfs>() == KSTATFS_LEN);
    assert!(size_of::<Dirent>() == DIRENT_LEN);
    assert!(size_of::<ReadIn>() == 40);
    assert!(size_of::<SetattrIn>() == SETATTR_IN_LEN);
    assert!(size_of::<MknodIn>() == 16);
    assert!(size_of::<MkdirIn>() == 8);
    assert!(size_of::<RenameIn>() == 8);
    assert!(size_of::<Rename2In>() == 16);
    assert!(size_of::<LinkIn>() == 8);
    assert!(size_of::<WriteIn>() == WRITE_IN_LEN);
    assert!(size_of::<WriteOut>() == 8);
    assert!(size_of::<CreateIn>() == 16);
    assert!(size_of::<SetxattrIn>() == 8);
    assert!(size_of::<FallocateIn>() == 32);
    assert!(size_of::<LseekIn>() == 24);
    assert!(size_of::<SxTime>() == 16);
    assert!(size_of::<Statx>() == 256);
    assert!(size_of::<StatxIn>() == 24);
    assert!(size_of::<StatxOut>() == 288);
    assert!(size_of::<LseekOut>() == 8);
    assert!(size_of::<CopyFileRangeIn>() == COPY_FILE_RANGE_IN_LEN);
};

/// Messages the filesystem sends without being asked. The code goes in the
/// reply header's `error` field, with `unique` zero.
pub mod notify {
    /// Forget a name the kernel has cached in a directory.
    pub const INVAL_ENTRY: i32 = 3;
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct NotifyInvalEntryOut {
    pub parent: u64,
    pub namelen: u32,
    pub flags: u32,
}
pub const NOTIFY_INVAL_ENTRY_OUT_LEN: usize = 16;
// SAFETY: integers only, no padding — the assertion below proves the size.
unsafe impl crate::pod::Plain for NotifyInvalEntryOut {}
const _: () = assert!(size_of::<NotifyInvalEntryOut>() == NOTIFY_INVAL_ENTRY_OUT_LEN);

/// A batch of inodes the kernel is done with.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct BatchForgetIn {
    pub count: u32,
    pub dummy: u32,
}
// SAFETY: two integers, no padding.
unsafe impl crate::pod::Plain for BatchForgetIn {}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct ForgetOne {
    pub nodeid: u64,
    pub nlookup: u64,
}
// SAFETY: two integers, no padding.
unsafe impl crate::pod::Plain for ForgetOne {}
