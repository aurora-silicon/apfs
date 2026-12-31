// SPDX-License-Identifier: GPL-2.0-only
//! Inodes: their attributes, symbolic link targets and extended attributes,
//! and the changes the VFS makes to them.

use core::ffi::c_void;

use apfuse_core::timestamp;
use apfuse_core::xfield::ApfsDevice;
use apfuse_fs::decmpfs::{self, UF_COMPRESSED};
use apfuse_fs::ops::SetAttr as Changes;
use apfuse_fs::session::Edit;
use apfuse_fs::txn::Transaction;
use apfuse_fs::volume::{Reader, View};
use apfuse_fs::write::VolumeWriter;
use apfuse_fs::xattr::{self, Visibility};

use crate::errno::{Errno, KResult, count, status};
use crate::mount::Engine;

/// The BSD file flags the kernel has an equivalent for.
const UF_NODUMP: u32 = 0x0000_0001;
const UF_IMMUTABLE: u32 = 0x0000_0002;
const UF_APPEND: u32 = 0x0000_0004;
const SF_IMMUTABLE: u32 = 0x0002_0000;
const SF_APPEND: u32 = 0x0004_0000;

/// The contents are in an attribute macOS compressed them into, and are read
/// through the engine's decoder rather than mapped.
const INODE_COMPRESSED: u32 = 1 << 0;
const INODE_IMMUTABLE: u32 = 1 << 1;
const INODE_APPEND: u32 = 1 << 2;
const INODE_NODUMP: u32 = 1 << 3;
/// macOS keeps the attributes holding a compressed file's contents to itself
/// (`UF_COMPRESSED`): listing the file's attributes leaves them out.
const INODE_HIDES_CONTENTS: u32 = 1 << 4;
/// The inode has no extended attributes at all, so listing or reading one
/// needs no walk of the tree. Only ever set from what was just read; a change
/// to the inode's attributes hands back attributes that say it again.
pub(crate) const INODE_NO_XATTRS: u32 = 1 << 5;
/// The regular file is neither compressed nor sharing its data stream with
/// another inode, so the page cache may write or map it without asking the
/// engine to expand or unshare it first.
const INODE_WRITABLE: u32 = 1 << 6;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Time {
    sec: i64,
    nsec: u32,
}

impl Time {
    fn of(word: u64) -> Self {
        let (sec, nsec) = timestamp::decode(word);
        Self { sec, nsec }
    }

    /// The APFS timestamp for a time the VFS chose.
    pub(crate) fn stamp(self) -> KResult<u64> {
        if self.nsec >= timestamp::NANOS_PER_SECOND {
            return Err(Errno::INVAL);
        }
        Ok(timestamp::encode(self.sec, self.nsec))
    }
}

/// Everything `iget` fills a Linux inode with.
#[repr(C)]
pub struct InodeAttr {
    ino: u64,
    /// The data stream holding the contents, which hard links and clones
    /// share with other inodes.
    stream: u64,
    size: u64,
    /// 512-byte units, as `st_blocks` counts.
    blocks: u64,
    atime: Time,
    mtime: Time,
    ctime: Time,
    btime: Time,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    /// Device number in the kernel's `new_encode_dev` form.
    rdev: u32,
    generation: u32,
    pub(crate) flags: u32,
}

/// Which of [`SetAttr`]'s fields to apply.
const SET_MODE: u32 = 1 << 0;
const SET_UID: u32 = 1 << 1;
const SET_GID: u32 = 1 << 2;
const SET_FLAGS: u32 = 1 << 3;
const SET_ATIME: u32 = 1 << 4;
const SET_MTIME: u32 = 1 << 5;
const SET_CTIME: u32 = 1 << 6;
const SET_SIZE: u32 = 1 << 7;

/// Attributes the VFS changes, those `valid` names.
#[repr(C)]
pub struct SetAttr {
    valid: u32,
    /// The new length, which the page cache has already cut the file's
    /// cached bytes to.
    size: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    /// `INODE_IMMUTABLE`, `INODE_APPEND` and `INODE_NODUMP`.
    flags: u32,
    atime: Time,
    mtime: Time,
    ctime: Time,
}

impl SetAttr {
    /// The time the change happens at: its new ctime, which the VFS sets on
    /// every change it makes.
    pub(crate) fn time(&self) -> KResult<u64> {
        if self.valid & SET_CTIME == 0 {
            return Err(Errno::INVAL);
        }
        self.ctime.stamp()
    }

    /// The engine's form of the change. BSD flags are left to
    /// [`apply`](Self::apply), which knows what the inode has already.
    fn changes(&self) -> KResult<Changes> {
        let when = |bit: u32, t: Time| (self.valid & bit != 0).then(|| t.stamp()).transpose();
        Ok(Changes {
            mode: (self.valid & SET_MODE != 0).then_some(self.mode as u16),
            uid: (self.valid & SET_UID != 0).then_some(self.uid),
            gid: (self.valid & SET_GID != 0).then_some(self.gid),
            bsd_flags: None,
            atime: when(SET_ATIME, self.atime)?,
            mtime: when(SET_MTIME, self.mtime)?,
            ctime: when(SET_CTIME, self.ctime)?,
            crtime: None,
        })
    }

    /// Make `changes`, this change in the engine's form, to inode `ino`.
    fn apply(
        &self,
        w: &mut VolumeWriter,
        txn: &mut Transaction,
        ino: u64,
        mut changes: Changes,
    ) -> apfuse_core::Result<()> {
        if self.valid & SET_FLAGS != 0 {
            let bsd = w.reader(txn).inode_required(ino)?.val().bsd_flags;
            changes.bsd_flags = Some(bsd_flags(bsd, self.flags));
        }
        w.setattr(txn, ino, &changes).map(|_| ())
    }
}

/// The BSD flags an inode with `bsd` takes for the Linux flags `flags`.
///
/// Setting a Linux flag takes the system variant, which as on Linux only
/// a privileged task may clear; clearing one clears the owner's too. The
/// flags Linux has no word for are left as they are.
fn bsd_flags(bsd: u32, flags: u32) -> u32 {
    let mut out = bsd;
    for (linux, user, system) in [
        (INODE_IMMUTABLE, UF_IMMUTABLE, SF_IMMUTABLE),
        (INODE_APPEND, UF_APPEND, SF_APPEND),
    ] {
        if flags & linux == 0 {
            out &= !(user | system);
        } else if out & (user | system) == 0 {
            out |= system;
        }
    }
    if flags & INODE_NODUMP != 0 {
        out |= UF_NODUMP;
    } else {
        out &= !UF_NODUMP;
    }
    out
}

/// The attributes of inode `ino` as `vol` has it.
pub(crate) fn attr_of<V: View>(vol: &Reader<V>, ino: u64) -> KResult<InodeAttr> {
    let (inode, xattrs) = vol.inode_with_xattr_hint(ino)?.ok_or(Errno::NOENT)?;
    let mut attr = attr_of_inode(vol, ino, &inode)?;
    if xattrs == Some(false) {
        attr.flags |= INODE_NO_XATTRS;
    }
    Ok(attr)
}

/// The attributes of an inode already in hand.
pub(crate) fn attr_of_inode<V: View>(
    vol: &Reader<V>,
    ino: u64,
    inode: &apfuse_fs::inode::Inode,
) -> KResult<InodeAttr> {
    let stat = vol.stat(inode)?;
    let val = inode.val();
    let mode = u32::from(stat.mode);
    let rdev = match mode & 0o170000 {
        0o020000 | 0o060000 => ApfsDevice(stat.rdev).to_linux().ok_or(Errno::OVERFLOW)?,
        _ => 0,
    };
    let bsd = val.bsd_flags;
    let mut flags = 0;
    // The same test the decoder makes before it looks for a header.
    if val.is_reg() && inode.size() == 0 && bsd & UF_COMPRESSED != 0 {
        flags |= INODE_COMPRESSED;
    }
    if bsd & UF_COMPRESSED != 0 {
        flags |= INODE_HIDES_CONTENTS;
    }
    if bsd & (UF_IMMUTABLE | SF_IMMUTABLE) != 0 {
        flags |= INODE_IMMUTABLE;
    }
    if bsd & (UF_APPEND | SF_APPEND) != 0 {
        flags |= INODE_APPEND;
    }
    if bsd & UF_NODUMP != 0 {
        flags |= INODE_NODUMP;
    }
    if val.is_reg() && flags & INODE_COMPRESSED == 0 {
        let exclusive = match vol.dstream_refcount(val.private_id) {
            Ok(1) | Err(apfuse_core::Error::NoMapping { .. }) => true,
            Ok(_) => false,
            Err(e) => return Err(e.into()),
        };
        if exclusive {
            flags |= INODE_WRITABLE;
        }
    }
    if stat.size > i64::MAX as u64 {
        return Err(Errno::FSCORRUPTED);
    }
    Ok(InodeAttr {
        ino,
        stream: val.private_id,
        size: stat.size,
        blocks: stat.allocated.div_ceil(512),
        atime: Time::of(stat.atime),
        mtime: Time::of(stat.mtime),
        ctime: Time::of(stat.ctime),
        btime: Time::of(stat.crtime),
        mode,
        nlink: stat.nlink,
        uid: stat.uid,
        gid: stat.gid,
        rdev,
        generation: val.write_generation_counter,
        flags,
    })
}

/// Refuse to change an attribute macOS keeps to itself.
pub(crate) fn writable_xattr(name: &[u8]) -> KResult<()> {
    if name.len() > xattr::XATTR_NAME_MAX {
        return Err(Errno::RANGE);
    }
    match xattr::visibility(name) {
        Visibility::Public => Ok(()),
        Visibility::Hidden | Visibility::Denied => Err(Errno::PERM),
    }
}

impl Engine {
    fn inode_attr(&self, ino: u64) -> KResult<InodeAttr> {
        attr_of(&self.session.read().volume(), ino)
    }

    fn readlink(&self, ino: u64, out: &mut [u8]) -> KResult<usize> {
        let target = self
            .session
            .read()
            .volume()
            .readlink(ino)?
            .ok_or(Errno::FSCORRUPTED)?;
        let dst = out.get_mut(..target.len()).ok_or(Errno::FSCORRUPTED)?;
        dst.copy_from_slice(&target);
        Ok(target.len())
    }

    /// Names NUL-terminated one after another, as `listxattr` returns them,
    /// leaving out those macOS keeps to itself (and `trusted.*` when the
    /// caller lacks `CAP_SYS_ADMIN`). An empty `out` asks only how much room
    /// they take.
    fn listxattr(
        &self,
        ino: u64,
        hides_contents: bool,
        include_trusted: bool,
        out: &mut [u8],
    ) -> KResult<usize> {
        let mut used = 0;
        let mut fits = true;
        self.session.read().volume().xattr_list_known(ino, hides_contents, |name| {
            if !include_trusted && name.starts_with(b"trusted.") {
                return true;
            }
            let end = used + name.len() + 1;
            match out.get_mut(used..end) {
                Some(dst) => {
                    dst[..name.len()].copy_from_slice(name);
                    dst[name.len()] = 0;
                }
                None => fits = false,
            }
            used = end;
            true
        })?;
        if !out.is_empty() && !fits {
            return Err(Errno::RANGE);
        }
        Ok(used)
    }

    /// One attribute's value, by the rules macOS applies to who may see it.
    /// An empty `out` asks only for the value's length.
    fn getxattr(&self, ino: u64, name: &[u8], out: &mut [u8]) -> KResult<usize> {
        match xattr::visibility(name) {
            Visibility::Public => {}
            Visibility::Hidden => return Err(Errno::NODATA),
            Visibility::Denied => return Err(Errno::PERM),
        }
        let held = self.session.read();
        let vol = held.volume();
        if decmpfs::holds_contents(name) && vol.is_compressed(ino)? {
            return Err(Errno::NODATA);
        }
        let len = vol.xattr(ino, name)?.ok_or(Errno::NODATA)?.len();
        if len > xattr::XATTR_MAX_SIZE {
            return Err(Errno::FSCORRUPTED);
        }
        let len = usize::try_from(len).map_err(|_| Errno::FSCORRUPTED)?;
        if out.is_empty() {
            return Ok(len);
        }
        let dst = out.get_mut(..len).ok_or(Errno::RANGE)?;
        if vol.xattr_read_at(ino, name, 0, dst)? != len {
            return Err(Errno::IO);
        }
        Ok(len)
    }

    fn setattr(&self, ino: u64, attr: &SetAttr) -> KResult<InodeAttr> {
        let changes = attr.changes()?;
        let resize = attr.valid & SET_SIZE != 0;
        let edit = if resize {
            Edit::SetSize {
                inode: ino,
                size: attr.size,
            }
        } else {
            Edit::Metadata
        };
        let done = self.session.change_at(edit, attr.time()?, |w, txn| {
            if resize && !w.set_length_batch(txn, ino, attr.size)? {
                return Ok(None);
            }
            attr.apply(w, txn, ino, changes)?;
            Ok(Some(attr_of(&w.reader(txn), ino)))
        })?;
        match done {
            Some(attr) => attr,
            None => Err(Errno::AGAIN),
        }
    }

    fn set_compressed(&self, ino: u64, compress: bool, time: u64) -> KResult<InodeAttr> {
        let edit = if compress {
            Edit::Compress { inode: ino }
        } else {
            Edit::Expand { inode: ino }
        };
        Ok(self.session.change_at(edit, time, |w, txn| {
            if compress {
                w.compress_file(txn, ino)?;
            } else {
                w.decompress_file(txn, ino)?;
            }
            Ok(attr_of(&w.reader(txn), ino))
        })??)
    }

    /// Set an attribute with `setxattr`'s create and replace `flags`. Setting
    /// one that holds a compressed file's contents expands the file first.
    fn setxattr(&self, ino: u64, name: &[u8], value: &[u8], flags: u32, time: u64) -> KResult<InodeAttr> {
        writable_xattr(name)?;
        let edit = Edit::SetXattr {
            inode: ino,
            len: value.len() as u64,
            expands: decmpfs::holds_contents(name),
            streamed: apfuse_core::xattr_stream::requires_stream(
                name,
                value.len(),
                apfuse_core::jrec::XATTR_MAX_EMBEDDED_SIZE,
            ),
        };
        Ok(self.session.change_at(edit, time, |w, txn| {
            w.set_linux_xattr(txn, ino, name, value, flags)?;
            Ok(attr_of(&w.reader(txn), ino))
        })??)
    }

    fn removexattr(&self, ino: u64, name: &[u8], time: u64) -> KResult<InodeAttr> {
        writable_xattr(name)?;
        Ok(self.session.change_at(Edit::Release, time, |w, txn| {
            // Hidden means hidden: macOS reports no such attribute rather
            // than taking a compressed file's contents away.
            if decmpfs::holds_contents(name) && w.reader(txn).is_compressed(ino)? {
                return Err(apfuse_core::Error::NoAttribute);
            }
            w.remove_xattr(txn, ino, name)?;
            Ok(attr_of(&w.reader(txn), ino))
        })??)
    }

    /// Store an access control list, or remove it when `value` is empty,
    /// together with the change of mode it implies.
    fn set_acl(&self, ino: u64, name: &[u8], value: &[u8], attr: &SetAttr) -> KResult<()> {
        let changes = attr.changes()?;
        let edit = Edit::Attribute { len: value.len() as u64 };
        Ok(self.session.change_at(edit, attr.time()?, |w, txn| {
            if value.is_empty() {
                match w.remove_xattr(txn, ino, name) {
                    Ok(()) | Err(apfuse_core::Error::NoAttribute) => {}
                    Err(e) => return Err(e),
                }
            } else {
                w.set_xattr(txn, ino, name, value, 0)?;
            }
            attr.apply(w, txn, ino, changes)
        })?)
    }
}

/// Build a `&mut [u8]` from a C buffer that may be empty and null.
///
/// # Safety
/// When `len` is non-zero, `buf` is valid for writes of `len` bytes.
pub(crate) unsafe fn buffer<'a>(buf: *mut c_void, len: usize) -> &'a mut [u8] {
    if len == 0 {
        return &mut [];
    }
    // SAFETY: per the contract above.
    unsafe { core::slice::from_raw_parts_mut(buf.cast(), len) }
}

/// Build a `&[u8]` from a C buffer that may be empty and null.
///
/// # Safety
/// When `len` is non-zero, `buf` is valid for reads of `len` bytes.
pub(crate) unsafe fn bytes<'a>(buf: *const c_void, len: usize) -> &'a [u8] {
    if len == 0 {
        return &[];
    }
    // SAFETY: per the contract above.
    unsafe { core::slice::from_raw_parts(buf.cast(), len) }
}

/// Write `value` to `out` when the call succeeded.
///
/// # Safety
/// `out` is valid for writes.
pub(crate) unsafe fn reply<T>(r: KResult<T>, out: *mut T) -> i32 {
    status(r.map(|value| {
        // SAFETY: per the contract above.
        unsafe { out.write(value) }
    }))
}

/// # Safety
/// `engine` is open and `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_inode(
    engine: *const Engine,
    ino: u64,
    out: *mut InodeAttr,
) -> i32 {
    // SAFETY: per the contract above.
    unsafe { reply((*engine).inode_attr(ino), out) }
}

/// Copy a symbolic link's target, without a terminator, returning its length.
///
/// # Safety
/// `engine` is open and `buf` is valid for writes of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_readlink(
    engine: *const Engine,
    ino: u64,
    buf: *mut c_void,
    len: usize,
) -> isize {
    // SAFETY: per the contract above.
    let (engine, out) = unsafe { (&*engine, buffer(buf, len)) };
    count(engine.readlink(ino, out))
}

/// # Safety
/// `engine` is open and `buf` is valid for writes of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_listxattr(
    engine: *const Engine,
    ino: u64,
    hides_contents: bool,
    include_trusted: bool,
    buf: *mut c_void,
    len: usize,
) -> isize {
    // SAFETY: per the contract above.
    let (engine, out) = unsafe { (&*engine, buffer(buf, len)) };
    count(engine.listxattr(ino, hides_contents, include_trusted, out))
}

/// # Safety
/// `engine` is open, `name` holds `name_len` bytes and `buf` is valid for
/// writes of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_getxattr(
    engine: *const Engine,
    ino: u64,
    name: *const u8,
    name_len: usize,
    buf: *mut c_void,
    len: usize,
) -> isize {
    // SAFETY: per the contract above.
    let (engine, name, out) = unsafe {
        (
            &*engine,
            core::slice::from_raw_parts(name, name_len),
            buffer(buf, len),
        )
    };
    count(engine.getxattr(ino, name, out))
}

/// Change the attributes `attr` names, and report what the inode has then.
/// A new length is recorded and nothing written: the page cache clears the
/// tail of the block the file then ends in.
///
/// # Safety
/// `engine` is open, `attr` is readable and `out` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_setattr(
    engine: *const Engine,
    ino: u64,
    attr: *const SetAttr,
    out: *mut InodeAttr,
) -> i32 {
    // SAFETY: per the contract above.
    unsafe { reply((*engine).setattr(ino, &*attr), out) }
}

/// Compress or decompress a regular file (`FS_COMPR_FL` / `chattr +c`/`-c`)
/// at `ctime`, reporting the inode's updated attributes.
///
/// # Safety
/// `engine` is open and `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_set_compressed(
    engine: *const Engine,
    ino: u64,
    compress: bool,
    ctime: Time,
    out: *mut InodeAttr,
) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    let r = ctime
        .stamp()
        .and_then(|time| engine.set_compressed(ino, compress, time));
    // SAFETY: per the contract above.
    unsafe { reply(r, out) }
}

/// Set an attribute, with `setxattr`'s `flags`, at `ctime`. Reports what the
/// inode has then: setting a compressed file's contents expands it.
///
/// # Safety
/// `engine` is open, `name` holds `name_len` bytes, `value` holds `len`
/// and `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_setxattr(
    engine: *const Engine,
    ino: u64,
    name: *const u8,
    name_len: usize,
    value: *const c_void,
    len: usize,
    flags: u32,
    ctime: Time,
    out: *mut InodeAttr,
) -> i32 {
    // SAFETY: per the contract above.
    let (engine, name, value) = unsafe {
        (
            &*engine,
            core::slice::from_raw_parts(name, name_len),
            bytes(value, len),
        )
    };
    let r = ctime
        .stamp()
        .and_then(|time| engine.setxattr(ino, name, value, flags, time));
    // SAFETY: per the contract above.
    unsafe { reply(r, out) }
}

/// # Safety
/// `engine` is open, `name` holds `name_len` bytes, and `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_removexattr(
    engine: *const Engine,
    ino: u64,
    name: *const u8,
    name_len: usize,
    ctime: Time,
    out: *mut InodeAttr,
) -> i32 {
    // SAFETY: per the contract above.
    let (engine, name) = unsafe { (&*engine, core::slice::from_raw_parts(name, name_len)) };
    let r = ctime
        .stamp()
        .and_then(|time| engine.removexattr(ino, name, time));
    // SAFETY: per the contract above.
    unsafe { reply(r, out) }
}

/// Store the ACL attribute `name` with `value` in the form the kernel gives
/// it, or remove it when `len` is zero, and apply `attr` in the same change.
///
/// # Safety
/// `engine` is open, `name` holds `name_len` bytes, `value` holds `len` and
/// `attr` is readable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_set_acl(
    engine: *const Engine,
    ino: u64,
    name: *const u8,
    name_len: usize,
    value: *const c_void,
    len: usize,
    attr: *const SetAttr,
) -> i32 {
    // SAFETY: per the contract above.
    let (engine, name, value, attr) = unsafe {
        (
            &*engine,
            core::slice::from_raw_parts(name, name_len),
            bytes(value, len),
            &*attr,
        )
    };
    status(engine.set_acl(ino, name, value, attr))
}
