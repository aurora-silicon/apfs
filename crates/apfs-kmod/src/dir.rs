// SPDX-License-Identifier: GPL-2.0-only
//! Directories: finding a name, listing entries, the name comparison the
//! dentry cache has to share with the volume, and the changes that add,
//! move and remove names.

use core::ffi::c_void;

use apfuse_core::directory::MAX_NAME_BYTES;
use apfuse_core::jrec::dt;
use apfuse_core::unicode;
use apfuse_core::xfield::ApfsDevice;
use apfuse_core::Error;
use apfuse_fs::dir::Cookie;
use apfuse_fs::ops::{NewFile, Rename};
use apfuse_fs::session::Edit;
use apfuse_fs::txn::Transaction;
use apfuse_fs::write::VolumeWriter;

use crate::errno::{Errno, KResult, status};
use crate::inode::{InodeAttr, Time, attr_of, attr_of_inode, bytes, reply, writable_xattr};
use crate::mount::Engine;

/// Receives one directory entry and the cookie that resumes after it.
/// Returning false stops the listing.
pub type DirentFn = unsafe extern "C" fn(
    ctx: *mut c_void,
    name: *const u8,
    len: usize,
    ino: u64,
    dtype: u32,
    cookie: u64,
) -> bool;

/// An extended attribute a new inode is created with: an access control
/// list it inherits, or a security label.
#[repr(C)]
pub struct Xattr {
    name: *const u8,
    name_len: usize,
    value: *const c_void,
    len: usize,
}

/// What a new inode is made with.
#[repr(C)]
pub struct NewInode {
    mode: u32,
    uid: u32,
    gid: u32,
    /// The device number of a device, in the kernel's `new_encode_dev` form.
    rdev: u32,
    /// When it is made: its times, and its directory's new mtime and ctime.
    time: Time,
    xattrs: *const Xattr,
    nr_xattrs: usize,
}

/// `rename(2)` flags.
const RENAME_NOREPLACE: u32 = 1 << 0;
const RENAME_EXCHANGE: u32 = 1 << 1;

impl NewInode {
    fn file(&self) -> KResult<NewFile> {
        let rdev = match self.mode & 0o170000 {
            0o020000 | 0o060000 => ApfsDevice::from_linux(self.rdev).ok_or(Errno::OVERFLOW)?.0,
            _ => 0,
        };
        Ok(NewFile {
            mode: u16::try_from(self.mode).map_err(|_| Errno::INVAL)?,
            uid: self.uid,
            gid: self.gid,
            rdev,
        })
    }

    /// The attributes to set on the new inode.
    ///
    /// # Safety
    /// `xattrs` holds `nr_xattrs` entries whose buffers are valid.
    unsafe fn xattrs(&self) -> KResult<alloc::vec::Vec<(&[u8], &[u8])>> {
        if self.nr_xattrs == 0 {
            return Ok(alloc::vec::Vec::new());
        }
        // SAFETY: per the contract above.
        let list = unsafe { core::slice::from_raw_parts(self.xattrs, self.nr_xattrs) };
        list.iter()
            .map(|x| {
                // SAFETY: per the contract above.
                let (name, value) = unsafe {
                    (
                        core::slice::from_raw_parts(x.name, x.name_len),
                        bytes(x.value, x.len),
                    )
                };
                writable_xattr(name)?;
                Ok((name, value))
            })
            .collect()
    }
}

impl Engine {
    /// The inode `name` names in directory `dir`, and whether the volume
    /// stores the name spelt exactly so rather than in another form it takes
    /// for the same name.
    fn lookup(&self, dir: u64, name: &[u8]) -> KResult<(u64, bool)> {
        if name.len() > MAX_NAME_BYTES {
            return Err(Errno::NAMETOOLONG);
        }
        let entry = self
            .session
            .read()
            .volume()
            .lookup(dir, name)?
            .ok_or(Errno::NOENT)?;
        Ok((entry.file_id(), entry.name() == name))
    }

    /// Make a file, directory, device, socket or FIFO, or with `target` a
    /// symbolic link, with the attributes `new` lists, in one change.
    fn create(
        &self,
        dir: u64,
        name: &[u8],
        target: Option<&[u8]>,
        new: &NewInode,
        xattrs: &[(&[u8], &[u8])],
    ) -> KResult<InodeAttr> {
        let file = new.file()?;
        let attributes = xattrs.iter().map(|(_, value)| value.len() as u64).sum();
        if self.own_keys && target.is_none() && file.mode & 0o170000 == 0o100000 {
            // Keep attribute installation and readback in the same rollback
            // candidate as the key. Never retry a failure with the volume key.
            return Ok(self.session.change_at(
                Edit::CreateKeyed { attributes },
                new.time.stamp()?,
                |w, txn| {
                    let inode = w.create_absent_with_file_key(txn, dir, name, file)?;
                    for &(name, value) in xattrs {
                        w.set_xattr(txn, inode.id, name, value, 0)?;
                    }
                    attr_of(&w.reader(txn), inode.id).map_err(|_| Error::Io)
                },
            )?);
        }
        Ok(self
            .session
            .change_at(Edit::Create { attributes }, new.time.stamp()?, |w, txn| {
                // The VFS has just looked the name up, under the directory's
                // lock and through the volume's own normaliser, and trusts no
                // negative dentry it kept (apfs_d_revalidate): the name is
                // new, and the engine need not look again.
                let made = match target {
                    Some(target) => Err(w.symlink(txn, dir, name, target, file)?),
                    None => Ok(w.create_absent(txn, dir, name, file)?),
                };
                // The inode as written describes the file, unless attributes
                // are added to it next, which may change it.
                let id = match &made {
                    Ok(inode) if xattrs.is_empty() => {
                        return Ok(attr_of_inode(&w.reader(txn), inode.id, inode).map(|mut a| {
                            a.flags |= crate::inode::INODE_NO_XATTRS;
                            a
                        }));
                    }
                    Ok(inode) => inode.id,
                    Err(id) => *id,
                };
                for &(name, value) in xattrs {
                    w.set_xattr(txn, id, name, value, 0)?;
                }
                Ok(attr_of(&w.reader(txn), id))
            })??)
    }

    fn link(&self, ino: u64, dir: u64, name: &[u8], time: u64) -> KResult<()> {
        Ok(self
            .session
            .change_at(Edit::Namespace, time, |w, txn| w.link(txn, ino, dir, name))?)
    }

    /// Remove a name, which must name a directory exactly when `want_dir`.
    /// Returns whether the file behind it lost its last name and was kept
    /// for whoever still has it open, to be reaped once nobody does.
    fn unlink(&self, dir: u64, name: &[u8], want_dir: bool, time: u64) -> KResult<bool> {
        let parked = self.session.change_at(Edit::Unlink, time, |w, txn| {
            match w.lookup(txn, dir, name)? {
                None => return Err(Error::NotFound),
                Some((_, ty)) if (ty == dt::DIR) != want_dir => {
                    return Err(if want_dir { Error::NotDir } else { Error::IsDir });
                }
                Some(_) => {}
            }
            w.unlink_keeping(txn, dir, name, !want_dir)
        })?;
        Ok(parked.is_some())
    }

    /// Move a name, or with `RENAME_EXCHANGE` swap two. Returns the inode a
    /// name it lands on named, zero for none, and whether that inode lost its
    /// last name and was kept for whoever has it open.
    fn rename(
        &self,
        from: (u64, &[u8]),
        to: (u64, &[u8]),
        flags: u32,
        time: u64,
    ) -> KResult<(u64, bool)> {
        let how = match flags {
            0 => Rename::Replace,
            RENAME_NOREPLACE => Rename::NoReplace,
            RENAME_EXCHANGE => Rename::Exchange,
            _ => return Err(Errno::INVAL),
        };
        Ok(self.session.change_at(Edit::Namespace, time, |w, txn| {
            let victim = replaced(w, txn, from, to, how)?;
            let parked = w.rename_keeping(txn, from.0, from.1, to.0, to.1, how, true)?;
            Ok((victim, parked.is_some()))
        })?)
    }
}

/// The inode a rename from `from` to `to` replaces, or zero.
fn replaced(
    w: &VolumeWriter,
    txn: &Transaction,
    from: (u64, &[u8]),
    to: (u64, &[u8]),
    how: Rename,
) -> apfuse_core::Result<u64> {
    if how == Rename::Exchange {
        return Ok(0);
    }
    let source = w.lookup(txn, from.0, from.1)?.ok_or(Error::NotFound)?.0;
    Ok(match w.lookup(txn, to.0, to.1)? {
        Some((id, _)) if id != source => id,
        _ => 0,
    })
}

/// Find `name` in directory `dir`, comparing names the way the volume does.
/// `exact`, when not null, says whether the volume stores the name spelt as
/// asked.
///
/// # Safety
/// `engine` is open, `name` holds `len` bytes, `ino` is writable and so is
/// `exact` unless it is null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_lookup(
    engine: *const Engine,
    dir: u64,
    name: *const u8,
    len: usize,
    ino: *mut u64,
    exact: *mut bool,
) -> i32 {
    // SAFETY: per the contract above.
    let (engine, name) = unsafe { (&*engine, core::slice::from_raw_parts(name, len)) };
    status(engine.lookup(dir, name).map(|(found, same)| {
        // SAFETY: per the contract above.
        unsafe {
            ino.write(found);
            if !exact.is_null() {
                exact.write(same);
            }
        }
    }))
}

/// List directory `dir` from `cookie`, zero for the beginning.
///
/// The cookie handed out with an entry resumes the listing after it. `after`
/// is the name of that entry, or null if the caller no longer has it: the
/// cookie alone counts the entries sorting alike, and so can miss some once
/// others of them are removed.
///
/// # Safety
/// `engine` is open, `after` holds `after_len` bytes unless it is null, and
/// `emit` is safe to call with `ctx`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_readdir(
    engine: *const Engine,
    dir: u64,
    cookie: u64,
    after: *const u8,
    after_len: usize,
    emit: DirentFn,
    ctx: *mut c_void,
) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    let after = (!after.is_null())
        // SAFETY: per the contract above.
        .then(|| unsafe { core::slice::from_raw_parts(after, after_len) });
    let held = engine.session.read();
    let listed = held.volume().readdir_after(dir, Cookie(cookie), after, |name, val, next| {
        // SAFETY: the name is valid for the call; per the contract above.
        unsafe {
            emit(
                ctx,
                name.as_ptr(),
                name.len(),
                val.file_id,
                u32::from(val.file_type()),
                next.0,
            )
        }
    });
    status(listed.map_err(Errno::from))
}

/// The volume's hash of a name, which names it considers the same share.
/// False for a name that is not valid UTF-8 and so has no normal form.
///
/// # Safety
/// `name` holds `len` bytes and `hash` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_name_hash(
    name: *const u8,
    len: usize,
    fold: bool,
    hash: *mut u32,
) -> bool {
    // SAFETY: per the contract above.
    let name = unsafe { core::slice::from_raw_parts(name, len) };
    unicode::name_hash(name, fold).is_some_and(|h| {
        // SAFETY: per the contract above.
        unsafe { hash.write(h) };
        true
    })
}

/// Whether the volume would take two names for the same one.
///
/// # Safety
/// `a` holds `a_len` bytes and `b` holds `b_len`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_name_eq(
    a: *const u8,
    a_len: usize,
    b: *const u8,
    b_len: usize,
    fold: bool,
) -> bool {
    // SAFETY: per the contract above.
    let (a, b) = unsafe {
        (
            core::slice::from_raw_parts(a, a_len),
            core::slice::from_raw_parts(b, b_len),
        )
    };
    a == b || unicode::canonical_eq(a, b, fold)
}

/// Make an inode named `name` in `dir`: a symbolic link to `target` when
/// `target` is not null, otherwise what `new->mode` says. Its attributes go
/// to `out`.
///
/// # Safety
/// `engine` is open, `name` holds `len` bytes, `target` holds `target_len`
/// unless it is null, `new` and the attributes it lists are readable, and
/// `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_create(
    engine: *const Engine,
    dir: u64,
    name: *const u8,
    len: usize,
    target: *const u8,
    target_len: usize,
    new: *const NewInode,
    out: *mut InodeAttr,
) -> i32 {
    // SAFETY: per the contract above.
    let (engine, name, new) = unsafe { (&*engine, core::slice::from_raw_parts(name, len), &*new) };
    let target = (!target.is_null())
        // SAFETY: per the contract above.
        .then(|| unsafe { core::slice::from_raw_parts(target, target_len) });
    // SAFETY: per the contract above.
    let made = unsafe { new.xattrs() }
        .and_then(|xattrs| engine.create(dir, name, target, new, &xattrs));
    // SAFETY: per the contract above.
    unsafe { reply(made, out) }
}

/// Give inode `ino` another name.
///
/// # Safety
/// `engine` is open and `name` holds `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_link(
    engine: *const Engine,
    ino: u64,
    dir: u64,
    name: *const u8,
    len: usize,
    time: Time,
) -> i32 {
    // SAFETY: per the contract above.
    let (engine, name) = unsafe { (&*engine, core::slice::from_raw_parts(name, len)) };
    status(time.stamp().and_then(|time| engine.link(ino, dir, name, time)))
}

/// Remove `name` from `dir`. `*parked` says whether the inode it named lost
/// its last name and is kept until [`apfs_engine_reap`] is called for it.
///
/// # Safety
/// `engine` is open, `name` holds `len` bytes and `parked` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_unlink(
    engine: *const Engine,
    dir: u64,
    name: *const u8,
    len: usize,
    is_dir: bool,
    time: Time,
    parked: *mut bool,
) -> i32 {
    // SAFETY: per the contract above.
    let (engine, name) = unsafe { (&*engine, core::slice::from_raw_parts(name, len)) };
    let r = time.stamp().and_then(|time| engine.unlink(dir, name, is_dir, time));
    // SAFETY: per the contract above.
    unsafe { reply(r, parked) }
}

/// Rename `from_name` in `from` to `to_name` in `to`, with `rename(2)`'s
/// `flags`. `*replaced` is the inode the destination named, zero for none,
/// and `*parked` whether that inode lost its last name and is kept until
/// [`apfs_engine_reap`].
///
/// # Safety
/// `engine` is open, the names hold their lengths, and `replaced` and
/// `parked` are writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_rename(
    engine: *const Engine,
    from: u64,
    from_name: *const u8,
    from_len: usize,
    to: u64,
    to_name: *const u8,
    to_len: usize,
    flags: u32,
    time: Time,
    replaced: *mut u64,
    parked: *mut bool,
) -> i32 {
    // SAFETY: per the contract above.
    let (engine, from_name, to_name) = unsafe {
        (
            &*engine,
            core::slice::from_raw_parts(from_name, from_len),
            core::slice::from_raw_parts(to_name, to_len),
        )
    };
    let r = time
        .stamp()
        .and_then(|time| engine.rename((from, from_name), (to, to_name), flags, time));
    status(r.map(|(victim, kept)| {
        // SAFETY: per the contract above.
        unsafe {
            replaced.write(victim);
            parked.write(kept);
        }
    }))
}

/// Take away a file kept after its last name went, now that nothing has it
/// open. Returns `-EAGAIN` when a bounded batch of extents was retired and
/// more work remains so the caller can yield outside `GFP_NOFS`.
///
/// # Safety
/// `engine` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_reap(engine: *const Engine, ino: u64) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    let stepped = engine.session.reap_step(ino).map_err(Errno::from).and_then(|done| {
        if done.is_some() {
            Ok(())
        } else {
            Err(Errno::AGAIN)
        }
    });
    status(stepped)
}
