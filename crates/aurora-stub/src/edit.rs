// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Changing one volume: a list of operations applied in one APFS transaction,
//! committed, and read back.
//!
//! APFS publishes a transaction as one checkpoint, and an interrupted commit
//! leaves the previous checkpoint the one a reader finds, so a volume shows
//! either none of a step or all of it. Every operation's precondition is
//! checked inside the transaction (a name to be created must be free, a name
//! to be moved must exist and its destination must be free), so a step
//! planned against a state that has since changed refuses rather than
//! overwriting anything.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::os::unix::fs::FileExt;
use std::sync::Arc;

use apfuse_core::jrec::{dt, ino};
use apfuse_fs::ops::NewFile;
use apfuse_fs::txn::Transaction;
use apfuse_fs::write::VolumeWriter;
use apfuse_fs::{Container, Device, Volume};

use crate::error::{Error, Result, refuse};
use crate::hash::{Sha256, hex};
use crate::pack::Packed;
use crate::stub::{self, GROUP, Kind, OWNER, Role, Stub};

/// Who owns the entries a step creates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner {
    pub uid: u32,
    pub gid: u32,
}

/// Root and admin: everything the installer writes into a stub.
pub const STUB_OWNER: Owner = Owner {
    uid: OWNER,
    gid: GROUP,
};

/// Root and wheel, as macOS owns the LocalPolicy files on iSCPreboot.
pub const ROOT_WHEEL: Owner = Owner { uid: 0, gid: 0 };

/// Hands a file's bytes, in order, to the writer it is given.
pub type Fill = Box<dyn Fn(&mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()>>;

/// Data for a new file.
pub enum Content {
    Bytes(Vec<u8>),
    /// Too large to hold in memory.
    Stream {
        len: u64,
        fill: Fill,
    },
    /// Stored compressed, as macOS stores its own system files.
    Packed(Packed),
}

impl Content {
    pub fn len(&self) -> u64 {
        match self {
            Content::Bytes(b) => b.len() as u64,
            Content::Stream { len, .. } => *len,
            Content::Packed(p) => p.size,
        }
    }
}

pub enum Op {
    Mkdir {
        path: String,
    },
    Write {
        path: String,
        content: Content,
        mode: u16,
    },
    Symlink {
        path: String,
        target: String,
    },
    Rename {
        from: String,
        to: String,
    },
    /// A file, a link, or a directory and everything under it.
    Remove {
        path: String,
    },
    /// Delete a file whose contents are kept in `saved`, to be put back on undo.
    SetAside {
        path: String,
        saved: Packed,
        mode: u16,
    },
}

impl Op {
    /// Paths are stored in the journal one per tab-separated field.
    fn paths(&self) -> Vec<&str> {
        match self {
            Op::Mkdir { path }
            | Op::Write { path, .. }
            | Op::Remove { path }
            | Op::SetAside { path, .. } => vec![path],
            Op::Symlink { path, target } => vec![path, target],
            Op::Rename { from, to } => vec![from, to],
        }
    }
}

/// An operation as it was carried out, which is also what the journal keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Done {
    Mkdir {
        path: String,
    },
    Write {
        path: String,
        size: u64,
        sha256: [u8; 32],
        mode: u16,
    },
    Symlink {
        path: String,
        target: String,
    },
    Rename {
        from: String,
        to: String,
    },
    Remove {
        path: String,
        entries: u64,
    },
    SetAside {
        path: String,
        saved: Packed,
        mode: u16,
    },
}

/// Redact any personalized Apple apticket ECID segment
/// (`apticket.<device_class>.<HEX_ECID>.im4m`) when formatting paths for
/// terminal output or error messages, while leaving the on-disk filename
/// untouched. Global tickets (`apticket.<device_class>.im4m`) are unchanged.
pub(crate) fn redact_ecid_in_path(path: &str) -> Cow<'_, str> {
    fn redact_segment(seg: &str) -> Option<String> {
        let lower = seg.to_ascii_lowercase();
        let ticket = lower.strip_prefix("apticket.")?;
        // Keep the temporary or backup suffix visible in transaction plans.
        // ASCII case conversion preserves byte offsets in the original path.
        let (name, tail) = ticket.split_once(".im4m")?;
        if !tail.is_empty() && !tail.starts_with('.') {
            return None;
        }
        let (prefix, rest) = seg.split_at("apticket.".len());
        let (middle, suffix) = rest.split_at(name.len());
        let (class, id) = middle.rsplit_once('.')?;
        if class.is_empty() || id.is_empty() || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        Some(format!("{prefix}{class}.<redacted>{suffix}"))
    }

    if !path.contains('.') {
        return Cow::Borrowed(path);
    }
    let mut changed = false;
    let mut out = Vec::new();
    for seg in path.split('/') {
        if let Some(redacted) = redact_segment(seg) {
            changed = true;
            out.push(Cow::Owned(redacted));
        } else {
            out.push(Cow::Borrowed(seg));
        }
    }
    if !changed {
        return Cow::Borrowed(path);
    }
    Cow::Owned(out.join("/"))
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Op::Mkdir { path } => write!(f, "mkdir   /{}", redact_ecid_in_path(path)),
            Op::Write {
                path,
                content,
                mode,
            } => {
                write!(
                    f,
                    "write   /{}  ({} bytes, mode {mode:04o}",
                    redact_ecid_in_path(path),
                    content.len()
                )?;
                if let Content::Bytes(b) = content {
                    write!(f, ", sha256 {}", hex(&crate::hash::sha256(b)))?;
                }
                if let Content::Packed(p) = content {
                    write!(f, ", {} bytes compressed, sha256 {}", p.stored, hex(&p.sha256))?;
                }
                f.write_str(")")
            }
            Op::Symlink { path, target } => write!(
                f,
                "symlink /{} -> {}",
                redact_ecid_in_path(path),
                redact_ecid_in_path(target)
            ),
            Op::Rename { from, to } => write!(
                f,
                "rename  /{} -> /{}",
                redact_ecid_in_path(from),
                redact_ecid_in_path(to)
            ),
            Op::Remove { path } => write!(
                f,
                "remove  /{}  (and everything under it)",
                redact_ecid_in_path(path)
            ),
            Op::SetAside { path, saved, .. } => write!(
                f,
                "remove  /{}  (kept in {})",
                redact_ecid_in_path(path),
                saved.path.display()
            ),
        }
    }
}

/// Split a path into its parent and final name.
fn split(path: &str) -> Result<(&str, &str)> {
    let path = path.trim_matches('/');
    let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
    if name.is_empty() || name == "." || name == ".." {
        refuse!("bad path /{}", redact_ecid_in_path(path));
    }
    Ok((parent, name))
}

/// Resolve a directory as the transaction sees it.
fn dir_in(w: &VolumeWriter, txn: &Transaction, path: &str) -> Result<u64> {
    let mut id = ino::ROOT_DIR;
    for part in path.split('/').filter(|p| !p.is_empty()) {
        match w.lookup(txn, id, part.as_bytes())? {
            Some((child, kind)) if kind == dt::DIR => id = child,
            Some(_) => refuse!(
                "/{}: {} is not a directory",
                redact_ecid_in_path(path),
                redact_ecid_in_path(part)
            ),
            None => refuse!(
                "/{}: {} does not exist",
                redact_ecid_in_path(path),
                redact_ecid_in_path(part)
            ),
        }
    }
    Ok(id)
}

/// Write a step's operations into one transaction on `role`, commit it, and
/// read the result back from a fresh mount, which then replaces `stub`.
///
/// `record` runs after every operation has been staged and before the commit,
/// with what is about to land: the journal writes its intent there, so a
/// crash during the commit leaves a record of what may have landed.
pub fn apply(
    stub: &mut Stub,
    role: Role,
    ops: &[Op],
    record: impl FnOnce(&[Done]) -> Result<()>,
) -> Result<(u64, Vec<Done>)> {
    let packed = ops.iter().map(|op| match op {
        Op::Write { content: Content::Packed(p), .. } => p.stored + p.stored / 64,
        _ => 0,
    });
    settle(stub, role, packed.sum())?;
    apply_now(stub, role, ops, record)
}

/// Wait for deleted files' space, until `need` bytes are free. APFS gives it
/// back once no kept checkpoint refers to it, so a crash can't lose data;
/// a few checkpoints that change nothing get there.
pub fn settle(stub: &mut Stub, role: Role, need: u64) -> Result<()> {
    for _ in 0..16 {
        let free = stub.free_bytes()?;
        // Enough, or not to be had by waiting: the caller decides.
        if free >= need || free + stub.queued_bytes()? < need {
            break;
        }
        apply_now(stub, role, &[], |_| Ok(()))?;
    }
    Ok(())
}

/// As [`settle`]. If waiting alone never frees `need`, wait for the part of it
/// that `movable` bytes, which the caller can take out next, don't cover.
pub fn settle_beside(stub: &mut Stub, role: Role, need: u64, movable: u64) -> Result<()> {
    settle(stub, role, need)?;
    settle(stub, role, need.saturating_sub(movable))
}

fn apply_now(
    stub: &mut Stub,
    role: Role,
    ops: &[Op],
    record: impl FnOnce(&[Done]) -> Result<()>,
) -> Result<(u64, Vec<Done>)> {
    stub.check_writable(role)?;
    for op in ops {
        if op.paths().iter().any(|p| p.contains(['\t', '\n', '\0'])) {
            refuse!("a path contains a tab, newline or NUL: {op}");
        }
    }
    let (txn, done) = {
        let (mut w, mut txn) = VolumeWriter::begin(&stub.cx, stub.vol(role).oid)?;
        let mut done = Vec::with_capacity(ops.len());
        for op in ops {
            done.push(
                stage(&mut w, &mut txn, op, STUB_OWNER).map_err(|e| match e {
                    Error::Refused(why) => Error::Refused(format!("{op}: {why}")),
                    Error::Apfs(e) => Error::Refused(format!("{op}: APFS: {e}")),
                    other => other,
                })?,
            );
        }
        let (oid, paddr) = w.finish(&mut txn)?;
        txn.container_omap_put(oid, paddr)?;
        (txn, done)
    };
    record(&done)?;
    let (xid, _) = txn.commit()?;
    *stub = stub.reopen()?;
    verify(stub, role, &done)?;
    apfuse_fs::allocator::Allocator::check_allocation(&stub.cx)
        .map_err(|e| Error::Verify(format!("allocation maps: {e}")))?;
    stub.cx.record_clean_unmount()?;
    Ok((xid, done))
}

fn stage(w: &mut VolumeWriter, txn: &mut Transaction, op: &Op, owner: Owner) -> Result<Done> {
    let free = |w: &VolumeWriter, txn: &Transaction, path: &str| -> Result<(u64, Vec<u8>)> {
        let (parent, name) = split(path)?;
        let dir = dir_in(w, txn, parent)?;
        if w.lookup(txn, dir, name.as_bytes())?.is_some() {
            refuse!("/{} already exists", redact_ecid_in_path(path));
        }
        Ok((dir, name.as_bytes().to_vec()))
    };
    let attrs = |mode: u16| NewFile {
        mode,
        uid: owner.uid,
        gid: owner.gid,
        rdev: 0,
    };
    Ok(match op {
        Op::Mkdir { path } => {
            let (dir, name) = free(w, txn, path)?;
            w.create(txn, dir, &name, attrs(0o040755))?;
            Done::Mkdir { path: path.clone() }
        }
        Op::Write {
            path,
            content,
            mode,
        } => {
            let (dir, name) = free(w, txn, path)?;
            let id = w.create(txn, dir, &name, attrs(0o100000 | (mode & 0o7777)))?;
            if let Content::Packed(packed) = content {
                let file = packed.open()?;
                w.store_compressed(txn, id, &packed.header(), packed.stored, |at, buf| {
                    file.read_exact_at(buf, at).map_err(|_| apfuse_core::Error::Io)
                })?;
                // Verification reads the file back through its compression.
                return Ok(Done::Write {
                    path: path.clone(),
                    size: packed.size,
                    sha256: packed.sha256,
                    mode: mode & 0o7777,
                });
            }
            let mut hash = Sha256::new();
            let mut at = 0u64;
            let mut put = |chunk: &[u8]| -> Result<()> {
                let mut off = 0;
                while off < chunk.len() {
                    let n = w.write_at(txn, id, at + off as u64, &chunk[off..])?;
                    if n == 0 {
                        refuse!("short write at byte {}", at + off as u64);
                    }
                    off += n;
                }
                hash.update(chunk);
                at += chunk.len() as u64;
                Ok(())
            };
            match content {
                Content::Bytes(bytes) => put(bytes)?,
                Content::Stream { fill, .. } => fill(&mut put)?,
                Content::Packed(_) => unreachable!("written above"),
            }
            if at != content.len() {
                refuse!("wrote {at} bytes, expected {}", content.len());
            }
            Done::Write {
                path: path.clone(),
                size: at,
                sha256: hash.finish(),
                mode: mode & 0o7777,
            }
        }
        Op::Symlink { path, target } => {
            let (dir, name) = free(w, txn, path)?;
            let file = NewFile {
                mode: 0o755,
                uid: owner.uid,
                gid: owner.gid,
                rdev: 0,
            };
            w.symlink(txn, dir, &name, target.as_bytes(), file)?;
            Done::Symlink {
                path: path.clone(),
                target: target.clone(),
            }
        }
        Op::Rename { from, to } => {
            let (from_parent, from_name) = split(from)?;
            let from_dir = dir_in(w, txn, from_parent)?;
            if w.lookup(txn, from_dir, from_name.as_bytes())?.is_none() {
                refuse!("/{} does not exist", redact_ecid_in_path(from));
            }
            let (to_dir, to_name) = free(w, txn, to)?;
            w.rename(txn, from_dir, from_name.as_bytes(), to_dir, &to_name)?;
            Done::Rename {
                from: from.clone(),
                to: to.clone(),
            }
        }
        Op::SetAside { path, saved, mode } => {
            let (parent, name) = split(path)?;
            let dir = dir_in(w, txn, parent)?;
            match w.lookup(txn, dir, name.as_bytes())? {
                Some((_, dt::REG)) => w.unlink(txn, dir, name.as_bytes())?,
                Some(_) => refuse!("/{path} is not a file"),
                None => refuse!("/{path} does not exist"),
            }
            Done::SetAside { path: path.clone(), saved: saved.clone(), mode: *mode }
        }
        Op::Remove { path } => {
            // Walk the live transaction tree so paths created or renamed
            // earlier in the same transaction are removed cleanly, children
            // before their parent directory.
            let (parent, name) = split(path)?;
            let parent_dir = dir_in(w, txn, parent)?;
            let Some((top_ino, top_kind)) = w.lookup(txn, parent_dir, name.as_bytes())? else {
                refuse!("/{} does not exist", redact_ecid_in_path(path));
            };
            let mut doomed: Vec<(u64, Vec<u8>)> = Vec::new();
            if top_kind == dt::DIR {
                let mut stack = vec![top_ino];
                while let Some(dir_ino) = stack.pop() {
                    let mut children: Vec<(u64, u16, Vec<u8>)> = Vec::new();
                    w.reader(txn).readdir(
                        dir_ino,
                        apfuse_fs::dir::Cookie::START,
                        |child_name, val, _| {
                            children.push((val.file_id, val.file_type(), child_name.to_vec()));
                            true
                        },
                    )?;
                    for (child_ino, child_kind, child_name) in children {
                        doomed.push((dir_ino, child_name));
                        if child_kind == dt::DIR {
                            stack.push(child_ino);
                        }
                    }
                }
            }
            for (dir_ino, child_name) in doomed.iter().rev() {
                w.unlink(txn, *dir_ino, child_name)?;
            }
            w.unlink(txn, parent_dir, name.as_bytes())?;
            Done::Remove {
                path: path.clone(),
                entries: doomed.len() as u64 + 1,
            }
        }
    })
}

/// What a step should have left, path by path.
#[derive(Clone, Debug)]
enum Expect {
    Absent,
    Dir,
    File {
        size: u64,
        sha256: [u8; 32],
        mode: u16,
    },
    Link(String),
    /// Moved here; its content was checked where it was written.
    Present,
}

/// The state `done` leaves, keyed by case-folded path, since all the stub's
/// volumes compare names without case.
fn expectations(done: &[Done]) -> BTreeMap<String, (String, Expect)> {
    let key = |p: &str| p.to_lowercase();
    let mut out: BTreeMap<String, (String, Expect)> = BTreeMap::new();
    let drop_under = |out: &mut BTreeMap<String, (String, Expect)>, p: &str| {
        let prefix = format!("{}/", key(p));
        out.retain(|k, _| !k.starts_with(&prefix));
    };
    for d in done {
        match d {
            Done::Mkdir { path } => {
                out.insert(key(path), (path.clone(), Expect::Dir));
            }
            Done::Write {
                path,
                size,
                sha256,
                mode,
            } => {
                let e = Expect::File {
                    size: *size,
                    sha256: *sha256,
                    mode: *mode,
                };
                out.insert(key(path), (path.clone(), e));
            }
            Done::Symlink { path, target } => {
                out.insert(key(path), (path.clone(), Expect::Link(target.clone())));
            }
            Done::Rename { from, to } => {
                let prefix = format!("{}/", key(from));
                let moved: Vec<_> = out
                    .iter()
                    .filter(|(k, _)| k.starts_with(&prefix))
                    .map(|(k, (p, e))| (k.clone(), p.clone(), e.clone()))
                    .collect();
                for (k, p, e) in moved {
                    out.remove(&k);
                    let rest = &p[from.len()..];
                    out.insert(key(&format!("{to}{rest}")), (format!("{to}{rest}"), e));
                }
                let e = out.remove(&key(from)).map_or(Expect::Present, |(_, e)| e);
                out.insert(key(from), (from.clone(), Expect::Absent));
                out.insert(key(to), (to.clone(), e));
            }
            Done::Remove { path, .. } | Done::SetAside { path, .. } => {
                drop_under(&mut out, path);
                out.insert(key(path), (path.clone(), Expect::Absent));
            }
        }
    }
    out
}

/// Apply `ops` in one APFS transaction on volume `oid` inside `cx`, commit it,
/// reopen the container from `dev`, verify every written entry, and check the
/// container's allocation maps.
///
/// Used by `create` while populating a newly formatted container before every
/// volume has reached the complete stub layout [`Stub::open`] requires.
pub fn apply_volume(
    dev: &Arc<dyn Device>,
    cx: &Arc<Container>,
    role: Role,
    oid: u64,
    ops: &[Op],
) -> Result<(u64, Arc<Container>, Vec<Done>)> {
    apply_volume_as(dev, cx, role, oid, ops, STUB_OWNER)
}

/// As [`apply_volume`], with what it creates owned by `owner`.
pub fn apply_volume_as(
    dev: &Arc<dyn Device>,
    cx: &Arc<Container>,
    role: Role,
    oid: u64,
    ops: &[Op],
    owner: Owner,
) -> Result<(u64, Arc<Container>, Vec<Done>)> {
    for op in ops {
        if op.paths().iter().any(|p| p.contains(['\t', '\n', '\0'])) {
            refuse!("a path contains a tab, newline or NUL: {op}");
        }
    }
    let (txn, done) = {
        let (mut w, mut txn) = VolumeWriter::begin(cx, oid)?;
        let mut done = Vec::with_capacity(ops.len());
        for op in ops {
            done.push(stage(&mut w, &mut txn, op, owner).map_err(|e| match e {
                Error::Refused(why) => Error::Refused(format!("{op}: {why}")),
                Error::Apfs(e) => Error::Refused(format!("{op}: APFS: {e}")),
                other => other,
            })?);
        }
        let (vol_oid, paddr) = w.finish(&mut txn)?;
        txn.container_omap_put(vol_oid, paddr)?;
        (txn, done)
    };
    let (xid, _) = txn.commit()?;
    let reopened = Arc::new(Container::open(Arc::clone(dev))?);
    let vol = Volume::open(&reopened, oid)?;
    verify_volume_as(&vol, role, &done, owner)?;
    apfuse_fs::allocator::Allocator::check_allocation(&reopened)
        .map_err(|e| Error::Verify(format!("allocation maps: {e}")))?;
    reopened.record_clean_unmount()?;
    Ok((xid, reopened, done))
}

/// Check that `vol` shows what `done` should have left.
pub fn verify_volume(vol: &Volume<'_>, role: Role, done: &[Done]) -> Result<()> {
    verify_volume_as(vol, role, done, STUB_OWNER)
}

/// As [`verify_volume`], for entries `owner` should own.
pub fn verify_volume_as(vol: &Volume<'_>, role: Role, done: &[Done], owner: Owner) -> Result<()> {
    let fail = |path: &str, what: String| {
        Err(Error::Verify(format!(
            "{}:/{}: {what}",
            role.name(),
            redact_ecid_in_path(path)
        )))
    };
    for (path, expect) in expectations(done).into_values() {
        let found = stub::find(vol, &path)?;
        match (expect, found) {
            (Expect::Absent, None) => {}
            (Expect::Absent, Some(_)) => return fail(&path, "still present".into()),
            (_, None) => return fail(&path, "missing".into()),
            (expect, Some(n)) => {
                let ours = !matches!(expect, Expect::Present);
                if ours && (n.uid != owner.uid || n.gid != owner.gid) {
                    return fail(&path, format!("owned by {}:{}", n.uid, n.gid));
                }
                match expect {
                    Expect::Dir if n.kind != Kind::Dir => {
                        return fail(&path, "not a directory".into());
                    }
                    Expect::File { size, sha256, mode } => {
                        if n.kind != Kind::File || n.size != size || n.mode != mode {
                            return fail(
                                &path,
                                format!("{:?} of {} bytes, mode {:04o}", n.kind, n.size, n.mode),
                            );
                        }
                        if stub::sha256_of(vol, &n)? != sha256 {
                            return fail(&path, "content differs from what was written".into());
                        }
                    }
                    Expect::Link(target)
                        if n.kind != Kind::Symlink || stub::readlink(vol, &n)? != target =>
                    {
                        return fail(&path, "not the link that was written".into());
                    }
                    _ => {}
                }
            }
        }
    }
    Ok(())
}

/// Check that the volume shows what `done` should have left.
pub fn verify(stub: &Stub, role: Role, done: &[Done]) -> Result<()> {
    let vol = stub.volume(role)?;
    verify_volume(&vol, role, done)
}

/// Whether the volume shows what `done` should have left, for deciding if an
/// interrupted commit landed.
pub fn landed(stub: &Stub, role: Role, done: &[Done]) -> Result<bool> {
    match verify(stub, role, done) {
        Ok(()) => Ok(true),
        Err(Error::Verify(_)) => Ok(false),
        Err(e) => Err(e),
    }
}

/// The operations that undo `done`, newest first.
///
/// A directory the step created goes with everything in it, so what the step
/// put inside it needs no operation of its own.
pub fn inverse(done: &[Done]) -> Result<Vec<Op>> {
    let created: Vec<String> = done
        .iter()
        .filter_map(|d| match d {
            Done::Mkdir { path } => Some(format!("{}/", path.to_lowercase())),
            _ => None,
        })
        .collect();
    let inside = |path: &str| {
        created
            .iter()
            .any(|dir| path.to_lowercase().starts_with(dir))
    };
    done.iter()
        .rev()
        .filter(|d| match d {
            Done::Mkdir { path } | Done::Write { path, .. } | Done::Symlink { path, .. } => {
                !inside(path)
            }
            _ => true,
        })
        .map(|d| {
            Ok(match d {
                Done::Mkdir { path } | Done::Write { path, .. } | Done::Symlink { path, .. } => {
                    Op::Remove { path: path.clone() }
                }
                Done::Rename { from, to } => Op::Rename {
                    from: to.clone(),
                    to: from.clone(),
                },
                Done::SetAside { path, saved, mode } => {
                    saved.open()?;
                    Op::Write {
                        path: path.clone(),
                        content: Content::Packed(saved.clone()),
                        mode: *mode,
                    }
                }
                Done::Remove { path, .. } => refuse!(
                    "/{} was deleted and cannot be restored",
                    redact_ecid_in_path(path)
                ),
            })
        })
        .collect()
}

/// Write a step's plan to `out`.
pub fn write_plan(out: &mut impl std::io::Write, role: Role, title: &str, ops: &[Op]) {
    let _ = writeln!(out, "  {} transaction: {title}", role.name());
    for op in ops {
        let _ = writeln!(out, "    {op}");
    }
}

/// Print a step's plan.
pub fn print_plan(role: Role, title: &str, ops: &[Op]) {
    write_plan(&mut std::io::stdout(), role, title, ops);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_staged_and_retired_ticket_paths() {
        let base = "group/Restore/APTicket.sample.1234aBcD.IM4M";
        let shown = "group/Restore/APTicket.sample.<redacted>.IM4M";
        for suffix in [".next", ".prev-0011223344556677"] {
            let from = format!("{base}{suffix}");
            let to = format!("{base}.next");
            let op = Op::Rename {
                from: from.clone(),
                to: to.clone(),
            };
            assert_eq!(redact_ecid_in_path(&from), format!("{shown}{suffix}"));
            let rendered = op.to_string();
            assert!(rendered.contains(&format!("{shown}{suffix}")));
            assert!(rendered.ends_with(&format!("{shown}.next")));
            assert!(!rendered.contains("1234aBcD"));
            assert!(matches!(op, Op::Rename { from: a, to: b } if a == from && b == to));
        }
        for path in [
            "apticket.sample.im4m.next",
            "apticket.sample.abcd.im4more",
            "apticket.sample.xyz.im4m.prev-1234",
            "apticket.im4m.next",
            "other.sample.1234.im4m.next",
        ] {
            assert_eq!(redact_ecid_in_path(path), path);
        }
    }

    #[test]
    fn redacts_ecid_in_personalized_apticket_paths_only() {
        assert_eq!(
            redact_ecid_in_path("AAAA-BBBB/Restore/apticket.j413ap.123456789ABCDE.im4m"),
            "AAAA-BBBB/Restore/apticket.j413ap.<redacted>.im4m"
        );
        assert_eq!(
            redact_ecid_in_path("apticket.j413ap.deadbeef.im4m"),
            "apticket.j413ap.<redacted>.im4m"
        );
        // Global ticket carries no ECID and stays unchanged.
        assert_eq!(
            redact_ecid_in_path("AAAA-BBBB/Restore/apticket.j413ap.im4m"),
            "AAAA-BBBB/Restore/apticket.j413ap.im4m"
        );
        // Unrelated files stay unchanged.
        assert_eq!(
            redact_ecid_in_path("AAAA-BBBB/boot/ABCD/System/Library/Caches/apticket.der"),
            "AAAA-BBBB/boot/ABCD/System/Library/Caches/apticket.der"
        );

        // Short "apticket.im4m" (prefix+suffix overlap) must not panic.
        assert_eq!(
            redact_ecid_in_path("Restore/apticket.im4m"),
            "Restore/apticket.im4m"
        );
        assert_eq!(redact_ecid_in_path("apticket.im4m"), "apticket.im4m");

        let op = Op::Write {
            path: "VGID/Restore/apticket.j413ap.123456789ABCDE.im4m".into(),
            content: Content::Bytes(b"ticket".to_vec()),
            mode: 0o644,
        };
        let rendered = op.to_string();
        assert!(rendered.contains("apticket.j413ap.<redacted>.im4m"));
        assert!(!rendered.contains("123456789ABCDE"));
        assert!(!rendered.contains("123456789abcde"));
    }

    #[test]
    fn remove_and_inverse_work_on_paths_created_or_renamed_in_same_txn() {
        use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};
        use std::io;
        use std::sync::Mutex;

        struct Mem(Mutex<Vec<u8>>);
        impl Device for Mem {
            fn size(&self) -> Option<u64> {
                Some(self.0.lock().unwrap().len() as u64)
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
                let g = self.0.lock().unwrap();
                buf.copy_from_slice(&g[offset as usize..offset as usize + buf.len()]);
                Ok(())
            }
            fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
                let mut g = self.0.lock().unwrap();
                g[offset as usize..offset as usize + buf.len()].copy_from_slice(buf);
                Ok(())
            }
            fn flush(&self) -> io::Result<()> {
                Ok(())
            }
        }

        let dev: Arc<dyn Device> = Arc::new(Mem(Mutex::new(vec![0u8; 8 * 1024 * 1024])));
        let cx = Arc::new(
            format_container(
                Arc::clone(&dev),
                FormatOptions {
                    initial_volume: Some(VolumeOptions::new("EditTest")),
                    ..FormatOptions::default()
                },
            )
            .expect("format"),
        );
        let oid = cx.volume_slots()[0].1;

        let ops = vec![
            Op::Mkdir { path: "a".into() },
            Op::Mkdir {
                path: "a/sub".into(),
            },
            Op::Write {
                path: "a/sub/f".into(),
                content: Content::Bytes(b"hello".to_vec()),
                mode: 0o644,
            },
            Op::Rename {
                from: "a".into(),
                to: "b".into(),
            },
        ];
        let (_, cx, done) = apply_volume(&dev, &cx, Role::Preboot, oid, &ops).expect("apply");
        let inv = inverse(&done).expect("inverse");
        let (_, cx, _) =
            apply_volume(&dev, &cx, Role::Preboot, oid, &inv).expect("inverse applies cleanly");
        let vol = Volume::open(&cx, oid).expect("reopen");
        assert!(stub::find(&vol, "a").unwrap().is_none());
        assert!(stub::find(&vol, "b").unwrap().is_none());
    }
}
