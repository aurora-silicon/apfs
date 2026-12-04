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

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use apfuse_core::jrec::{dt, ino};
use apfuse_fs::ops::NewFile;
use apfuse_fs::txn::Transaction;
use apfuse_fs::write::VolumeWriter;
use apfuse_fs::{Container, Device, Volume};

use crate::error::{Error, Result, refuse};
use crate::hash::{Sha256, hex};
use crate::stub::{self, GROUP, Kind, OWNER, Role, Stub};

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
}

impl Content {
    pub fn len(&self) -> u64 {
        match self {
            Content::Bytes(b) => b.len() as u64,
            Content::Stream { len, .. } => *len,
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
}

impl Op {
    /// Paths are stored in the journal one per tab-separated field.
    fn paths(&self) -> Vec<&str> {
        match self {
            Op::Mkdir { path } | Op::Write { path, .. } | Op::Remove { path } => vec![path],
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
}

impl fmt::Display for Op {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Op::Mkdir { path } => write!(f, "mkdir   /{path}"),
            Op::Write {
                path,
                content,
                mode,
            } => {
                write!(
                    f,
                    "write   /{path}  ({} bytes, mode {mode:04o}",
                    content.len()
                )?;
                if let Content::Bytes(b) = content {
                    write!(f, ", sha256 {}", hex(&crate::hash::sha256(b)))?;
                }
                f.write_str(")")
            }
            Op::Symlink { path, target } => write!(f, "symlink /{path} -> {target}"),
            Op::Rename { from, to } => write!(f, "rename  /{from} -> /{to}"),
            Op::Remove { path } => write!(f, "remove  /{path}  (and everything under it)"),
        }
    }
}

/// Split a path into its parent and final name.
fn split(path: &str) -> Result<(&str, &str)> {
    let path = path.trim_matches('/');
    let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
    if name.is_empty() || name == "." || name == ".." {
        refuse!("bad path /{path}");
    }
    Ok((parent, name))
}

/// Resolve a directory as the transaction sees it.
fn dir_in(w: &VolumeWriter, txn: &Transaction, path: &str) -> Result<u64> {
    let mut id = ino::ROOT_DIR;
    for part in path.split('/').filter(|p| !p.is_empty()) {
        match w.lookup(txn, id, part.as_bytes())? {
            Some((child, kind)) if kind == dt::DIR => id = child,
            Some(_) => refuse!("/{path}: {part} is not a directory"),
            None => refuse!("/{path}: {part} does not exist"),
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
    stub.check_writable(role)?;
    for op in ops {
        if op.paths().iter().any(|p| p.contains(['\t', '\n', '\0'])) {
            refuse!("a path contains a tab, newline or NUL: {op}");
        }
    }
    let (txn, done) = {
        let before = stub.volume(role)?;
        let (mut w, mut txn) = VolumeWriter::begin(&stub.cx, stub.vol(role).oid)?;
        let mut done = Vec::with_capacity(ops.len());
        for op in ops {
            done.push(stage(&mut w, &mut txn, &before, op).map_err(|e| match e {
                Error::Refused(why) => Error::Refused(format!("{op}: {why}")),
                Error::Apfs(e) => Error::Refused(format!("{op}: APFS: {e}")),
                other => other,
            })?);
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

fn stage(
    w: &mut VolumeWriter,
    txn: &mut Transaction,
    before: &apfuse_fs::Volume<'_>,
    op: &Op,
) -> Result<Done> {
    let free = |w: &VolumeWriter, txn: &Transaction, path: &str| -> Result<(u64, Vec<u8>)> {
        let (parent, name) = split(path)?;
        let dir = dir_in(w, txn, parent)?;
        if w.lookup(txn, dir, name.as_bytes())?.is_some() {
            refuse!("/{path} already exists");
        }
        Ok((dir, name.as_bytes().to_vec()))
    };
    let attrs = |mode: u16| NewFile {
        mode,
        uid: OWNER,
        gid: GROUP,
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
                uid: OWNER,
                gid: GROUP,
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
                refuse!("/{from} does not exist");
            }
            let (to_dir, to_name) = free(w, txn, to)?;
            w.rename(txn, from_dir, from_name.as_bytes(), to_dir, &to_name)?;
            Done::Rename {
                from: from.clone(),
                to: to.clone(),
            }
        }
        Op::Remove { path } => {
            // Only what the last checkpoint holds is removed, so the tree is
            // read from it; removing children first leaves each directory
            // empty when its turn comes.
            let Some(top) = stub::find(before, path)? else {
                refuse!("/{path} does not exist");
            };
            let mut doomed = if top.is_dir() {
                stub::walk(before, &top)?
            } else {
                Vec::new()
            };
            doomed.reverse();
            for (rel, _) in &doomed {
                let full = format!("{path}/{rel}");
                let (parent, name) = split(&full)?;
                let dir = dir_in(w, txn, parent)?;
                w.unlink(txn, dir, name.as_bytes())?;
            }
            let (parent, name) = split(path)?;
            let dir = dir_in(w, txn, parent)?;
            w.unlink(txn, dir, name.as_bytes())?;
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
            Done::Remove { path, .. } => {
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
    for op in ops {
        if op.paths().iter().any(|p| p.contains(['\t', '\n', '\0'])) {
            refuse!("a path contains a tab, newline or NUL: {op}");
        }
    }
    let (txn, done) = {
        let before = Volume::open(cx, oid)?;
        let (mut w, mut txn) = VolumeWriter::begin(cx, oid)?;
        let mut done = Vec::with_capacity(ops.len());
        for op in ops {
            done.push(stage(&mut w, &mut txn, &before, op).map_err(|e| match e {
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
    verify_volume(&vol, role, &done)?;
    apfuse_fs::allocator::Allocator::check_allocation(&reopened)
        .map_err(|e| Error::Verify(format!("allocation maps: {e}")))?;
    reopened.record_clean_unmount()?;
    Ok((xid, reopened, done))
}

/// Check that `vol` shows what `done` should have left.
pub fn verify_volume(vol: &Volume<'_>, role: Role, done: &[Done]) -> Result<()> {
    let fail =
        |path: &str, what: String| Err(Error::Verify(format!("{}:/{path}: {what}", role.name())));
    for (path, expect) in expectations(done).into_values() {
        let found = stub::find(vol, &path)?;
        match (expect, found) {
            (Expect::Absent, None) => {}
            (Expect::Absent, Some(_)) => return fail(&path, "still present".into()),
            (_, None) => return fail(&path, "missing".into()),
            (expect, Some(n)) => {
                let ours = !matches!(expect, Expect::Present);
                if ours && (n.uid != OWNER || n.gid != GROUP) {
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
                Done::Remove { path, .. } => refuse!("/{path} was deleted and cannot be restored"),
            })
        })
        .collect()
}

/// Print a step's plan.
pub fn print_plan(role: Role, title: &str, ops: &[Op]) {
    println!("  {} transaction: {title}", role.name());
    for op in ops {
        println!("    {op}");
    }
}
