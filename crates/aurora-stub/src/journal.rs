// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The record of an update in progress, kept outside the stub.
//!
//! Each committed transaction is one step, with every operation it carried
//! out, so `rollback` can undo the update exactly and `disarm` can undo the
//! last arm. A step is written before its commit, marked pending, and marked
//! with its checkpoint after it reads back; a step still pending when the
//! journal is next opened is settled by looking at the volume, since APFS
//! either published the whole transaction or none of it.
//!
//! The file is rewritten whole, through a temporary name and a rename, and
//! synced, so it is never seen half written.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::edit::Done;
use crate::error::{Error, Result, refuse};
use crate::hash::{hex, parse_hex};
use crate::stub::{Role, Stub, parse_uuid, uuid_text};

const MAGIC: &str = "aurora-stub journal 1";

/// The name prefix of a step that undoes the step before it.
pub const UNDO: &str = "undo ";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub name: String,
    pub role: Role,
    pub volume: [u8; 16],
    /// The checkpoint the step landed in; `None` until it has been read back.
    pub xid: Option<u64>,
    pub ops: Vec<Done>,
}

/// How the stub booted when the journal was opened: the active boot directory
/// and the enrolled Stage 1 object. Undoing a step is only meaningful while
/// both are unchanged, since afterwards the LocalPolicy names what replaced
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Baseline {
    pub active: String,
    pub enrolled: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Journal {
    path: PathBuf,
    pub container: [u8; 16],
    pub baseline: Option<Baseline>,
    pub steps: Vec<Step>,
    pub closed_sha256: Option<String>,
    pub progress: Option<crate::upgrade_stub::StageProgress>,
}

pub fn default_path(container: &[u8; 16]) -> PathBuf {
    PathBuf::from(format!(
        "/var/lib/aurora-stub/{}.journal",
        uuid_text(container)
    ))
}

impl Journal {
    /// Read the journal at `path`, or start an empty one if there is none.
    pub fn load(path: &Path, container: [u8; 16]) -> Result<Self> {
        Self::read(path, container).inspect_err(|_| {
            // Keep the original error, including its I/O kind, even if the
            // diagnostics stream has gone away.
            let _ = writeln!(
                std::io::stderr(),
                "Keep the journal and any upgrade record. Check the journal path and \
                 container before retrying. Do not retry a write."
            );
        })
    }

    fn read(path: &Path, container: [u8; 16]) -> Result<Self> {
        let mut journal = Self {
            path: path.to_path_buf(),
            container,
            baseline: None,
            steps: Vec::new(),
            closed_sha256: None,
            progress: None,
        };
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(journal),
            Err(e) => return Err(e.into()),
        };
        let bad = |line: usize| {
            Error::Refused(format!(
                "{}:{}: malformed journal",
                path.display(),
                line + 1
            ))
        };
        let mut lines = text.lines().enumerate();
        if lines.next().map(|(_, l)| l) != Some(MAGIC) {
            return Err(bad(0));
        }
        for (n, line) in lines {
            let f: Vec<&str> = line.split('\t').collect();
            match f.as_slice() {
                ["container", uuid] => {
                    if parse_uuid(uuid) != Some(container) {
                        refuse!("{} belongs to container {uuid}", path.display());
                    }
                }
                ["baseline", active, enrolled] => {
                    journal.baseline = Some(Baseline {
                        active: active.to_string(),
                        enrolled: enrolled.to_string(),
                    })
                }
                ["step", name, role, volume, xid] => journal.steps.push(Step {
                    name: name.to_string(),
                    role: Role::parse(role).ok_or_else(|| bad(n))?,
                    volume: parse_uuid(volume).ok_or_else(|| bad(n))?,
                    xid: match *xid {
                        "pending" => None,
                        x => Some(x.parse().map_err(|_| bad(n))?),
                    },
                    ops: Vec::new(),
                }),
                ["op", rest @ ..] => {
                    let op = parse_op(rest).ok_or_else(|| bad(n))?;
                    journal.steps.last_mut().ok_or_else(|| bad(n))?.ops.push(op);
                }
                _ => return Err(bad(n)),
            }
        }
        Ok(journal)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    pub fn encode_prefix(&self, count: usize) -> String {
        let mut text = format!("{MAGIC}\ncontainer\t{}\n", uuid_text(&self.container));
        if let Some(b) = &self.baseline {
            text += &format!("baseline\t{}\t{}\n", b.active, b.enrolled);
        }
        for s in &self.steps[..count] {
            let xid = s.xid.map_or("pending".to_string(), |x| x.to_string());
            text += &format!(
                "step\t{}\t{}\t{}\t{xid}\n",
                s.name,
                s.role.name(),
                uuid_text(&s.volume)
            );
            for op in &s.ops {
                text += &format!("op\t{}\n", format_op(op));
            }
        }
        text
    }

    /// Return the original step count before an interrupted undo. Only an
    /// inverse of the newest recorded step can be settled as part of a retry.
    pub fn undo_prefix_len(&self) -> Result<usize> {
        use crate::edit::{Content, Op, inverse};
        let count = self.steps.len();
        let Some(last) = self.steps.last().filter(|s| s.xid.is_none()) else {
            return Ok(count);
        };
        let [.., prior, _] = self.steps.as_slice() else {
            refuse!("no original step for pending undo");
        };
        let ops = inverse(&prior.ops)?;
        if prior.xid.is_none()
            || last.name != format!("{UNDO}{}", prior.name)
            || last.volume != prior.volume
            || last.role != prior.role
            || ops.is_empty()
            || ops.len() != last.ops.len()
            || !ops.iter().zip(&last.ops).all(|(op, done)| match (op, done) {
                (Op::Remove { path }, Done::Remove { path: p, entries }) => {
                    path == p && *entries > 0
                }
                (Op::Rename { from, to }, Done::Rename { from: f, to: t }) => {
                    from == f && to == t
                }
                (
                    Op::Write { path, content: Content::Packed(saved), mode },
                    Done::Write { path: p, size, sha256, mode: m },
                ) => path == p && mode == m && saved.size == *size && saved.sha256 == *sha256,
                _ => false,
            })
        {
            refuse!("pending step does not undo the original transaction");
        }
        Ok(count - 1)
    }

    fn save(&mut self) -> Result<()> {
        if self.steps.is_empty() {
            if let Some(progress) = &mut self.progress {
                progress.before_publish(&self.path, None)?;
            }
            return match fs::remove_file(&self.path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
                _ => sync_dir(&self.path),
            };
        }
        let text = self.encode_prefix(self.steps.len());
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir)?;
        }
        let tmp = self.path.with_extension("journal.tmp");
        let mut file = File::create(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        if let Some(progress) = &mut self.progress {
            progress.before_publish(&self.path, Some(text.as_bytes()))?;
        }
        fs::rename(&tmp, &self.path)?;
        sync_dir(&self.path)
    }

    /// Record a step about to be committed.
    pub fn begin(
        &mut self,
        volume: [u8; 16],
        name: &str,
        role: Role,
        ops: &[Done],
        baseline: &Baseline,
    ) -> Result<()> {
        if self.steps.is_empty() {
            self.baseline = Some(baseline.clone());
        }
        self.steps.push(Step {
            name: name.to_string(),
            role,
            volume,
            xid: None,
            ops: ops.to_vec(),
        });
        self.save()
    }

    /// Mark the last step as landed in checkpoint `xid`.
    pub fn committed(&mut self, xid: u64) -> Result<()> {
        if let Some(step) = self.steps.last_mut() {
            step.xid = Some(xid);
        }
        self.save()
    }

    /// Forget the last step, once it has been undone or found not to have
    /// landed.
    pub fn pop(&mut self) -> Result<Step> {
        let step = self.steps.pop().expect("caller checked a step exists");
        if self.steps.is_empty() {
            self.baseline = None;
        }
        self.save()?;
        Ok(step)
    }

    /// Atomically remove a landed undo step and the step it undid in a single
    /// journal save.
    pub fn finish_undo(&mut self) -> Result<()> {
        if self.steps.len() < 2 {
            refuse!("journal has an undo step without a prior step to clear");
        }
        self.steps.pop();
        self.steps.pop();
        if self.steps.is_empty() {
            self.baseline = None;
        }
        self.save()
    }

    /// End the update: keep the record beside the journal under a dated name
    /// and start the next update afresh. On a same-second collision use the
    /// nanosecond timestamp. A third close at the exact same timestamp
    /// deliberately fails with both archives and the active journal intact.
    pub fn close(&mut self) -> Result<PathBuf> {
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        self.close_at(time)
    }

    fn close_at(&mut self, time: std::time::Duration) -> Result<PathBuf> {
        self.close_at_with(time, archive_exclusive)
    }

    fn close_at_with(
        &mut self,
        time: std::time::Duration,
        archive: impl Fn(&Path, &Path) -> std::io::Result<()>,
    ) -> Result<PathBuf> {
        let mut done = self
            .path
            .with_extension(format!("journal.done-{}", time.as_secs()));
        let bytes = fs::read(&self.path)?;
        if bytes != self.encode_prefix(self.steps.len()).as_bytes() {
            refuse!("journal changed before closing the update");
        }
        if let Err(error) = archive(&self.path, &done) {
            if error.kind() != std::io::ErrorKind::AlreadyExists {
                return Err(error.into());
            }
            // Keep the numeric suffix required by matching_archive. Two
            // upgrades may finish in the same second. Never replace either.
            done = self
                .path
                .with_extension(format!("journal.done-{}", time.as_nanos()));
            archive(&self.path, &done)?;
        }
        sync_dir(&self.path)?;
        self.closed_sha256 = Some(hex(&crate::hash::sha256(&bytes)));
        self.steps.clear();
        self.baseline = None;
        Ok(done)
    }

    /// Settle a step left pending by an interrupted run: keep it if it landed,
    /// forget it if it did not.
    pub fn settle(&mut self, stub: &Stub) -> Result<()> {
        let Some(step) = self.steps.last().filter(|s| s.xid.is_none()).cloned() else {
            return Ok(());
        };
        if stub.vol(step.role).uuid != step.volume {
            refuse!(
                "journal step {} names a volume this container does not have",
                step.name
            );
        }
        if crate::edit::landed(stub, step.role, &step.ops)? {
            if step.name.starts_with(UNDO) {
                println!("journal: interrupted {} had landed", step.name);
                return self.finish_undo();
            }
            println!(
                "journal: interrupted step {} had landed; keeping it",
                step.name
            );
            self.committed(stub.cx.xid())
        } else if nothing_landed(stub, &step)? {
            println!(
                "journal: interrupted step {} had not landed; dropping it",
                step.name
            );
            self.pop().map(|_| ())
        } else {
            refuse!(
                "journal step {} is neither wholly present nor wholly absent; inspect the stub",
                step.name
            )
        }
    }
}

/// Whether the step's first operation could still run, which it cannot once
/// the transaction landed. A transaction lands whole, so one operation
/// decides; later ones may reuse a name the first one freed.
fn nothing_landed(stub: &Stub, step: &Step) -> Result<bool> {
    let Some(first) = step.ops.first() else {
        return Ok(true);
    };
    let (absent, present) = match first {
        Done::Mkdir { path } | Done::Write { path, .. } | Done::Symlink { path, .. } => {
            (Some(path), None)
        }
        Done::Rename { from, to } => (Some(to), Some(from)),
        Done::Remove { path, .. } | Done::SetAside { path, .. } => (None, Some(path)),
    };
    let exists = |p: &String| -> Result<bool> { Ok(stub.find(step.role, p)?.is_some()) };
    Ok(absent.map_or(Ok(true), |p| exists(p).map(|e| !e))? && present.map_or(Ok(true), exists)?)
}

fn format_op(op: &Done) -> String {
    match op {
        Done::Mkdir { path } => format!("mkdir\t{path}"),
        Done::Write {
            path,
            size,
            sha256,
            mode,
        } => {
            format!("write\t{path}\t{size}\t{}\t{mode:o}", hex(sha256))
        }
        Done::Symlink { path, target } => format!("symlink\t{path}\t{target}"),
        Done::Rename { from, to } => format!("rename\t{from}\t{to}"),
        Done::Remove { path, entries } => format!("remove\t{path}\t{entries}"),
        Done::SetAside { path, saved, mode } => format!(
            "setaside\t{path}\t{}\t{}\t{mode:o}\t{}\t{}",
            saved.size,
            crate::hash::hex(&saved.sha256),
            saved.stored,
            saved.path.display()
        ),
    }
}

fn parse_op(f: &[&str]) -> Option<Done> {
    Some(match f {
        ["mkdir", path] => Done::Mkdir {
            path: path.to_string(),
        },
        ["write", path, size, sha256, mode] => Done::Write {
            path: path.to_string(),
            size: size.parse().ok()?,
            sha256: parse_hex(sha256)?,
            mode: u16::from_str_radix(mode, 8).ok()?,
        },
        ["symlink", path, target] => Done::Symlink {
            path: path.to_string(),
            target: target.to_string(),
        },
        ["rename", from, to] => Done::Rename {
            from: from.to_string(),
            to: to.to_string(),
        },
        ["setaside", path, size, sha256, mode, stored, saved] => Done::SetAside {
            path: path.to_string(),
            saved: crate::pack::Packed {
                path: saved.into(),
                size: size.parse().ok()?,
                sha256: parse_hex(sha256)?,
                stored: stored.parse().ok()?,
            },
            mode: u16::from_str_radix(mode, 8).ok()?,
        },
        ["remove", path, entries] => Done::Remove {
            path: path.to_string(),
            entries: entries.parse().ok()?,
        },
        _ => return None,
    })
}

/// Keep every stale journal, even when the clock repeats a second.
/// Only called at commit after the caller has established staleness.
pub(crate) fn archive_stale(path: &Path) -> Result<PathBuf> {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    archive_stale_at(path, stamp)
}

fn archive_stale_at(path: &Path, stamp: u64) -> Result<PathBuf> {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".stale-{stamp}"));
    let mut kept = PathBuf::from(&name);
    let mut suffix = 0u64;
    loop {
        match archive_exclusive(path, &kept) {
            Ok(()) => {
                sync_dir(path)?;
                return Ok(kept);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                suffix = suffix.checked_add(1).ok_or(e)?;
                let mut next = name.clone();
                next.push(format!(".{suffix}"));
                kept = next.into();
            }
            Err(e) => return Err(e.into()),
        }
    }
}

#[cfg(target_os = "linux")]
fn archive_exclusive(from: &Path, to: &Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let src = CString::new(from.as_os_str().as_bytes())?;
    let dst = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both paths are live nul-terminated strings for the entire call.
    let rc = unsafe {
        libc::renameat2(libc::AT_FDCWD, src.as_ptr(), libc::AT_FDCWD, dst.as_ptr(), libc::RENAME_NOREPLACE)
    };
    if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

#[cfg(not(target_os = "linux"))]
fn archive_exclusive(from: &Path, to: &Path) -> std::io::Result<()> {
    archive_hard_link(from, to)
}

#[cfg(any(not(target_os = "linux"), test))]
fn archive_hard_link(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::hard_link(from, to)?;
    fs::remove_file(from)
}

pub(crate) fn sync_dir(path: &Path) -> Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(dir)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unreadable_journal_is_preserved_with_its_original_error() {
        let dir = std::env::temp_dir().join(format!("journal-read-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("upgrade.journal");
        let container = [7; 16];

        assert!(Journal::load(&path, container).unwrap().is_empty());
        assert!(!path.exists());

        fs::write(&path, [0xff]).unwrap();
        assert!(matches!(
            Journal::load(&path, container),
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::InvalidData
        ));
        assert_eq!(fs::read(&path).unwrap(), [0xff]);

        let bad_step = format!("{MAGIC}\nstep\tbad\n");
        fs::write(&path, &bad_step).unwrap();
        assert!(matches!(
            Journal::load(&path, container),
            Err(Error::Refused(reason)) if reason.contains(":2: malformed journal")
        ));
        assert_eq!(fs::read_to_string(&path).unwrap(), bad_step);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn same_second_closes_keep_both_archives_and_refuse_an_exact_collision() {
        let cases: [(&str, fn(&Path, &Path) -> std::io::Result<()>); 2] = [
            ("exclusive", archive_exclusive),
            ("hardlink", archive_hard_link),
        ];
        for (label, archive) in cases {
            let dir = std::env::temp_dir()
                .join(format!("journal-close-{label}-{}", std::process::id()));
            fs::create_dir(&dir).unwrap();
            let path = dir.join("upgrade.journal");
            let container = [7; 16];
            let prepare = |xid| {
                let mut j = Journal::load(&path, container).unwrap();
                j.steps.push(Step {
                    name: "arm-finish".into(),
                    role: Role::System,
                    volume: [9; 16],
                    xid: Some(xid),
                    ops: vec![],
                });
                j.save().unwrap();
                j
            };
            let time = std::time::Duration::new(1700000000, 42);
            let a = prepare(1).close_at_with(time, archive).unwrap();
            let b = prepare(2).close_at_with(time, archive).unwrap();
            assert_eq!(a, dir.join("upgrade.journal.done-1700000000"));
            assert_eq!(b, dir.join("upgrade.journal.done-1700000000000000042"));
            let mut last = prepare(3);
            let active_before = fs::read(&path).unwrap();
            assert!(matches!(
                last.close_at_with(time, archive),
                Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists
            ));
            assert!(last.closed_sha256.is_none());
            // Third collision leaves both archives AND the active journal intact.
            assert_eq!(fs::read(&path).unwrap(), active_before);
            assert_eq!(Journal::load(&a, container).unwrap().steps[0].xid, Some(1));
            assert_eq!(Journal::load(&b, container).unwrap().steps[0].xid, Some(2));
            // A retry with a later timestamp in the same second can still finish.
            let c = last
                .close_at_with(std::time::Duration::new(1700000000, 43), archive)
                .unwrap();
            assert!(!path.exists());
            for (p, xid) in [(&a, 1), (&b, 2), (&c, 3)] {
                let j = Journal::load(p, container).unwrap();
                assert_eq!(j.steps[0].xid, Some(xid));
            }
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn stale_archive_retries_collisions_but_not_a_missing_source() {
        let dir = std::env::temp_dir().join(format!("stale-archive-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let live = dir.join("update.journal");
        let first = dir.join("update.journal.stale-42");
        let second = dir.join("update.journal.stale-42.1");
        let third = dir.join("update.journal.stale-42.2");
        fs::write(&live, b"first").unwrap();
        assert_eq!(archive_stale_at(&live, 42).unwrap(), first);
        fs::write(&live, b"second").unwrap();
        assert_eq!(archive_stale_at(&live, 42).unwrap(), second);
        fs::write(&live, b"third").unwrap();
        assert_eq!(archive_stale_at(&live, 42).unwrap(), third);

        // Restart after the move, before any new journal was created.
        assert!(!live.exists());
        assert!(matches!(archive_stale_at(&live, 42),
            Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound));
        assert_eq!(fs::read(first).unwrap(), b"first");
        assert_eq!(fs::read(second).unwrap(), b"second");
        assert_eq!(fs::read(third).unwrap(), b"third");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 3);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn archive_never_replaces_an_existing_file() {
        let d = std::env::temp_dir().join(format!("archive-test-{}", std::process::id()));
        fs::create_dir(&d).unwrap();
        let src = d.join("live");
        let dst = d.join("archive");
        fs::write(&src,b"current").unwrap();
        fs::write(&dst,b"earlier").unwrap();
        assert_eq!(archive_exclusive(&src,&dst).unwrap_err().kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&src).unwrap(),b"current");
        assert_eq!(fs::read(&dst).unwrap(),b"earlier");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn round_trips_every_operation() {
        let dir = std::env::temp_dir().join(format!("aurora-stub-journal-{}", std::process::id()));
        let path = dir.join("j.journal");
        let container = [7; 16];
        let mut j = Journal::load(&path, container).unwrap();
        assert!(j.is_empty());
        j.baseline = Some(Baseline {
            active: "AB".into(),
            enrolled: "CD".into(),
        });
        j.steps.push(Step {
            name: "stage-stage1".into(),
            role: Role::System,
            volume: [9; 16],
            xid: Some(705),
            ops: vec![
                Done::Mkdir {
                    path: "a b/c".into(),
                },
                Done::Write {
                    path: "a b/c/boot.bin.next".into(),
                    size: 3,
                    sha256: [1; 32],
                    mode: 0o644,
                },
                Done::Symlink {
                    path: "l".into(),
                    target: "../x y".into(),
                },
                Done::Rename {
                    from: "a".into(),
                    to: "b".into(),
                },
                Done::Remove {
                    path: "old".into(),
                    entries: 4,
                },
            ],
        });
        j.steps.push(Step {
            name: "arm-finish".into(),
            role: Role::System,
            volume: [9; 16],
            xid: None,
            ops: vec![],
        });
        j.save().unwrap();
        let back = Journal::load(&path, container).unwrap();
        assert_eq!(back.steps, j.steps);
        assert_eq!(back.baseline, j.baseline);
        assert!(Journal::load(&path, [8; 16]).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn finish_undo_refuses_orphan_undo_and_pops_pair_atomically() {
        let dir =
            std::env::temp_dir().join(format!("aurora-stub-journal-undo-{}", std::process::id()));
        let path = dir.join("j.journal");
        let container = [3; 16];
        let mut j = Journal::load(&path, container).unwrap();
        let make_step = |name: &str, xid: Option<u64>| Step {
            name: name.into(),
            role: Role::System,
            volume: [9; 16],
            xid,
            ops: vec![],
        };

        // Sole undo step must return Err instead of panicking.
        j.steps.push(make_step("undo stage-stage1", None));
        assert!(j.finish_undo().is_err());
        assert_eq!(j.steps.len(), 1);

        // Normal pair (committed step + undo step) clears both and baseline in one save.
        j.steps.clear();
        j.baseline = Some(Baseline {
            active: "AB".into(),
            enrolled: "CD".into(),
        });
        j.steps.push(make_step("stage-stage1", Some(10)));
        j.steps.push(make_step("undo stage-stage1", None));
        j.save().unwrap();
        j.finish_undo().unwrap();
        assert!(j.is_empty());
        assert!(j.baseline.is_none());
        let reloaded = Journal::load(&path, container).unwrap();
        assert!(reloaded.is_empty());
        assert!(reloaded.baseline.is_none());
        if dir.exists() {
            fs::remove_dir_all(dir).unwrap();
        }
    }
}
