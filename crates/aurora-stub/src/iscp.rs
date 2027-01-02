// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The iSCPreboot container, where the LocalPolicy of every volume group on
//! the Mac lives: `<vgid>/LocalPolicy/<lpnh>.img4` (the main policy),
//! `.recovery.img4` (its paired recovery policy) and `.fuos.im4m` (the
//! manifest of a custom kernel), one generation per local-policy nonce. iBoot
//! loads the generation named by the nonce in force, so a new generation is
//! written beside the old one before the nonce is committed and the old one
//! stays until then.
//!
//! Every write is one APFS transaction on the iSCPreboot volume, with the
//! files owned as macOS owns them; the xART and Hardware volumes of the
//! container are never written.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use apfuse_core::volume::VolumeRole;
use apfuse_fs::{Container, Device, Volume};

use crate::edit::{self, Content, Op, ROOT_WHEEL};
use crate::error::{Result, refuse};
use crate::stub::{self, Kind, Role, parse_uuid, uuid_text};

/// The manifest the boot-policy check (0x50) is given: the Mac's own.
pub const APTICKET: &str = "SFR/current/apticket.der";

/// What a set-aside LocalPolicy directory's name ends in.
pub const RETIRED: &str = ".before-upgrade";

/// The three files of one generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Part {
    Main,
    Recovery,
    Fuos,
}

impl Part {
    pub fn suffix(self) -> &'static str {
        match self {
            Part::Main => "img4",
            Part::Recovery => "recovery.img4",
            Part::Fuos => "fuos.im4m",
        }
    }

    fn of(suffix: &str) -> Option<Self> {
        [Part::Main, Part::Recovery, Part::Fuos]
            .into_iter()
            .find(|p| p.suffix() == suffix)
    }
}

/// The policy file of `part` for volume group `vgid` in generation `lpnh`
/// (the nonce digest as upper-case hex).
pub fn path(vgid: &[u8; 16], lpnh: &str, part: Part) -> String {
    format!("{}/LocalPolicy/{lpnh}.{}", uuid_text(vgid), part.suffix())
}

/// Every group's generations: group -> nonce hex -> the parts present.
pub type Listing = BTreeMap<[u8; 16], BTreeMap<String, Vec<Part>>>;

pub struct Isc {
    dev: Arc<dyn Device>,
    cx: Arc<Container>,
    oid: u64,
}

impl Isc {
    /// Open the iSCPreboot container at `path`: exclusively when it is to be
    /// written. It must hold an iSCPreboot (preboot) volume and the xART
    /// volume, which no other container has.
    pub fn open(path: &Path, writable: bool) -> Result<Self> {
        Self::from_device(stub::open_device(path, writable)?)
    }

    pub fn from_device(dev: Arc<dyn Device>) -> Result<Self> {
        let cx = Arc::new(Container::open(Arc::clone(&dev))?);
        let mut preboot = None;
        let mut xart = false;
        for (_, oid) in cx.volume_slots() {
            let sb = Volume::superblock_of(&cx, oid, cx.xid())?;
            match sb.role() {
                VolumeRole::PREBOOT if sb.name() == b"iSCPreboot" => preboot = Some(oid),
                VolumeRole::XART => xart = true,
                _ => {}
            }
        }
        let (Some(oid), true) = (preboot, xart) else {
            refuse!("not the iSCPreboot container (no iSCPreboot and xART volumes)");
        };
        Ok(Self { dev, cx, oid })
    }

    fn volume(&self) -> Result<Volume<'_>> {
        Ok(Volume::open(&self.cx, self.oid)?)
    }

    /// The bytes of `path` on the iSCPreboot volume, or `None`.
    pub fn read_optional(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let vol = self.volume()?;
        match stub::find(&vol, path)? {
            Some(n) if n.kind == Kind::File => Ok(Some(stub::read(&vol, &n, 1 << 20)?)),
            Some(_) => refuse!("iSCPreboot:/{path} is not a file"),
            None => Ok(None),
        }
    }

    pub fn read(&self, path: &str) -> Result<Vec<u8>> {
        self.read_optional(path)?
            .ok_or_else(|| crate::Error::Refused(format!("iSCPreboot:/{path} does not exist")))
    }

    /// Every policy file present, by group and generation. Names that are
    /// not a policy file are left out.
    pub fn listing(&self) -> Result<Listing> {
        let vol = self.volume()?;
        let Some(root) = stub::find(&vol, "")? else {
            refuse!("the iSCPreboot volume has no root directory");
        };
        let mut out = Listing::new();
        for (name, dir) in stub::list(&vol, &root)? {
            let Some(vgid) = parse_uuid(&name).filter(|_| dir.is_dir()) else {
                continue;
            };
            let Some(lp) = stub::find(&vol, &format!("{name}/LocalPolicy"))? else {
                continue;
            };
            if !lp.is_dir() {
                continue;
            }
            for (file, n) in stub::list(&vol, &lp)? {
                let Some((lpnh, suffix)) = file.split_once('.') else {
                    continue;
                };
                let hex = lpnh.len() == 96
                    && lpnh
                        .bytes()
                        .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase());
                if let (true, Some(part), Kind::File) = (hex, Part::of(suffix), n.kind) {
                    out.entry(vgid)
                        .or_default()
                        .entry(lpnh.to_string())
                        .or_default()
                        .push(part);
                }
            }
        }
        for gens in out.values_mut() {
            for parts in gens.values_mut() {
                parts.sort();
            }
        }
        Ok(out)
    }

    /// Write `files` (all new names) in one transaction, making the
    /// directories of a group that has none yet. Returns what to remove to
    /// undo it: the top directories it made, and the files outside them.
    pub fn write_new(&mut self, files: &[(String, Vec<u8>)]) -> Result<Vec<String>> {
        let vol = self.volume()?;
        let mut ops = Vec::new();
        let mut made = Vec::new();
        for (path, _) in files {
            let lp = path.rsplit_once('/').map_or("", |(d, _)| d);
            let group = lp.split_once('/').map_or(lp, |(g, _)| g);
            for dir in [group, lp] {
                if !made.iter().any(|d: &String| d == dir) && stub::find(&vol, dir)?.is_none() {
                    ops.push(Op::Mkdir {
                        path: dir.to_string(),
                    });
                    made.push(dir.to_string());
                }
            }
        }
        drop(vol);
        for (path, bytes) in files {
            ops.push(Op::Write {
                path: path.clone(),
                content: Content::Bytes(bytes.clone()),
                mode: 0o644,
            });
        }
        let (_, cx, _) = edit::apply_volume_as(
            &self.dev,
            &self.cx,
            Role::Preboot,
            self.oid,
            &ops,
            ROOT_WHEEL,
        )?;
        self.cx = cx;
        let under = |p: &str, d: &str| p.starts_with(d) && p.as_bytes().get(d.len()) == Some(&b'/');
        let tops: Vec<String> = made
            .iter()
            .filter(|d| !made.iter().any(|o| under(d, o)))
            .cloned()
            .collect();
        let mut undo = tops.clone();
        undo.extend(
            files
                .iter()
                .map(|(p, _)| p.clone())
                .filter(|p| !tops.iter().any(|d| under(p, d))),
        );
        Ok(undo)
    }

    /// Set aside, or put back, a group's LocalPolicy directory in one
    /// transaction: a rename, so nothing is lost and either undoes the other.
    /// No nonce moves and no other group's files are touched.
    pub fn rename_policies(&mut self, vgid: &[u8; 16], retire: bool) -> Result<()> {
        let live = format!("{}/LocalPolicy", uuid_text(vgid));
        let aside = format!("{live}{RETIRED}");
        let (from, to) = if retire { (live, aside) } else { (aside, live) };
        let vol = self.volume()?;
        if !stub::find(&vol, &from)?.is_some_and(|n| n.is_dir()) {
            refuse!("iSCPreboot:/{from} does not exist");
        }
        if stub::find(&vol, &to)?.is_some() {
            refuse!("iSCPreboot:/{to} already exists");
        }
        drop(vol);
        let (_, cx, _) = edit::apply_volume_as(
            &self.dev,
            &self.cx,
            Role::Preboot,
            self.oid,
            &[Op::Rename { from, to }],
            ROOT_WHEEL,
        )?;
        self.cx = cx;
        Ok(())
    }

    /// After a nonce commit: set aside every generation of a group except
    /// `keep`, in one transaction, where [`Isc::rename_policies`] puts them.
    pub fn retire_older(&mut self, vgid: &[u8; 16], keep: &str) -> Result<()> {
        let live = format!("{}/LocalPolicy", uuid_text(vgid));
        let aside = format!("{live}{RETIRED}");
        let listing = self.listing()?;
        let Some(gens) = listing.get(vgid).filter(|g| g.contains_key(keep)) else {
            refuse!("iSCPreboot:/{live} does not hold the new policies");
        };
        if stub::find(&self.volume()?, &aside)?.is_some() {
            refuse!("iSCPreboot:/{aside} already exists");
        }
        let mut ops = vec![Op::Mkdir { path: aside.clone() }];
        for (stem, parts) in gens.iter().filter(|(stem, _)| *stem != keep) {
            for part in parts {
                let from = path(vgid, stem, *part);
                let to = from.replacen(&live, &aside, 1);
                ops.push(Op::Rename { from, to });
            }
        }
        let (_, cx, _) =
            edit::apply_volume_as(&self.dev, &self.cx, Role::Preboot, self.oid, &ops, ROOT_WHEEL)?;
        self.cx = cx;
        Ok(())
    }

    /// Remove `paths` (what [`Isc::write_new`] returned) in one transaction.
    pub fn remove(&mut self, paths: &[String]) -> Result<()> {
        if paths.is_empty() {
            return Ok(());
        }
        let ops: Vec<Op> = paths
            .iter()
            .map(|p| Op::Remove { path: p.clone() })
            .collect();
        let (_, cx, _) = edit::apply_volume_as(
            &self.dev,
            &self.cx,
            Role::Preboot,
            self.oid,
            &ops,
            ROOT_WHEEL,
        )?;
        self.cx = cx;
        Ok(())
    }
}
