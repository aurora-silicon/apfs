// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The stub container: opening it safely, finding its volumes by role, and
//! reading files out of them.

use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use apfuse_core::jrec::ino;
use apfuse_core::volume::VolumeRole;
use apfuse_fs::dir::Cookie;
use apfuse_fs::{Container, Device, FileDevice, Volume};

use crate::error::{Result, refuse};

/// Owner and group of everything the installer writes: root and admin.
pub const OWNER: u32 = 0;
pub const GROUP: u32 = 80;

pub fn uuid_text(u: &[u8; 16]) -> String {
    let h = crate::hash::hex_upper(u);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

pub fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    apfuse_core::volume_select::parse_uuid(text.as_bytes())
}

/// Open the stub's partition or image.
///
/// A writer gets the device exclusively: `O_EXCL` on a block device holds it
/// against a kernel mount and any other exclusive opener, and an image file
/// is locked. A block device must be a partition, not a whole disk, and must
/// not be mounted or held by anything; an image must not back a loop device.
pub fn open_device(path: &Path, writable: bool) -> Result<Arc<dyn Device>> {
    let meta = fs::metadata(path)?;
    if meta.file_type().is_block_device() {
        let sys = PathBuf::from(format!(
            "/sys/dev/block/{}:{}",
            libc::major(meta.rdev()),
            libc::minor(meta.rdev())
        ));
        if !sys.join("partition").exists() {
            refuse!(
                "{} is a whole disk; name the stub's partition",
                path.display()
            );
        }
        if fs::read_dir(sys.join("holders"))?.next().is_some() {
            refuse!("{} is held by another device", path.display());
        }
        // A kernel mount shows the device's number; a FUSE mount, which has
        // an anonymous one, shows the device as its source.
        let id = format!("{}:{}", libc::major(meta.rdev()), libc::minor(meta.rdev()));
        let canonical = fs::canonicalize(path)?;
        let mounts = fs::read_to_string("/proc/self/mountinfo")?;
        let mounted = mounts.lines().any(|l| {
            let source = l
                .split(" - ")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().nth(1));
            l.split_whitespace().nth(2) == Some(id.as_str())
                || source.is_some_and(|s| {
                    s.starts_with('/') && fs::canonicalize(s).is_ok_and(|s| s == canonical)
                })
        });
        if mounted {
            refuse!("{} is mounted", path.display());
        }
    } else if meta.is_file() {
        let canonical = fs::canonicalize(path)?;
        for entry in fs::read_dir("/sys/block")?.flatten() {
            let backing = entry.path().join("loop/backing_file");
            if fs::read_to_string(backing).is_ok_and(|b| Path::new(b.trim()) == canonical) {
                refuse!("{} backs a loop device", path.display());
            }
        }
    } else {
        refuse!(
            "{} is neither a partition nor an image file",
            path.display()
        );
    }
    Ok(Arc::new(FileDevice::open(path, !writable)?))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    System,
    Data,
    Preboot,
    Recovery,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::System => "System",
            Role::Data => "Data",
            Role::Preboot => "Preboot",
            Role::Recovery => "Recovery",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        [Role::System, Role::Data, Role::Preboot, Role::Recovery]
            .into_iter()
            .find(|r| r.name() == s)
    }

    fn of(role: VolumeRole) -> Option<Self> {
        match role {
            VolumeRole::SYSTEM => Some(Role::System),
            VolumeRole::DATA => Some(Role::Data),
            VolumeRole::PREBOOT => Some(Role::Preboot),
            VolumeRole::RECOVERY => Some(Role::Recovery),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Vol {
    pub role: Role,
    pub slot: usize,
    pub oid: u64,
    pub uuid: [u8; 16],
    pub name: String,
    pub sealed: bool,
    pub encrypted: bool,
    pub snapshots: u64,
    pub case_insensitive: bool,
}

pub struct Stub {
    pub dev: Arc<dyn Device>,
    pub cx: Arc<Container>,
    pub uuid: [u8; 16],
    pub vgid: [u8; 16],
    pub volumes: Vec<Vol>,
}

impl Stub {
    /// Mount the container and identify it as a stub: one System, Data,
    /// Preboot and Recovery volume each, the System and Data volumes grouped,
    /// no `/Library` on the System volume (which a real macOS has), and a
    /// directory for the group on Preboot and Recovery.
    pub fn open(dev: Arc<dyn Device>) -> Result<Self> {
        let cx = Arc::new(Container::open(Arc::clone(&dev))?);
        let uuid = cx.superblock().uuid;
        let mut volumes: Vec<Vol> = Vec::new();
        for (slot, oid) in cx.volume_slots() {
            let sb = Volume::superblock_of(&cx, oid, cx.xid())?;
            let Some(role) = Role::of(sb.role()) else {
                refuse!(
                    "volume slot {slot} has role {:?}, which a stub does not have",
                    sb.role()
                );
            };
            if volumes.iter().any(|v| v.role == role) {
                refuse!("more than one {} volume", role.name());
            }
            volumes.push(Vol {
                role,
                slot,
                oid,
                uuid: sb.vol_uuid,
                name: String::from_utf8_lossy(sb.name()).into_owned(),
                sealed: sb.is_sealed() || sb.integrity_meta_oid.get() != 0,
                encrypted: sb.is_encrypted(),
                snapshots: sb.num_snapshots.get(),
                case_insensitive: sb.is_case_insensitive(),
            });
        }
        for role in [Role::System, Role::Data, Role::Preboot, Role::Recovery] {
            if !volumes.iter().any(|v| v.role == role) {
                refuse!("no {} volume: not a stub container", role.name());
            }
        }
        let group = |role| -> Result<[u8; 16]> {
            let v = volumes
                .iter()
                .find(|v| v.role == role)
                .expect("checked above");
            let sb = Volume::superblock_of(&cx, v.oid, cx.xid())?;
            Ok(*sb.group_id().unwrap_or(&[0; 16]))
        };
        let vgid = group(Role::System)?;
        if vgid == [0; 16] || group(Role::Data)? != vgid {
            refuse!("the System and Data volumes are not one volume group");
        }
        let stub = Self {
            dev,
            cx,
            uuid,
            vgid,
            volumes,
        };
        if stub.find(Role::System, "Library")?.is_some() {
            refuse!("the System volume has /Library: this is a macOS install, not a stub");
        }
        for role in [Role::Preboot, Role::Recovery] {
            if !stub
                .find(role, &stub.vgid_text())?
                .is_some_and(|n| n.is_dir())
            {
                refuse!(
                    "{} has no directory for volume group {}",
                    role.name(),
                    stub.vgid_text()
                );
            }
        }
        Ok(stub)
    }

    /// Mount the container again from the device, as a fresh reader would.
    pub fn reopen(&self) -> Result<Self> {
        Self::open(Arc::clone(&self.dev))
    }

    pub fn vol(&self, role: Role) -> &Vol {
        self.volumes
            .iter()
            .find(|v| v.role == role)
            .expect("every role checked at open")
    }

    pub fn vgid_text(&self) -> String {
        uuid_text(&self.vgid)
    }

    pub fn volume(&self, role: Role) -> Result<Volume<'_>> {
        Ok(Volume::open(&self.cx, self.vol(role).oid)?)
    }

    /// Refuse to write a volume Linux must not change.
    pub fn check_writable(&self, role: Role) -> Result<()> {
        let v = self.vol(role);
        if role == Role::Data {
            refuse!("the Data volume is never written");
        }
        if v.sealed {
            refuse!("the {} volume is sealed", role.name());
        }
        if v.encrypted {
            refuse!("the {} volume is encrypted", role.name());
        }
        if v.snapshots != 0 {
            refuse!("the {} volume has {} snapshot(s)", role.name(), v.snapshots);
        }
        Ok(())
    }

    pub fn free_bytes(&self) -> Result<u64> {
        let sm = self.cx.spaceman()?;
        let free = sm.dev[apfuse_core::spaceman::SD_MAIN].free_count.get();
        Ok(free * self.cx.block_size() as u64)
    }

    pub fn size_bytes(&self) -> u64 {
        self.cx.block_count() * self.cx.block_size() as u64
    }

    pub fn find(&self, role: Role, path: &str) -> Result<Option<Node>> {
        find(&self.volume(role)?, path)
    }

    pub fn read(&self, role: Role, path: &str, limit: u64) -> Result<Vec<u8>> {
        let vol = self.volume(role)?;
        let Some(node) = find(&vol, path)? else {
            refuse!("{}:/{path} does not exist", role.name());
        };
        read(&vol, &node, limit)
    }

    pub fn read_optional(&self, role: Role, path: &str, limit: u64) -> Result<Option<Vec<u8>>> {
        let vol = self.volume(role)?;
        match find(&vol, path)? {
            Some(node) => read(&vol, &node, limit).map(Some),
            None => Ok(None),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

/// What a path names.
#[derive(Clone, Debug)]
pub struct Node {
    pub id: u64,
    pub kind: Kind,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
}

impl Node {
    pub fn is_dir(&self) -> bool {
        self.kind == Kind::Dir
    }
}

fn node(vol: &Volume<'_>, id: u64) -> Result<Node> {
    let inode = vol.inode_required(id)?;
    let stat = vol.stat(&inode)?;
    let kind = match stat.mode & 0o170000 {
        0o100000 => Kind::File,
        0o040000 => Kind::Dir,
        0o120000 => Kind::Symlink,
        _ => Kind::Other,
    };
    Ok(Node {
        id,
        kind,
        mode: stat.mode & 0o7777,
        uid: stat.uid,
        gid: stat.gid,
        size: stat.size,
    })
}

/// Look up a `/`-separated path from the volume root.
pub fn find(vol: &Volume<'_>, path: &str) -> Result<Option<Node>> {
    let mut id = ino::ROOT_DIR;
    for part in path.split('/').filter(|p| !p.is_empty()) {
        match vol.lookup(id, part.as_bytes())? {
            Some(entry) => id = entry.file_id(),
            None => return Ok(None),
        }
    }
    node(vol, id).map(Some)
}

/// A whole file, refusing one larger than `limit`.
pub fn read(vol: &Volume<'_>, n: &Node, limit: u64) -> Result<Vec<u8>> {
    if n.kind != Kind::File {
        refuse!("inode {} is not a regular file", n.id);
    }
    if n.size > limit {
        refuse!(
            "inode {} is {} bytes, more than the {limit} expected",
            n.id,
            n.size
        );
    }
    let inode = vol.inode_required(n.id)?;
    let mut out = vec![0; n.size as usize];
    let mut at = 0;
    while at < out.len() {
        let got = vol.read(&inode, at as u64, &mut out[at..])?;
        if got == 0 {
            refuse!("inode {} ended at {at} of {} bytes", n.id, n.size);
        }
        at += got;
    }
    Ok(out)
}

/// SHA-256 of a file of any size, read a piece at a time.
pub fn sha256_of(vol: &Volume<'_>, n: &Node) -> Result<[u8; 32]> {
    let inode = vol.inode_required(n.id)?;
    let mut hash = crate::hash::Sha256::new();
    let mut buf = vec![0; 8 << 20];
    let mut at = 0u64;
    while at < n.size {
        let got = vol.read(&inode, at, &mut buf)?;
        if got == 0 {
            refuse!("inode {} ended at {at} of {} bytes", n.id, n.size);
        }
        let got = got.min((n.size - at) as usize);
        hash.update(&buf[..got]);
        at += got as u64;
    }
    Ok(hash.finish())
}

pub fn readlink(vol: &Volume<'_>, n: &Node) -> Result<String> {
    match vol.readlink(n.id)? {
        Some(target) => Ok(String::from_utf8_lossy(&target).into_owned()),
        None => refuse!("inode {} has no link target", n.id),
    }
}

/// The entries of a directory, by name.
pub fn list(vol: &Volume<'_>, dir: &Node) -> Result<Vec<(String, Node)>> {
    let mut ids = Vec::new();
    vol.readdir(dir.id, Cookie::START, |name, value, _| {
        ids.push((String::from_utf8_lossy(name).into_owned(), value.file_id));
        true
    })?;
    let mut out = Vec::with_capacity(ids.len());
    for (name, id) in ids {
        out.push((name, node(vol, id)?));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Every path under `root`, parents before children, relative to it.
pub fn walk(vol: &Volume<'_>, root: &Node) -> Result<Vec<(String, Node)>> {
    let mut out = Vec::new();
    let mut pending = vec![(String::new(), root.clone())];
    while let Some((prefix, dir)) = pending.pop() {
        for (name, n) in list(vol, &dir)? {
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            if n.is_dir() {
                pending.push((path.clone(), n.clone()));
            }
            out.push((path, n));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}
