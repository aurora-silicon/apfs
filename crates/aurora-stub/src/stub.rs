// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The stub container: opening it safely, finding its volumes by role, and
//! reading files out of them.

use std::collections::BTreeSet;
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

/// Mount points whose backing disks belong to the live booted system.
const LIVE_BOOT_MOUNTS: [&str; 4] = ["/", "/boot", "/boot/efi", "/efi"];

/// Resolve the whole-disk `major:minor` identifier (and sysfs disk name) for a
/// block device `dev_id` (`"major:minor"`). For a partition, walks up to its
/// parent whole disk; for a whole disk, returns itself.
fn whole_disk_for_dev_id(dev_id: &str) -> Option<(String, String)> {
    let sys = PathBuf::from(format!("/sys/dev/block/{dev_id}"));
    let canonical = fs::canonicalize(&sys).ok()?;
    let disk_dir = if canonical.join("partition").exists() {
        canonical.parent()?.to_path_buf()
    } else {
        canonical
    };
    let disk_id = fs::read_to_string(disk_dir.join("dev")).ok()?;
    let disk_id = disk_id.trim().to_string();
    if disk_id.is_empty() {
        return None;
    }
    let disk_name = disk_dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(&disk_id)
        .to_string();
    Some((disk_id, disk_name))
}

/// Collect all backing whole-disk `major:minor` identifiers under `dev_id`,
/// recursively following `/sys/dev/block/<id>/slaves/*` (covering dm-crypt,
/// LUKS, LVM, mdraid, and partition parents).
fn backing_whole_disks_for_dev_id(dev_id: &str) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut stack = vec![dev_id.to_string()];
    let mut disks = BTreeSet::new();

    while let Some(cur) = stack.pop() {
        if !visited.insert(cur.clone()) {
            continue;
        }
        let sys = PathBuf::from(format!("/sys/dev/block/{cur}"));
        let mut had_slaves = false;
        if let Ok(entries) = fs::read_dir(sys.join("slaves")) {
            for entry in entries.flatten() {
                if let Ok(raw) = fs::read_to_string(entry.path().join("dev")) {
                    let id = raw.trim();
                    if !id.is_empty() {
                        had_slaves = true;
                        stack.push(id.to_string());
                    }
                }
            }
        }
        if !had_slaves && let Some((disk_id, _)) = whole_disk_for_dev_id(&cur) {
            disks.insert(disk_id);
        }
    }

    disks.into_iter().collect()
}

/// Pure helper checking whether `target_disk` (a whole-disk `"major:minor"`
/// identifier) backs any active live boot/root mount listed in `mountinfo`.
///
/// Returns `Some(mount_point)` on conflict.
pub(crate) fn find_live_boot_disk_conflict(
    target_disk: &str,
    mountinfo: &str,
    resolve_source: &dyn Fn(&str) -> Option<String>,
    resolve_backing_disks: &dyn Fn(&str) -> Vec<String>,
) -> Option<String> {
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut left_fields = left.split_whitespace();
        let _mount_id = left_fields.next();
        let _parent_id = left_fields.next();
        let Some(dev_id) = left_fields.next() else {
            continue;
        };
        let _root = left_fields.next();
        let Some(mount_point) = left_fields.next() else {
            continue;
        };
        if !LIVE_BOOT_MOUNTS.contains(&mount_point) {
            continue;
        }
        let mut candidates = Vec::new();
        if !dev_id.starts_with("0:") {
            candidates.push(dev_id.to_string());
        }
        let source = right.split_whitespace().nth(1);
        if let Some(src) = source
            && src.starts_with('/')
            && let Some(src_id) = resolve_source(src)
            && !candidates.contains(&src_id)
        {
            candidates.push(src_id);
        }
        for id in candidates {
            if resolve_backing_disks(&id).iter().any(|d| d == target_disk) {
                return Some(mount_point.to_string());
            }
        }
    }
    None
}

/// Refuse any block device that shares a whole disk with the live system's
/// active `/`, `/boot`, `/boot/efi`, or `/efi` mounts.
///
/// Regular image files are unaffected. This runs unconditionally before any
/// `--force` decision so an unmounted macOS partition or sibling of the active
/// Linux boot/root partition can never be formatted by `create`.
pub fn check_not_live_boot_disk(path: &Path) -> Result<()> {
    let meta = fs::metadata(path)?;
    if !meta.file_type().is_block_device() {
        return Ok(());
    }
    let dev_id = format!("{}:{}", libc::major(meta.rdev()), libc::minor(meta.rdev()));
    let Some((target_disk, disk_name)) = whole_disk_for_dev_id(&dev_id) else {
        refuse!(
            "cannot resolve parent disk for block device {} ({dev_id})",
            path.display()
        );
    };
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    let resolve_source = |src: &str| -> Option<String> {
        let m = fs::metadata(src).ok()?;
        if !m.file_type().is_block_device() {
            return None;
        }
        Some(format!(
            "{}:{}",
            libc::major(m.rdev()),
            libc::minor(m.rdev())
        ))
    };
    if let Some(mount_point) = find_live_boot_disk_conflict(
        &target_disk,
        &mountinfo,
        &resolve_source,
        &backing_whole_disks_for_dev_id,
    ) {
        refuse!(
            "{} is on live boot disk {disk_name} (backs active {mount_point} mount); refusing to format a partition on the live boot disk",
            path.display()
        );
    }
    Ok(())
}

/// Return `true` only when `path` is a block device sharing a whole disk with
/// the running system's active `/`, `/boot`, `/boot/efi`, or `/efi` mounts.
pub fn is_on_live_boot_disk(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.file_type().is_block_device() {
        return false;
    }
    let dev_id = format!("{}:{}", libc::major(meta.rdev()), libc::minor(meta.rdev()));
    let Some((target_disk, _)) = whole_disk_for_dev_id(&dev_id) else {
        return false;
    };
    let Ok(mountinfo) = fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    let resolve_source = |src: &str| -> Option<String> {
        let m = fs::metadata(src).ok()?;
        if !m.file_type().is_block_device() {
            return None;
        }
        Some(format!(
            "{}:{}",
            libc::major(m.rdev()),
            libc::minor(m.rdev())
        ))
    };
    find_live_boot_disk_conflict(
        &target_disk,
        &mountinfo,
        &resolve_source,
        &backing_whole_disks_for_dev_id,
    )
    .is_some()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_boot_disk_conflict_detects_direct_dm_and_btrfs_siblings() {
        let mountinfo = "\
22 1 0:25 /@ / rw,relatime shared:1 - btrfs /dev/mapper/cryptroot rw,ssd
41 22 259:6 / /boot rw,relatime shared:2 - ext4 /dev/nvme0n1p6 rw
42 41 259:5 / /boot/efi rw,relatime shared:3 - vfat /dev/nvme0n1p5 rw
50 22 8:17 / /mnt/usb rw,relatime shared:4 - ext4 /dev/sdb1 rw
";
        let resolve_source = |src: &str| match src {
            "/dev/mapper/cryptroot" => Some("253:0".into()),
            "/dev/nvme0n1p6" => Some("259:6".into()),
            "/dev/nvme0n1p5" => Some("259:5".into()),
            "/dev/sdb1" => Some("8:17".into()),
            _ => None,
        };
        let resolve_backing = |id: &str| match id {
            // dm-crypt on nvme0n1p7 -> whole disk nvme0n1 (259:0)
            "253:0" => vec!["259:0".into()],
            "259:6" | "259:5" => vec!["259:0".into()],
            "8:17" => vec!["8:16".into()],
            _ => Vec::new(),
        };

        // Sibling partition on nvme0n1 (whole disk 259:0) is refused.
        assert_eq!(
            find_live_boot_disk_conflict("259:0", mountinfo, &resolve_source, &resolve_backing),
            Some("/".into())
        );

        // Separate disk (e.g. loop0 7:0 or secondary disk 8:16 mounted only at /mnt/usb) is allowed.
        assert_eq!(
            find_live_boot_disk_conflict("7:0", mountinfo, &resolve_source, &resolve_backing),
            None
        );
        assert_eq!(
            find_live_boot_disk_conflict("8:16", mountinfo, &resolve_source, &resolve_backing),
            None
        );
    }

    #[test]
    fn live_boot_disk_conflict_detects_efi_only_boot_disk() {
        let mountinfo = "\
22 1 8:2 / / rw,relatime - ext4 /dev/sda2 rw
42 22 259:1 / /efi rw,relatime - vfat /dev/nvme0n1p1 rw
";
        let resolve_source = |_: &str| None;
        let resolve_backing = |id: &str| match id {
            "8:2" => vec!["8:0".into()],
            "259:1" => vec!["259:0".into()],
            _ => Vec::new(),
        };

        assert_eq!(
            find_live_boot_disk_conflict("259:0", mountinfo, &resolve_source, &resolve_backing),
            Some("/efi".into())
        );
        assert_eq!(
            find_live_boot_disk_conflict("8:0", mountinfo, &resolve_source, &resolve_backing),
            Some("/".into())
        );
    }
}
