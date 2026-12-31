// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The Mac owner, as `aurora-stub policy` needs them: which user of the
//! macOS install proves ownership, and that user's two keybag records.
//!
//! The records are read by the apfs kernel module (`APFS_IOC_OWNER_RECORDS`)
//! on a read-only mount of the macOS container's Preboot volume: only the
//! Secure Enclave and the storage controller can read the keybags they sit
//! in. They come back still wrapped; neither is any use without the enclave
//! and the owner's password.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::Path;
use std::sync::Arc;

use apfuse_core::volume::VolumeRole;
use apfuse_fs::{Container, FileDevice, Volume};

use crate::edit::{Content, Op};
use crate::error::{Error, Result, refuse};
use crate::session::Session;
use crate::stub::{Role, parse_uuid, uuid_text};

/// `_IOWR('A', 4, struct apfs_ioctl_owner_records)`.
const APFS_IOC_OWNER_RECORDS: u32 = 0xC050_4104;
const RECORD_MAX: usize = 4096;

/// The Data volume of the owner container at `path` and its volume group,
/// read without writing anything (the container may be mounted).
///
/// Unless `allow_stub` is `true`, an Aurora stub container is refused so a
/// caller cannot accidentally point `--owner-container` at a stub instead of
/// macOS. Set `allow_stub` only for a macOS-free host whose Aurora stub has
/// been explicitly enrolled with the owner's keybag records and `OWNER_FILES`.
pub fn owner_data_volume(
    path: &Path,
    group: Option<[u8; 16]>,
    allow_stub: bool,
) -> Result<([u8; 16], [u8; 16])> {
    let dev = Arc::new(FileDevice::open(path, true)?);
    let cx = Container::open(dev)?;
    let mut grouped = Vec::new();
    for (_, oid) in cx.volume_slots() {
        let sb = Volume::superblock_of(&cx, oid, cx.xid())?;
        if let Some(g) = sb.group_id() {
            grouped.push(GroupedVolume {
                group: *g,
                uuid: sb.vol_uuid,
                role: sb.role(),
                name: String::from_utf8_lossy(sb.name()).into_owned(),
            });
        }
    }
    let (volume, group) = pick_install(path, &grouped, group)?;
    if !allow_stub {
        refuse_stub_system(&cx, &group, path)?;
    }
    Ok((volume, group))
}

/// The macOS Data volume of the container at `path` and its volume group,
/// read without writing anything (the container may be mounted).
///
/// A container with one macOS install needs no `group`. One with several
/// (two volume groups with a Data volume each, as with a second macOS
/// installed beside the first) needs the install named by its volume-group
/// UUID in `group` (`--owner-volume-group`); without it the installs are
/// listed and refused, never guessed. A `group` naming no install is refused.
pub fn macos_data_volume(path: &Path, group: Option<[u8; 16]>) -> Result<([u8; 16], [u8; 16])> {
    owner_data_volume(path, group, false)
}

/// A volume in a volume group, as [`pick_install`] chooses among them.
struct GroupedVolume {
    group: [u8; 16],
    uuid: [u8; 16],
    role: VolumeRole,
    name: String,
}

/// The Data volume and volume group of the macOS install `want` names, or of
/// the only one in `grouped` when `want` is None.
fn pick_install(
    path: &Path,
    grouped: &[GroupedVolume],
    want: Option<[u8; 16]>,
) -> Result<([u8; 16], [u8; 16])> {
    let data: Vec<&GroupedVolume> = grouped
        .iter()
        .filter(|v| v.role == VolumeRole::DATA)
        .collect();
    let Some(first) = data.first() else {
        refuse!(
            "{} holds no grouped Data volume: not a macOS container",
            path.display()
        );
    };
    let installs = install_groups(&data);
    let group = match want {
        Some(g) => g,
        None if installs.len() == 1 => first.group,
        None => refuse!(
            "{} holds {} macOS installs; name the one whose owner to use with \
             --owner-volume-group <its volume group UUID>:\n{}",
            path.display(),
            installs.len(),
            list_installs(grouped, &installs)
        ),
    };
    let mut hits = data.iter().filter(|v| v.group == group);
    match (hits.next(), hits.next()) {
        (Some(v), None) => Ok((v.uuid, v.group)),
        (None, _) => refuse!(
            "{} has no macOS install in volume group {}; its installs:\n{}",
            path.display(),
            uuid_text(&group),
            list_installs(grouped, &installs)
        ),
        (Some(_), Some(_)) => refuse!(
            "{} holds more than one Data volume in volume group {}; not supported",
            path.display(),
            uuid_text(&group)
        ),
    }
}

/// The volume groups of `data`, once each, in slot order.
fn install_groups(data: &[&GroupedVolume]) -> Vec<[u8; 16]> {
    let mut groups: Vec<[u8; 16]> = Vec::new();
    for v in data {
        if !groups.contains(&v.group) {
            groups.push(v.group);
        }
    }
    groups
}

/// One line per install: its volume group UUID, then the role and name of
/// each of its volumes (names quoted and escaped: they come from the disk).
fn list_installs(grouped: &[GroupedVolume], installs: &[[u8; 16]]) -> String {
    installs
        .iter()
        .map(|g| {
            let vols: Vec<String> = grouped
                .iter()
                .filter(|v| v.group == *g)
                .map(|v| format!("{} {:?}", v.role.label(), v.name))
                .collect();
            format!("  {}  {}", uuid_text(g), vols.join(", "))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Refuse a container whose System volume in `group` carries an Aurora
/// stub's markers or app: the owner's files come from macOS, and the stub
/// itself (often the other APFS container on the same disk) has none or a
/// stale copy.
fn refuse_stub_system(cx: &Container, group: &[u8; 16], path: &Path) -> Result<()> {
    use crate::system::{APPS, IAPM, IAPM_OFF, SV_OFF};
    for (_, oid) in cx.volume_slots() {
        let sb = Volume::superblock_of(cx, oid, cx.xid())?;
        if sb.role() != VolumeRole::SYSTEM || sb.group_id() != Some(group) {
            continue;
        }
        // A stub's System is never sealed. macOS's is, and its live copy often
        // has a broken seal after an update, which makes it unreadable here:
        // macOS starts from a snapshot of it.
        if sb.is_sealed() {
            continue;
        }
        let vol = Volume::open(cx, oid)?;
        for marker in [IAPM, IAPM_OFF, SV_OFF].into_iter().chain(APPS) {
            if crate::stub::find(&vol, marker)?.is_some() {
                refuse!(
                    "{} is an Aurora stub (its System has {marker}), not the macOS install: \
                     point --owner-container at the macOS container",
                    path.display()
                );
            }
        }
    }
    Ok(())
}

/// The users the macOS install lists as able to unlock it, from
/// `<group>/var/db/CryptoUserInfo.plist` on its Preboot volume mounted at
/// `preboot`: the plist's keys are user UUIDs.
pub fn owner_candidates(preboot: &Path, group: &[u8; 16]) -> Result<Vec<[u8; 16]>> {
    let file = preboot
        .join(uuid_text(group))
        .join("var/db/CryptoUserInfo.plist");
    let bytes = std::fs::read(&file).map_err(|e| {
        Error::Refused(format!(
            "{}: {e}; name the owner with --owner",
            file.display()
        ))
    })?;
    Ok(uuids_in(&bytes))
}

/// The account names of `users`, as CryptoUserInfo gives them.
fn owner_names(preboot: &Path, group: &[u8; 16], users: &[[u8; 16]]) -> Vec<String> {
    let file = preboot.join(uuid_text(group)).join("var/db/CryptoUserInfo.plist");
    let doc = std::fs::read(file).ok().and_then(|b| crate::plist::parse_any(&b).ok());
    let name = |user: &[u8; 16]| match doc.as_ref()?.string_at(&[&uuid_text(user), "ShortName"]) {
        Some(n) if !n.is_empty() && !n.chars().any(char::is_control) => Some(n.to_owned()),
        _ => None,
    };
    users.iter().map(|u| name(u).unwrap_or_else(|| uuid_text(u))).collect()
}

/// The users that can approve a new boot policy: a FileVault recovery key and
/// accounts without administrator rights are listed too, and can't.
fn administrators(preboot: &Path, group: &[u8; 16], users: Vec<[u8; 16]>) -> Vec<[u8; 16]> {
    let file = preboot.join(uuid_text(group)).join("var/db/AdminUserRecoveryInfo.plist");
    let admins = std::fs::read(file).map(|b| uuids_in(&b)).unwrap_or_default();
    let some: Vec<_> = users.iter().copied().filter(|u| admins.contains(u)).collect();
    if some.is_empty() { users } else { some }
}

/// Let the person at the terminal pick one of `names`.
fn ask_owner(names: &[String]) -> Result<Option<usize>> {
    use std::io::{BufRead, IsTerminal, Write};
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Ok(None);
    }
    eprintln!("This Mac has several administrators. Whose macOS password do you want to use?");
    for (i, name) in names.iter().enumerate() {
        eprintln!("  {}) {name}", i + 1);
    }
    eprint!("Number: ");
    std::io::stderr().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let picked = line.trim().parse::<usize>().ok().filter(|n| (1..=names.len()).contains(n));
    let Some(picked) = picked else {
        refuse!("no macOS account chosen. Nothing was changed");
    };
    Ok(Some(picked - 1))
}

/// The owner `policy` and `owner-sync` act for: `explicit` when given, else
/// the only administrator macOS lists in CryptoUserInfo, else the one the
/// person at the terminal picks.
pub fn choose_owner(
    preboot: &Path,
    group: &[u8; 16],
    explicit: Option<[u8; 16]>,
) -> Result<[u8; 16]> {
    if let Some(u) = explicit {
        return Ok(u);
    }
    let users = administrators(preboot, group, owner_candidates(preboot, group)?);
    let names = owner_names(preboot, group, &users);
    let at = match users.as_slice() {
        [] => refuse!("macOS lists no user who can approve this; name the owner with --owner"),
        [_] => 0,
        many => match ask_owner(&names)? {
            Some(at) => at,
            None => refuse!(
                "macOS lists {} users; name the owner with --owner:\n{}",
                many.len(),
                many.iter()
                    .zip(&names)
                    .map(|(u, n)| format!("  {}  {n}", uuid_text(u)))
                    .collect::<Vec<_>>()
                    .join("\n")
            ),
        },
    };
    println!("  Mac owner:       {} (macOS account)", names[at]);
    Ok(users[at])
}

/// The user lists bputil reads from a group's Preboot `var/db` in a 1TR to
/// find the Mac owner. A stub group without them, or with a copy from an
/// older macOS install, fails `bputil -nc` with "Unknown user" or "no
/// authorized owner users" after its 1TR has already opened.
pub const OWNER_FILES: [&str; 3] = [
    "AdminUserRecoveryInfo.plist",
    "AllUsersInfo.plist",
    "CryptoUserInfo.plist",
];

/// The owner files of a macOS install, read and checked: each of
/// [`OWNER_FILES`] is present and lists `user`.
pub struct OwnerFiles {
    pub user: [u8; 16],
    pub files: Vec<(&'static str, Vec<u8>)>,
}

impl OwnerFiles {
    /// Check `files` (from a macOS Preboot `var/db`) for `user`. Refuses
    /// when a file is missing or does not list the owner, since bputil
    /// would then still not find them.
    pub fn new(user: [u8; 16], files: Vec<(&'static str, Vec<u8>)>) -> Result<Self> {
        for name in OWNER_FILES {
            let Some((_, bytes)) = files.iter().find(|(n, _)| *n == name) else {
                refuse!("the macOS Preboot has no var/db/{name}");
            };
            check_owner_record(name, bytes, &user)?;
        }
        Ok(Self { user, files })
    }

    /// Read them from `source_db`, the macOS group's `var/db` on its Preboot
    /// (mounted read only).
    pub fn read(source_db: &Path, user: [u8; 16]) -> Result<Self> {
        let mut files = Vec::new();
        for name in OWNER_FILES {
            let file = source_db.join(name);
            let bytes = std::fs::read(&file)
                .map_err(|e| Error::Refused(format!("{}: {e}", file.display())))?;
            if bytes.len() > 1 << 20 {
                refuse!("{} is larger than 1 MiB", file.display());
            }
            files.push((name, bytes));
        }
        Self::new(user, files)
    }

    /// Read and verify [`OWNER_FILES`] from `container` (its Preboot mounted
    /// read only at `mount`) in volume group `group`, or the only one there,
    /// for the owner `explicit` or the only one it lists. Set `allow_stub`
    /// only when reading from an owner-enrolled Aurora stub container.
    pub fn from_container(
        container: &Path,
        mount: &Path,
        explicit: Option<[u8; 16]>,
        group: Option<[u8; 16]>,
        allow_stub: bool,
    ) -> Result<Self> {
        let (_, group) = owner_data_volume(container, group, allow_stub)?;
        let user = choose_owner(mount, &group, explicit)?;
        Self::read(&mount.join(uuid_text(&group)).join("var/db"), user)
    }

    /// The macOS install on `container` (its Preboot mounted read only at
    /// `mount`) in volume group `group`, or the only one there, for the owner
    /// `explicit` or the only one it lists.
    #[cfg(test)]
    pub fn from_macos(
        container: &Path,
        mount: &Path,
        explicit: Option<[u8; 16]>,
        group: Option<[u8; 16]>,
    ) -> Result<Self> {
        Self::from_container(container, mount, explicit, group, false)
    }

    fn get(&self, name: &str) -> &[u8] {
        &self.files.iter().find(|(n, _)| *n == name).expect("checked by new").1
    }
}

/// The steps that make the stub's `<vgid>/var/db` carry `source`: `current`
/// is what the stub has now (None when absent), `var_db` whether `var` and
/// `var/db` exist. A file already identical is left alone; a different one
/// is kept beside the new one as `<name>.prev-<sha8>`.
pub fn sync_ops(
    vgid: &str,
    var_db: (bool, bool),
    source: &OwnerFiles,
    current: &[(&str, Option<Vec<u8>>)],
    existing: &[String],
) -> Result<Vec<Op>> {
    let mut ops = Vec::new();
    let (has_var, has_var_db) = var_db;
    if !has_var {
        ops.push(Op::Mkdir {
            path: format!("{vgid}/var"),
        });
    }
    if !has_var_db {
        ops.push(Op::Mkdir {
            path: format!("{vgid}/var/db"),
        });
    }
    for name in OWNER_FILES {
        let new = source.get(name);
        let path = format!("{vgid}/var/db/{name}");
        match current.iter().find(|(n, _)| *n == name).and_then(|(_, b)| b.as_ref()) {
            Some(old) if old == new => continue,
            Some(old) => ops.push(Op::Rename {
                from: path.clone(),
                to: format!("{vgid}/var/db/{}", backup_name(name, old, existing)?),
            }),
            None => {}
        }
        ops.push(Op::Write {
            path,
            content: Content::Bytes(new.to_vec()),
            mode: 0o644,
        });
    }
    Ok(ops)
}

/// Refuse `bytes` (the macOS install's `var/db/<name>`) unless it is a
/// property list holding the owner's own record in that file's layout:
/// CryptoUserInfo is keyed by user UUID; AdminUserRecoveryInfo and
/// AllUsersInfo are keyed by short name, each entry naming its user in
/// `GeneratedUID`. Copying anything less would leave bputil without an owner.
pub fn check_owner_record(name: &str, bytes: &[u8], owner: &[u8; 16]) -> Result<()> {
    let short = &uuid_text(owner)[..8];
    let value = crate::plist::parse_any(bytes).map_err(|e| {
        Error::Refused(format!(
            "the macOS Preboot's var/db/{name} is not a property list ({e})"
        ))
    })?;
    let Some(entries) = value.as_dict() else {
        refuse!("the macOS Preboot's var/db/{name} is not a dictionary");
    };
    let is_owner = |text: &str| parse_uuid(text).as_ref() == Some(owner);
    let found = if name == "CryptoUserInfo.plist" {
        entries
            .iter()
            .any(|(key, record)| is_owner(key) && record.as_dict().is_some())
    } else {
        entries.iter().any(|(_, record)| {
            record
                .get("GeneratedUID")
                .and_then(|g| g.as_str())
                .is_some_and(is_owner)
        })
    };
    if !found {
        refuse!("the macOS Preboot's var/db/{name} has no record for the owner {short}…");
    }
    Ok(())
}

/// A free name in `existing` (the stub's `var/db` names) to keep the
/// replaced `old` under: `<name>.prev-<sha8>`, or `-2`, `-3`… after it when
/// an earlier sync already used that name (A -> B -> A -> B).
fn backup_name(name: &str, old: &[u8], existing: &[String]) -> Result<String> {
    let base = format!("{name}.prev-{}", crate::boot::sha8(old));
    let taken = |n: &str| existing.iter().any(|e| e.eq_ignore_ascii_case(n));
    if !taken(&base) {
        return Ok(base);
    }
    for i in 2..1000 {
        let n = format!("{base}-{i}");
        if !taken(&n) {
            return Ok(n);
        }
    }
    refuse!("var/db holds too many backups of {name}; remove old .prev- copies");
}

/// `owner-sync`: make the stub group's `var/db` carry `source`.
pub fn sync(s: &mut Session, source: &OwnerFiles) -> Result<()> {
    let vgid = s.stub.vgid_text();
    let mut current = Vec::new();
    for name in OWNER_FILES {
        let b = s
            .stub
            .read_optional(Role::Preboot, &format!("{vgid}/var/db/{name}"), 1 << 20)?;
        println!(
            "  stub var/db/{name}: {}",
            match &b {
                None => "missing",
                Some(b) if check_owner_record(name, b, &source.user).is_ok() => {
                    "has the owner's record"
                }
                Some(_) => "does NOT have the owner's record",
            }
        );
        current.push((name, b));
    }
    let var_db = (
        s.stub.find(Role::Preboot, &format!("{vgid}/var"))?.is_some(),
        s.stub.find(Role::Preboot, &format!("{vgid}/var/db"))?.is_some(),
    );
    let existing = match s.stub.find(Role::Preboot, &format!("{vgid}/var/db"))? {
        Some(dir) => crate::stub::list(&s.stub.volume(Role::Preboot)?, &dir)?
            .into_iter()
            .map(|(n, _)| n)
            .collect(),
        None => Vec::new(),
    };
    let ops = sync_ops(&vgid, var_db, source, &current, &existing)?;
    if ops.is_empty() {
        println!("owner files already match the macOS install; nothing to do");
        return Ok(());
    }
    s.step(Role::Preboot, "owner-sync", ops)
}

/// An owner file in the layout macOS writes (XML), listing `users`.
#[cfg(test)]
pub(crate) fn test_owner_plist(name: &str, users: &[&str]) -> Vec<u8> {
    let body: String = users
        .iter()
        .enumerate()
        .map(|(i, u)| {
            if name == "CryptoUserInfo.plist" {
                format!("<key>{u}</key><dict><key>ShortName</key><string>u{i}</string></dict>")
            } else {
                format!("<key>u{i}</key><dict><key>GeneratedUID</key><string>{u}</string></dict>")
            }
        })
        .collect();
    format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\"><dict>{body}</dict></plist>\n")
        .into_bytes()
}

/// A macOS container image at `path`: for each `(name, data, group)` an
/// install with its Data volume `<name> - Data` (UUID `data`) and System
/// volume `<name>` in volume group `group`, then a Preboot.
#[cfg(test)]
pub(crate) fn test_macos_container(path: &Path, installs: &[(&str, [u8; 16], [u8; 16])]) {
    use apfuse_core::nx::NX_DEFAULT_BLOCK_SIZE;
    use apfuse_fs::Device;
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let staging = path.with_extension("staging");
    File::create(&staging).unwrap().set_len(64 << 20).unwrap();
    {
        let dev: Arc<dyn Device> = Arc::new(FileDevice::open(&staging, false).unwrap());
        let mut cx = format_container(
            dev,
            FormatOptions {
                block_size: NX_DEFAULT_BLOCK_SIZE,
                block_count: None,
                uuid: None,
                max_file_systems: Some(8),
                initial_volume: None,
            },
        )
        .unwrap();
        for (name, data, group) in installs {
            for (vol_name, role, uuid) in [
                (format!("{name} - Data"), VolumeRole::DATA, Some(*data)),
                (name.to_string(), VolumeRole::SYSTEM, None),
            ] {
                let mut opts = VolumeOptions::new(vol_name);
                opts.role = role;
                opts.uuid = uuid;
                opts.volume_group_id = Some(*group);
                cx = create_volume(&cx, opts).unwrap().1;
            }
        }
        let mut opts = VolumeOptions::new("Preboot");
        opts.role = VolumeRole::PREBOOT;
        create_volume(&cx, opts).unwrap();
    }
    // A fresh inode: no descriptor that held the writer's lock (one a
    // concurrent test's fork may have inherited) refers to the image.
    std::fs::copy(&staging, path).unwrap();
    std::fs::remove_file(&staging).unwrap();
}

/// A fresh directory under the system temp dir, removed on drop.
#[cfg(test)]
pub(crate) struct TestDir(pub std::path::PathBuf);

#[cfg(test)]
impl TestDir {
    pub(crate) fn new(tag: &str) -> Self {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "aurora-stub-owner-test-{}-{id}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A macOS Preboot "mount" at `preboot` (a plain directory): `group`'s
/// `var/db` with the owner files listing `users`.
#[cfg(test)]
pub(crate) fn test_preboot_owner_files(preboot: &Path, group: &[u8; 16], users: &[&str]) {
    let db = preboot.join(uuid_text(group)).join("var/db");
    std::fs::create_dir_all(&db).unwrap();
    for name in OWNER_FILES {
        std::fs::write(db.join(name), test_owner_plist(name, users)).unwrap();
    }
}

/// Every UUID written out as text in `bytes`, once each, in order: the keys of
/// an XML or a binary property list alike.
fn uuids_in(bytes: &[u8]) -> Vec<[u8; 16]> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for w in bytes.windows(36) {
        let shape = w.iter().enumerate().all(|(i, &b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
        if let Some(u) = shape
            .then(|| core::str::from_utf8(w).ok().and_then(parse_uuid))
            .flatten()
            && seen.insert(u)
        {
            out.push(u);
        }
    }
    out
}

/// The owner's unlock record and their volume's wrapped key, from the apfs
/// module through the Preboot volume mounted (read only) at `preboot`.
pub fn records(
    preboot: &Path,
    volume: &[u8; 16],
    group: &[u8; 16],
    user: &[u8; 16],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let dir = File::open(preboot)?;
    let mut unlock = vec![0u8; RECORD_MAX];
    let mut key = vec![0u8; RECORD_MAX];
    let mut arg = [0u8; 80];
    arg[0..16].copy_from_slice(volume);
    arg[16..32].copy_from_slice(group);
    arg[32..48].copy_from_slice(user);
    arg[56..60].copy_from_slice(&(RECORD_MAX as u32).to_le_bytes());
    arg[60..64].copy_from_slice(&(RECORD_MAX as u32).to_le_bytes());
    arg[64..72].copy_from_slice(&(unlock.as_mut_ptr() as u64).to_le_bytes());
    arg[72..80].copy_from_slice(&(key.as_mut_ptr() as u64).to_le_bytes());
    // SAFETY: `arg` is the 80-byte argument the request number encodes; its
    // two pointers are to buffers of the lengths beside them, live for the
    // call.
    let rc = unsafe {
        libc::ioctl(
            dir.as_raw_fd(),
            APFS_IOC_OWNER_RECORDS as _,
            arg.as_mut_ptr(),
        )
    };
    if rc < 0 {
        let e = std::io::Error::last_os_error();
        return Err(match e.raw_os_error() {
            Some(libc::ENOKEY) => {
                Error::Refused("that user has no record on the macOS volume".into())
            }
            Some(libc::ENOTTY) => Error::Refused(format!(
                "{} is not an apfs mount from a module with owner records",
                preboot.display()
            )),
            _ => Error::Io(e),
        });
    }
    let len = |at: usize| u32::from_le_bytes(arg[at..at + 4].try_into().unwrap()) as usize;
    let (ulen, klen) = validate_record_lengths(len(56), len(60))?;
    unlock.truncate(ulen);
    key.truncate(klen);
    Ok((unlock, key))
}

fn validate_record_lengths(ulen: usize, klen: usize) -> Result<(usize, usize)> {
    if ulen == 0 || ulen > RECORD_MAX {
        return Err(Error::Verify(format!(
            "invalid unlock record length {ulen} (expected 1..={RECORD_MAX})"
        )));
    }
    if klen == 0 || klen > RECORD_MAX {
        return Err(Error::Verify(format!(
            "invalid volume key record length {klen} (expected 1..={RECORD_MAX})"
        )));
    }
    Ok((ulen, klen))
}

/// Sensitive bytes zeroized across their full allocation capacity on drop.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    pub fn with_capacity(cap: usize) -> Self {
        Self(Vec::with_capacity(cap))
    }

    /// Append a byte only when capacity already suffices, avoiding heap
    /// reallocation that could leave unzeroized secret prefixes behind.
    pub fn push_byte(&mut self, byte: u8) -> bool {
        if self.0.len() < self.0.capacity() {
            self.0.push(byte);
            true
        } else {
            false
        }
    }

    #[cfg(test)]
    pub fn from_vec(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl core::ops::Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        let cap = self.0.capacity();
        let ptr = self.0.as_mut_ptr();
        for i in 0..cap {
            // SAFETY: `ptr` is valid for `cap` bytes owned exclusively by `self.0`.
            unsafe { core::ptr::write_volatile(ptr.add(i), 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.0.clear();
    }
}

/// Maximum password length accepted by the SEP enclave (`sepdev::PASSWORD_MAX`).
pub const PASSWORD_MAX: usize = 256;

fn extract_password_line(mut raw: SecretBytes) -> Result<SecretBytes> {
    let end = raw.0.iter().position(|&b| b == b'\n').unwrap_or(raw.0.len());
    if end == 0 {
        refuse!("the password read from --password-fd is empty");
    }
    if end > PASSWORD_MAX {
        refuse!("the password read from --password-fd exceeds {PASSWORD_MAX} bytes");
    }
    raw.0.truncate(end);
    Ok(raw)
}

/// The password from file descriptor `fd` (never from the command line): its
/// bytes up to the first newline.
pub fn password_from_fd(fd: i32) -> Result<SecretBytes> {
    if fd < 0 {
        refuse!("--password-fd needs a descriptor");
    }
    // SAFETY: the caller hands over `fd` for this read; it is closed when the
    // file drops.
    let f = unsafe { File::from_raw_fd(fd) };
    // Pre-allocate to avoid reallocating secret bytes onto abandoned heap buffers;
    // read at most PASSWORD_MAX + 2 bytes so we can detect overlong passwords
    // without unbounded allocation.
    let mut raw = SecretBytes(Vec::with_capacity(PASSWORD_MAX + 2));
    f.take((PASSWORD_MAX + 2) as u64).read_to_end(&mut raw.0)?;
    extract_password_line(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuids_are_found_in_either_plist_form() {
        let a = "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9";
        let b = "11111111-2222-3333-4444-555555555555";
        let xml = format!("<dict><key>{a}</key><dict/><key>{b}</key><dict/><key>{a}</key></dict>");
        let got = uuids_in(xml.as_bytes());
        assert_eq!(got, [parse_uuid(a).unwrap(), parse_uuid(b).unwrap()]);
        // A binary plist keeps the key as ASCII between other bytes.
        let mut bin = b"bplist00\xd1\x01\x02\x5f\x10\x24".to_vec();
        bin.extend_from_slice(b.as_bytes());
        bin.extend_from_slice(&[0x08, 0x0b]);
        assert_eq!(uuids_in(&bin), [parse_uuid(b).unwrap()]);
        assert!(uuids_in(b"0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F").is_empty());
    }

    const OWNER: &str = "92C97846-0000-4000-8000-000000000001";
    const OLD: &str = "0AA8170B-0000-4000-8000-000000000002";

    fn source(users: &[&str]) -> Vec<(&'static str, Vec<u8>)> {
        OWNER_FILES
            .iter()
            .map(|n| (*n, super::test_owner_plist(n, users)))
            .collect()
    }

    fn paths(ops: &[Op]) -> Vec<String> {
        ops.iter()
            .map(|op| match op {
                Op::Mkdir { path } => format!("mkdir {path}"),
                Op::Write { path, .. } => format!("write {path}"),
                Op::Rename { from, to } => format!("rename {from} -> {to}"),
                Op::Symlink { path, .. } => format!("link {path}"),
                Op::Remove { path } => format!("rm {path}"),
                Op::SetAside { path, .. } => format!("set aside {path}"),
            })
            .collect()
    }

    #[test]
    fn owner_sync_copies_replaces_and_skips() {
        let owner = parse_uuid(OWNER).unwrap();
        let src = OwnerFiles::new(owner, source(&[OWNER])).unwrap();
        // A stub with no var/db at all (made from Linux): mkdirs and three writes.
        let none: Vec<(&str, Option<Vec<u8>>)> = OWNER_FILES.iter().map(|n| (*n, None)).collect();
        let ops = sync_ops("VG", (false, false), &src, &none, &[]).unwrap();
        assert_eq!(
            paths(&ops),
            vec![
                "mkdir VG/var",
                "mkdir VG/var/db",
                "write VG/var/db/AdminUserRecoveryInfo.plist",
                "write VG/var/db/AllUsersInfo.plist",
                "write VG/var/db/CryptoUserInfo.plist",
            ]
        );
        // The J616s 12-07 shape: a stale AdminUserRecoveryInfo from an older
        // install (another user), the other two already current.
        let stale = super::test_owner_plist(OWNER_FILES[0], &[OLD]);
        let cur = vec![
            (OWNER_FILES[0], Some(stale.clone())),
            (OWNER_FILES[1], Some(src.files[1].1.clone())),
            (OWNER_FILES[2], Some(src.files[2].1.clone())),
        ];
        let ops = sync_ops("VG", (true, true), &src, &cur, &[]).unwrap();
        let sha = crate::boot::sha8(&stale);
        let backup = format!("AdminUserRecoveryInfo.plist.prev-{sha}");
        assert_eq!(
            paths(&ops),
            vec![
                format!("rename VG/var/db/AdminUserRecoveryInfo.plist -> VG/var/db/{backup}"),
                "write VG/var/db/AdminUserRecoveryInfo.plist".to_string(),
            ]
        );
        // A -> B -> A -> B: that backup name is taken, so the next one is used.
        let existing = vec![backup.clone(), format!("{backup}-2")];
        let ops = sync_ops("VG", (true, true), &src, &cur, &existing).unwrap();
        assert_eq!(
            paths(&ops)[0],
            format!("rename VG/var/db/AdminUserRecoveryInfo.plist -> VG/var/db/{backup}-3")
        );
        // Already in sync: nothing to do.
        let same: Vec<(&str, Option<Vec<u8>>)> =
            src.files.iter().map(|(n, b)| (*n, Some(b.clone()))).collect();
        assert!(sync_ops("VG", (true, true), &src, &same, &[]).unwrap().is_empty());
    }

    #[test]
    fn owner_records_are_parsed_not_scanned() {
        // A binary plist that names one large object many times is refused
        // by the validator before it is expanded.
        let bomb = crate::plist::tests::shared_refs_bplist(5, 65536);
        let e = check_owner_record("AdminUserRecoveryInfo.plist", &bomb, &parse_uuid(OWNER).unwrap())
            .expect_err("refused");
        assert!(e.to_string().contains("decoding budget"), "{e}");
        let owner = parse_uuid(OWNER).unwrap();
        let ok = |name: &str, bytes: &[u8]| check_owner_record(name, bytes, &owner);
        for (name, bytes) in source(&[OLD, OWNER]) {
            ok(name, &bytes).unwrap();
        }
        // Binary property lists (plistlib FMT_BINARY), as older macOS writes.
        ok("AdminUserRecoveryInfo.plist", &hex(BINARY_ADMIN)).unwrap();
        ok("CryptoUserInfo.plist", &hex(BINARY_CRYPTO)).unwrap();
        let refused = |name: &str, bytes: &[u8], why: &str| {
            let e = ok(name, bytes).expect_err("refused").to_string();
            assert!(e.contains(why), "{name}: {e}");
        };
        // The UUID as plain text, in a comment, or in a string value only.
        refused("CryptoUserInfo.plist", OWNER.as_bytes(), "not a property list");
        let comment = format!("<plist><dict><!-- {OWNER} --><key>{OLD}</key><dict/></dict></plist>");
        refused("CryptoUserInfo.plist", comment.as_bytes(), "no record for the owner 92C97846");
        let value = format!(
            "<plist><dict><key>user</key><dict><key>RealName</key><string>{OWNER}</string>\
             <key>GeneratedUID</key><string>{OLD}</string></dict></dict></plist>"
        );
        refused("AllUsersInfo.plist", value.as_bytes(), "no record for the owner");
        // An entry keyed by the UUID is not a GeneratedUID record, and a
        // UUID key without a record is not a CryptoUserInfo user.
        let keyed = format!("<plist><dict><key>{OWNER}</key><dict/></dict></plist>");
        refused("AdminUserRecoveryInfo.plist", keyed.as_bytes(), "no record for the owner");
        let bare = format!("<plist><dict><key>{OWNER}</key><string>x</string></dict></plist>");
        refused("CryptoUserInfo.plist", bare.as_bytes(), "no record for the owner");
        // Not a dictionary, truncated XML, truncated or damaged binary.
        refused("AllUsersInfo.plist", b"<plist><array/></plist>", "not a dictionary");
        let xml = super::test_owner_plist("AllUsersInfo.plist", &[OWNER]);
        refused("AllUsersInfo.plist", &xml[..xml.len() / 2], "not a property list");
        let bin = hex(BINARY_ADMIN);
        refused("AdminUserRecoveryInfo.plist", &bin[..bin.len() - 20], "not a property list");
        let mut bad = bin.clone();
        let n = bad.len();
        bad[n - 9] = 0xFF; // offset table pointer past the end
        refused("AdminUserRecoveryInfo.plist", &bad, "not a property list");
    }

    const BINARY_ADMIN: &str = "62706c6973743030d101025475736572d30304050608095f101741757468656e7469636174696f6e417574686f726974795c47656e657261746564554944585265616c4e616d65a1075c3b536861646f77486173683b5f102439324339373834362d303030302d343030302d383030302d3030303030303030303030315455736572080b1017313e4749567d0000000000000101000000000000000a00000000000000000000000000000082";
    const BINARY_CRYPTO: &str = "62706c6973743030d101025f102439324339373834362d303030302d343030302d383030302d303030303030303030303031d2030405065953686f72744e616d655855736572547970655475736572554f776e6572080b3237414a4f0000000000000101000000000000000700000000000000000000000000000055";

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn owner_sync_refuses_a_source_without_the_owner() {
        let owner = parse_uuid(OWNER).unwrap();
        // The owner missing from one file (AdminUserRecoveryInfo still names
        // an older user): copying it would not fix bputil.
        let mut src = source(&[OWNER]);
        src[0].1 = super::test_owner_plist(OWNER_FILES[0], &[OLD]);
        let e = OwnerFiles::new(owner, src).err().unwrap();
        assert!(
            e.to_string()
                .contains("AdminUserRecoveryInfo.plist has no record for the owner 92C97846"),
            "{e}"
        );
        // A file missing from the source.
        let mut src = source(&[OWNER]);
        src.pop();
        let e = OwnerFiles::new(owner, src).err().unwrap();
        assert!(e.to_string().contains("has no var/db/CryptoUserInfo.plist"), "{e}");
    }

    #[test]
    fn only_administrators_can_be_the_owner_and_names_are_shown() {
        let dir = TestDir::new("owner-choice");
        let group = parse_uuid(HD_GROUP).unwrap();
        let id = |s: &str| parse_uuid(s).unwrap();
        let db = dir.0.join(HD_GROUP).join("var/db");
        // A recovery key or a second account that isn't an administrator.
        test_preboot_owner_files(&dir.0, &group, &[OLD, OWNER]);
        std::fs::write(
            db.join("AdminUserRecoveryInfo.plist"),
            test_owner_plist("AdminUserRecoveryInfo.plist", &[OWNER]),
        )
        .unwrap();
        assert_eq!(choose_owner(&dir.0, &group, None).unwrap(), id(OWNER));
        assert_eq!(choose_owner(&dir.0, &group, Some(id(OLD))).unwrap(), id(OLD));
        assert_eq!(owner_names(&dir.0, &group, &[id(OWNER), id(OLD)]), ["u1", "u0"]);
        // Two administrators: without a terminal, name both.
        test_preboot_owner_files(&dir.0, &group, &[OLD, OWNER]);
        let users = administrators(&dir.0, &group, owner_candidates(&dir.0, &group).unwrap());
        assert_eq!(users, [id(OLD), id(OWNER)]);
        // Without that file, everyone listed stays a candidate.
        std::fs::remove_file(db.join("AdminUserRecoveryInfo.plist")).unwrap();
        assert_eq!(administrators(&dir.0, &group, users.clone()), users);
    }

    /// macOS's live System often has a broken seal: it starts from a snapshot.
    #[test]
    fn a_sealed_system_volume_is_never_opened() {
        use apfuse_fs::Device;
        use std::os::unix::fs::FileExt;
        let dir = TestDir::new("broken-seal");
        let img = dir.0.join("macos.img");
        let (data, group) = (parse_uuid(HD_DATA).unwrap(), parse_uuid(HD_GROUP).unwrap());
        test_macos_container(&img, &[("Macintosh HD", data, group)]);
        let (paddr, block) = {
            let dev: Arc<dyn Device> = Arc::new(FileDevice::open(&img, true).unwrap());
            let cx = Container::open(dev).unwrap();
            let system = cx.volume_slots().into_iter().map(|(_, oid)| oid).find(|&oid| {
                Volume::superblock_of(&cx, oid, cx.xid()).unwrap().role() == VolumeRole::SYSTEM
            });
            let paddr = cx.resolve_at(cx.omap(), system.unwrap(), cx.xid()).unwrap();
            (paddr as u64, cx.block_size() as u64)
        };
        let file = std::fs::OpenOptions::new().read(true).write(true).open(&img).unwrap();
        let mut sb = vec![0; block as usize];
        file.read_exact_at(&mut sb, paddr * block).unwrap();
        // The sealed flag, with integrity metadata that can't be read.
        let flags = u64::from_le_bytes(sb[56..64].try_into().unwrap()) | 0x20;
        sb[56..64].copy_from_slice(&flags.to_le_bytes());
        apfuse_core::checksum::seal(&mut sb);
        file.write_all_at(&sb, paddr * block).unwrap();
        drop(file);
        let dev: Arc<dyn Device> = Arc::new(FileDevice::open(&img, true).unwrap());
        let cx = Container::open(dev).unwrap();
        let unreadable = cx.volume_slots().into_iter().filter(|&(_, o)| Volume::open(&cx, o).is_err());
        assert_eq!(unreadable.count(), 1);
        assert_eq!(macos_data_volume(&img, Some(group)).unwrap(), (data, group));
    }

    const HD_DATA: &str = "D0000000-0000-4000-8000-0000000000A1";
    const HD_GROUP: &str = "C0000000-0000-4000-8000-0000000000A2";
    const HV_DATA: &str = "D0000000-0000-4000-8000-0000000000B1";
    const HV_GROUP: &str = "C0000000-0000-4000-8000-0000000000B2";

    #[test]
    fn the_owner_volume_group_picks_one_of_several_macos_installs() {
        let dir = TestDir::new("two-installs");
        let img = dir.0.join("macos.img");
        let u = |s: &str| parse_uuid(s).unwrap();
        test_macos_container(
            &img,
            &[
                ("Macintosh HD", u(HD_DATA), u(HD_GROUP)),
                ("macOS-HV", u(HV_DATA), u(HV_GROUP)),
            ],
        );
        // Each install lists its own owner, in its own group's Preboot var/db.
        let mnt = dir.0.join("preboot");
        let installs = [(HD_DATA, HD_GROUP, OLD), (HV_DATA, HV_GROUP, OWNER)];
        for (_, group, user) in installs {
            test_preboot_owner_files(&mnt, &u(group), &[user]);
        }

        // The selector picks that install's Data volume and Preboot var/db,
        // and its only user, whichever comes first on the disk.
        for (data, group, user) in installs {
            assert_eq!(
                macos_data_volume(&img, Some(u(group))).unwrap(),
                (u(data), u(group))
            );
            let files = OwnerFiles::from_macos(&img, &mnt, None, Some(u(group))).unwrap();
            assert_eq!(files.user, u(user));
            let db = mnt.join(group).join("var/db");
            for (name, bytes) in &files.files {
                assert_eq!(
                    bytes,
                    &std::fs::read(db.join(name)).unwrap(),
                    "{group} {name}"
                );
            }
        }
        // One install's owner is not taken from the other's files.
        let e = OwnerFiles::from_macos(&img, &mnt, Some(u(OWNER)), Some(u(HD_GROUP)))
            .err()
            .unwrap()
            .to_string();
        assert!(e.contains("has no record for the owner 92C97846"), "{e}");

        // Without the selector: refused, with every install listed and the
        // flag named, even when the owner is given.
        let listed = |e: &str| {
            for want in [
                format!("  {HD_GROUP}  data \"Macintosh HD - Data\", system \"Macintosh HD\""),
                format!("  {HV_GROUP}  data \"macOS-HV - Data\", system \"macOS-HV\""),
            ] {
                assert!(e.contains(&want), "{want:?} not in {e}");
            }
        };
        for owner in [None, Some(u(OWNER))] {
            let e = OwnerFiles::from_macos(&img, &mnt, owner, None)
                .err()
                .unwrap()
                .to_string();
            assert!(e.contains("holds 2 macOS installs"), "{e}");
            assert!(
                e.contains("--owner-volume-group <its volume group UUID>"),
                "{e}"
            );
            listed(&e);
        }
        // A volume group with no install, or the Data volume's UUID in place
        // of its group's: refused, with the installs listed.
        for bad in ["C0000000-0000-4000-8000-0000000000FF", HV_DATA] {
            let e = macos_data_volume(&img, Some(u(bad)))
                .unwrap_err()
                .to_string();
            assert!(
                e.contains(&format!("has no macOS install in volume group {bad}")),
                "{e}"
            );
            listed(&e);
        }
    }

    #[test]
    fn a_single_macos_install_needs_no_volume_group() {
        let dir = TestDir::new("one-install");
        let img = dir.0.join("macos.img");
        let u = |s: &str| parse_uuid(s).unwrap();
        test_macos_container(&img, &[("Macintosh HD", u(HD_DATA), u(HD_GROUP))]);
        let mnt = dir.0.join("preboot");
        test_preboot_owner_files(&mnt, &u(HD_GROUP), &[OWNER]);
        // As before the selector: the only install, and its only user.
        assert_eq!(
            macos_data_volume(&img, None).unwrap(),
            (u(HD_DATA), u(HD_GROUP))
        );
        let files = OwnerFiles::from_macos(&img, &mnt, None, None).unwrap();
        assert_eq!(files.user, u(OWNER));
        // Naming it gives the same; naming another group is refused.
        let named = OwnerFiles::from_macos(&img, &mnt, None, Some(u(HD_GROUP))).unwrap();
        assert_eq!((named.user, named.files), (files.user, files.files));
        let e = macos_data_volume(&img, Some(u(HV_GROUP)))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains(&format!("has no macOS install in volume group {HV_GROUP}")),
            "{e}"
        );
        assert!(
            e.contains(&format!("  {HD_GROUP}  data \"Macintosh HD - Data\"")),
            "{e}"
        );
        // A container with no grouped Data volume is still not a macOS one.
        let empty = dir.0.join("empty.img");
        test_macos_container(&empty, &[]);
        for group in [None, Some(u(HD_GROUP))] {
            let e = macos_data_volume(&empty, group).unwrap_err().to_string();
            assert!(e.contains("holds no grouped Data volume"), "{e}");
        }
    }

    #[test]
    fn two_data_volumes_in_one_group_are_refused() {
        // The engine will not make this, so the choice is tested on its own.
        let u = |s: &str| parse_uuid(s).unwrap();
        let vol = |uuid: &str, role, name: &str| GroupedVolume {
            group: u(HD_GROUP),
            uuid: u(uuid),
            role,
            name: name.into(),
        };
        let grouped = [
            vol(HD_DATA, VolumeRole::DATA, "A - Data"),
            vol(HV_DATA, VolumeRole::DATA, "B - Data"),
        ];
        for want in [None, Some(u(HD_GROUP))] {
            let e = pick_install(Path::new("x.img"), &grouped, want)
                .unwrap_err()
                .to_string();
            assert!(
                e.contains("more than one Data volume in volume group"),
                "{e}"
            );
        }
        // Names from the disk are escaped in the list.
        let odd = [GroupedVolume {
            name: "evil\n\u{1b}[2J".into(),
            ..vol(HD_DATA, VolumeRole::DATA, "")
        }];
        let e = pick_install(Path::new("x.img"), &odd, Some(u(HV_GROUP)))
            .unwrap_err()
            .to_string();
        assert!(e.contains(r#"data "evil\n\u{1b}[2J""#), "{e}");
    }

    #[test]
    fn the_password_is_read_to_the_first_newline() {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe() returns.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: the write end is ours to write and close.
        unsafe {
            libc::write(fds[1], b"secret\nrest".as_ptr().cast(), 11);
            libc::close(fds[1]);
        }
        assert_eq!(&*password_from_fd(fds[0]).unwrap(), b"secret");
        assert!(password_from_fd(-1).is_err());
    }

    #[test]
    fn rejects_invalid_record_lengths_and_oversized_passwords() {
        assert_eq!(validate_record_lengths(1, RECORD_MAX).unwrap(), (1, RECORD_MAX));
        assert!(validate_record_lengths(0, 16).is_err());
        assert!(validate_record_lengths(16, 0).is_err());
        assert!(validate_record_lengths(RECORD_MAX + 1, 16).is_err());
        assert!(validate_record_lengths(16, RECORD_MAX + 1).is_err());

        assert!(extract_password_line(SecretBytes(vec![b'a'; PASSWORD_MAX])).is_ok());
        assert!(extract_password_line(SecretBytes(vec![b'a'; PASSWORD_MAX + 1])).is_err());
        assert!(extract_password_line(SecretBytes(b"\nsecret".to_vec())).is_err());
    }

    #[test]
    fn stub_owner_requires_opt_in_and_verified_owner_files() {
        use apfuse_core::jrec::ino;
        use apfuse_fs::{Device, ops::NewFile, write::VolumeWriter};

        let dir = TestDir::new("stub-owner");
        let img = dir.0.join("stub.img");
        let u = |s: &str| parse_uuid(s).unwrap();
        test_macos_container(&img, &[("Aurora Linux", u(HD_DATA), u(HD_GROUP))]);

        // Place an Aurora stub marker on the System volume so default macOS checks refuse it.
        {
            let dev: Arc<dyn Device> = Arc::new(FileDevice::open(&img, false).unwrap());
            let cx = Arc::new(Container::open(dev).unwrap());
            let sys_oid = cx
                .volume_slots()
                .into_iter()
                .map(|(_, oid)| oid)
                .find(|&oid| {
                    Volume::superblock_of(&cx, oid, cx.xid())
                        .unwrap()
                        .role()
                        == VolumeRole::SYSTEM
                })
                .unwrap();
            let (mut w, mut txn) = VolumeWriter::begin(&cx, sys_oid).unwrap();
            let id = w
                .create(
                    &mut txn,
                    ino::ROOT_DIR,
                    b".IAPhysicalMedia",
                    NewFile {
                        mode: 0o100644,
                        uid: 0,
                        gid: 0,
                        rdev: 0,
                    },
                )
                .unwrap();
            w.write_at(&mut txn, id, 0, b"stub").unwrap();
            let (oid, paddr) = w.finish(&mut txn).unwrap();
            txn.container_omap_put(oid, paddr).unwrap();
            txn.commit().unwrap();
        }

        let mnt = dir.0.join("preboot");
        test_preboot_owner_files(&mnt, &u(HD_GROUP), &[OWNER]);

        // Default path still refuses an Aurora stub container.
        let err = macos_data_volume(&img, None).unwrap_err().to_string();
        assert!(err.contains("is an Aurora stub"), "{err}");
        assert!(OwnerFiles::from_macos(&img, &mnt, None, None).is_err());

        // Explicit opt-in accepts an owner-enrolled stub container and validates OWNER_FILES.
        assert_eq!(
            owner_data_volume(&img, None, true).unwrap(),
            (u(HD_DATA), u(HD_GROUP))
        );
        let files = OwnerFiles::from_container(&img, &mnt, None, None, true).unwrap();
        assert_eq!(files.user, u(OWNER));

        // Missing owner record or missing file still fails closed even with allow_stub=true.
        assert!(OwnerFiles::from_container(&img, &mnt, Some(u(OLD)), None, true).is_err());
        std::fs::remove_file(mnt.join(HD_GROUP).join("var/db/AdminUserRecoveryInfo.plist"))
            .unwrap();
        assert!(OwnerFiles::from_container(&img, &mnt, None, None, true).is_err());
    }
}
