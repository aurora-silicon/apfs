// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Resolve the booted group first. An explicit upgrade target must identify
//! a unique additional stub on that same disk.

use crate::error::{Error, Result, refuse};
use crate::offer::{self, Stage1Check};
use crate::session::{Options, Session};
use crate::stub::{self, Role, Stub, parse_uuid, uuid_text};
use crate::upgrade_stub::{self, Action, Phase, PolicyMode, UpgradeState};
use crate::{Args, firmware, json};
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::Command;

const APFS: &str = "7c3457ef-0000-11aa-aa11-00306543ecac";
const ISC: &str = "69646961-6700-11aa-aa11-00306543ecac";

// Public restore URLs from aurora-installer macOS/scripts/restore-image-firmware.json.
// The built-in inventory selects the build. It does not grant upgrade approval.
const RESTORE_IMAGES: &[(&str, &str)] = &[
    (
        "26B7124",
        "https://updates.cdn-apple.com/2026FallFCS/04f50f4e-1485-4efb-bd81-f3d743fdff4a/UniversalMac_27.2_26B7124_Restore.ipsw",
    ),
    (
        "26B8125",
        "https://updates.cdn-apple.com/2026FallFCS/b83bb963-ebd8-4608-8b5d-fdc70cb24927/UniversalMac_27.2_26B8125_Restore.ipsw",
    ),
    (
        "26B123",
        "https://updates.cdn-apple.com/2026FallFCS/c9671975-52db-4fb5-9af2-00217169ba8d/UniversalMac_27.2_26B123_Restore.ipsw",
    ),
];

fn set_default_ipsw(args: &mut Args, compatible: &std::path::Path) -> Result<()> {
    let target = crate::qualify::DEFAULT_TARGET_FIRMWARE;
    if args.ipsw.is_none() && args.firmware.as_deref().unwrap_or(target) == target {
        args.ipsw = Some(default_ipsw(&fs::read(compatible)?)?.into());
    }
    Ok(())
}

fn default_ipsw(compatible: &[u8]) -> Result<&'static str> {
    let Some((soc, board)) = crate::qualify::soc_board_from_compatible(compatible) else {
        refuse!("cannot identify this Mac for restore image selection");
    };
    let table = crate::qualify::QualificationTable::builtin()?;
    let version = crate::qualify::DEFAULT_TARGET_FIRMWARE;
    let mut rows = table
        .rows
        .iter()
        .filter(|row| row.soc == soc && row.board == board && row.firmware == version);
    let (Some(row), None) = (rows.next(), rows.next()) else {
        refuse!("no unique macOS {version} restore build for {board} ({soc})");
    };
    let Some((_, url)) = RESTORE_IMAGES.iter().find(|(build, _)| *build == row.build) else {
        refuse!("no restore image URL for build {}", row.build);
    };
    Ok(url)
}

#[derive(Debug)]
struct Target {
    device: PathBuf,
    isc: PathBuf,
    disk: PathBuf,
    peers: Vec<PathBuf>,
    container: [u8; 16],
    group: [u8; 16],
    name: String,
}

fn uuid(name: &str) -> Result<[u8; 16]> {
    let data = fs::read(format!("/proc/device-tree/chosen/{name}"))?;
    let parsed = if data.len() == 16 {
        <[u8; 16]>::try_from(data).ok()
    } else {
        std::str::from_utf8(&data)
            .ok()
            .and_then(|s| parse_uuid(s.trim_end_matches('\0')))
    };
    parsed
        .filter(|b| *b != [0; 16])
        .ok_or_else(|| Error::Refused(format!("invalid boot property {name}")))
}

fn select(
    listing: &str,
    group: [u8; 16],
    mut identify: impl FnMut(&str) -> Option<([u8; 16], [u8; 16], String)>,
) -> Result<Target> {
    let doc = json::parse(listing)?;
    let rows = doc
        .get("blockdevices")
        .and_then(json::Value::as_array)
        .ok_or_else(|| Error::Refused("cannot read the partition list".into()))?;
    let mut partitions = Vec::new();
    for row in rows {
        let Some(kind) = row.str_field("parttype") else {
            continue;
        };
        if ![APFS, ISC].iter().any(|k| kind.eq_ignore_ascii_case(k)) {
            continue;
        }
        let (Some(path), Some(parent)) = (row.str_field("path"), row.str_field("pkname")) else {
            refuse!("missing partition path or parent disk");
        };
        let safe = |p: &str| {
            p.strip_prefix("/dev/").is_some_and(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            })
        };
        if !safe(path) || !safe(parent) {
            refuse!("unexpected partition or parent disk path");
        }
        partitions.push((path, parent, kind));
    }
    let isc: Vec<_> = partitions
        .iter()
        .filter(|(_, _, kind)| kind.eq_ignore_ascii_case(ISC))
        .collect();
    let [(isc, disk, _)] = isc.as_slice() else {
        refuse!("expected one iSCPreboot partition");
    };
    let mut selected = None;
    for &(path, parent, kind) in &partitions {
        if !kind.eq_ignore_ascii_case(APFS) || parent != *disk {
            continue;
        }
        let Some((container, vgid, name)) = identify(path) else {
            continue;
        };
        if group != vgid {
            continue;
        }
        if selected.is_some() {
            refuse!("more than one stub matches the booted volume group");
        }
        selected = Some(Target {
            device: path.into(),
            isc: PathBuf::from(isc),
            disk: PathBuf::from(disk),
            peers: partitions
                .iter()
                .filter_map(|&(peer, parent, kind)| {
                    (parent == *disk && kind.eq_ignore_ascii_case(APFS) && peer != path)
                        .then(|| PathBuf::from(peer))
                })
                .collect(),
            container,
            group,
            name,
        });
    }
    selected.ok_or_else(|| {
        Error::Refused(
            "cannot identify the stub that booted Linux. Keep any upgrade records and backups"
                .into(),
        )
    })
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Identity {
    container: [u8; 16],
    group: [u8; 16],
    name: String,
}

impl Identity {
    fn read(path: &std::path::Path) -> Result<Self> {
        let s = Stub::open(stub::open_device(path, false)?)?;
        Ok(Self::from_stub(&s))
    }

    fn from_stub(s: &Stub) -> Self {
        Self {
            container: s.uuid,
            group: s.vgid,
            name: s.vol(Role::System).name.clone(),
        }
    }

    fn matches(&self, selector: &str) -> bool {
        match parse_uuid(selector) {
            Some(id) => id == self.group,
            None => self.name == selector,
        }
    }

    /// The booted stub must be idle before another stub is upgraded. A
    /// journal with no upgrade record is archived only when it is provably
    /// left over from an older, manually finalized update (see
    /// [`idle_action`]), and only when `archive` (the commit, after every
    /// preflight check) is set; a dry run just says it would.
    fn check_idle(&self, device: &std::path::Path, isc: &std::path::Path, archive: bool) -> Result<()> {
        let state = UpgradeState::load(
            &UpgradeState::default_path(&self.container),
            &self.container,
            &self.group,
        )?;
        let journal_path = crate::journal::default_path(&self.container);
        let journal = crate::journal::Journal::load(&journal_path, self.container)?;
        let stale = state.is_none() && !journal.is_empty() && journal_is_stale(device, isc, self.container)?;
        let record = state.as_ref().map(|s| (s.phase, s.policy_commit_ambiguous));
        match idle_action(record, journal.is_empty(), stale, archive) {
            IdleAction::Idle => Ok(()),
            IdleAction::WouldArchive => {
                println!(
                    "  note: the booted stub's journal {} has no upgrade record and no longer matches the stub; it will be archived when the upgrade is committed",
                    journal_path.display()
                );
                Ok(())
            }
            IdleAction::Archive => {
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let mut kept = journal_path.clone().into_os_string();
                kept.push(format!(".stale-{stamp}"));
                std::fs::rename(&journal_path, &kept)?;
                println!(
                    "  note: archived a stale journal with no upgrade record to {}",
                    std::path::Path::new(&kept).display()
                );
                Ok(())
            }
            IdleAction::Busy => refuse!(
                "the booted stub has an unfinished update. Check its --status (or finish, disarm or roll it back) before upgrading another stub"
            ),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum IdleAction {
    Idle,
    WouldArchive,
    Archive,
    Busy,
}

/// `record` is the booted stub's upgrade record: (phase, ambiguous commit).
fn idle_action(record: Option<(Phase, bool)>, journal_empty: bool, stale: bool, archive: bool) -> IdleAction {
    match record {
        Some((phase, ambiguous)) if phase != Phase::Finalized || ambiguous => IdleAction::Busy,
        _ if journal_empty => IdleAction::Idle,
        None if stale && archive => IdleAction::Archive,
        None if stale => IdleAction::WouldArchive,
        _ => IdleAction::Busy,
    }
}

/// A journal is stale when the stub is installed with nothing staged and no
/// longer boots what the journal's baseline recorded: its undo steps can no
/// longer apply (journal.rs), as after a manually finalized older upgrade.
/// An armed stub, staged files or a matching baseline mean an update is in
/// progress, so the journal is still the user's undo record.
fn journal_is_stale(device: &std::path::Path, isc: &std::path::Path, container: [u8; 16]) -> Result<bool> {
    let s = crate::session::Session::open(
        crate::session::Options {
            device: device.to_path_buf(),
            container: Some(container),
            journal: None,
            isc: Some(isc.to_path_buf()),
            commit: false,
        },
        false,
    )?;
    session_journal_is_stale(&s)
}

/// [`journal_is_stale`] for a session that is already open, with whatever
/// journal path it was opened with.
pub(crate) fn session_journal_is_stale(s: &crate::session::Session) -> Result<bool> {
    let sys = crate::system::SystemState::read(&s.stub)?;
    Ok(stale_verdict(
        sys.markers() == crate::system::Markers::Installed,
        sys.boot_bin_next.is_none() && sys.step2_next.is_none() && sys.staged.is_empty()
            && s.journal.steps.last().is_none_or(|step| step.xid.is_some()),
        s.journal.baseline.as_ref(),
        &s.baseline()?,
    ))
}

fn stale_verdict(
    installed: bool,
    nothing_staged: bool,
    recorded: Option<&crate::journal::Baseline>,
    now: &crate::journal::Baseline,
) -> bool {
    installed && nothing_staged && recorded.is_some_and(|b| b != now)
}

#[derive(Debug)]
pub struct Selection {
    running: Identity,
    running_path: PathBuf,
    running_isc: PathBuf,
    selected: Identity,
}

impl Selection {
    /// `archive` is set only on the commit, after every preflight check.
    pub fn recheck(&self, target: &Stub, archive: bool) -> Result<()> {
        if self.running.group != uuid("apfs-preboot-uuid")?
            || self.running != Identity::read(&self.running_path)?
            || self.selected != Identity::from_stub(target)
        {
            refuse!("the selected or booted stub changed during preflight");
        }
        self.running.check_idle(&self.running_path, &self.running_isc, archive)
    }
}

impl Target {
    fn choose(
        &mut self,
        requested: &str,
        staging: bool,
        mut read: impl FnMut(&std::path::Path) -> Option<Identity>,
    ) -> Result<Option<Selection>> {
        let running = Identity {
            container: self.container,
            group: self.group,
            name: self.name.clone(),
        };
        let mut candidates = Vec::new();
        for (index, path) in self.peers.iter().enumerate() {
            let Some(id) = read(path) else {
                continue;
            };
            if id.matches(requested) {
                candidates.push((index, id));
            }
        }
        if running.matches(requested) {
            if !candidates.is_empty() {
                refuse!("ambiguous --target matches the running stub and another volume");
            }
            if staging {
                refuse!(
                    "--target selects the running stub. Check its --status and omit --target to upgrade it"
                );
            }
            return Ok(None);
        }
        let [(index, selected)] = candidates.as_slice() else {
            refuse!(
                "--target must match exactly one stub on the startup disk by name or volume group UUID"
            );
        };
        if selected.group == running.group
            || selected.container == running.container
            || selected.group == [0; 16]
            || selected.container == [0; 16]
        {
            refuse!("the selected stub does not have an independent container and volume group");
        }
        let selection = Selection {
            running,
            running_path: self.device.clone(),
            running_isc: self.isc.clone(),
            selected: selected.clone(),
        };
        std::mem::swap(&mut self.device, &mut self.peers[*index]);
        self.name = selected.name.clone();
        self.group = selected.group;
        self.container = selected.container;
        Ok(Some(selection))
    }
}

fn discover() -> Result<Target> {
    let group = uuid("apfs-preboot-uuid")?;
    let out = Command::new("lsblk")
        .args([
            "--json",
            "--list",
            "--paths",
            "--output",
            "PATH,PKNAME,PARTTYPE",
        ])
        .output()?;
    if !out.status.success() {
        refuse!("cannot list the startup disk partitions");
    }
    let data = std::str::from_utf8(&out.stdout)
        .map_err(|_| Error::Refused("invalid partition listing".into()))?;
    let target = select(data, group, |path| {
        let stub = Stub::open(stub::open_device(path.as_ref(), false).ok()?).ok()?;
        Some((stub.uuid, stub.vgid, stub.vol(Role::System).name.clone()))
    })?;
    if std::path::Path::new("/proc/device-tree/chosen/apfs-container-uuid").try_exists()?
        && uuid("apfs-container-uuid")? != target.container
    {
        refuse!("the running container and volume group disagree");
    }
    Ok(target)
}

/// Read-only look at the booted stub for `offer`: would `upgrade-aura` accept
/// the Stage 1 that is installed now?
pub fn check_running_stage1() -> Result<Stage1Check> {
    let target = discover()?;
    let state = UpgradeState::load(
        &UpgradeState::default_path(&target.container),
        &target.container,
        &target.group,
    )?;
    let s = Session::open(
        Options {
            device: target.device,
            container: Some(target.container),
            journal: None,
            isc: Some(target.isc),
            commit: false,
        },
        false,
    )?;
    if state.is_some_and(|s| s.phase != Phase::Finalized || s.policy_commit_ambiguous)
        || !s.journal.is_empty()
    {
        return Ok(Stage1Check::InProgress);
    }
    offer::check_stage1(&s)
}

pub fn confirm(message: &str) -> Result<bool> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        refuse!("an interactive terminal is required for confirmation");
    }
    eprint!("{message} Type yes to proceed: ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    Ok(answer.trim() == "yes")
}

/// The hint names no full command: one without the person's own flags, such as
/// --dry-run, would do more than they asked for.
fn require_root(command: &str, euid: libc::uid_t) -> Result<()> {
    if euid != 0 {
        refuse!("aurora-stub {command} must run as root. Run the same command again with sudo");
    }
    Ok(())
}

pub fn configure(args: &mut Args) -> Result<()> {
    if args.device.is_some() || args.list_releases {
        return Ok(());
    }
    if args.isc.is_some()
        || args.container.is_some()
        || args.journal.is_some()
        || args.state.is_some()
        || args.disk.is_some()
        || args.skip_power_check
        || (args.dev_allow_unqualified && args.target.is_none())
        || args.stage1.is_some()
        || args.stage1_manifest.is_some()
        || args.stage1_format.is_some()
        || args.stage1_sha256.is_some()
        || args.soc.is_some()
        || args.board.is_some()
        || args.password_fd.is_some()
        || args.owner_container.is_some()
        || args.owner_mount.is_some()
        || args.allow_stub_owner
        || args.step2.is_some()
        || !args.launcher_files.is_empty()
        || args.poweroff
        || args.fallback_default
        || args.two_trip
        || args.qualified_data.is_some()
        || args.apticket.is_some()
        || args.tss_url.is_some()
        || args.tss_cacert.is_some()
    {
        refuse!(
            "automatic target selection cannot use low-level device, policy or media overrides"
        );
    }
    let staging = !args.upgrade_status
        && !args.upgrade_rollback
        && !args.upgrade_verify
        && args.mode != Some(firmware::Mode::Finalize);
    if args.dev_allow_unqualified && (!staging || args.command != "upgrade-stub") {
        refuse!("development qualification overrides apply only to a new stub upgrade");
    }
    // Without root no stub can be read, which discovery would report as an
    // unidentified stub.
    require_root(&args.command, unsafe { libc::geteuid() })?;
    let mut target = discover()?;
    println!(
        "Booted stub {:?} on {}",
        target.name,
        target.device.display()
    );
    if let Some(requested) = &args.target {
        args.selection = target.choose(requested, staging, |path| Identity::read(path).ok())?;
        println!(
            "Selected stub {:?} on {} (group {})",
            target.name,
            target.device.display(),
            uuid_text(&target.group)
        );
        if staging && let Some(selection) = &args.selection {
            selection.running.check_idle(&selection.running_path, &selection.running_isc, false)?;
        }
    }
    if staging {
        if args.command == "upgrade-stub" {
            args.from_this_stub = args.selection.is_none();
            args.disk = Some(target.disk);
            args.peers = Some(target.peers);
            if !args.no_grow_stub {
                args.grow_stub = true;
            }
            set_default_ipsw(args, std::path::Path::new("/proc/device-tree/compatible"))?;
        }
        apply_automatic_commit_mode(args);
    }
    args.container = Some(uuid_text(&target.container));
    args.device = Some(target.device);
    args.isc = Some(target.isc);
    Ok(())
}

fn apply_automatic_commit_mode(args: &mut Args) {
    if args.mode != Some(firmware::Mode::DryRun) {
        args.interactive = !args.non_interactive;
        args.commit = true;
    }
}

/// Only a successful handoff to the currently booted group can initiate
/// automatic cleanup. A failed or incomplete stage is left for inspection.
pub fn finish() -> Result<()> {
    let target = discover()?;
    let path = UpgradeState::default_path(&target.container);
    let Some(st) = UpgradeState::load(&path, &target.container, &target.group)? else {
        return Ok(());
    };
    if !may_finish(&st, target.group)? {
        return Ok(());
    }
    let mut args = upgrade_stub::Args {
        action: Action::Verify,
        automatic_handoff: Some(st),
        device: target.device,
        container: Some(target.container),
        isc: target.isc,
        ..Default::default()
    };
    upgrade_stub::run_verify(&args)?;
    args.action = Action::Finalize;
    args.commit = true;
    upgrade_stub::run_finalize(&args)
}

pub(super) fn may_finish(st: &UpgradeState, group: [u8; 16]) -> Result<bool> {
    if !st.auto_finalize || st.phase == Phase::Finalized {
        return Ok(false);
    }
    if !matches!(st.phase, Phase::ReadyForRecovery | Phase::Closing)
        || !matches!(
            st.policy_mode,
            PolicyMode::FullMainAndRecovery | PolicyMode::Stage1Only
        )
        || st.policy_commit_ambiguous
        || st.dev_allow_unqualified
        || st
            .original_boot_volume_raw
            .as_deref()
            .and_then(crate::boot::startup_group)
            .is_none()
        || parse_uuid(&st.vgid) != Some(group)
        || st
            .handoff_boot_volume_raw
            .as_deref()
            .and_then(crate::boot::startup_group)
            != Some(group)
        || match st.policy_mode {
            PolicyMode::FullMainAndRecovery => {
                !st.policy_commit_sent || !st.policy_committed || !st.boot_restitched
            }
            PolicyMode::Stage1Only => {
                st.policy_commit_sent || st.policy_committed || st.retired_policy
            }
            _ => true,
        }
    {
        refuse!("the saved handoff is incomplete. Keep the upgrade records and backups");
    }
    Ok(true)
}

#[cfg(test)]
mod tests {

    #[test]
    fn only_a_provably_stale_journal_is_archived_and_only_on_commit() {
        use crate::journal::Baseline;
        let then = Baseline { active: "A".into(), enrolled: "E1".into() };
        let moved = Baseline { active: "B".into(), enrolled: "E2".into() };
        // Installed, nothing staged, booting something else than the journal recorded.
        assert!(stale_verdict(true, true, Some(&then), &moved));
        // Armed stub (aurora-stub arm), staged files, a matching baseline or
        // no baseline keep the journal as the undo record.
        assert!(!stale_verdict(false, true, Some(&then), &moved));
        assert!(!stale_verdict(true, false, Some(&then), &moved));
        assert!(!stale_verdict(true, true, Some(&then), &then));
        assert!(!stale_verdict(true, true, None, &moved));

        assert_eq!(idle_action(None, true, false, true), IdleAction::Idle);
        // A dry run never moves the journal.
        assert_eq!(idle_action(None, false, true, false), IdleAction::WouldArchive);
        assert_eq!(idle_action(None, false, true, true), IdleAction::Archive);
        // Not provably stale: refuse and leave it for disarm or rollback.
        assert_eq!(idle_action(None, false, false, true), IdleAction::Busy);
        assert_eq!(idle_action(None, false, false, false), IdleAction::Busy);
        assert_eq!(idle_action(Some((Phase::ReadyForRecovery, false)), true, true, true), IdleAction::Busy);
        assert_eq!(idle_action(Some((Phase::Finalized, false)), true, false, true), IdleAction::Idle);
        assert_eq!(idle_action(Some((Phase::Finalized, false)), false, true, true), IdleAction::Busy);
        assert_eq!(idle_action(Some((Phase::Finalized, true)), true, false, true), IdleAction::Busy);
    }

    use super::*;

    #[test]
    fn upgrades_without_root_say_so_before_looking_for_a_stub() {
        for command in ["upgrade-stub", "upgrade-aura"] {
            let e = require_root(command, 1000).unwrap_err().to_string();
            assert!(e.contains(&format!("aurora-stub {command} must run as root")), "{e}");
            assert!(e.contains("again with sudo") && !e.contains("cannot identify"), "{e}");
            require_root(command, 0).unwrap();
        }
    }

    #[test]
    fn default_images_cover_the_shipped_restore_inventory() {
        assert_eq!(crate::qualify::DEFAULT_TARGET_FIRMWARE, "27.2");
        for (build, url) in RESTORE_IMAGES {
            assert_ne!(*build, "26B131");
            assert!(
                url.ends_with(&format!("/UniversalMac_27.2_{build}_Restore.ipsw")),
                "default restore inventory must list 27.2 images only: {url}"
            );
        }
        let table = crate::qualify::QualificationTable::builtin().unwrap();
        let mut builds = std::collections::BTreeSet::new();
        for row in &table.rows {
            assert_eq!(
                row.firmware,
                crate::qualify::DEFAULT_TARGET_FIRMWARE,
                "built-in qualification table must target 27.2 only ({})",
                row.board
            );
            assert_ne!(row.build, "26B131", "{}", row.board);
            let dt = format!(
                "apple,{}\0apple,{}\0apple,arm-platform\0",
                row.board, row.soc
            );
            let url = default_ipsw(dt.as_bytes()).unwrap();
            assert!(url.starts_with("https://updates.cdn-apple.com/"));
            assert!(url.ends_with(&format!(
                "/UniversalMac_27.2_{}_Restore.ipsw",
                row.build
            )));
            builds.insert(&row.build);
        }
        assert_eq!(builds.len(), RESTORE_IMAGES.len());
    }

    #[test]
    fn default_image_requires_a_matching_board_and_soc() {
        for dt in ["", "apple,j516s", "apple,t6030", "apple,j516s\0apple,t6050"] {
            assert!(default_ipsw(dt.as_bytes()).is_err());
        }
    }

    #[test]
    fn explicit_media_and_other_versions_do_not_need_device_tree_lookup() {
        let missing = std::path::Path::new("");
        let mut args = Args {
            ipsw: Some("local.ipsw".into()),
            ..Default::default()
        };
        set_default_ipsw(&mut args, missing).unwrap();
        assert_eq!(args.ipsw.as_deref(), Some("local.ipsw"));
        args.ipsw = None;
        args.firmware = Some("13.5".into());
        set_default_ipsw(&mut args, missing).unwrap();
        assert!(args.ipsw.is_none());
        args.firmware = Some("27.2".into());
        assert!(set_default_ipsw(&mut args, missing).is_err());
        assert!(args.ipsw.is_none());
    }

    fn running() -> Target {
        Target {
            device: "/dev/boot".into(),
            isc: "/dev/isc".into(),
            disk: "/dev/d".into(),
            peers: vec!["/dev/peer".into(), "/dev/other".into()],
            container: [1; 16],
            group: [2; 16],
            name: "Current".into(),
        }
    }

    fn peer() -> Identity {
        Identity {
            container: [3; 16],
            group: [4; 16],
            name: "Other Linux".into(),
        }
    }

    #[test]
    fn selects_exact_name_or_group_and_keeps_booted_peer_as_fallback() {
        for text in ["Other Linux", &uuid_text(&peer().group).to_lowercase()] {
            let mut target = running();
            let selection = target
                .choose(text, true, |p| p.ends_with("peer").then(peer))
                .unwrap()
                .unwrap();
            assert_eq!(selection.running.group, running().group);
            assert_eq!(selection.selected, peer());
            assert_eq!(target.container, peer().container);
            assert_eq!(target.device, PathBuf::from("/dev/peer"));
            assert_eq!(target.peers[0], running().device);
            assert_eq!(target.isc, running().isc);
            assert_eq!(target.disk, running().disk);
        }
    }

    #[test]
    fn never_falls_back_to_booted_stub_for_unresolved_or_ambiguous_target() {
        for bad in [
            "Other",
            "other linux",
            "Current",
            &uuid_text(&running().group),
            &uuid_text(&peer().container),
        ] {
            let mut t = running();
            assert!(
                t.choose(bad, true, |p| p.ends_with("peer").then(peer))
                    .is_err()
            );
            assert_eq!(t.device, running().device);
        }
        assert!(
            running()
                .choose("Other Linux", true, |_| Some(peer()))
                .is_err()
        );
        assert!(
            running()
                .choose("Current", false, |_| None)
                .unwrap()
                .is_none()
        );
        for other in [
            Identity {
                container: running().container,
                ..peer()
            },
            Identity {
                group: running().group,
                ..peer()
            },
        ] {
            assert!(
                running()
                    .choose("Other Linux", true, |p| p
                        .ends_with("peer")
                        .then(|| other.clone()))
                    .is_err()
            );
        }
    }

    #[test]
    fn uses_the_booted_group_on_the_isc_disk_only() {
        let isc = format!(r#"{{"path":"/dev/d1","pkname":"/dev/d","parttype":"{ISC}"}}"#);
        let row = |dev: &str, parent: &str| {
            format!(r#"{{"path":"/dev/{dev}","pkname":"/dev/{parent}","parttype":"{APFS}"}}"#)
        };
        let listing = |rows: Vec<String>| format!(r#"{{"blockdevices":[{}]}}"#, rows.join(","));
        let pick = |rows| {
            select(&listing(rows), [2; 16], |p| {
                assert!(!p.contains("external"));
                Some((
                    [3; 16],
                    if p.ends_with('2') { [1; 16] } else { [2; 16] },
                    "Same Name".into(),
                ))
            })
        };
        let target = pick(vec![
            row("external", "other"),
            row("d2", "d"),
            isc.clone(),
            row("d3", "d"),
        ])
        .unwrap();
        assert_eq!(target.device, PathBuf::from("/dev/d3"));
        assert_eq!(target.peers, [PathBuf::from("/dev/d2")]);
        assert!(pick(vec![isc.clone(), row("d2", "d")]).is_err());
        assert!(pick(vec![isc.clone(), row("d3", "d"), row("d4", "d")]).is_err());
        assert!(pick(vec![isc.clone(), isc, row("d3", "d")]).is_err());
        assert!(pick(vec![row("d3", "d")]).is_err());
    }

    #[test]
    fn automatic_commit_mode_respects_non_interactive_and_dry_run() {
        let mut normal = Args::default();
        apply_automatic_commit_mode(&mut normal);
        assert!(normal.commit);
        assert!(normal.interactive);

        let mut non_interactive = Args {
            non_interactive: true,
            ..Default::default()
        };
        apply_automatic_commit_mode(&mut non_interactive);
        assert!(non_interactive.commit);
        assert!(!non_interactive.interactive);

        let mut dry = Args {
            mode: Some(firmware::Mode::DryRun),
            ..Default::default()
        };
        apply_automatic_commit_mode(&mut dry);
        assert!(!dry.commit);
        assert!(!dry.interactive);
    }
}
