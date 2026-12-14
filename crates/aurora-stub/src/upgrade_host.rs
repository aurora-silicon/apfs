// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Locate the booted stub by its volume group. Never infer a target from a
//! startup name, a partition number, the order of disks or the saved default.

use crate::error::{Error, Result, refuse};
use crate::stub::{self, Role, Stub, parse_uuid, uuid_text};
use crate::upgrade_stub::{self, Action, Phase, PolicyMode, UpgradeState};
use crate::{Args, firmware, json};
use std::fs;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::Command;

const APFS: &str = "7c3457ef-0000-11aa-aa11-00306543ecac";
const ISC: &str = "69646961-6700-11aa-aa11-00306543ecac";
const IPSW: &str = concat!(
    "https://updates.cdn-apple.com/2026FallFCS/c9671975-52db-4fb5-9af2-00217169ba8d/",
    "UniversalMac_27.2_26B123_Restore.ipsw"
);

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
        || args.dev_allow_unqualified
        || args.stage1.is_some()
        || args.stage1_manifest.is_some()
        || args.stage1_format.is_some()
        || args.stage1_sha256.is_some()
        || args.soc.is_some()
        || args.board.is_some()
        || args.password_fd.is_some()
        || args.owner_container.is_some()
        || args.owner_mount.is_some()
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
    let target = discover()?;
    let staging = !args.upgrade_status
        && !args.upgrade_rollback
        && !args.upgrade_verify
        && args.mode != Some(firmware::Mode::Finalize);
    println!(
        "Booted stub {:?} on {}",
        target.name,
        target.device.display()
    );
    if staging {
        if args.command == "upgrade-stub" {
            args.from_this_stub = true;
            args.disk = Some(target.disk);
            args.peers = Some(target.peers);
            if args.ipsw.is_none() && args.firmware.as_deref().unwrap_or("27.2") == "27.2" {
                args.ipsw = Some(IPSW.into());
            }
        }
        if args.mode != Some(firmware::Mode::DryRun) {
            args.interactive = true;
            args.commit = true;
        }
    }
    args.container = Some(uuid_text(&target.container));
    args.device = Some(target.device);
    args.isc = Some(target.isc);
    Ok(())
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
    use super::*;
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
}
