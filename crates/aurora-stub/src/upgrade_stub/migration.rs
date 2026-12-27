// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! A firmware migration replaces both the app copy and the enrolled Stage 1.
//! Neither copy alone describes every installation.

use crate::boot;
use crate::error::{Result, refuse};
use crate::m1n1;
use crate::session::Session;
use crate::stage1_release::{self, Stage1Identity};
use crate::stub::Role;

fn check_version(
    source: &str,
    label: &str,
    aura: bool,
    candidate: &Stage1Identity,
    next: Option<&str>,
    allow_downgrade: bool,
) -> Result<()> {
    // Early Aura betas had a hash but no commit count. A build of the
    // same release cannot be ordered against such an installation.
    let mut current = stage1_release::classify_stage1_version(Some(label), aura);
    if let Some((base, hash)) = label.split_once("-g")
        && let Some(version) = stage1_release::parse_aura_version(base)
        && version.is_final == 0
        && !base.contains('-')
        && let hash = hash.strip_suffix("-dirty").unwrap_or(hash)
        && (8..=64).contains(&hash.len())
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        if !allow_downgrade && let Stage1Identity::Aura(proposed) = candidate {
            let mut release = proposed.clone();
            release.commits_ahead = 0;
            if release == version {
                refuse!(
                    "the {source} Stage 1 version {label} has no commit count. Choose a later release"
                );
            }
        }
        current = Stage1Identity::Aura(version);
    } else if stage1_release::parse_aura_version(label).is_none() {
        refuse!("cannot read the {source} Stage 1 version");
    }
    stage1_release::check_no_downgrade_identity(
        &current,
        Some(label),
        candidate,
        next,
        allow_downgrade,
    )
}

pub(super) fn check(
    session: &Session,
    app: &[u8],
    vars: &[String],
    candidate: &Stage1Identity,
    next: Option<&str>,
    allow_downgrade: bool,
) -> Result<()> {
    let Some((app_version, aura)) = m1n1::installed_version(app) else {
        refuse!("cannot read the Recovery app Stage 1 version");
    };
    check_version(
        "Recovery app",
        &app_version,
        aura,
        candidate,
        next,
        allow_downgrade,
    )?;
    let stub = &session.stub;
    let vgid = stub.vgid_text();
    for (key, label) in boot::chosen(&vgid).into_iter().flatten() {
        let aura = match key {
            "aura-stage1-version" => true,
            "m1n1-stage1-version" => false,
            _ => continue,
        };
        check_version("running", &label, aura, candidate, next, allow_downgrade)?;
    }

    let Some(isc) = &session.isc else {
        refuse!("checking the enrolled Stage 1 needs the policy partition");
    };
    let Some(active) = boot::active(stub, Role::Preboot)? else {
        refuse!("Preboot has no active boot directory");
    };
    let policies = boot::policy_generations(isc, &vgid)?;
    let Some(coih) = boot::live_policy_coih(&policies, Some(&active)) else {
        // A rehearsal image can predate enrollment. Never select a
        // historical object by inode, even if there is only one.
        if session.is_image
            && !boot::has_enrolled(stub)?
            && !policies.values().any(|p| {
                p.boot
                    .as_ref()
                    .is_some_and(|(_, m)| boot::policy_hash(m, "coih").is_some())
            })
        {
            return Ok(());
        }
        refuse!("cannot tell which Stage 1 the active LocalPolicy selects");
    };
    let object = boot::enrolled_object(stub, &coih)?;
    let Some(enrolled) = m1n1::variables(&object) else {
        refuse!("cannot read the enrolled Stage 2 destination");
    };
    if m1n1::migration_target(vars)? != m1n1::migration_target(&enrolled)? {
        refuse!(
            "the Recovery app and enrolled Stage 1 start different Stage 2 files. Check the ESP partition UUID and path"
        );
    }
    let Some((label, aura)) = m1n1::installed_version(&object) else {
        refuse!("cannot read the enrolled Stage 1 version");
    };
    if label != app_version {
        println!("  Stage 1 migration: Recovery app {app_version}, enrolled {label}");
    }
    check_version("enrolled", &label, aura, candidate, next, allow_downgrade)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_version_and_early_beta_must_each_allow_migration() {
        let label = Some("1.0.0b20-179-gdeadbeef");
        let next = stage1_release::classify_stage1_version(label, true);
        let check = |v| check_version("running", v, true, &next, label, false);
        assert!(check("1.0.0b21").is_err());
        assert!(check("1.0.0b20-gdeadbeef").is_err());
        assert!(check("1.0.0b19-gdeadbeef").is_ok());
        assert!(check("1.0.0b19-gzzzzzzzz").is_err());
        assert!(check(label.unwrap()).is_ok());
        assert!(check_version("enrolled", "1.0.0b21", true, &next, label, true).is_ok());
    }

    #[test]
    fn legacy_destination_needs_one_path_and_consistent_hints() {
        let uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let line = format!("chainload={uuid};m1n1/boot.bin");
        let target = m1n1::migration_target(std::slice::from_ref(&line)).unwrap();
        let hint = format!(
            "chosen.asahi,efi-system-partition={}",
            uuid.to_ascii_uppercase()
        );
        assert_eq!(
            m1n1::migration_target(&[hint.clone(), line.clone()]).unwrap(),
            target
        );
        assert!(m1n1::migration_target(&[line.clone(), line.clone()]).is_err());
        assert!(m1n1::migration_target(&[hint.replace('A', "B"), line.clone()]).is_err());
        assert!(m1n1::migration_target(&[line.replace("m1n1/", "../")]).is_err());
        assert!(m1n1::migration_target(&[hint]).is_err());
    }
}
