// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Stage 1 and Finish Installation: `stage-stage1`, `arm-finish`, `disarm`
//! and `rollback`.
//!
//! The LocalPolicy that lets the stub boot a custom Stage 1 is signed by the
//! Secure Enclave and changeable only in One True recoveryOS, so Linux cannot
//! enroll a new Stage 1. It stages the object beside the current one and
//! arms Finish Installation; the owner's next long-press boot runs
//! `kmutil configure-boot` on it.

use std::path::{Path, PathBuf};

use crate::boot::{self, sha8};
use crate::edit::{self, Content, Done, Op};
use crate::error::{Result, refuse};
use crate::journal::UNDO;
use crate::m1n1::{self, Format};
use crate::session::Session;
use crate::stub::{Role, uuid_text};
use crate::system::{
    BOOT_BIN, BOOTCACHES, IAPM, IAPM_OFF, Markers, NEXT, PLATFORM, STEP2, SV, SV_OFF, SystemState,
};

/// Ordinary Stage 1 file and download limit. See window for local padded files.
pub const OBJECT_LIMIT: usize = 64 << 20;

pub struct Stage1Args {
    pub object: PathBuf,
    pub format: Format,
    pub step2: Option<PathBuf>,
    pub esp: Option<PathBuf>,
}

pub fn stage(s: &mut Session, args: &Stage1Args) -> Result<()> {
    s.check_open_update()?;
    let sys = SystemState::read(&s.stub)?;
    if sys.markers() != Markers::Installed {
        refuse!(
            "stage a Stage 1 on an installed stub; this one is {:?}",
            sys.markers()
        );
    }
    sys.check_app(&s.stub)?;
    if sys.boot_bin_next.is_some() || sys.step2_next.is_some() {
        refuse!("a Stage 1 is already staged; run `disarm` or `rollback` first");
    }
    let Some(current) = &sys.boot_bin else {
        refuse!("{BOOT_BIN} is missing");
    };
    let Some(vars) = m1n1::variables(current).filter(|v| !v.is_empty()) else {
        refuse!("the current boot.bin carries no variables to carry over");
    };
    let object = crate::window::read_local(&args.object)?;
    let new = m1n1::prepare(&object, args.format, &vars)?;
    if let Some((ver, _)) = &sys.version {
        crate::firmware::check_fuos_alignment(new.len(), None, ver, "Stage 1 object")?;
    }
    check_stage2(&vars, args.esp.as_deref())?;

    let step2 = match &args.step2 {
        Some(template) => {
            let text = std::fs::read_to_string(template)?;
            let current = sys.step2.as_deref().unwrap_or_default();
            let distro = crate::system::step2_value(current, "DISTRO").unwrap_or("Asahi Linux");
            Some(
                text.replace("##DISTRO##", distro)
                    .replace("##VGID##", &s.stub.vgid_text())
                    .replace("##PREBOOT##", &uuid_text(&s.stub.vol(Role::Preboot).uuid)),
            )
        }
        None => None,
    };
    let enrolling = step2
        .as_deref()
        .or(sys.step2.as_deref())
        .unwrap_or_default();
    let installed = crate::firmware::installed_release(&s.stub)?;
    crate::window::check(&installed.chip, &new, enrolling)?;
    if !m1n1::step2_enrolls(enrolling, args.format) {
        refuse!(
            "step2.sh does not enroll a {:?} object (its kmutil flags differ); pass --step2 with one that does",
            args.format
        );
    }

    println!(
        "Stage 1: {} bytes, m1n1 {}",
        new.len(),
        m1n1::version(&new).unwrap_or("unknown".into())
    );
    println!("  variables: {}", vars.join(" | "));
    if new == *current {
        println!("  identical to the current boot.bin: re-enrolling the same Stage 1");
    }
    let mut ops = vec![Op::Write {
        path: format!("{BOOT_BIN}{NEXT}"),
        content: Content::Bytes(new),
        mode: 0o644,
    }];
    if let Some(text) = step2 {
        ops.push(Op::Write {
            path: format!("{STEP2}{NEXT}"),
            content: Content::Bytes(text.into_bytes()),
            mode: 0o755,
        });
    }
    s.step(Role::System, "stage-stage1", ops)
}

/// Refuse a Stage 1 whose Stage 2 is not there to chainload.
pub fn check_stage2(vars: &[String], esp: Option<&Path>) -> Result<()> {
    let Some((uuid, path)) = m1n1::chainload(vars) else {
        refuse!("the variables name no chainload target");
    };
    let root = match esp {
        Some(dir) => dir.to_path_buf(),
        None => match mounted_esp(&uuid)? {
            Some(dir) => dir,
            None => refuse!("ESP {uuid} is not mounted; mount it or pass --esp <directory>"),
        },
    };
    let stage2 = root.join(&path);
    if !stage2.is_file() {
        refuse!("Stage 2 {} does not exist", stage2.display());
    }
    println!("  chainloads {} ({uuid})", stage2.display());
    Ok(())
}

/// Where the partition with this GPT UUID is mounted.
fn mounted_esp(uuid: &str) -> Result<Option<PathBuf>> {
    use std::os::unix::fs::MetadataExt;
    let Ok(meta) = std::fs::metadata(format!("/dev/disk/by-partuuid/{uuid}")) else {
        return Ok(None);
    };
    let id = format!("{}:{}", libc::major(meta.rdev()), libc::minor(meta.rdev()));
    let mounts = std::fs::read_to_string("/proc/self/mountinfo")?;
    Ok(mounts.lines().find_map(|l| {
        let f: Vec<&str> = l.split_whitespace().collect();
        (f.get(2) == Some(&id.as_str())).then(|| PathBuf::from(f[4].replace("\\040", " ")))
    }))
}

/// The renames that arm Finish Installation, swapping in whatever is staged.
///
/// `staged` lists the System files `update-firmware` has written `.next`
/// copies of, and `stage1` whether boot.bin (and step2.sh) are staged; a run
/// that plans the staging and the arming together passes what it is about to
/// stage, which is not on disk yet.
pub fn arm_ops(sys: &SystemState, staged: &[&str], stage1: (bool, bool)) -> Result<Vec<Op>> {
    let build = sys.build().unwrap_or("unknown");
    let mut ops = swap_ops(sys, stage1)?;
    let mut swap = |path: &str, suffix: &str, into: &str| {
        ops.extend(swap_pair(path, suffix, into));
    };
    for file in [PLATFORM, BOOTCACHES] {
        if staged.contains(&file) {
            swap(file, build, file);
        }
    }
    if staged.contains(&SV) {
        swap(SV, build, SV_OFF);
    } else {
        ops.push(Op::Rename {
            from: SV.into(),
            to: SV_OFF.into(),
        });
    }
    ops.push(Op::Rename {
        from: IAPM_OFF.into(),
        to: IAPM.into(),
    });
    Ok(ops)
}

/// Set `path` aside as `<path>.prev-<suffix>` and move its staged `.next`
/// copy to `into`.
pub fn swap_pair(path: &str, suffix: &str, into: &str) -> [Op; 2] {
    [
        Op::Rename {
            from: path.into(),
            to: format!("{path}.prev-{suffix}"),
        },
        Op::Rename {
            from: format!("{path}{NEXT}"),
            to: into.into(),
        },
    ]
}

/// The renames that swap a staged boot.bin (and step2.sh) into place, without
/// touching the installation markers. `arm_ops` adds those; a re-stage of an
/// already armed stub uses this alone.
pub fn swap_ops(sys: &SystemState, stage1: (bool, bool)) -> Result<Vec<Op>> {
    let mut ops = Vec::new();
    if stage1.0 {
        let Some(current) = &sys.boot_bin else {
            refuse!("{BOOT_BIN} is missing");
        };
        ops.extend(swap_pair(BOOT_BIN, &sha8(current), BOOT_BIN));
    }
    if stage1.1 {
        let current = sys.step2.as_deref().unwrap_or_default();
        ops.extend(swap_pair(STEP2, &sha8(current.as_bytes()), STEP2));
    }
    Ok(ops)
}

pub fn arm(s: &mut Session) -> Result<()> {
    s.check_open_update()?;
    let sys = SystemState::read(&s.stub)?;
    if sys.markers() != Markers::Installed {
        refuse!("arm an installed stub; this one is {:?}", sys.markers());
    }
    sys.check_app(&s.stub)?;
    let stage1 = (sys.boot_bin_next.is_some(), sys.step2_next.is_some());
    let ops = arm_ops(&sys, &sys.staged, stage1)?;
    s.step(Role::System, "arm-finish", ops)?;
    if s.commit {
        print_owner_steps(s);
    }
    Ok(())
}

/// What the owner does to finish, once the stub is armed.
pub fn print_owner_steps(s: &Session) {
    let name = &s.stub.vol(Role::System).name;
    println!(
        "\nTo finish (asahi-installer's steps):\n  \
         1. Shut down and wait 25 seconds.\n  \
         2. Press and hold the power button until \"Loading startup options...\" appears.\n  \
         3. Choose \"{name}\" and authenticate if asked.\n  \
         4. In the Terminal window, press Enter and give macOS administrator credentials,\n     \
            once for bputil and once for kmutil. The machine then restarts into the stub.\n  \
         If the stub was not the default startup disk, step2.sh sets it and asks for one\n  \
         more long-press boot.\n  \
         Until then the stub still boots normally on a short press; `disarm` undoes the arming."
    );
}

pub fn disarm(s: &mut Session) -> Result<()> {
    let sys = SystemState::read(&s.stub)?;
    if sys.markers() != Markers::Armed {
        refuse!("disarm an armed stub; this one is {:?}", sys.markers());
    }
    let Some(step) = s
        .journal
        .steps
        .last()
        .filter(|step| step.name == "arm-finish")
        .cloned()
    else {
        // Armed by something else (the installer, or macOS): put the two
        // markers back.
        let ops = vec![
            Op::Rename {
                from: IAPM.into(),
                to: IAPM_OFF.into(),
            },
            Op::Rename {
                from: SV_OFF.into(),
                to: SV.into(),
            },
        ];
        return s.step(Role::System, "disarm", ops);
    };
    // After disarming, boot.bin must again be what the policy enrolled. If
    // the 1TR step already enrolled the staged object, disarming would undo
    // half of a finished enrollment.
    let restored = step.ops.iter().find_map(|op| match op {
        Done::Rename { from, to } if from == BOOT_BIN => Some(to.clone()),
        _ => None,
    });
    if let (Some(prev), Some(enrolled)) = (restored, boot::enrolled(&s.stub)?) {
        let bytes = s.stub.read(Role::System, &prev, boot::OBJECT_LIMIT)?;
        if crate::hash::sha256(&bytes) != enrolled.payload_sha256 {
            refuse!(
                "the enrolled Stage 1 is not the one disarming would restore: Finish \
                 Installation has enrolled the staged object, so let it finish instead"
            );
        }
    }
    undo_last(s)
}

/// Undo the journal's newest step in one transaction.
///
/// The undo is journaled as a step of its own until it reads back, so an
/// interrupted undo is settled like any other step.
fn undo_last(s: &mut Session) -> Result<()> {
    let step = s.journal.steps.last().cloned().expect("caller checked");
    let ops = edit::inverse(&step.ops)?;
    let name = format!("{UNDO}{}", step.name);
    edit::print_plan(step.role, &name, &ops);
    if !s.commit {
        return Ok(());
    }
    edit::verify(&s.stub, step.role, &step.ops)?;
    let baseline = s.baseline()?;
    let journal = &mut s.journal;
    let (xid, _) = edit::apply(&mut s.stub, step.role, &ops, |done| {
        journal.begin(step.volume, &name, step.role, done, &baseline)
    })?;
    s.journal.finish_undo()?;
    println!("    committed as checkpoint {xid} and read back");
    Ok(())
}

pub fn rollback(s: &mut Session) -> Result<()> {
    if s.journal.is_empty() {
        println!(
            "nothing to roll back: {} is empty",
            s.journal.path().display()
        );
        return Ok(());
    }
    if !s.baseline_unchanged()? {
        refuse!(
            "cannot verify the original startup state. Rollback refused. \
             Keep the journal and inspect the boot objects and LocalPolicy before continuing"
        );
    }
    for step in &s.journal.steps {
        if s.stub.vol(step.role).uuid != step.volume {
            refuse!("journal step {} names another volume", step.name);
        }
        edit::inverse(&step.ops)?;
    }
    println!(
        "Rolling back {} step(s), newest first:",
        s.journal.steps.len()
    );
    if !s.commit {
        for step in s.journal.steps.iter().rev() {
            let ops = edit::inverse(&step.ops)?;
            edit::print_plan(step.role, &format!("{UNDO}{}", step.name), &ops);
        }
        return Ok(());
    }
    while !s.journal.is_empty() {
        undo_last(s)?;
    }
    Ok(())
}
