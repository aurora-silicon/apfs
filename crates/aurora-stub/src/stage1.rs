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
    BOOT_BIN, BOOTCACHES, IAPM, IAPM_OFF, Markers, NATIVE_MACHO_STAGE1, NEXT, PLATFORM, STEP2, SV,
    SV_OFF, SystemState,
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
    if sys.has_staged_stage1() {
        refuse!("a Stage 1 is already staged; run `disarm` or `rollback` first");
    }
    let Some(current) = &sys.boot_bin else {
        refuse!("{BOOT_BIN} is missing");
    };
    let Some(vars) = m1n1::variables(current).filter(|v| !v.is_empty()) else {
        refuse!("the current boot.bin carries no variables to carry over");
    };
    let object = crate::window::read_local(&args.object)?;
    let installed = crate::firmware::installed_release(&s.stub)?;
    let soc = crate::qualify::soc_from_chip_id(&installed.chip)?;
    crate::stage1_release::check_chip(&object, &soc)?;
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

/// Constraints for verifying the ESP Stage 2 paired with an incoming Stage 1.
#[derive(Default)]
pub struct Stage2Check<'a> {
    pub esp: Option<&'a Path>,
    pub expected_version: Option<&'a str>,
    pub installed_stage2: Option<&'a Path>,
    pub allow_downgrade: bool,
}

const DEFAULT_INSTALLED_STAGE2: &[&str] = &[
    "/usr/lib/aurora-boot/aura.bin",
    "/usr/lib/aura/stage2/aura.bin",
];

fn read_bounded_file(path: &Path, limit: usize) -> Result<Vec<u8>> {
    use std::io::Read as _;
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        refuse!("{} is not a regular file", path.display());
    }
    if meta.len() > limit as u64 {
        refuse!("{} exceeds {} bytes", path.display(), limit);
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    file.take(limit as u64 + 1).read_to_end(&mut buf)?;
    if buf.len() > limit {
        refuse!("{} exceeds {} bytes", path.display(), limit);
    }
    Ok(buf)
}

fn check_no_pending_stage2_trial(root: &Path, rel_path: &str) -> Result<()> {
    let mut candidates = vec![root.join(format!("{rel_path}.next"))];
    if rel_path.starts_with("m1n1/") {
        for slot in ["m1n1/boot.bin.next", "m1n1/boot-ctxr.bin.next"] {
            let p = root.join(slot);
            if !candidates.contains(&p) {
                candidates.push(p);
            }
        }
    }
    let marker = std::fs::read_to_string(root.join("m1n1/aura-try"))
        .ok()
        .and_then(|s| s.lines().next().map(|l| l.trim().to_ascii_lowercase()));
    for pending in candidates {
        if pending.exists() {
            if marker.as_deref() == Some("spent") {
                refuse!(
                    "Stage 2 trial {} failed/was spent (m1n1/aura-try is spent); inspect and run update-aura to stage and commit a working Stage 2 before upgrading Stage 1",
                    pending.display()
                );
            }
            refuse!(
                "Stage 2 trial {} is pending and not committed yet; reboot to commit the Stage 2 update before upgrading Stage 1",
                pending.display()
            );
        }
    }
    Ok(())
}

/// Refuse a Stage 1 whose Stage 2 is missing, uncommitted, stale, or mismatched
/// with the installed Stage 2 package.
pub fn check_stage2_pair(vars: &[String], check: &Stage2Check<'_>) -> Result<()> {
    let Some((uuid, path)) = m1n1::chainload(vars) else {
        refuse!("the variables name no chainload target");
    };
    let root = match check.esp {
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
    check_no_pending_stage2_trial(&root, &path)?;

    let raw = read_bounded_file(&stage2, OBJECT_LIMIT)?;
    let body = m1n1::strip_aura_sig_trailer(&raw);
    let body_sha = crate::hash::sha256(body);

    let aura_ver = m1n1::aura_stage2_version(body);
    let any_ver = aura_ver.clone().or_else(|| m1n1::stage2_version(body));
    if let Some(want_str) = check.expected_version
        && let Some(want_ver) = crate::stage1_release::parse_aura_version(want_str)
    {
        let Some(got_str) = aura_ver.as_deref() else {
            let found = any_ver.as_deref().unwrap_or("unknown");
            refuse!(
                "Stage 2 {} carries no Aura version (found {found}); update the Stage 2 package (update-aura) and commit any pending Stage 2 trial before upgrading Stage 1 to {want_str}",
                stage2.display()
            );
        };
        let Some(got_ver) = crate::stage1_release::parse_aura_version(got_str) else {
            refuse!(
                "Stage 2 {} has an unparseable Aura version {got_str:?}; update the Stage 2 package before upgrading Stage 1 to {want_str}",
                stage2.display()
            );
        };
        if !check.allow_downgrade && got_ver < want_ver {
            refuse!(
                "Stage 2 {} is {got_str}, older than the offered Stage 1 {want_str}; update the Stage 2 package (update-aura) and commit any pending Stage 2 trial first",
                stage2.display()
            );
        }
    }

    let installed_path = check.installed_stage2.map(Path::to_path_buf).or_else(|| {
        if check.esp.is_some() {
            return None;
        }
        DEFAULT_INSTALLED_STAGE2
            .iter()
            .map(Path::new)
            .find(|p| p.is_file())
            .map(Path::to_path_buf)
    });
    if let Some(inst_path) = installed_path {
        let inst = read_bounded_file(&inst_path, OBJECT_LIMIT)?;
        if inst.is_empty() {
            refuse!("installed Stage 2 {} is empty", inst_path.display());
        }
        let inst_sha = crate::hash::sha256(&inst);
        if body.len() < inst.len() || crate::hash::sha256(&body[..inst.len()]) != inst_sha {
            let got_prefix = if body.len() >= inst.len() {
                crate::hash::hex(&crate::hash::sha256(&body[..inst.len()]))
            } else {
                format!("truncated ({} < {} bytes)", body.len(), inst.len())
            };
            refuse!(
                "Stage 2 {} does not match installed {} (ESP prefix sha256 {}, installed sha256 {}); run update-aura and commit the Stage 2 trial before upgrading Stage 1",
                stage2.display(),
                inst_path.display(),
                got_prefix,
                crate::hash::hex(&inst_sha)
            );
        }
    }

    let ver_label = any_ver.as_deref().unwrap_or("unversioned");
    println!(
        "  chainloads {} ({uuid}, stage2 {ver_label}, sha256 {})",
        stage2.display(),
        sha8(&body_sha)
    );
    Ok(())
}

/// Refuse a Stage 1 whose Stage 2 is missing or has an uncommitted trial.
pub fn check_stage2(vars: &[String], esp: Option<&Path>) -> Result<()> {
    check_stage2_pair(
        vars,
        &Stage2Check {
            esp,
            ..Stage2Check::default()
        },
    )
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
    let mut ops = Vec::new();
    let mut swap = |path: &str, suffix: &str, into: &str| {
        ops.push(Op::Rename {
            from: path.into(),
            to: format!("{path}.prev-{suffix}"),
        });
        ops.push(Op::Rename {
            from: format!("{path}{NEXT}"),
            to: into.into(),
        });
    };
    if stage1.0 {
        let Some(current) = &sys.boot_bin else {
            refuse!("{BOOT_BIN} is missing");
        };
        swap(BOOT_BIN, &sha8(current), BOOT_BIN);
    }
    if stage1.1 {
        let current = sys.step2.as_deref().unwrap_or_default();
        swap(STEP2, &sha8(current.as_bytes()), STEP2);
    }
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
    // After disarming, the restored Stage 1 must again be what the policy
    // enrolled. If the 1TR step already enrolled the staged object, disarming
    // would undo half of a finished enrollment.
    let restored = step.ops.iter().find_map(|op| match op {
        Done::Rename { from, to } if from == BOOT_BIN => Some((false, to.clone())),
        Done::Rename { from, to } if from == NATIVE_MACHO_STAGE1 => Some((true, to.clone())),
        _ => None,
    });
    if let (Some((is_macho, prev)), Some(enrolled)) = (restored, boot::enrolled(&s.stub)?) {
        let bytes = s.stub.read(Role::System, &prev, boot::OBJECT_LIMIT)?;
        let matches = crate::hash::sha256(&bytes) == enrolled.payload_sha256
            || (is_macho
                && enrolled.effective_payload_len() > bytes.len() as u64
                && crate::window::expanded_sha256(&bytes) == Some(enrolled.payload_sha256));
        if !matches {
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
        // Everything set aside must be readable before the first undo.
        for op in &step.ops {
            if let edit::Done::SetAside { saved, .. } = op {
                saved.verify()?;
            }
        }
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

#[cfg(test)]
mod stage2_pair_tests {
    use super::*;
    use std::fs;

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(label: &str) -> Self {
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "aurora-s2-test-{}-{}-{id}",
                std::process::id(),
                label
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn vars_for(rel: &str) -> Vec<String> {
        vec![format!(
            "chainload=11111111-2222-3333-4444-555555555555;{rel}"
        )]
    }

    fn make_stage2(prefix: &[u8], trailing: &[u8], with_sig_trailer: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(prefix);
        out.extend_from_slice(trailing);
        if with_sig_trailer {
            let sig_off = out.len() as u64;
            out.extend_from_slice(b"aura_sig-dummy-signature-bytes");
            out.extend_from_slice(&sig_off.to_le_bytes());
            out.extend_from_slice(b"AURSIGT1");
        }
        out
    }

    #[test]
    fn accepts_matching_stage2_version_and_installed_prefix_with_and_without_sig() {
        let tmp = Tmp::new("ok");
        let esp = tmp.0.join("esp");
        fs::create_dir_all(esp.join("m1n1")).unwrap();
        let inst_bin = b"AURA_BIN##aura_ver##v1.0.0b23\0payload";
        let inst_path = tmp.0.join("aura.bin");
        fs::write(&inst_path, inst_bin).unwrap();

        for (rel, signed) in [("m1n1/boot.bin", false), ("m1n1/boot-ctxr.bin", true)] {
            fs::write(esp.join(rel), make_stage2(inst_bin, b"DTB+UBOOT", signed)).unwrap();
            check_stage2_pair(
                &vars_for(rel),
                &Stage2Check {
                    esp: Some(&esp),
                    expected_version: Some("v1.0.0b23"),
                    installed_stage2: Some(&inst_path),
                    allow_downgrade: false,
                },
            )
            .unwrap();
        }
    }

    #[test]
    fn refuses_stale_legacy_unversioned_mismatched_and_pending_stage2() {
        let tmp = Tmp::new("neg");
        let esp = tmp.0.join("esp");
        fs::create_dir_all(esp.join("m1n1")).unwrap();
        let inst_bin = b"AURA_BIN##aura_ver##v1.0.0b23\0new-bytes";
        let inst_path = tmp.0.join("aura.bin");
        fs::write(&inst_path, inst_bin).unwrap();
        let vars = vars_for("m1n1/boot.bin");

        // 1. Stale Aura Stage 2 (v1.0.0b21 < v1.0.0b23)
        fs::write(esp.join("m1n1/boot.bin"), b"AURA_BIN##aura_ver##v1.0.0b21\0").unwrap();
        let e = check_stage2_pair(
            &vars,
            &Stage2Check {
                esp: Some(&esp),
                expected_version: Some("v1.0.0b23"),
                installed_stage2: None,
                allow_downgrade: false,
            },
        )
        .unwrap_err();
        assert!(e.to_string().contains("older than the offered Stage 1"), "{e}");

        // 2. Legacy Asahi m1n1 Stage 2 (no ##aura_ver##)
        fs::write(esp.join("m1n1/boot.bin"), b"M1N1##m1n1_ver##v1.4.14\0").unwrap();
        let e = check_stage2_pair(
            &vars,
            &Stage2Check {
                esp: Some(&esp),
                expected_version: Some("v1.0.0b23"),
                installed_stage2: None,
                allow_downgrade: false,
            },
        )
        .unwrap_err();
        assert!(e.to_string().contains("carries no Aura version"), "{e}");

        // 3. Unversioned placeholder
        fs::write(esp.join("m1n1/boot.bin"), b"stage2-payload").unwrap();
        let e = check_stage2_pair(
            &vars,
            &Stage2Check {
                esp: Some(&esp),
                expected_version: Some("v1.0.0b23"),
                installed_stage2: None,
                allow_downgrade: false,
            },
        )
        .unwrap_err();
        assert!(e.to_string().contains("carries no Aura version"), "{e}");

        // 4. Same version tag but stale ESP bytes vs installed aura.bin (silent update-aura skip)
        fs::write(
            esp.join("m1n1/boot.bin"),
            make_stage2(b"AURA_BIN##aura_ver##v1.0.0b23\0old-bytes", b"DTB", false),
        )
        .unwrap();
        let e = check_stage2_pair(
            &vars,
            &Stage2Check {
                esp: Some(&esp),
                expected_version: Some("v1.0.0b23"),
                installed_stage2: Some(&inst_path),
                allow_downgrade: false,
            },
        )
        .unwrap_err();
        assert!(e.to_string().contains("does not match installed"), "{e}");

        // 5. Pending Stage 2 trial (.next) on either slot -> REFUSED
        fs::write(esp.join("m1n1/boot.bin"), make_stage2(inst_bin, b"DTB", false)).unwrap();
        fs::write(esp.join("m1n1/boot-ctxr.bin.next"), b"trial").unwrap();
        let e = check_stage2_pair(
            &vars,
            &Stage2Check {
                esp: Some(&esp),
                expected_version: Some("v1.0.0b23"),
                installed_stage2: Some(&inst_path),
                allow_downgrade: false,
            },
        )
        .unwrap_err();
        assert!(e.to_string().contains("pending and not committed yet"), "{e}");

        // 6. Spent Stage 2 trial marker -> reports failed/spent instead of "reboot to commit"
        fs::write(esp.join("m1n1/aura-try"), b"spent\n").unwrap();
        let e = check_stage2_pair(
            &vars,
            &Stage2Check {
                esp: Some(&esp),
                expected_version: Some("v1.0.0b23"),
                installed_stage2: Some(&inst_path),
                allow_downgrade: false,
            },
        )
        .unwrap_err();
        assert!(e.to_string().contains("failed/was spent"), "{e}");
    }

    #[test]
    fn corrupt_sig_trailer_offsets_never_overflow_or_panic() {
        for bad_off in [u64::MAX, u64::MAX - 7, u64::MAX - 1, 1024] {
            let mut img = b"AURA_BIN##aura_ver##v1.0.0b23\0payload".to_vec();
            img.extend_from_slice(&bad_off.to_le_bytes());
            img.extend_from_slice(b"AURSIGT1");
            assert_eq!(m1n1::strip_aura_sig_trailer(&img), img.as_slice());
            assert_eq!(
                m1n1::aura_stage2_version(&img).as_deref(),
                Some("v1.0.0b23")
            );
        }
    }
}
