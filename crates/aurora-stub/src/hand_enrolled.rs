// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! A Stage 1 that was enrolled by hand, with `kmutil configure-boot` on a file
//! that never reached the stub.
//!
//! The stub's boot.bin is then not what the Mac boots, so an upgrade would keep
//! the wrong file as its way back. The object kmutil was given is still inside
//! the enrolled image in Preboot. `upgrade-aura --replace-hand-enrolled` takes
//! it from there, saves it where Linux and Recovery can each read it, and makes
//! it the stub's boot.bin in a journaled step of its own. From then on this is
//! an ordinary upgrade: the same checks, the same rollback.
//!
//! Only the comparison with boot.bin is replaced. Every other check of the
//! enrolled image against the LocalPolicy and Preboot still has to pass.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::boot::{self, sha8};
use crate::edit::{Content, Op};
use crate::error::{Error, Result, refuse};
use crate::firmware;
use crate::m1n1;
use crate::session::Session;
use crate::stub::{Role, uuid_text};
use crate::system::{BOOT_BIN, NEXT, STEP2, SystemState};

pub const FLAG: &str = "--replace-hand-enrolled";
/// The journal step that makes the enrolled object the stub's boot.bin.
pub const STEP: &str = "keep-hand-enrolled";
const RESOURCES: &str = "Finish Installation.app/Contents/Resources";

pub struct HandEnrolled {
    /// What kmutil was given.
    pub object: Vec<u8>,
    pub ops: Vec<Op>,
    /// The script that enrolls `object` again from Recovery.
    pub script: String,
    script_text: String,
    old_boot_bin: Vec<u8>,
}

impl HandEnrolled {
    pub fn staged_bytes(&self) -> usize {
        self.object.len() + self.script_text.len()
    }

    /// Whether the step reads back: both files saved, byte for byte.
    pub fn saved(&self, s: &Session) -> Result<bool> {
        let read = |path: &str| s.stub.read_optional(Role::System, path, boot::OBJECT_LIMIT);
        Ok(read(&self.previous())?.as_ref() == Some(&self.object)
            && read(&previous(&self.old_boot_bin))?.as_ref() == Some(&self.old_boot_bin)
            && read(&self.script)?.as_deref() == Some(self.script_text.as_bytes()))
    }

    /// Where the object is once the new Stage 1 has taken its place.
    pub fn previous(&self) -> String {
        previous(&self.object)
    }
}

fn previous(bytes: &[u8]) -> String {
    format!("{BOOT_BIN}.prev-{}", sha8(bytes))
}

/// Check the enrolled Stage 1 and plan to keep it. On success `sys` describes
/// the stub as it is once the returned operations have run.
pub fn plan(s: &Session, sys: &mut SystemState, active: &str) -> Result<HandEnrolled> {
    if sys.is_native_installer_app() {
        refuse!("{FLAG} does not support a stub made by the macOS Aurora Installer");
    }
    let Some(isc) = &s.isc else {
        refuse!("{FLAG} needs the policy partition");
    };
    let Some(old_boot_bin) = sys.boot_bin.clone() else {
        refuse!("{BOOT_BIN} is missing");
    };
    let generations = boot::policy_generations(isc, &s.stub.vgid_text())?;
    let Some(coih) = boot::live_policy_coih(&generations, Some(active)) else {
        refuse!("cannot tell which Stage 1 the LocalPolicy starts");
    };
    let object = boot::enrolled_object(&s.stub, &coih)?;
    if object == old_boot_bin {
        refuse!("the enrolled Stage 1 is boot.bin already; run the command without {FLAG}");
    }
    let Some(vars) = m1n1::variables(&object).filter(|v| !v.is_empty()) else {
        refuse!("the enrolled Stage 1 is not a configured Aura Stage 1");
    };
    // The two must agree on where Stage 2 is. If not, this stub's files belong
    // to another setup, and nobody has said which one is meant.
    if m1n1::variables(&old_boot_bin).and_then(|v| m1n1::chainload(&v)) != m1n1::chainload(&vars) {
        refuse!("the enrolled Stage 1 and boot.bin start different Stage 2 files");
    }
    let chip = firmware::installed_release(&s.stub)?.chip;
    let flags = kmutil_flags(&chip, &object)?;

    // Everything but the comparison with the stub's file, as for any upgrade.
    sys.boot_bin = Some(object.clone());
    firmware::verify_paired_stage1(s, sys, active, true)?;

    let id = sha8(&object);
    // finalize removes what a rename left under a `.prev-` name, so the script
    // goes away together with the file it enrolls.
    let script = format!("{RESOURCES}/restore-stage1.prev-{id}");
    let staged_script = format!("{RESOURCES}/restore-stage1{NEXT}");
    for path in [
        &script,
        &staged_script,
        &previous(&object),
        &previous(&old_boot_bin),
        &format!("{BOOT_BIN}{NEXT}"),
        &format!("{STEP2}{NEXT}"),
    ] {
        if s.stub.find(Role::System, path)?.is_some() {
            refuse!("{path} is still present from an earlier upgrade");
        }
    }
    let script_text = restore_script(s, sys, &format!("boot.bin.prev-{id}"), flags)?;
    let rename = |from: String, to: String| Op::Rename { from, to };
    let ops = vec![
        Op::Write {
            path: format!("{BOOT_BIN}{NEXT}"),
            content: Content::Bytes(object.clone()),
            mode: 0o644,
        },
        Op::Write {
            path: staged_script.clone(),
            content: Content::Bytes(script_text.clone().into_bytes()),
            mode: 0o755,
        },
        rename(BOOT_BIN.into(), previous(&old_boot_bin)),
        rename(format!("{BOOT_BIN}{NEXT}"), BOOT_BIN.into()),
        rename(staged_script, script.clone()),
    ];
    Ok(HandEnrolled {
        object,
        ops,
        script,
        script_text,
        old_boot_bin,
    })
}

/// The arguments with which kmutil accepts `object` again.
fn kmutil_flags(chip: &str, object: &[u8]) -> Result<&'static str> {
    if crate::window::uses_execute_window(chip)? {
        if !crate::window::valid_object(object) {
            refuse!("the enrolled Stage 1 is not in the form chip {chip} starts");
        }
        return Ok("--compress");
    }
    Ok(if object.starts_with(&m1n1::MACHO_MAGIC) {
        ""
    } else {
        "--raw --entry-point 2048 --lowest-virtual-address 0"
    })
}

fn restore_script(s: &Session, sys: &SystemState, file: &str, flags: &str) -> Result<String> {
    let enroll = "kmutil configure-boot --compress -v \"$SYS_VOL\" -c boot.bin;";
    let template = crate::window::EXECUTE_WINDOW_STEP2;
    if template.matches(enroll).count() != 1 {
        return Err(Error::Verify("unexpected launcher template".into()));
    }
    let distro = sys
        .step2
        .as_deref()
        .and_then(|t| crate::system::step2_value(t, "DISTRO"))
        .unwrap_or("Aurora Linux");
    let gap = if flags.is_empty() { "" } else { " " };
    Ok(template
        .replace(
            enroll,
            &format!("kmutil configure-boot{gap}{flags} -v \"$SYS_VOL\" -c {file};"),
        )
        .replace(
            "# Finish Installation launcher for an execute-window (padded) Aura Stage 1.",
            "# Enrolls again the Stage 1 this disk started before the upgrade.",
        )
        .replace("finishing the upgrade of", "putting back the previous Stage 1 of")
        // Picking the disk would start the enrolled Stage 1; Options opens the
        // Recovery of the startup disk, which still is this one.
        .replace(
            "select this disk again and press Continue.",
            "and choose Options. This disk has to be the startup disk.",
        )
        .replace(
            "After a restart, $DISTRO will report that the upgrade is not finished.",
            "Keep the upgrade records and ask before the next upgrade.",
        )
        .replace("##DISTRO##", distro)
        .replace("##VGID##", &s.stub.vgid_text())
        .replace("##PREBOOT##", &uuid_text(&s.stub.vol(Role::Preboot).uuid)))
}

/// Where the copy is while it is being written.
pub fn partial(copy: &Path) -> PathBuf {
    let mut name = copy.as_os_str().to_owned();
    name.push(".part");
    name.into()
}

/// Save the object beside the upgrade record too. The copy in the stub is
/// removed once the upgrade is finished; this one stays.
pub fn save_copy(state_path: &Path, container: &str, object: &[u8]) -> Result<PathBuf> {
    let dir = match state_path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    };
    fs::create_dir_all(dir)?;
    let path = dir.join(format!("{container}.stage1-{}", sha8(object)));
    // A copy from an earlier attempt is usable only if it is this object.
    if fs::symlink_metadata(&path).is_err() {
        let part = partial(&path);
        match fs::remove_file(&part) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&part)?;
        f.write_all(object)?;
        f.sync_all()?;
        fs::rename(&part, &path)?;
        fs::File::open(dir)?.sync_all()?;
    }
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() || meta.size() != object.len() as u64 || fs::read(&path)? != object {
        refuse!(
            "{} is not a complete copy of the enrolled Stage 1; move it away and try again",
            path.display()
        );
    }
    Ok(path)
}
