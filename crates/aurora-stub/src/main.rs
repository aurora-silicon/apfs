// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! aurora-stub: stage macOS-stub updates for an Aurora Linux install.
//!
//! Linux can write the stub's System, Preboot and Recovery volumes but not
//! the LocalPolicy that decides what the stub boots, which the Secure Enclave
//! signs in recoveryOS. So every change here is staged beside what it
//! replaces and then handed to Finish Installation, the step the owner runs
//! with one long-press boot. Nothing here writes iSCPreboot, the boot
//! directories or `boot/active` that Apple's tools own, or the Data volume.
//!
//! Without `--commit` every command prints the operations it would carry out
//! and writes nothing.

mod boot;
// The SEP transport that calls these lands with the kernel interface.
#[cfg_attr(not(test), allow(dead_code))]
mod bootpolicy;
mod edit;
mod error;
mod firmware;
mod hash;
mod image4;
mod inspect;
mod journal;
mod m1n1;
mod plist;
#[cfg_attr(not(test), allow(dead_code))]
mod sepdev;
mod session;
mod source;
mod stage1;
mod stub;
mod system;
mod zip;

use std::path::PathBuf;
use std::process::ExitCode;

use error::Error;
use session::{Options, Session};

const USAGE: &str = "\
usage: aurora-stub <command> --device <partition|image> [options]

commands:
  inspect           report the stub's state (reads only)
  stage-stage1      write a new Stage 1 beside the current one
      --object <file>          m1n1.bin, or a built boot object
      --format raw|macho       how step2.sh enrolls it (default raw)
      --step2 <template>       a new step2.sh (##VGID##, ##PREBOOT##, ##DISTRO##)
      --esp <directory>        the mounted ESP, to check the Stage 2 it chainloads
  arm-finish        arm Finish Installation, swapping in what is staged
  disarm            undo arm-finish
  update-firmware   replace the stub's OS firmware from a restore image
      --dry-run | --stage | --finalize
      --ipsw <file|https URL>  the full IPSW for this Mac
      --basesystem <dmg>       a decrypted BaseSystem, for an encrypted one
  rollback          undo every step of the update in progress

options:
  --device <path>              the stub container's partition, or an image of it
  --container-uuid <uuid>      required by every command that writes; must match
  --isc <path>                 the iSCPreboot partition or image (read only)
  --journal <path>             default /var/lib/aurora-stub/<container>.journal
  --commit                     write; without it nothing is written
";

#[derive(Default)]
struct Args {
    command: String,
    device: Option<PathBuf>,
    container: Option<String>,
    isc: Option<PathBuf>,
    journal: Option<PathBuf>,
    commit: bool,
    object: Option<PathBuf>,
    format: Option<String>,
    step2: Option<PathBuf>,
    esp: Option<PathBuf>,
    ipsw: Option<String>,
    basesystem: Option<PathBuf>,
    mode: Option<firmware::Mode>,
}

fn parse(mut argv: impl Iterator<Item = String>) -> Result<Args, Error> {
    let usage = |what: String| Error::Usage(format!("{what}\n\n{USAGE}"));
    let mut a = Args {
        command: argv.next().ok_or_else(|| usage("no command".into()))?,
        ..Default::default()
    };
    let command = a.command.clone();
    let allowed: &[&str] = match command.as_str() {
        "inspect" => &[],
        "stage-stage1" => &["--object", "--format", "--step2", "--esp"],
        "arm-finish" | "disarm" | "rollback" => &[],
        "update-firmware" => &[
            "--ipsw",
            "--basesystem",
            "--dry-run",
            "--stage",
            "--finalize",
        ],
        "-h" | "--help" | "help" => return Err(Error::Usage(USAGE.into())),
        other => return Err(usage(format!("unknown command {other:?}"))),
    };
    while let Some(arg) = argv.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        let common = [
            "--device",
            "--container-uuid",
            "--isc",
            "--journal",
            "--commit",
        ];
        if !common.contains(&flag.as_str()) && !allowed.contains(&flag.as_str()) {
            return Err(usage(format!("{command} takes no {flag}")));
        }
        if matches!(
            flag.as_str(),
            "--commit" | "--dry-run" | "--stage" | "--finalize"
        ) {
            if inline.is_some() {
                return Err(usage(format!("{flag} takes no value")));
            }
            let mode = match flag.as_str() {
                "--commit" => {
                    if std::mem::replace(&mut a.commit, true) {
                        return Err(usage("--commit given twice".into()));
                    }
                    continue;
                }
                "--dry-run" => firmware::Mode::DryRun,
                "--stage" => firmware::Mode::Stage,
                _ => firmware::Mode::Finalize,
            };
            if a.mode.replace(mode).is_some() {
                return Err(usage(
                    "give one of --dry-run, --stage and --finalize".into(),
                ));
            }
            continue;
        }
        let value = match inline {
            Some(v) => v,
            None => argv
                .next()
                .ok_or_else(|| usage(format!("{flag} needs a value")))?,
        };
        let slot = match flag.as_str() {
            "--device" => a.device.replace(value.into()).map(drop),
            "--container-uuid" => a.container.replace(value).map(drop),
            "--isc" => a.isc.replace(value.into()).map(drop),
            "--journal" => a.journal.replace(value.into()).map(drop),
            "--object" => a.object.replace(value.into()).map(drop),
            "--format" => a.format.replace(value).map(drop),
            "--step2" => a.step2.replace(value.into()).map(drop),
            "--esp" => a.esp.replace(value.into()).map(drop),
            "--ipsw" => a.ipsw.replace(value).map(drop),
            "--basesystem" => a.basesystem.replace(value.into()).map(drop),
            _ => unreachable!("flag checked against the allowed list"),
        };
        if slot.is_some() {
            return Err(usage(format!("{flag} given twice")));
        }
    }
    Ok(a)
}

fn run(a: Args) -> Result<(), Error> {
    let usage = |what: &str| Error::Usage(format!("{what}\n\n{USAGE}"));
    let Some(device) = a.device else {
        return Err(usage("name the stub with --device"));
    };
    let container = match &a.container {
        Some(text) => {
            Some(stub::parse_uuid(text).ok_or_else(|| usage("--container-uuid is not a UUID"))?)
        }
        None => None,
    };
    let writes = match a.command.as_str() {
        "inspect" => false,
        "update-firmware" => a.mode != Some(firmware::Mode::DryRun),
        _ => true,
    };
    if a.commit && !writes {
        return Err(usage(&format!("{} never writes; drop --commit", a.command)));
    }
    let opts = Options {
        device,
        container,
        journal: a.journal,
        isc: a.isc,
        commit: a.commit,
    };
    let mut s = Session::open(opts, writes)?;
    if writes && !s.commit {
        println!("plan only: nothing is written without --commit");
    }
    match a.command.as_str() {
        "inspect" => inspect::run(&s),
        "stage-stage1" => {
            let format = match a.format.as_deref() {
                None => m1n1::Format::Raw,
                Some(f) => {
                    m1n1::Format::parse(f).ok_or_else(|| usage("--format is raw or macho"))?
                }
            };
            let Some(object) = a.object else {
                return Err(usage("stage-stage1 needs --object"));
            };
            stage1::stage(
                &mut s,
                &stage1::Stage1Args {
                    object,
                    format,
                    step2: a.step2,
                    esp: a.esp,
                },
            )
        }
        "arm-finish" => stage1::arm(&mut s),
        "disarm" => stage1::disarm(&mut s),
        "rollback" => stage1::rollback(&mut s),
        "update-firmware" => {
            let Some(mode) = a.mode else {
                return Err(usage(
                    "update-firmware needs --dry-run, --stage or --finalize",
                ));
            };
            firmware::run(
                &mut s,
                &firmware::Args {
                    ipsw: a.ipsw,
                    basesystem: a.basesystem,
                    mode,
                },
            )
        }
        _ => unreachable!("command checked by parse"),
    }
}

fn main() -> ExitCode {
    // A reader that stops reading (`| head`) ends the run at its next print.
    // Nothing prints inside a transaction, so that is between steps, where the
    // journal already says what has landed.
    // SAFETY: restoring the default disposition of SIGPIPE, which Rust's
    // runtime ignores; the call takes integers only.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    match parse(std::env::args().skip(1)).and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Error::Usage(text)) => {
            eprintln!("{text}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("aurora-stub: {e}");
            ExitCode::FAILURE
        }
    }
}
