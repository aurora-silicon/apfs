// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Read-only, deferrable boot-stub and Aura Stage 1/Stage 2 upgrade offer.
//!
//! `aurora-stub offer` inspects the running Mac's device-tree firmware
//! properties (canonical `aurora,*` and legacy `asahi,*` / bare keys),
//! optional ESP Stage 2 state, and deferral stamp to tell the user whether a
//! one-shot upgrade (`sudo aurora-stub upgrade-stub`, `upgrade-aura`, or a
//! distro Stage 2 update) is needed. Nothing is staged or modified unless the
//! user explicitly runs an upgrade command (or `--defer` / `--clear-defer` to
//! manage the reminder stamp).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result, refuse};
use crate::m1n1;
use crate::qualify::{self, QualificationTable};
use crate::session::Session;
use crate::stage1_release::parse_aura_version;
use crate::stub::Role;
use crate::system::SystemState;
use crate::{boot, firmware, upgrade_host};

pub const OFFERED_FIRMWARE: &str = "27.2";
pub const OFFERED_AURA: &str = "v1.0.0b23";

const DEFAULT_CHOSEN: &str = "/proc/device-tree/chosen";
const DEFAULT_COMPATIBLE: &str = "/proc/device-tree/compatible";
const DEFAULT_CHANNEL_FILE: &str = "/etc/aurora/channel";
const DEFAULT_SYSTEM_STATE_DIR: &str = "/var/lib/aurora-stub";
const DEFAULT_ESP_DIR: &str = "/boot/efi";
const DEFER_FILENAME: &str = "offer-deferred";

#[derive(Clone, Debug, Default)]
pub struct Args {
    pub status: bool,
    pub quiet: bool,
    pub defer_days: Option<Option<u64>>,
    pub clear_defer: bool,
    pub chosen_dir: Option<PathBuf>,
    pub compatible_path: Option<PathBuf>,
    pub qualified_data: Option<PathBuf>,
    pub soc: Option<String>,
    pub board: Option<String>,
    pub esp: Option<PathBuf>,
    pub channel_file: Option<PathBuf>,
    pub state_dir: Option<PathBuf>,
}

/// What `upgrade-aura` would find when it compares the enrolled Stage 1 with
/// the files on the boot stub. Reading the stub needs root.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Stage1Check {
    #[default]
    NotChecked,
    Paired,
    /// A complete Stage 1 is enrolled, but it is not one of the stub's files.
    OtherObject,
    InProgress,
    Refused(String),
}

/// The same check `upgrade-aura` makes before it stages anything.
pub fn check_stage1(s: &Session) -> Result<Stage1Check> {
    let sys = SystemState::read(&s.stub)?;
    let Some(active) = boot::active(&s.stub, Role::Preboot)? else {
        return Ok(Stage1Check::Refused("no active boot directory".into()));
    };
    let reason = match firmware::verify_paired_stage1(s, &sys, &active, true) {
        Ok(()) => return Ok(Stage1Check::Paired),
        Err(Error::Refused(reason)) => reason,
        Err(e) => return Err(e),
    };
    if let Some(enrolled) = boot::enrolled(&s.stub)?
        && enrolled.consistent()?
        && !sys.matches_enrolled(&enrolled)
    {
        return Ok(Stage1Check::OtherObject);
    }
    Ok(Stage1Check::Refused(reason))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfferState {
    Unsupported,
    UpToDate,
    Unqualified,
    BlockedSysfw,
    Deferred,
    AvailableFull,
    AvailableStage1Only,
    BlockedStage1,
    AvailableStage2Only,
}

impl OfferState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unsupported => "unsupported",
            Self::UpToDate => "up-to-date",
            Self::Unqualified => "unqualified",
            Self::BlockedSysfw => "blocked-sysfw",
            Self::Deferred => "deferred",
            Self::AvailableFull => "available",
            Self::AvailableStage1Only => "available-stage1",
            Self::BlockedStage1 => "blocked-stage1",
            Self::AvailableStage2Only => "available-stage2",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Report {
    pub state: OfferState,
    pub os_fw: Option<String>,
    pub system_fw: Option<String>,
    pub stage1_ver: Option<String>,
    pub stage2_ver: Option<String>,
    pub stage2_trial_pending: bool,
    pub stage2_trial_spent: bool,
    pub channel: String,
    pub layout: &'static str,
    pub defer_until: Option<u64>,
    pub stage1_check: Stage1Check,
    pub qualification_target: Option<String>,
}

impl Report {
    /// Never offer `upgrade-aura` where it would refuse.
    fn apply_stage1_check(&mut self, check: Stage1Check) {
        if self.state == OfferState::AvailableStage1Only
            && !matches!(check, Stage1Check::NotChecked | Stage1Check::Paired)
        {
            self.state = OfferState::BlockedStage1;
        }
        self.stage1_check = check;
    }
}

/// A Stage 1 between releases was most likely installed by hand.
fn is_development_build(version: &str) -> bool {
    version.contains('-') || parse_aura_version(version).is_none()
}

fn read_dt_string(dir: &Path, names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(raw) = fs::read(dir.join(name)) {
            let trimmed = raw.split(|&b| b == 0).next().unwrap_or(&raw);
            let s = String::from_utf8_lossy(trimmed).trim().to_string();
            if !s.is_empty() {
                return Some(s);
            }
        }
    }
    None
}

fn parse_fw_tuple(raw: &str) -> Option<Vec<u32>> {
    let parts: Option<Vec<u32>> = raw.trim().split('.').map(|p| p.parse::<u32>().ok()).collect();
    let v = parts?;
    (!v.is_empty()).then_some(v)
}

fn fw_at_least(have: &str, want: &str) -> bool {
    let (Some(mut a), Some(mut b)) = (parse_fw_tuple(have), parse_fw_tuple(want)) else {
        return false;
    };
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    a >= b
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn defer_paths(state_dir: Option<&Path>) -> Vec<PathBuf> {
    if let Some(dir) = state_dir {
        return vec![dir.join(DEFER_FILENAME)];
    }
    let mut out = vec![PathBuf::from(DEFAULT_SYSTEM_STATE_DIR).join(DEFER_FILENAME)];
    if let Some(home) = std::env::var_os("HOME") {
        let mut p = PathBuf::from(home);
        p.push(".config/aurora");
        p.push(DEFER_FILENAME);
        out.push(p);
    }
    out
}

fn write_defer_path(state_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = state_dir {
        return dir.join(DEFER_FILENAME);
    }
    if unsafe { libc::geteuid() } == 0 {
        return PathBuf::from(DEFAULT_SYSTEM_STATE_DIR).join(DEFER_FILENAME);
    }
    if let Some(home) = std::env::var_os("HOME") {
        let mut p = PathBuf::from(home);
        p.push(".config/aurora");
        p.push(DEFER_FILENAME);
        return p;
    }
    PathBuf::from(DEFAULT_SYSTEM_STATE_DIR).join(DEFER_FILENAME)
}

fn active_deferral(state_dir: Option<&Path>, now: u64) -> Option<u64> {
    for path in defer_paths(state_dir) {
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let t = text.trim();
        if t.is_empty() || t == "forever" || t == "deferred" {
            return Some(u64::MAX);
        }
        if let Ok(until) = t.parse::<u64>()
            && until > now
        {
            return Some(until);
        }
    }
    None
}

fn inspect_esp(esp: &Path) -> (Option<String>, Option<String>, bool, bool) {
    let has_next = ["m1n1/boot.bin.next", "m1n1/boot-ctxr.bin.next"]
        .iter()
        .any(|rel| esp.join(rel).exists());
    let spent = has_next
        && fs::read_to_string(esp.join("m1n1/aura-try"))
            .ok()
            .and_then(|s| s.lines().next().map(|l| l.trim().eq_ignore_ascii_case("spent")))
            .unwrap_or(false);
    let pending = has_next && !spent;
    for rel in ["m1n1/boot-ctxr.bin", "m1n1/boot.bin"] {
        let path = esp.join(rel);
        if let Ok(bytes) = fs::read(&path) {
            let aura = m1n1::aura_stage2_version(&bytes);
            let legacy = if aura.is_none() {
                m1n1::stage2_version(&bytes)
            } else {
                None
            };
            if aura.is_some() || legacy.is_some() {
                return (aura, legacy, pending, spent);
            }
        }
    }
    (None, None, pending, spent)
}

fn detect_layout(
    has_aurora_s1: bool,
    has_m1n1_s1: bool,
    os_fw: Option<&str>,
    esp: &Path,
) -> &'static str {
    if has_m1n1_s1 && !has_aurora_s1 {
        return "Asahi/m1n1";
    }
    if os_fw.is_some_and(|v| !fw_at_least(v, "26.0")) {
        return "Asahi";
    }
    if esp.join("m1n1/boot-ctxr.bin").is_file() || has_aurora_s1 {
        return "Aurora";
    }
    if os_fw.is_some_and(|v| !fw_at_least(v, OFFERED_FIRMWARE)) {
        return "Aurora/Gravity";
    }
    "Aurora"
}

fn is_aura_at_least_offered(ver: Option<&str>) -> bool {
    let Some(want) = parse_aura_version(OFFERED_AURA) else {
        return false;
    };
    ver.and_then(parse_aura_version)
        .is_some_and(|got| got >= want)
}

fn resolve_offer_soc_board(args: &Args) -> Option<(String, String)> {
    let compatible = args
        .compatible_path
        .clone()
        .or_else(|| {
            args.chosen_dir
                .as_deref()
                .and_then(Path::parent)
                .map(|parent| parent.join("compatible"))
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_COMPATIBLE));
    let dt = fs::read(&compatible)
        .ok()
        .and_then(|bytes| qualify::soc_board_from_compatible(&bytes));
    let soc = args
        .soc
        .as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .or_else(|| dt.as_ref().map(|(s, _)| s.clone()))?;
    let board = args
        .board
        .as_deref()
        .map(|b| b.trim().to_ascii_lowercase())
        .filter(|b| !b.is_empty())
        .or_else(|| dt.map(|(_, b)| b))?;
    Some((soc, board))
}

/// Never offer `upgrade-stub` where the qualification table would refuse it.
/// Fails closed if the host identity or qualification table cannot be verified.
fn stub_upgrade_qualified(args: &Args) -> (bool, Option<String>) {
    let Some((soc, board)) = resolve_offer_soc_board(args) else {
        return (false, None);
    };
    let target = format!("{soc}/{board}");
    let Ok(table) = QualificationTable::load(args.qualified_data.as_deref()) else {
        return (false, Some(target));
    };
    let eval = table.evaluate(&soc, &board, OFFERED_FIRMWARE, None);
    (eval.qualified, Some(target))
}

pub fn evaluate(args: &Args, now: u64) -> Report {
    let chosen = args
        .chosen_dir
        .as_deref()
        .unwrap_or_else(|| Path::new(DEFAULT_CHOSEN));
    let esp = args
        .esp
        .as_deref()
        .unwrap_or_else(|| Path::new(DEFAULT_ESP_DIR));
    let channel_path = args
        .channel_file
        .as_deref()
        .unwrap_or_else(|| Path::new(DEFAULT_CHANNEL_FILE));
    let channel = fs::read_to_string(channel_path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "stable".to_string());

    let preboot = read_dt_string(
        chosen,
        &[
            "aurora,apfs-preboot-uuid",
            "asahi,apfs-preboot-uuid",
            "apfs-preboot-uuid",
        ],
    );
    let os_fw = read_dt_string(
        chosen,
        &["aurora,os-fw-version", "asahi,os-fw-version", "os-fw-version"],
    );
    let system_fw = read_dt_string(
        chosen,
        &[
            "aurora,system-fw-version",
            "asahi,system-fw-version",
            "system-fw-version",
        ],
    );
    let aurora_s1 = read_dt_string(chosen, &["aurora,aura-stage1-version", "aura-stage1-version"]);
    let m1n1_s1 = read_dt_string(
        chosen,
        &["asahi,m1n1-stage1-version", "m1n1-stage1-version"],
    );
    let stage1_ver = aurora_s1.clone().or_else(|| m1n1_s1.clone());

    let dt_aurora_s2 =
        read_dt_string(chosen, &["aurora,aura-stage2-version", "aura-stage2-version"]);
    let dt_m1n1_s2 = read_dt_string(
        chosen,
        &["asahi,m1n1-stage2-version", "m1n1-stage2-version"],
    );
    let (esp_aurora_s2, esp_legacy_s2, stage2_trial_pending, stage2_trial_spent) = inspect_esp(esp);
    let aura_s2 = dt_aurora_s2.or(esp_aurora_s2);
    let stage2_ver = aura_s2.clone().or(dt_m1n1_s2).or(esp_legacy_s2);

    let layout = detect_layout(aurora_s1.is_some(), m1n1_s1.is_some(), os_fw.as_deref(), esp);

    if preboot.is_none() && os_fw.is_none() {
        return Report {
            state: OfferState::Unsupported,
            os_fw,
            system_fw,
            stage1_ver,
            stage2_ver,
            stage2_trial_pending,
            stage2_trial_spent,
            channel,
            layout,
            defer_until: None,
            stage1_check: Stage1Check::NotChecked,
            qualification_target: None,
        };
    }

    let os_ok = os_fw
        .as_deref()
        .is_some_and(|v| fw_at_least(v, OFFERED_FIRMWARE));
    // Only Aura Stage 1/2 tags satisfy the b23 pair; stock Asahi m1n1 versions
    // (such as v1.4.14) are never treated as newer Aura releases.
    let s1_ok = is_aura_at_least_offered(aurora_s1.as_deref());
    let s2_ok = is_aura_at_least_offered(aura_s2.as_deref());

    if os_ok && s1_ok && s2_ok && !stage2_trial_pending && !stage2_trial_spent {
        return Report {
            state: OfferState::UpToDate,
            os_fw,
            system_fw,
            stage1_ver,
            stage2_ver,
            stage2_trial_pending,
            stage2_trial_spent,
            channel,
            layout,
            defer_until: None,
            stage1_check: Stage1Check::NotChecked,
            qualification_target: None,
        };
    }

    // Never advertise `upgrade-stub` (including after a macOS update) unless
    // this Mac is qualified for the offered firmware in the qualification table.
    let mut qualification_target = None;
    if !os_ok {
        let (qualified, target) = stub_upgrade_qualified(args);
        qualification_target = target;
        if !qualified {
            return Report {
                state: OfferState::Unqualified,
                os_fw,
                system_fw,
                stage1_ver,
                stage2_ver,
                stage2_trial_pending,
                stage2_trial_spent,
                channel,
                layout,
                defer_until: None,
                stage1_check: Stage1Check::NotChecked,
                qualification_target,
            };
        }
    }

    // Check deferral before BlockedSysfw and Available* so every reminder can be
    // silenced on login (including hosts whose macOS is still below 27.2).
    let defer_until = active_deferral(args.state_dir.as_deref(), now);
    if defer_until.is_some() {
        return Report {
            state: OfferState::Deferred,
            os_fw,
            system_fw,
            stage1_ver,
            stage2_ver,
            stage2_trial_pending,
            stage2_trial_spent,
            channel,
            layout,
            defer_until,
            stage1_check: Stage1Check::NotChecked,
            qualification_target,
        };
    }

    // The boot loader reports system firmware it has no name for, such as one
    // newer than itself, as "unknown". Only a version that is known to be too
    // old blocks the offer: upgrade-stub reads the real one from the disk.
    if !os_ok
        && let Some(sys) = system_fw.as_deref()
        && parse_fw_tuple(sys).is_some()
        && !fw_at_least(sys, OFFERED_FIRMWARE)
    {
        return Report {
            state: OfferState::BlockedSysfw,
            os_fw,
            system_fw,
            stage1_ver,
            stage2_ver,
            stage2_trial_pending,
            stage2_trial_spent,
            channel,
            layout,
            defer_until: None,
            stage1_check: Stage1Check::NotChecked,
            qualification_target,
        };
    }

    let state = if !os_ok {
        OfferState::AvailableFull
    } else if !s1_ok {
        OfferState::AvailableStage1Only
    } else {
        OfferState::AvailableStage2Only
    };
    Report {
        state,
        os_fw,
        system_fw,
        stage1_ver,
        stage2_ver,
        stage2_trial_pending,
        stage2_trial_spent,
        channel,
        layout,
        defer_until: None,
        stage1_check: Stage1Check::NotChecked,
        qualification_target,
    }
}

fn version_flag(channel: &str) -> &'static str {
    if channel == "beta" {
        ""
    } else {
        " --version beta"
    }
}

pub fn format_offer(r: &Report, status_only: bool) -> Option<String> {
    if status_only {
        let mut lines = vec![
            format!("offer: {}", r.state.as_str()),
            format!("layout: {}", r.layout),
            format!("channel: {}", r.channel),
            format!("os-fw: {}", r.os_fw.as_deref().unwrap_or("unknown")),
            format!("system-fw: {}", r.system_fw.as_deref().unwrap_or("unknown")),
            format!("stage1: {}", r.stage1_ver.as_deref().unwrap_or("unknown")),
            format!("stage2: {}", r.stage2_ver.as_deref().unwrap_or("unknown")),
            format!(
                "stage2-trial-pending: {}",
                if r.stage2_trial_pending {
                    "yes"
                } else if r.stage2_trial_spent {
                    "spent"
                } else {
                    "no"
                }
            ),
            format!("offered: macOS {OFFERED_FIRMWARE} + Aura {OFFERED_AURA} (beta pair)"),
        ];
        if r.state == OfferState::Unqualified {
            let target = r.qualification_target.as_deref().unwrap_or("unknown");
            lines.push(format!(
                "qualification: {target} -> {OFFERED_FIRMWARE} not qualified"
            ));
        }
        if let Some(until) = r.defer_until {
            lines.push(if until == u64::MAX {
                "deferred: until cleared".to_string()
            } else {
                format!("deferred-until: {until}")
            });
        }
        return Some(lines.join("\n"));
    }

    let vflag = version_flag(&r.channel);
    match r.state {
        OfferState::Unsupported
        | OfferState::UpToDate
        | OfferState::Unqualified
        | OfferState::Deferred => None,
        OfferState::BlockedSysfw => Some(format!(
            "Aurora Linux boot upgrade to macOS {OFFERED_FIRMWARE} + Aura {OFFERED_AURA} (beta pair) is waiting on system firmware.\n\
             This Mac's system firmware is {} (needs at least {OFFERED_FIRMWARE}). Update macOS first, then run:\n\
               sudo aurora-stub upgrade-stub{vflag}\n\
             To defer this reminder: aurora-stub offer --defer",
            r.system_fw.as_deref().unwrap_or("unknown")
        )),
        OfferState::AvailableFull => {
            let mut msg = format!(
                "Aurora Linux boot upgrade available ({} stub: macOS {} -> {OFFERED_FIRMWARE} + Aura {OFFERED_AURA} beta Stage 1 & Stage 2).\n\
                 This one-shot upgrade updates your boot stub firmware and Stage 1 in a single Recovery visit.\n\
                 Nothing runs automatically. When ready, run:\n\
                   sudo aurora-stub upgrade-stub{vflag}\n\
                 To defer this reminder: aurora-stub offer --defer",
                r.layout,
                r.os_fw.as_deref().unwrap_or("unknown")
            );
            if r.stage2_trial_spent {
                msg.push_str(
                    "\nNote: a previous Stage 2 trial failed (m1n1/aura-try is spent); run update-aura and commit a working Stage 2 before running the upgrade.",
                );
            } else if r.stage2_trial_pending {
                msg.push_str(
                    "\nNote: a Stage 2 trial is pending on the ESP; reboot once to commit Stage 2 before running the upgrade.",
                );
            }
            Some(msg)
        }
        OfferState::BlockedStage1 => {
            let version = r.stage1_ver.as_deref().unwrap_or("unknown");
            let why = match &r.stage1_check {
                Stage1Check::InProgress => {
                    return Some(
                        "An Aurora Linux boot upgrade is already in progress. Check it with:\n\
                           sudo aurora-stub upgrade-aura --status"
                            .into(),
                    );
                }
                Stage1Check::Refused(reason) => {
                    format!("aurora-stub cannot confirm the installed one: {reason}.")
                }
                _ => "This Mac's Stage 1 was installed by hand: it is not the one saved on the boot stub.\n\
                      Replacing it needs one trip to Recovery."
                    .into(),
            };
            Some(format!(
                "Aura {OFFERED_AURA} is available, but Stage 1 ({version}) cannot be upgraded from Linux on this Mac.\n\
                 {why}\n\
                 Nothing was changed, and Linux keeps starting as before.\n\
                 To defer this reminder: aurora-stub offer --defer"
            ))
        }
        OfferState::AvailableStage1Only
            if r.stage1_check == Stage1Check::NotChecked
                && r.stage1_ver.as_deref().is_some_and(is_development_build) =>
        {
            Some(format!(
                "Aura {OFFERED_AURA} is available. This Mac's Stage 1 ({}) is a development build, which may not be upgradable from Linux.\n\
                 To check, without changing anything, run:\n\
                   sudo aurora-stub offer\n\
                 To defer this reminder: aurora-stub offer --defer",
                r.stage1_ver.as_deref().unwrap_or("unknown")
            ))
        }
        OfferState::AvailableStage1Only => {
            let mut msg = format!(
                "Aurora Linux Stage 1 upgrade available ({} -> Aura {OFFERED_AURA} beta Stage 1 & Stage 2 pair; stub firmware already {}).\n\
                 Nothing runs automatically. When ready, run:\n\
                   sudo aurora-stub upgrade-aura{vflag}\n\
                 To defer this reminder: aurora-stub offer --defer",
                r.stage1_ver.as_deref().unwrap_or("unknown"),
                r.os_fw.as_deref().unwrap_or(OFFERED_FIRMWARE)
            );
            if r.stage2_trial_spent {
                msg.push_str(
                    "\nNote: a previous Stage 2 trial failed (m1n1/aura-try is spent); run update-aura and commit a working Stage 2 first.",
                );
            } else if r.stage2_trial_pending {
                msg.push_str(
                    "\nNote: a Stage 2 trial is pending on the ESP; reboot once to commit Stage 2 first.",
                );
            }
            Some(msg)
        }
        OfferState::AvailableStage2Only => {
            let s1 = r.stage1_ver.as_deref().unwrap_or(OFFERED_AURA);
            let mut msg = match r.stage2_ver.as_deref() {
                None if !r.stage2_trial_pending && !r.stage2_trial_spent => format!(
                    "Aurora Linux Stage 2 version is unavailable (Stage 1 is {s1}; expected Aura {OFFERED_AURA} beta pair).\n\
                     The running Stage 2 version cannot be determined. Inspect your boot configuration.\n\
                     To defer this reminder: aurora-stub offer --defer"
                ),
                s2_opt => format!(
                    "Aurora Linux Stage 2 update needed (Stage 1 is {s1}, Stage 2 is {} — expected Aura {OFFERED_AURA} beta pair).\n\
                     update-aura refreshes Stage 2 from installed packages (on NixOS, use `sudo aurora-update` on managed systems or update your custom flake input before switching).\n\
                     Only restart after the updater confirms it armed a next-boot trial; let any running trial finish and check `journalctl -u aurora-stage2-commit.service`.\n\
                     To defer this reminder: aurora-stub offer --defer",
                    s2_opt.unwrap_or("unavailable")
                ),
            };
            if r.stage2_trial_spent {
                msg.push_str(
                    "\nNote: the previous Stage 2 trial failed (m1n1/aura-try is spent); check journalctl -u aurora-stage2-commit.service before re-running update-aura.",
                );
            } else if r.stage2_trial_pending {
                msg.push_str(
                    "\nNote: a next-boot Stage 2 trial is already staged on the ESP; let it finish and check journalctl -u aurora-stage2-commit.service.",
                );
            }
            Some(msg)
        }
    }
}

pub fn run(args: &Args) -> Result<()> {
    if args.defer_days.is_some() && args.clear_defer {
        refuse!("--defer and --clear-defer cannot be combined");
    }
    let now = now_secs();
    if let Some(days_opt) = args.defer_days {
        let path = write_defer_path(args.state_dir.as_deref());
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let content = match days_opt {
            Some(0) => refuse!("--defer-days must be at least 1"),
            Some(days) => format!("{}\n", now.saturating_add(days.saturating_mul(86_400))),
            None => "deferred\n".to_string(),
        };
        fs::write(&path, content)?;
        if !args.quiet {
            match days_opt {
                Some(days) => println!(
                    "Deferred the Aurora upgrade reminder for {days} day(s) ({}).",
                    path.display()
                ),
                None => println!(
                    "Deferred the Aurora upgrade reminder ({}). Run `aurora-stub offer --clear-defer` to re-enable it.",
                    path.display()
                ),
            }
        }
        return Ok(());
    }
    if args.clear_defer {
        let mut removed = false;
        for path in defer_paths(args.state_dir.as_deref()) {
            match fs::remove_file(&path) {
                Ok(()) => removed = true,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(Error::Io(e)),
            }
        }
        if !args.quiet {
            if removed {
                println!("Cleared the Aurora upgrade reminder deferral.");
            } else {
                println!("No Aurora upgrade reminder deferral was set.");
            }
        }
        return Ok(());
    }

    let mut report = evaluate(args, now);
    // Overridden inputs do not describe the running Mac. If the stub cannot be
    // read, the offer stays: upgrade-aura makes the same check itself.
    if report.state == OfferState::AvailableStage1Only
        && args.chosen_dir.is_none()
        && unsafe { libc::geteuid() } == 0
        && let Ok(check) = upgrade_host::check_running_stage1()
    {
        report.apply_stage1_check(check);
    }
    if let Some(text) = format_offer(&report, args.status) {
        println!("{text}");
    } else if !args.quiet && !args.status {
        match report.state {
            OfferState::Unsupported => println!("No Apple Silicon boot stub detected."),
            OfferState::UpToDate => println!(
                "Aurora boot stub ({}), Stage 1 ({}), and Stage 2 ({}) are up to date for {}.",
                report.os_fw.as_deref().unwrap_or(OFFERED_FIRMWARE),
                report.stage1_ver.as_deref().unwrap_or(OFFERED_AURA),
                report.stage2_ver.as_deref().unwrap_or(OFFERED_AURA),
                OFFERED_AURA
            ),
            OfferState::Unqualified => match report.qualification_target.as_deref() {
                Some(target) => println!(
                    "No in-place macOS {OFFERED_FIRMWARE} boot stub upgrade is qualified for {target} yet."
                ),
                None => println!(
                    "No in-place macOS {OFFERED_FIRMWARE} boot stub upgrade is qualified for this Mac yet."
                ),
            },
            OfferState::Deferred => println!(
                "Aurora upgrade reminder is deferred. Run `aurora-stub offer --clear-defer` to show it again."
            ),
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Tmp(PathBuf);
    impl Tmp {
        fn new(label: &str) -> Self {
            static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let id = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "aurora-offer-test-{}-{}-{id}",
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

    fn write_chosen(dir: &Path, entries: &[(&str, &str)]) {
        fs::create_dir_all(dir).unwrap();
        for (k, v) in entries {
            let mut bytes = v.as_bytes().to_vec();
            bytes.push(0);
            fs::write(dir.join(k), bytes).unwrap();
        }
    }

    fn write_compatible(dir: &Path, soc: &str, board: &str) -> PathBuf {
        let path = dir.join("compatible");
        let bytes = format!("apple,{board}\0apple,{soc}\0apple,arm-platform\0");
        fs::write(&path, bytes).unwrap();
        path
    }

    fn write_qualified_table(dir: &Path, soc: &str, board: &str) -> PathBuf {
        let path = dir.join("qualified.json");
        let json = format!(
            r#"{{
  "schema_version": 1,
  "expected_blocks": ["gpu"],
  "expected_checks": ["boot"],
  "rows": [
    {{
      "soc": "{soc}",
      "board": "{board}",
      "firmware": "27.2",
      "build": "26B123",
      "kernel_sha": "deadbeef",
      "aura_sha": "cafebabe",
      "fwabi": {{ "gpu": "merged" }},
      "hardware": {{ "boot": "pass" }},
      "evidence": ["test://qualified"],
      "qualified": true
    }}
  ]
}}"#
        );
        fs::write(&path, json).unwrap();
        path
    }

    #[test]
    fn offers_full_upgrade_for_asahi_13_5_and_never_uses_convert_wording() {
        let tmp = Tmp::new("asahi");
        let chosen = tmp.0.join("chosen");
        let esp = tmp.0.join("esp");
        fs::create_dir_all(esp.join("m1n1")).unwrap();
        fs::write(esp.join("m1n1/boot.bin"), b"##m1n1_ver##v1.4.14\0").unwrap();
        write_chosen(
            &chosen,
            &[
                ("apfs-preboot-uuid", "11111111-2222-3333-4444-555555555555"),
                ("asahi,os-fw-version", "13.5"),
                ("asahi,system-fw-version", "27.2"),
                ("asahi,m1n1-stage1-version", "v1.4.14"),
            ],
        );
        write_compatible(&tmp.0, "t6040", "j614s");
        let table = write_qualified_table(&tmp.0, "t6040", "j614s");
        let chan = tmp.0.join("channel");
        fs::write(&chan, "beta\n").unwrap();
        let args = Args {
            chosen_dir: Some(chosen),
            qualified_data: Some(table),
            esp: Some(esp),
            channel_file: Some(chan),
            state_dir: Some(tmp.0.join("state")),
            ..Default::default()
        };
        let r = evaluate(&args, 1_800_000_000);
        assert_eq!(r.state, OfferState::AvailableFull);
        assert_eq!(r.layout, "Asahi/m1n1");
        let text = format_offer(&r, false).unwrap();
        assert!(text.contains("sudo aurora-stub upgrade-stub"), "{text}");
        assert!(text.contains("v1.0.0b23"), "{text}");
        assert!(text.contains("Nothing runs automatically"), "{text}");
        assert!(!text.to_ascii_lowercase().contains("convert"), "{text}");
    }

    #[test]
    fn canonical_keys_mismatched_stage2_and_asahi_v1414_on_27_2() {
        let tmp = Tmp::new("canon");
        let chosen = tmp.0.join("chosen");
        let chan = tmp.0.join("channel");
        fs::write(&chan, "beta\n").unwrap();

        // 1. Canonical-only 27.2 + Stage 1 b23 + Stage 2 b22.1 -> AvailableStage2Only (NOT silent)
        write_chosen(
            &chosen,
            &[
                ("aurora,os-fw-version", "27.2"),
                ("aurora,system-fw-version", "27.2"),
                ("aurora,aura-stage1-version", "1.0.0b23"),
                ("aurora,aura-stage2-version", "1.0.0b22.1"),
            ],
        );
        let args = Args {
            chosen_dir: Some(chosen.clone()),
            esp: Some(tmp.0.join("no-esp")),
            channel_file: Some(chan.clone()),
            state_dir: Some(tmp.0.join("state")),
            ..Default::default()
        };
        let r = evaluate(&args, 1_800_000_000);
        assert_eq!(r.state, OfferState::AvailableStage2Only);
        let msg = format_offer(&r, false).unwrap();
        assert!(msg.contains("update-aura refreshes Stage 2"), "{msg}");
        assert!(msg.contains("next-boot trial"), "{msg}");
        assert!(msg.contains("aurora-stage2-commit.service"), "{msg}");
        assert!(!msg.contains("upgrade-aura"), "{msg}");
        assert!(!msg.to_ascii_lowercase().contains("reboot"), "{msg}");

        // 1b. Missing Stage 2 tag reports unavailable + boot configuration, no update/reboot command
        fs::remove_file(chosen.join("aurora,aura-stage2-version")).unwrap();
        let r_missing = evaluate(&args, 1_800_000_000);
        assert_eq!(r_missing.state, OfferState::AvailableStage2Only);
        let msg_missing = format_offer(&r_missing, false).unwrap();
        let low = msg_missing.to_ascii_lowercase();
        assert!(low.contains("unavailable"), "{msg_missing}");
        assert!(low.contains("cannot be determined"), "{msg_missing}");
        assert!(low.contains("boot configuration"), "{msg_missing}");
        for forbidden in ["sudo", "update-aura", "upgrade-aura", "reboot", "restart"] {
            assert!(!low.contains(forbidden), "unexpected {forbidden}: {msg_missing}");
        }

        // 2. Matched b23 + b23 -> UpToDate (silent)
        write_chosen(&chosen, &[("aurora,aura-stage2-version", "1.0.0b23")]);
        let r2 = evaluate(&args, 1_800_000_000);
        assert_eq!(r2.state, OfferState::UpToDate);
        assert!(format_offer(&r2, false).is_none());

        // 3. Legacy Asahi v1.4.14 Stage 1 on 27.2 -> AvailableStage1Only (never UpToDate!)
        let chosen_asahi = tmp.0.join("chosen-asahi");
        write_chosen(
            &chosen_asahi,
            &[
                ("aurora,os-fw-version", "27.2"),
                ("asahi,m1n1-stage1-version", "v1.4.14"),
                ("asahi,m1n1-stage2-version", "v1.4.14"),
            ],
        );
        let args_asahi = Args {
            chosen_dir: Some(chosen_asahi),
            esp: Some(tmp.0.join("no-esp")),
            channel_file: Some(chan),
            state_dir: Some(tmp.0.join("state")),
            ..Default::default()
        };
        assert_eq!(
            evaluate(&args_asahi, 1_800_000_000).state,
            OfferState::AvailableStage1Only
        );
    }

    #[test]
    fn stage1_offer_never_names_a_command_that_would_refuse() {
        let tmp = Tmp::new("by-hand");
        let chosen = tmp.0.join("chosen");
        write_chosen(
            &chosen,
            &[
                ("aurora,os-fw-version", "27.2"),
                ("aurora,aura-stage1-version", "v1.0.0b20-179-gb8c198bd"),
                ("aurora,aura-stage2-version", "1.0.0b23"),
            ],
        );
        let args = Args {
            chosen_dir: Some(chosen.clone()),
            esp: Some(tmp.0.join("no-esp")),
            state_dir: Some(tmp.0.join("state")),
            ..Default::default()
        };
        let offer = |check: Stage1Check| {
            let mut r = evaluate(&args, 1_800_000_000);
            assert_eq!(r.state, OfferState::AvailableStage1Only);
            r.apply_stage1_check(check);
            (r.state, format_offer(&r, false).unwrap())
        };

        // Without root: point to the check, not to the upgrade.
        let (state, text) = offer(Stage1Check::NotChecked);
        assert_eq!(state, OfferState::AvailableStage1Only);
        assert!(text.contains("sudo aurora-stub offer\n"), "{text}");
        assert!(!text.contains("upgrade-aura"), "{text}");

        let (state, text) = offer(Stage1Check::Paired);
        assert_eq!(state, OfferState::AvailableStage1Only);
        assert!(text.contains("sudo aurora-stub upgrade-aura"), "{text}");

        let (state, text) = offer(Stage1Check::OtherObject);
        assert_eq!(state, OfferState::BlockedStage1);
        assert!(text.contains("installed by hand"), "{text}");
        assert!(text.contains("one trip to Recovery"), "{text}");
        assert!(!text.contains("upgrade-aura"), "{text}");

        let (state, text) = offer(Stage1Check::Refused("no Stage 1 is enrolled".into()));
        assert_eq!(state, OfferState::BlockedStage1);
        assert!(text.contains("no Stage 1 is enrolled"), "{text}");
        assert!(!text.contains("by hand") && !text.contains("upgrade-aura"), "{text}");

        let (state, text) = offer(Stage1Check::InProgress);
        assert_eq!(state, OfferState::BlockedStage1);
        assert!(text.contains("upgrade-aura --status"), "{text}");

        // A release Stage 1 keeps its offer without root.
        write_chosen(&chosen, &[("aurora,aura-stage1-version", "1.0.0b22.1")]);
        let (_, text) = offer(Stage1Check::NotChecked);
        assert!(text.contains("sudo aurora-stub upgrade-aura"), "{text}");
    }

    #[test]
    fn blocked_sysfw_is_deferrable_and_non_beta_channel_passes_version_beta() {
        let tmp = Tmp::new("defer-sysfw");
        let chosen = tmp.0.join("chosen");
        let state = tmp.0.join("state");
        write_chosen(
            &chosen,
            &[
                ("apfs-preboot-uuid", "11111111-2222-3333-4444-555555555555"),
                ("aurora,os-fw-version", "13.5"),
                ("aurora,system-fw-version", "26.6.2"),
            ],
        );
        write_compatible(&tmp.0, "t6040", "j614s");
        let table = write_qualified_table(&tmp.0, "t6040", "j614s");
        let mut args = Args {
            chosen_dir: Some(chosen.clone()),
            qualified_data: Some(table),
            esp: Some(tmp.0.join("esp")),
            channel_file: Some(tmp.0.join("missing-chan")),
            state_dir: Some(state.clone()),
            ..Default::default()
        };
        let r = evaluate(&args, 1_800_000_000);
        assert_eq!(r.state, OfferState::BlockedSysfw);
        let msg = format_offer(&r, false).unwrap();
        assert!(msg.contains("Update macOS first"), "{msg}");
        assert!(msg.contains("--version beta"), "{msg}");

        // Deferral MUST silence BlockedSysfw too!
        args.defer_days = Some(None);
        args.quiet = true;
        run(&args).unwrap();
        args.defer_days = None;
        assert_eq!(evaluate(&args, now_secs() + 10).state, OfferState::Deferred);
        assert!(format_offer(&evaluate(&args, now_secs() + 10), false).is_none());

        // Clear deferral -> returns to BlockedSysfw; then raise sysfw -> AvailableFull.
        args.clear_defer = true;
        run(&args).unwrap();
        args.clear_defer = false;
        assert_eq!(
            evaluate(&args, now_secs() + 10).state,
            OfferState::BlockedSysfw
        );

        for sysfw in ["27.2", "27.3.1", "unknown"] {
            write_chosen(&chosen, &[("aurora,system-fw-version", sysfw)]);
            let r = evaluate(&args, now_secs() + 10);
            assert_eq!(r.state, OfferState::AvailableFull, "{sysfw}");
            let msg = format_offer(&r, false).unwrap();
            assert!(!msg.contains("Update macOS first"), "{msg}");
        }
    }

    #[test]
    fn non_apple_host_is_unsupported_and_quiet() {
        let tmp = Tmp::new("vm");
        let args = Args {
            chosen_dir: Some(tmp.0.join("no-chosen")),
            esp: Some(tmp.0.join("no-esp")),
            channel_file: Some(tmp.0.join("no-chan")),
            state_dir: Some(tmp.0.join("state")),
            quiet: true,
            ..Default::default()
        };
        let r = evaluate(&args, 1_800_000_000);
        assert_eq!(r.state, OfferState::Unsupported);
        assert!(format_offer(&r, false).is_none());
        run(&args).unwrap();
    }

    #[test]
    fn unqualified_host_never_offers_upgrade_stub() {
        let tmp = Tmp::new("unqualified");
        let chosen = tmp.0.join("chosen");
        write_chosen(
            &chosen,
            &[
                ("apfs-preboot-uuid", "11111111-2222-3333-4444-555555555555"),
                ("asahi,os-fw-version", "13.5"),
                ("asahi,system-fw-version", "27.2"),
                ("asahi,m1n1-stage1-version", "v1.4.14"),
            ],
        );

        // 1. Missing compatible file fails closed to Unqualified (silent).
        let args_no_compat = Args {
            chosen_dir: Some(chosen.clone()),
            esp: Some(tmp.0.join("esp")),
            channel_file: Some(tmp.0.join("missing-chan")),
            state_dir: Some(tmp.0.join("state")),
            quiet: true,
            ..Default::default()
        };
        let r = evaluate(&args_no_compat, 1_800_000_000);
        assert_eq!(r.state, OfferState::Unqualified);
        assert!(format_offer(&r, false).is_none());
        let status = format_offer(&r, true).unwrap();
        assert!(status.contains("offer: unqualified"), "{status}");
        assert!(status.contains("qualification: unknown -> 27.2 not qualified"), "{status}");

        // 2. Built-in table with real boards (M1 Air, M2 Pro, M4 Pro) stays silent
        //    both when system firmware is 27.2 and when system firmware is older.
        for (soc, board) in [("t8103", "j313"), ("t6020", "j414s"), ("t6040", "j614s")] {
            write_compatible(&tmp.0, soc, board);
            for sys_fw in ["27.2", "26.6.2"] {
                write_chosen(&chosen, &[("asahi,system-fw-version", sys_fw)]);
                let r = evaluate(&args_no_compat, 1_800_000_000);
                assert_eq!(r.state, OfferState::Unqualified, "{soc}/{board} sys={sys_fw}");
                assert!(format_offer(&r, false).is_none());
                let status = format_offer(&r, true).unwrap();
                assert!(
                    status.contains(&format!("qualification: {soc}/{board} -> 27.2 not qualified")),
                    "{status}"
                );
            }
        }

        // 3. A table that qualifies one board does not qualify a sibling board.
        write_compatible(&tmp.0, "t6040", "j616s");
        let table = write_qualified_table(&tmp.0, "t6040", "j614s");
        let args_other = Args {
            qualified_data: Some(table),
            ..args_no_compat
        };
        assert_eq!(
            evaluate(&args_other, 1_800_000_000).state,
            OfferState::Unqualified
        );
    }
}
