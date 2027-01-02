// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! `update-firmware`: replace the stub's OS firmware from a restore image.
//!
//! The firmware a stub boots is the boot directory Apple's Bootability builds
//! in Preboot and Recovery from the stub's Restore bundle and the release's
//! global ticket, and the LocalPolicy's `nsih` must name that ticket. Linux
//! can build the bundle but cannot sign a policy, so this follows the design's
//! Mode M: Linux replaces the Restore bundle, the paired BaseSystem and the
//! version metadata and arms Finish Installation; the owner then runs
//! `bless --setBoot` from macOS, which personalizes the new firmware, and the
//! Finish Installation boot, which signs the stub's Permissive policy for it
//! and enrolls Stage 1 again. `--finalize` checks the result after that boot
//! and removes the previous generation.
//!
//! The bundle is what asahi-installer's `stub.py` writes: the build identity
//! for this Mac, reduced to that one identity, its firmware members at their
//! IPSW paths, the Bootability bundle, and the release's tickets.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::aea;
use crate::boot::{self, short};
use crate::edit::{Content, Done, Fill, Op};
use crate::error::{Result, refuse};
use crate::hash::{hex_upper, sha384};
use crate::image4::{Im4p, Manifest};
use crate::pack::{self, Packed};
use crate::plist::{self, Value};
use crate::session::Session;
use crate::source;
use crate::stage1;
use crate::stub::{Role, Stub};
use crate::system::{APPS, BOOTCACHES, IAPM, IAPM_OFF, Markers, NEXT, PLATFORM, SV, SystemState};
use crate::zip::{Archive, Entry};

/// OS firmware versions whose coprocessor interfaces the Asahi GPU driver
/// (`drivers/gpu/drm/asahi`, versions `V12_3` and `V13_5`) speaks. Staging
/// any other firmware would leave Linux without a working GPU.
const KERNEL_OS_FIRMWARE: [&str; 3] = ["12.3", "12.3.1", "13.5"];

/// Restore compatibility is independent of hardware qualification for
/// upgrade-stub. Only use the shipped inventory, never a caller override.
fn kernel_supports(release: &Release) -> Result<bool> {
    if KERNEL_OS_FIRMWARE.contains(&release.version.as_str()) {
        return Ok(true);
    }
    if release.version != crate::qualify::DEFAULT_TARGET_FIRMWARE {
        return Ok(false);
    }
    let soc = crate::qualify::soc_from_chip_id(&release.chip)?;
    let board = crate::qualify::board_from_device_class(&release.device_class);
    let table = crate::qualify::QualificationTable::builtin()?;
    Ok(table.rows.iter().any(|row| {
        row.soc == soc && row.board == board
            && row.firmware == release.version && row.build == release.build
    }))
}

#[test]
fn restore_support_tracks_exact_board_builds() {
    let table = crate::qualify::QualificationTable::builtin().unwrap();
    for row in &table.rows {
        let mut release = Release {
            version: row.firmware.clone(),
            build: row.build.clone(),
            board: String::new(),
            chip: format!("0x{}", &row.soc[1..]),
            device_class: format!("{}ap", row.board),
        };
        assert!(kernel_supports(&release).unwrap(), "{}", row.board);
        release.build = "26B999".into();
        assert!(!kernel_supports(&release).unwrap());
    }
    let mut m3 = Release {
        version: "27.2".into(),
        build: "26B123".into(),
        board: "0x06".into(),
        chip: "0x6030".into(),
        device_class: "J516sAP".into(),
    };
    assert!(kernel_supports(&m3).unwrap());
    let point_release = Release {
        version: "27.2.1".into(),
        build: "26B131".into(),
        board: "0x06".into(),
        chip: "0x6030".into(),
        device_class: "J516sAP".into(),
    };
    assert!(!kernel_supports(&point_release).unwrap());
    let k114s_point_release = Release {
        version: "27.2.1".into(),
        build: "26B8132".into(),
        board: "0x02".into(),
        chip: "0x6050".into(),
        device_class: "K114sAP".into(),
    };
    assert!(!kernel_supports(&k114s_point_release).unwrap());
    m3.chip = "0x6040".into();
    assert!(!kernel_supports(&m3).unwrap());
    m3.device_class = "unknownap".into();
    assert!(!kernel_supports(&m3).unwrap());
    m3.version = "13.5".into();
    assert!(kernel_supports(&m3).unwrap());
}

/// Free space that must remain after staging for macOS to personalize into.
const HEADROOM: u64 = 1 << 30;

/// The same when Linux has personalized the firmware already: what is left is
/// the boot directories 1TR may write again (about 0.1 GB on each volume).
const HEADROOM_PERSONALIZED: u64 = 256 << 20;

/// The journal step that writes the personalized boot directory to Preboot.
pub(crate) const BOOT_STEP: &str = "firmware-boot";

/// Identity members the installer leaves out of the bundle: disk images and
/// what only a full restore uses.
const NOT_COPIED: [&str; 5] = [
    "BaseSystem",
    "OS",
    "Ap,SystemVolumeCanonicalMetadata",
    "RestoreRamDisk",
    "RestoreTrustCache",
];

pub(crate) const BASESYSTEM: &str = "usr/standalone/firmware/arm64eBaseSystem.dmg";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    DryRun,
    Stage,
    Finalize,
}

/// A companion script or resource placed in `Finish Installation.app/Contents/Resources/`
/// alongside `boot.bin` and `step2.sh` (for example `aurora-stage1-enrol.sh`).
pub struct LauncherFile {
    pub name: String,
    pub bytes: Vec<u8>,
    pub mode: u16,
}

/// Staged `Aurora Installer.app` Recovery payload updates for a native macOS
/// Aurora Installer stub (`AppName = "Aurora Installer.app"`).
pub struct NativeRecoveryStage1 {
    /// Filled unpadded Mach-O (`aura-boot.macho`), written to
    /// `Aurora/Recovery/InstallData/AuraPayloads/macho/aura-boot.macho`.
    pub boot_macho: Vec<u8>,
    /// Updated `Aurora/Recovery/InstallData/AuraPayloads/manifest.json`.
    pub manifest_json: Vec<u8>,
    /// Optional updated `Aurora/Recovery/InstallData/install-config.json`
    /// (when migrating legacy `"bootMode": "raw"` -> `"macho-standard"`).
    pub install_config_json: Option<Vec<u8>>,
    /// Expanded size Recovery needs free on execute-window chips (M4/M5/Neo).
    pub expanded_bytes: Option<u64>,
}

/// A replacement Stage 1 object (and optional `step2.sh` + companion launcher
/// files) staged alongside an OS firmware upgrade in one atomic `arm-finish`
/// transaction.
pub struct StagedBootObject {
    pub boot_bin: Vec<u8>,
    pub step2: Option<String>,
    pub companions: Vec<LauncherFile>,
    pub native_recovery: Option<NativeRecoveryStage1>,
}

pub struct Args {
    pub ipsw: Option<String>,
    pub basesystem: Option<PathBuf>,
    pub mode: Mode,
    /// Personalize the new firmware from Linux and make it the stub's active
    /// boot directory, so that no macOS step is needed before 1TR.
    pub personalize: Option<Personalize>,
}

/// Where the personalized ticket comes from.
pub struct Personalize {
    /// A ticket fetched earlier, instead of asking Apple's signing server.
    pub apticket: Option<PathBuf>,
    pub tss_url: Option<String>,
    pub tss_cacert: Option<PathBuf>,
}

/// The release a bundle was built from, read from its reduced manifest.
#[derive(PartialEq, Eq)]
pub(crate) struct Release {
    pub version: String,
    pub build: String,
    pub board: String,
    pub chip: String,
    pub device_class: String,
}

/// Which BuildManifest identity to select from an IPSW.
pub(crate) struct Target {
    pub device_class: String,
    pub board: Option<String>,
    pub chip: Option<String>,
}

fn identity_release(manifest: &Value, identity: &Value) -> Option<Release> {
    Some(Release {
        version: manifest.string_at(&["ProductVersion"])?.to_string(),
        build: manifest.string_at(&["ProductBuildVersion"])?.to_string(),
        board: identity.string_at(&["ApBoardID"])?.to_string(),
        chip: identity.string_at(&["ApChipID"])?.to_string(),
        device_class: identity.string_at(&["Info", "DeviceClass"])?.to_string(),
    })
}

/// Parse and validate `bless2.RestoreBundlePath` from `usr/standalone/bootcaches.plist`.
///
/// Defaults to `"Restore"` when `bless2` or `RestoreBundlePath` is absent.
/// Strips an optional leading `"./"` and refuses non-string values, empty or
/// absolute paths, `.` / `..` segments, and paths that collide with fixed stub
/// directories or markers (`boot`, `usr`, `Library`, `System`, `System/Library`,
/// `.IAPhysicalMedia`, recovery apps).
pub(crate) fn parse_restore_bundle_path(bootcaches: &[u8]) -> Result<String> {
    let doc = plist::parse(bootcaches)?;
    let Some(bless2) = doc.get("bless2") else {
        return Ok("Restore".into());
    };
    if bless2.as_dict().is_none() {
        refuse!("bootcaches.plist bless2 must be a dictionary");
    }
    let Some(raw_val) = bless2.get("RestoreBundlePath") else {
        return Ok("Restore".into());
    };
    let Some(raw) = raw_val.as_str() else {
        refuse!("bootcaches.plist bless2.RestoreBundlePath must be a string");
    };
    let rel = raw.strip_prefix("./").unwrap_or(raw);
    if rel.is_empty()
        || rel.starts_with('/')
        || rel.ends_with('/')
        || rel.contains('\\')
        || rel.chars().any(|c| c.is_control())
    {
        refuse!("unsupported bootcaches.plist bless2.RestoreBundlePath {raw:?}");
    }
    let segments: Vec<&str> = rel.split('/').collect();
    if segments
        .iter()
        .any(|s| s.is_empty() || *s == "." || *s == "..")
    {
        refuse!("unsupported bootcaches.plist bless2.RestoreBundlePath {raw:?}");
    }
    let first = segments[0];
    let lower = rel.to_ascii_lowercase();
    if first.eq_ignore_ascii_case("boot")
        || first.eq_ignore_ascii_case("usr")
        || first.eq_ignore_ascii_case("library")
        || first.eq_ignore_ascii_case(IAPM)
        || first.eq_ignore_ascii_case(IAPM_OFF)
        || APPS.iter().any(|app| first.eq_ignore_ascii_case(app))
        || lower == "system"
        || lower == "system/library"
        || lower.starts_with("system/library/")
    {
        refuse!(
            "bootcaches.plist bless2.RestoreBundlePath {raw:?} collides with reserved stub paths"
        );
    }
    Ok(rel.to_string())
}

/// Read the Restore bundle relative path configured in `System:/usr/standalone/bootcaches.plist`,
/// defaulting to `"Restore"` when `bootcaches.plist` is absent.
pub(crate) fn configured_restore_path(stub: &Stub) -> Result<String> {
    match stub.read_optional(Role::System, BOOTCACHES, 1 << 20)? {
        Some(bytes) => parse_restore_bundle_path(&bytes),
        None => Ok("Restore".into()),
    }
}

/// Read the installed stub's Release metadata from its Restore bundle.
pub(crate) fn installed_release(stub: &Stub) -> Result<Release> {
    Ok(installed_bundle(stub)?.1)
}

/// The installed Restore bundle: its spelling in Preboot and its release.
#[derive(PartialEq, Eq)]
struct Installed {
    bundle: String,
    release: Release,
    ticket: Vec<u8>,
}

/// Before `policy` creates the stub's first LocalPolicy: the stub's macOS
/// must not be newer than the Mac's system firmware, read from the
/// iSCPreboot container at `isc` (the gate `create` applies). Returns the
/// ticket the stub boots, which the enclave creates the policy against (see
/// [`booted_ticket`]).
pub fn policy_preflight(stub: &Stub, isc: &Path) -> Result<Vec<u8>> {
    let inst = installed(stub)?;
    // A policy makes the stub bootable; one iBoot would boot as full macOS
    // must be armed first. Only the marker files and the boot directory
    // listing are read here, so a large or odd boot object can't block it.
    crate::system::check_bootable(
        crate::system::read_markers(stub)?,
        boot::has_enrolled(stub)?,
    )?;
    let Some(sfr) = system_firmware_from_isc_only(isc)? else {
        refuse!(
            "iSCPreboot has no SFR/current/SystemVersion.plist: cannot check the stub against the Mac's system firmware"
        );
    };
    if version_gt(&inst.release.version, &sfr) {
        refuse!(
            "the stub's macOS {} is newer than the Mac's system firmware {sfr}; update the system firmware first",
            inst.release.version
        );
    }
    check_ticket_layout(stub, &inst)?;
    booted_ticket(stub, &inst)
}

/// The tickets in the installed Restore bundle, by file name.
fn restore_tickets(stub: &Stub, inst: &Installed) -> Result<Vec<(String, Vec<u8>)>> {
    let vgid = stub.vgid_text();
    let vol = stub.volume(Role::Preboot)?;
    let dir_rel = format!("{vgid}/{}", inst.bundle);
    let Some(dir) = crate::stub::find(&vol, &dir_rel)? else {
        refuse!("Preboot has no {dir_rel}");
    };
    let mut tickets = Vec::new();
    for (name, node) in crate::stub::list(&vol, &dir)? {
        if node.is_dir() || !is_ticket_name(&name) {
            continue;
        }
        let t = stub.read(Role::Preboot, &format!("{dir_rel}/{name}"), 1 << 20)?;
        tickets.push((name, t));
    }
    Ok(tickets)
}

/// Refuse a Restore bundle whose tickets are filed under the wrong names.
/// bputil verifies the Restore bundle against `apticket.<class>.im4m` and
/// fails with "Manifest verification failed" (EAUTH) when a personalized
/// ticket sits there; the ECID ticket belongs at `apticket.<class>.<ECID>.im4m`.
fn check_ticket_layout(stub: &Stub, inst: &Installed) -> Result<()> {
    let tickets = restore_tickets(stub, inst)?;
    let problems = ticket_layout_problems(&inst.release.device_class, &tickets);
    if !problems.is_empty() {
        refuse!(
            "Preboot/{}/{} has a ticket layout bputil refuses: {}",
            stub.vgid_text(),
            inst.bundle,
            problems.join("; ")
        );
    }
    Ok(())
}

/// Inspection must still report a missing global ticket, so do not use
/// `installed` here. Only inspect the configured bundle, never its backups.
pub(crate) fn inspect_tickets(stub: &Stub, active: Option<&str>) -> Result<TicketReport> {
    let (bundle, release) = installed_bundle(stub)?;
    let inst = Installed {
        bundle,
        release,
        ticket: Vec::new(),
    };
    let tickets = restore_tickets(stub, &inst)?;
    Ok(ticket_report(&inst.release.device_class, &tickets, active))
}

#[cfg(test)]
pub(crate) fn ticket_layout(stub: &Stub) -> Result<Vec<String>> {
    Ok(inspect_tickets(stub, None)?.problems)
}

pub(crate) struct TicketReport {
    pub problems: Vec<String>,
    pub ticket: Option<Vec<u8>>,
}

/// What is wrong with a Restore bundle's ticket names: the global name must
/// hold a ticket without an ECID, and `apticket.<class>.<hex>.im4m` must hold
/// a ticket personalized to that ECID. Other names are left alone.
pub(crate) fn ticket_layout_problems(class: &str, tickets: &[(String, Vec<u8>)]) -> Vec<String> {
    ticket_report(class, tickets, None).problems
}

fn ticket_report(class: &str, tickets: &[(String, Vec<u8>)], active: Option<&str>) -> TicketReport {
    let global = format!("apticket.{class}.im4m");
    let prefix = format!("apticket.{class}.").to_ascii_lowercase();
    let mut problems = Vec::new();
    let mut global_ticket = None;
    let mut active_ticket = None;
    for (name, bytes) in tickets {
        // Problems are shown and reported: never with the Mac's ECID.
        let shown = crate::edit::redact_ecid_in_path(name);
        let lower = name.to_ascii_lowercase();
        let ecid_in_name = if lower == global.to_ascii_lowercase() {
            global_ticket = Some(bytes);
            None
        } else if let Some(mid) = lower
            .strip_prefix(&prefix)
            .and_then(|r| r.strip_suffix(".im4m"))
            .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            match u64::from_str_radix(mid, 16) {
                Ok(v) => Some(v),
                Err(_) => {
                    problems.push(format!("{shown}: the ECID in its name does not fit 64 bits"));
                    continue;
                }
            }
        } else {
            continue;
        };
        if active.is_some_and(|a| a.eq_ignore_ascii_case(&hex_upper(&sha384(bytes)))) {
            active_ticket = Some(bytes);
        }
        let ecid = match Manifest::parse(bytes) {
            Ok(m) => m.property("ECID").and_then(|v| v.int()),
            Err(e) => {
                problems.push(format!("{shown}: not an IM4M ({e})"));
                continue;
            }
        };
        match (ecid_in_name, ecid) {
            (None, Some(_)) => problems.push(format!(
                "{shown} is personalized; it must be the global ticket, \
                 and the personalized one belongs at apticket.{class}.<ECID>.im4m"
            )),
            (Some(_), None) => problems.push(format!("{shown} is a global ticket under an ECID name")),
            (Some(n), Some(e)) if n != e => problems.push(format!(
                "{shown} is personalized to a different ECID than its name"
            )),
            _ => {}
        }
    }
    if global_ticket.is_none() {
        problems.push(format!("{global} (the global ticket) is missing"));
    }
    // A personalized stub can boot the ECID ticket beside the global
    // ticket. If active names neither, compare against the global ticket
    // so a staged bundle still reports the mismatch.
    let ticket = if problems.is_empty() {
        active_ticket.or(global_ticket).cloned()
    } else {
        None
    };
    TicketReport { problems, ticket }
}

/// The ticket the stub's group boots. Preboot's `boot/active` names the
/// `nsih` (the SHA-384 of one ticket in the Restore bundle), and the policy
/// must carry that same `nsih`, or iBoot finds no `boot/<nsih>` to load. A
/// stub made by `create` boots the global `apticket.<class>.im4m`. A stub made
/// by macOS (the installer's) boots the ECID-personalized
/// `apticket.<class>.<ECID>.im4m` beside it. Without `boot/active` (an
/// unpersonalized stub) the global ticket is used, as before.
fn booted_ticket(stub: &Stub, inst: &Installed) -> Result<Vec<u8>> {
    let Some(active) = boot::active(stub, Role::Preboot)? else {
        return Ok(inst.ticket.clone());
    };
    let vgid = stub.vgid_text();
    let dir_rel = format!("{vgid}/{}", inst.bundle);
    let global = format!("apticket.{}.im4m", inst.release.device_class);
    let mut tickets = vec![(global.clone(), inst.ticket.clone())];
    tickets.extend(
        restore_tickets(stub, inst)?
            .into_iter()
            .filter(|(name, _)| !name.eq_ignore_ascii_case(&global)),
    );
    match pick_ticket(&active, tickets) {
        Ok(t) => Ok(t),
        Err(names) => refuse!(
            "Preboot/{vgid}/boot/active names {} but no ticket in {dir_rel} has that SHA-384 \
             (tried {}); the policy would point at a boot/ directory that does not exist",
            short(&active),
            names.join(", ")
        ),
    }
}

fn is_ticket_name(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("apticket.") && n.ends_with(".im4m")
}

/// The ticket whose SHA-384 is `active`, or the names that were tried.
fn pick_ticket(
    active: &str,
    tickets: Vec<(String, Vec<u8>)>,
) -> std::result::Result<Vec<u8>, Vec<String>> {
    let mut names = Vec::new();
    for (name, t) in tickets {
        if hex_upper(&sha384(&t)).eq_ignore_ascii_case(active) {
            return Ok(t);
        }
        names.push(name);
    }
    Err(names)
}

fn installed(stub: &Stub) -> Result<Installed> {
    let (bundle, release) = installed_bundle(stub)?;
    let ticket = stub.read(
        Role::Preboot,
        &format!(
            "{}/{bundle}/apticket.{}.im4m",
            stub.vgid_text(),
            release.device_class
        ),
        1 << 20,
    )?;
    Ok(Installed {
        bundle,
        release,
        ticket,
    })
}

/// The installed Restore bundle's spelling in Preboot and its release.
fn installed_bundle(stub: &Stub) -> Result<(String, Release)> {
    let vol = stub.volume(Role::Preboot)?;
    let vgid = stub.vgid_text();
    let configured = configured_restore_path(stub)?;
    let (parent_rel, leaf) = match configured.rsplit_once('/') {
        Some((p, l)) => (format!("{vgid}/{p}"), l),
        None => (vgid.clone(), configured.as_str()),
    };
    let Some(dir) = crate::stub::find(&vol, &parent_rel)? else {
        refuse!("Preboot has no {parent_rel}");
    };
    let bundles: Vec<String> = crate::stub::list(&vol, &dir)?
        .into_iter()
        .filter(|(name, n)| n.is_dir() && name.eq_ignore_ascii_case(leaf))
        .map(|(name, _)| match configured.rsplit_once('/') {
            Some((p, _)) => format!("{p}/{name}"),
            None => name,
        })
        .collect();
    let [bundle] = bundles.as_slice() else {
        refuse!("Preboot/{vgid} has no Restore bundle at {configured}");
    };
    let manifest = plist::parse(&stub.read(
        Role::Preboot,
        &format!("{vgid}/{bundle}/BuildManifest.plist"),
        16 << 20,
    )?)?;
    let identities = manifest
        .get("BuildIdentities")
        .and_then(Value::as_array)
        .unwrap_or_default();
    let [identity] = identities else {
        refuse!(
            "the installed BuildManifest.plist has {} identities, not one",
            identities.len()
        );
    };
    let Some(release) = identity_release(&manifest, identity) else {
        refuse!("the installed BuildManifest.plist lacks version or board fields");
    };
    Ok((bundle.clone(), release))
}

/// Read the single `BuildIdentity` dictionary from the stub's installed
/// `Preboot/<vgid>/<Restore>/BuildManifest.plist` (read-only).
pub(crate) fn installed_identity(stub: &Stub) -> Result<Value> {
    let vgid = stub.vgid_text();
    let configured = configured_restore_path(stub)?;
    let manifest = plist::parse(&stub.read(
        Role::Preboot,
        &format!("{vgid}/{configured}/BuildManifest.plist"),
        16 << 20,
    )?)?;
    let identities = manifest
        .get("BuildIdentities")
        .and_then(Value::as_array)
        .unwrap_or_default();
    let [identity] = identities else {
        refuse!(
            "the installed BuildManifest.plist has {} identities, not one",
            identities.len()
        );
    };
    Ok(identity.clone())
}

/// One file of the new bundle, relative to it.
pub(crate) enum Item {
    Dir(String),
    File(String, Vec<u8>),
    Link(String, String),
}

/// Everything the restore image provides, checked.
pub(crate) struct Plan {
    target_iboot: Option<String>,
    pub release: Release,
    pub identity: Value,
    pub bootcaches: Vec<u8>,
    /// Validated relative Restore bundle path from `bootcaches.plist`
    /// `bless2.RestoreBundlePath` (default `"Restore"`).
    pub restore_path: String,
    pub ticket: Vec<u8>,
    pub nsih: String,
    pub bundle: Vec<Item>,
    pub system: Vec<(&'static str, Vec<u8>)>,
    /// A BaseSystem to install when the release changes or when creating a new
    /// stub: where it comes from and how long it is.
    pub basesystem: Option<(BaseSystem, u64)>,
    /// Store the BaseSystem compressed, as Apple's tools do.
    pub compress: bool,
    /// Where to keep the compressed images while the update is open.
    pub keep_in: Option<PathBuf>,
}

pub(crate) enum BaseSystem {
    Member(Entry),
    /// A member that is an Apple Encrypted Archive, with its checked header.
    Encrypted(Entry, Arc<aea::Archive>),
    File(PathBuf),
    /// Fetched already, in the form it is stored in.
    Packed(Packed),
}

impl BaseSystem {
    /// Bytes the image takes once stored compressed; close, until it is packed.
    fn stored(&self, len: u64) -> u64 {
        match self {
            BaseSystem::Packed(p) => p.stored,
            // Apple's archive holds the same data in larger pieces.
            BaseSystem::Encrypted(e, _) => (e.size + e.size / 16).min(len),
            BaseSystem::Member(_) | BaseSystem::File(_) => len / 5 * 4,
        }
    }
}

pub(crate) fn parse_version_parts(v: &str) -> Option<Vec<u32>> {
    let trimmed = v.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('.') {
        if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        parts.push(seg.parse::<u32>().ok()?);
    }
    Some(parts)
}

pub(crate) fn validate_version(v: &str) -> Result<String> {
    if parse_version_parts(v).is_none() {
        refuse!("invalid --system-firmware version {v:?} (expected dot-separated numbers, e.g. 27.2)");
    }
    Ok(v.trim().to_string())
}

fn version_slices_gt(a: &[u32], b: &[u32]) -> bool {
    let n = a.len().max(b.len());
    for i in 0..n {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        if av != bv {
            return av > bv;
        }
    }
    false
}

pub(crate) fn version_gt(target: &str, current: &str) -> bool {
    let a = parse_version_parts(target)
        .unwrap_or_else(|| target.split('.').map(|p| p.parse().unwrap_or(0)).collect());
    let b = parse_version_parts(current)
        .unwrap_or_else(|| current.split('.').map(|p| p.parse().unwrap_or(0)).collect());
    version_slices_gt(&a, &b)
}

/// Parse an iBoot/mBoot version string such as `"mBoot-20457.41.3"` or
/// `"iBoot-10151.140.19"` into its numeric components without hard-coding
/// release names.
pub(crate) fn parse_iboot_version(s: &str) -> Option<Vec<u32>> {
    let (prefix, ver) = s.trim().split_once('-')?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    parse_version_parts(ver)
}

fn read_chosen_string(prop: &str) -> Option<String> {
    std::fs::read(format!("/proc/device-tree/chosen/{prop}"))
        .ok()
        .map(|b| {
            String::from_utf8_lossy(&b)
                .trim_end_matches('\0')
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty())
}

/// Read the system firmware version strictly from `isc` (`SFR/current/SystemVersion.plist`).
pub(crate) fn system_firmware_from_isc_only(isc: &Path) -> Result<Option<String>> {
    let dev = crate::stub::open_device(isc, false)?;
    let cx = std::sync::Arc::new(apfuse_fs::Container::open(dev)?);
    for (_, oid) in cx.volume_slots() {
        let Ok(vol) = apfuse_fs::Volume::open(&cx, oid) else {
            continue;
        };
        if let Some(n) = crate::stub::find(&vol, "SFR/current/SystemVersion.plist")? {
            let v = plist::parse(&crate::stub::read(&vol, &n, 1 << 20)?)?;
            return Ok(v.string_at(&["ProductVersion"]).map(str::to_string));
        }
    }
    Ok(None)
}

/// Read the system firmware version from `/proc/device-tree/chosen/asahi,system-fw-version`.
pub(crate) fn system_firmware_from_chosen() -> Option<String> {
    read_chosen_string("asahi,system-fw-version")
}

/// Read the Stage 1 system iBoot version from `/proc/device-tree/chosen/asahi,iboot1-version`.
pub(crate) fn system_iboot_from_chosen() -> Option<String> {
    read_chosen_string("asahi,iboot1-version")
}

/// Read the system firmware version from `isc` (an iSCPreboot partition or
/// image, opened read only), or from `/proc/device-tree/chosen` on Apple
/// Silicon Linux.
pub(crate) fn system_firmware_from_isc(isc: Option<&Path>) -> Result<Option<String>> {
    if let Some(isc) = isc
        && let Some(v) = system_firmware_from_isc_only(isc)?
    {
        return Ok(Some(v));
    }
    Ok(system_firmware_from_chosen())
}

/// The system firmware version (what macOS last installed), from iSCPreboot
/// or from the running system.
fn system_firmware(s: &Session) -> Result<Option<String>> {
    if let Some(v) = system_firmware_from_isc(s.isc.as_deref())? {
        return Ok(Some(v));
    }
    Ok(boot::chosen(&s.stub.vgid_text()).and_then(|c| {
        c.into_iter()
            .find(|(k, _)| *k == "system-fw-version")
            .map(|(_, v)| v)
    }))
}

/// Options governing firmware gates when planning an IPSW Restore bundle.
pub(crate) struct PlanPolicy<'a> {
    pub installed: Option<&'a Release>,
    pub system_firmware: Option<&'a str>,
    pub system_iboot: Option<&'a str>,
    pub require_system_firmware: bool,
    pub check_kernel_os_firmware: bool,
    pub strict_gates: bool,
}

fn parse_manifest_hex_u64(raw: &str, label: &str) -> Result<u64> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u64::from_str_radix(hex, 16)
        .map_err(|_| crate::Error::Refused(format!("invalid {label} {raw:?}")))
}

fn verify_ticket_board_chip(
    signed: &Manifest,
    ticket_name: &str,
    board: &str,
    chip: &str,
) -> Result<()> {
    let want_board = parse_manifest_hex_u64(board, "ApBoardID")?;
    let want_chip = parse_manifest_hex_u64(chip, "ApChipID")?;
    let prop = |k: &str| signed.property(k).and_then(|v| v.int());
    if prop("BORD") != Some(want_board) || prop("CHIP") != Some(want_chip) {
        refuse!("{ticket_name} is not for board {board} chip {chip}");
    }
    Ok(())
}

/// Both files describe the same release. Check for a single string per
/// field so the System volume and Preboot cannot report different builds.
fn check_release_metadata(manifest: &Value, system: &Value, release: &Release) -> Result<()> {
    for (key, expected) in [
        ("ProductVersion", release.version.as_str()),
        ("ProductBuildVersion", release.build.as_str()),
    ] {
        for (file, doc) in [
            ("BuildManifest.plist", manifest),
            ("SystemVersion.plist", system),
        ] {
            let mut fields = doc
                .as_dict()
                .unwrap_or_default()
                .iter()
                .filter(|(k, _)| k == key);
            let value = fields.next().and_then(|(_, v)| v.as_str());
            if value.is_none_or(|v| v.trim().is_empty()) || fields.next().is_some() {
                refuse!("{file} must have exactly one nonempty {key} string");
            }
            if value != Some(expected) {
                refuse!("SystemVersion.plist {key} does not match BuildManifest.plist ({expected})");
            }
        }
    }
    Ok(())
}

/// Read, select and cryptographically verify a Restore bundle (and optional
/// BaseSystem) from `location` for `target`.
pub(crate) fn plan_ipsw(
    location: &str,
    target: &Target,
    basesystem_override: Option<&Path>,
    policy: &PlanPolicy<'_>,
) -> Result<Plan> {
    println!("Reading {location}");
    let zip = Archive::open(source::open(location)?)?;
    let member = |name: &str| -> Result<Vec<u8>> {
        match zip.entry(name) {
            Some(e) => zip.read(e),
            None => refuse!("the restore image has no {name}"),
        }
    };
    if zip.entry("AssetData/boot/BuildManifest.plist").is_some() {
        refuse!("this is an OTA update archive; use a full IPSW");
    }
    let mut manifest = plist::parse(&member("BuildManifest.plist")?)?;
    let identities = manifest
        .get("BuildIdentities")
        .and_then(Value::as_array)
        .unwrap_or_default();
    let hex_eq = |manifest_val: &str, filter: &str| -> bool {
        if manifest_val.eq_ignore_ascii_case(filter) {
            return true;
        }
        matches!(
            (
                crate::tss::parse_u64(manifest_val, "manifest id"),
                crate::tss::parse_u64(filter, "filter id")
            ),
            (Ok(a), Ok(b)) if a == b
        )
    };
    let matches: Vec<&Value> = identities
        .iter()
        .filter(|i| {
            i.string_at(&["Info", "DeviceClass"])
                .is_some_and(|c| c.eq_ignore_ascii_case(&target.device_class))
                && target.board.as_deref().is_none_or(|b| {
                    i.string_at(&["ApBoardID"])
                        .is_some_and(|v| hex_eq(v, b))
                })
                && target.chip.as_deref().is_none_or(|c| {
                    i.string_at(&["ApChipID"])
                        .is_some_and(|v| hex_eq(v, c))
                })
                && i.string_at(&["Info", "RestoreBehavior"]) == Some("Erase")
                && i.string_at(&["Info", "Variant"]) == Some("macOS Customer")
        })
        .collect();
    let identity = match matches.as_slice() {
        [one] => (*one).clone(),
        [] => refuse!(
            "the restore image has no \"macOS Customer\" erase identity for {}",
            target.device_class
        ),
        many => {
            let choices: Vec<String> = many
                .iter()
                .map(|i| {
                    format!(
                        "board={} chip={}",
                        i.string_at(&["ApBoardID"]).unwrap_or("?"),
                        i.string_at(&["ApChipID"]).unwrap_or("?")
                    )
                })
                .collect();
            refuse!(
                "multiple \"macOS Customer\" erase identities match {} ({}); pass --board-id and --chip-id",
                target.device_class,
                choices.join(", ")
            )
        }
    };
    let Some(release) = identity_release(&manifest, &identity) else {
        refuse!("the restore image's manifest lacks version fields");
    };
    match policy.installed {
        Some(old) => println!(
            "  macOS {} ({}) for {} board {} chip {}; installed: {} ({})",
            release.version,
            release.build,
            release.device_class,
            release.board,
            release.chip,
            old.version,
            old.build
        ),
        None => println!(
            "  macOS {} ({}) for {} board {} chip {}",
            release.version, release.build, release.device_class, release.board, release.chip
        ),
    }

    // Gates. Firmware newer than what is installed in the Mac's system firmware
    // cannot boot; firmware the kernel's drivers do not speak leaves Linux
    // without them.
    match policy.system_firmware {
        Some(sfr) if version_gt(&release.version, sfr) => {
            refuse!(
                "{} is newer than the system firmware {sfr}; update the Mac's system firmware first (either update macOS, or perform a non-erase DFU revive with `idevicerestore` in update mode from another machine if macOS is not installed)",
                release.version
            )
        }
        Some(sfr) => println!("  system firmware {sfr}: not older than the target"),
        None if policy.require_system_firmware && policy.strict_gates => {
            refuse!(
                "cannot determine the target Mac's system firmware version; pass --isc <iSCPreboot partition> on the target Mac, or --system-firmware <version> for an offline build"
            )
        }
        None => println!("  system firmware version unknown (pass --isc or --system-firmware)"),
    }
    if policy.check_kernel_os_firmware && !kernel_supports(&release)? {
        let msg = format!(
            "unsupported OS firmware {} ({}) for {} chip {}",
            release.version, release.build, release.device_class, release.chip
        );
        if policy.strict_gates {
            refuse!("{msg}");
        }
        println!("  {msg}: --stage would refuse");
    }

    // The ticket: the release's global one for this board, which signs every
    // member and binds to no particular Mac.
    let variant = "macOS Customer";
    let ticket_name = format!("apticket.{}.im4m", release.device_class);
    let ticket = member(&format!(
        "Firmware/Manifests/restore/{variant}/{ticket_name}"
    ))?;
    let signed = Manifest::parse(&ticket)?;
    verify_ticket_board_chip(&signed, &ticket_name, &release.board, &release.chip)?;
    if signed.property("ECID").is_some() {
        refuse!("{ticket_name} is personalized to one Mac; a stub needs the global ticket");
    }
    let nsih = hex_upper(&sha384(&ticket));

    let bootcaches = member(BOOTCACHES)?;
    let restore_path = parse_restore_bundle_path(&bootcaches)?;
    let bootcaches_doc = plist::parse(&bootcaches)?;
    let boot_objects = bootcaches_doc
        .get("bless2")
        .and_then(|b| b.get("BootObjects"))
        .and_then(Value::as_dict);

    let mut bundle = Vec::new();
    let mut paths = std::collections::BTreeSet::new();
    let Some(members) = identity.get("Manifest").and_then(Value::as_dict) else {
        refuse!("the identity has no Manifest");
    };
    let mut checked = 0usize;
    let mut unstitched = 0usize;
    let mut target_iboot: Option<String> = None;
    // A file that a `ManifestRule = 0` BootObject copies raw may also be named
    // by identity members that are not BootObjects (T6050's `Wireless1,*`
    // keys all name the one `ftab.bin` that `Wireless1,RTKitOS` declares).
    // Those members share the BootObject's rule: the file is copied once, raw.
    let rule0_paths: std::collections::BTreeSet<&str> = members
        .iter()
        .filter(|(k, _)| {
            boot_objects
                .and_then(|bo| bo.iter().find(|(bk, _)| bk == k).map(|(_, v)| v))
                .and_then(|spec| spec.get("ManifestRule").and_then(Value::as_int))
                == Some(0)
        })
        .filter_map(|(_, e)| e.string_at(&["Info", "Path"]))
        .collect();
    for (key, entry) in members {
        if NOT_COPIED.contains(&key.as_str()) || key.starts_with("Cryptex") {
            continue;
        }
        let Some(path) = entry.string_at(&["Info", "Path"]) else {
            refuse!("member {key} has no path");
        };
        let manifest_rule = boot_objects
            .and_then(|bo| bo.iter().find(|(k, _)| k == key).map(|(_, v)| v))
            .map(|spec| {
                spec.get("ManifestRule")
                    .and_then(Value::as_int)
                    .unwrap_or(1)
            })
            .or_else(|| rule0_paths.contains(path).then_some(0));
        if let Some(other) = manifest_rule
            && other != 0
            && other != 1
        {
            refuse!("unsupported bootcaches.plist ManifestRule {other} for {key}");
        }
        let bytes = member(path)?;
        if manifest_rule == Some(0) {
            // Unstitched BootObjects (such as Ap,ExclaveOS `.dmg.aea` or raw
            // `ftab.bin` payloads) are declared `ManifestRule = 0` in
            // `bootcaches.plist` and copied without IM4P stitching. If one
            // happens to be an IM4P signed by the ticket, still verify it.
            if let Ok(im4p) = Im4p::parse(&bytes) {
                let tag: [u8; 4] = match entry.string_at(&["Info", "Img4PayloadType"]) {
                    Some(t) => t
                        .as_bytes()
                        .try_into()
                        .map_err(|_| crate::Error::Refused(format!("{key}: bad payload type {t}")))?,
                    None => im4p.kind,
                };
                let tag_text = String::from_utf8_lossy(&tag);
                if let Some(expected) = signed.digest(&tag_text) {
                    let digest = im4p.digest_as(tag);
                    if expected != &digest[..] {
                        refuse!("{path}: the ticket does not sign it as {tag_text}");
                    }
                    if let Some(listed) = entry.get("Digest").and_then(Value::as_data)
                        && listed != digest
                    {
                        refuse!("{path}: the manifest's digest for {key} differs from the ticket's");
                    }
                }
            }
            unstitched += 1;
            if paths.insert(path.to_string()) {
                bundle.push(Item::File(path.to_string(), bytes));
            }
            continue;
        }
        let im4p = Im4p::parse(&bytes)
            .map_err(|_| crate::Error::Refused(format!("{path} is not an Image4 payload")))?;
        if (key == "iBoot" || im4p.kind == *b"ibot")
            && target_iboot.is_none()
            && let Ok(desc) = core::str::from_utf8(im4p.description)
            && !desc.is_empty()
        {
            target_iboot = Some(desc.to_string());
        }
        let tag: [u8; 4] = match entry.string_at(&["Info", "Img4PayloadType"]) {
            Some(t) => t
                .as_bytes()
                .try_into()
                .map_err(|_| crate::Error::Refused(format!("{key}: bad payload type {t}")))?,
            None => im4p.kind,
        };
        let digest = im4p.digest_as(tag);
        let tag_text = String::from_utf8_lossy(&tag);
        if signed.digest(&tag_text) != Some(&digest[..]) {
            refuse!("{path}: the ticket does not sign it as {tag_text}");
        }
        if let Some(listed) = entry.get("Digest").and_then(Value::as_data)
            && listed != digest
        {
            refuse!("{path}: the manifest's digest for {key} differs from the ticket's");
        }
        checked += 1;
        if paths.insert(path.to_string()) {
            bundle.push(Item::File(path.to_string(), bytes));
        }
    }
    if let (Some(sys_iboot), Some(tgt_iboot)) = (policy.system_iboot, target_iboot.as_deref())
        && let (Some(sys_key), Some(tgt_key)) = (
            parse_iboot_version(sys_iboot),
            parse_iboot_version(tgt_iboot),
        )
    {
        if version_slices_gt(&tgt_key, &sys_key) {
            refuse!(
                "target iBoot ({tgt_iboot}) is newer than system iBoot1 ({sys_iboot}); update the Mac's system firmware first (either update macOS, or perform a non-erase DFU revive with `idevicerestore` in update mode from another machine if macOS is not installed)"
            );
        }
        println!("  system iBoot1 {sys_iboot}: not older than target {tgt_iboot}");
    }
    if unstitched > 0 {
        println!(
            "  {checked} IM4P members signed by {ticket_name} (+ {unstitched} unstitched); new nsih {}",
            short(&nsih)
        );
    } else {
        println!(
            "  {checked} members signed by {ticket_name}; new nsih {}",
            short(&nsih)
        );
    }

    // The installer keeps only this identity in the bundle's manifest.
    if let Some(Value::Array(ids)) = manifest.get_mut("BuildIdentities") {
        *ids = vec![identity.clone()];
    }
    bundle.push(Item::File(
        "BuildManifest.plist".into(),
        plist::to_xml(&manifest),
    ));
    // Keep the original in Restore and derive the stub copy from the
    // same bytes, including when the archive is read by HTTP ranges.
    let system_version = member("SystemVersion.plist")?;
    let mut version = plist::parse(&system_version)?;
    check_release_metadata(&manifest, &version, &release)?;
    bundle.push(Item::File("SystemVersion.plist".into(), system_version));
    bundle.push(Item::File(
        "RestoreVersion.plist".into(),
        member("RestoreVersion.plist")?,
    ));
    bundle.push(Item::File(BOOTCACHES.into(), bootcaches.clone()));
    let boot_root = "BootabilityBundle/Restore/Bootability/";
    for e in zip.under(boot_root) {
        let rel = format!("Bootability/{}", &e.name[boot_root.len()..]);
        let rel = rel.trim_end_matches('/').to_string();
        if e.is_dir() {
            bundle.push(Item::Dir(rel));
        } else if e.is_symlink() {
            let target = String::from_utf8(zip.read(e)?)
                .map_err(|_| crate::Error::Zip("link target not UTF-8"))?;
            bundle.push(Item::Link(rel, target));
        } else {
            bundle.push(Item::File(rel, zip.read(e)?));
        }
    }
    bundle.push(Item::File(
        "Bootability/Bootability.trustcache".into(),
        member("BootabilityBundle/Restore/Firmware/Bootability.dmg.trustcache")?,
    ));
    let tickets = format!("Firmware/Manifests/restore/{variant}/");
    for e in zip.under(&tickets) {
        let rel = &e.name[tickets.len()..];
        if !e.is_dir() && !rel.contains('/') {
            bundle.push(Item::File(rel.to_string(), zip.read(e)?));
        }
    }

    if let Some(Value::String(v)) = version.get_mut("ProductUserVisibleVersion") {
        v.push_str(" (stub)");
    }
    let system = vec![
        (SV, plist::to_xml(&version)),
        (PLATFORM, member("PlatformSupport.plist")?),
        (BOOTCACHES, bootcaches.clone()),
    ];

    let same_build = policy
        .installed
        .is_some_and(|old| release.build == old.build);
    let basesystem = if same_build {
        println!("  same build as installed: the paired BaseSystem stays");
        None
    } else {
        Some(match basesystem_override {
            Some(file) => {
                let len = std::fs::metadata(file)?.len();
                check_udif(&read_tail(file)?)?;
                (BaseSystem::File(file.to_path_buf()), len)
            }
            None => {
                let Some(path) = identity.string_at(&["Manifest", "BaseSystem", "Info", "Path"])
                else {
                    refuse!("the identity names no BaseSystem");
                };
                let Some(e) = zip.entry(path) else {
                    refuse!("the restore image has no {path}");
                };
                if path.ends_with(".aea") {
                    let member = zip.stored(e)?;
                    let archive = aea::Archive::open(&member, |url| Ok(source::small(url, 16 << 10)?))?;
                    check_udif(&archive.tail(&member, 512)?)?;
                    let size = archive.size;
                    println!("  Recovery image: encrypted, opened with Apple's public key service");
                    (BaseSystem::Encrypted(e.clone(), Arc::new(archive)), size)
                } else {
                    check_udif(&zip.tail(e, 512)?)?;
                    (BaseSystem::Member(e.clone()), e.size)
                }
            }
        })
    };
    Ok(Plan {
        target_iboot,
        release,
        identity,
        bootcaches,
        restore_path,
        ticket,
        nsih,
        bundle,
        system,
        basesystem,
        compress: false,
        keep_in: None,
    })
}

// A matching product version does not imply a sufficient iBoot point release.
fn require_live_floor(
    target: &str,
    target_iboot: Option<&str>,
    running: Option<&str>,
    iboot1: Option<&str>,
) -> Result<()> {
    fn numeric(value: Option<&str>, label: &str, boot: bool) -> Result<Vec<u32>> {
        let parsed = value.and_then(|raw| {
            if boot {
                let (name, _) = raw.split_once('-')?;
                if !matches!(name, "iBoot" | "mBoot") {
                    return None;
                }
                parse_iboot_version(raw)
            } else {
                parse_version_parts(raw)
            }
        });
        parsed
            .filter(|v| v.len() >= if boot { 3 } else { 2 })
            .ok_or_else(|| crate::Error::Refused(format!("missing or invalid {label}")))
    }
    let required = numeric(Some(target), "target firmware", false)?;
    let system = numeric(running, "running system firmware", false)?;
    if version_slices_gt(&required, &system) {
        refuse!("running system firmware is below {target}; update system firmware first");
    }
    let minimum = numeric(target_iboot, "target iBoot", true)?;
    let current = numeric(iboot1, "system iBoot1", true)?;
    if version_slices_gt(&minimum, &current) {
        refuse!(
            "system iBoot1 {} is below target {}; update system firmware first",
            iboot1.unwrap_or_default(),
            target_iboot.unwrap_or_default()
        );
    }
    Ok(())
}

fn check_live_plan(s: &Session, plan: &Plan) -> Result<()> {
    if !s.is_image {
        require_live_floor(
            &plan.release.version,
            plan.target_iboot.as_deref(),
            system_firmware_from_chosen().as_deref(),
            system_iboot_from_chosen().as_deref(),
        )?;
    }
    Ok(())
}

#[test]
fn live_floor_checks_both_running_versions() {
    let target = Some("mBoot-20457.80.1");
    let current = Some("27.2");
    let check = |fw, boot| require_live_floor("27.2", target, fw, boot);
    check(current, target).unwrap();
    check(Some("27.2.1"), Some("iBoot-20457.100.1")).unwrap();
    check(Some("27.2.0"), Some("mBoot-20457.80.1.0")).unwrap();
    for fw in [None, Some("26.6.2"), Some("27"), Some("27.2x")] {
        assert!(check(fw, target).is_err());
    }
    for boot in [None, Some("mBoot-20457.41.3"), Some("mBoot-20458.1"),
                 Some("mBoot-20457.80.a"), Some("other-20458.80.1")] {
        assert!(check(current, boot).is_err());
    }
    for value in [None, Some(""), Some("unrecognized")] {
        assert!(require_live_floor("27.2", value, current, target).is_err());
    }
}

fn plan(s: &Session, current: &Installed, args: &Args, skip_kernel_gate: bool) -> Result<Plan> {
    let Some(location) = &args.ipsw else {
        refuse!("name the restore image with --ipsw <file or https URL>");
    };
    let sfr = system_firmware(s)?;
    let sys_iboot = if s.isc.is_none() {
        system_iboot_from_chosen()
    } else {
        None
    };
    let target = Target {
        device_class: current.release.device_class.clone(),
        board: Some(current.release.board.clone()),
        chip: Some(current.release.chip.clone()),
    };
    plan_ipsw(
        location,
        &target,
        args.basesystem.as_deref(),
        &PlanPolicy {
            installed: Some(&current.release),
            system_firmware: sfr.as_deref(),
            system_iboot: sys_iboot.as_deref(),
            require_system_firmware: true,
            check_kernel_os_firmware: !skip_kernel_gate,
            strict_gates: args.mode == Mode::Stage,
        },
    )
}

/// Build the Preboot operations that materialize `bundle` under `base_dir`.
pub(crate) fn bundle_ops(base_dir: &str, bundle: &[Item]) -> Vec<Op> {
    let mut ops = vec![Op::Mkdir {
        path: base_dir.to_string(),
    }];
    let mut dirs = std::collections::BTreeSet::new();
    let mut parent_dirs = |rel: &str, ops: &mut Vec<Op>| {
        let mut at = 0;
        while let Some(i) = rel[at..].find('/') {
            let dir = &rel[..at + i];
            if dirs.insert(dir.to_lowercase()) {
                ops.push(Op::Mkdir {
                    path: format!("{base_dir}/{dir}"),
                });
            }
            at += i + 1;
        }
    };
    let mut items: Vec<&Item> = bundle.iter().collect();
    items.sort_by_key(|i| match i {
        Item::Dir(p) | Item::File(p, _) | Item::Link(p, _) => p.to_lowercase(),
    });
    for item in items {
        match item {
            Item::Dir(rel) => {
                parent_dirs(&format!("{rel}/"), &mut ops);
            }
            Item::File(rel, bytes) => {
                parent_dirs(rel, &mut ops);
                ops.push(Op::Write {
                    path: format!("{base_dir}/{rel}"),
                    content: Content::Bytes(bytes.clone()),
                    mode: 0o644,
                });
            }
            Item::Link(rel, target) => {
                parent_dirs(rel, &mut ops);
                ops.push(Op::Symlink {
                    path: format!("{base_dir}/{rel}"),
                    target: target.clone(),
                });
            }
        }
    }
    ops
}

/// Refuse a Stage 1 `fuos` or `boot.bin` payload that is not 16 KiB aligned
/// when upgrading to OS firmware >= 26 (iBoot 26+ rejects non-16 KiB-aligned
/// custom boot objects). Ported from `malik-na/apfs@57d2a18c` (Naeem Malik),
/// evaluating `uncompressed_len` when present and falling back to raw
/// `payload_len` otherwise.
pub(crate) fn check_fuos_alignment(
    payload_len: usize,
    uncompressed_len: Option<u64>,
    target_version: &str,
    label: &str,
) -> Result<()> {
    let major = parse_version_parts(target_version)
        .and_then(|p| p.first().copied())
        .unwrap_or(0);
    let effective_len = uncompressed_len
        .filter(|&n| n > 0)
        .unwrap_or(payload_len as u64);
    let page = crate::m1n1::PAGE as u64;
    if major >= 26 && !effective_len.is_multiple_of(page) {
        let rem = effective_len % page;
        let size_desc = match uncompressed_len.filter(|&n| n > 0) {
            Some(u) => format!("{u} bytes uncompressed ({payload_len} bytes compressed), rem {rem}"),
            None => format!("{payload_len} bytes, rem {rem}"),
        };
        refuse!(
            "{label} ({size_desc}) is not 16 KiB aligned; \
             target firmware {target_version} refuses non-16 KiB-aligned Stage 1 boot objects. \
             Stage and enroll a 16 KiB-aligned Stage 1 (`aurora-stub stage-stage1` + 1TR \
             `kmutil configure-boot`) before upgrading to {target_version}"
        );
    }
    Ok(())
}

fn read_tail(file: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let f = std::fs::File::open(file)?;
    let len = f.metadata()?.len();
    let n = len.min(512);
    let mut tail = vec![0; n as usize];
    f.read_exact_at(&mut tail, len - n)?;
    Ok(tail)
}

/// A UDIF disk image ends in a 512-byte `koly` trailer.
fn check_udif(tail: &[u8]) -> Result<()> {
    if tail.len() < 512 || !tail.starts_with(b"koly") {
        refuse!("the BaseSystem is not a UDIF disk image (no koly trailer)");
    }
    Ok(())
}

/// Bytes the plan adds to the container, rounded to blocks.
pub(crate) fn needed(plan: &Plan, block: u64) -> u64 {
    let blocks = |n: u64| n.div_ceil(block) * block + block;
    let bundle: u64 = plan
        .bundle
        .iter()
        .map(|i| match i {
            Item::File(_, b) => blocks(b.len() as u64),
            Item::Dir(_) | Item::Link(..) => block,
        })
        .sum();
    let system: u64 = plan
        .system
        .iter()
        .map(|(_, b)| blocks(b.len() as u64))
        .sum();
    let image = plan.basesystem.as_ref().map_or(0, |(source, len)| {
        blocks(if plan.compress { source.stored(*len) } else { *len })
    });
    bundle + system + image
}

pub fn run(s: &mut Session, args: &Args) -> Result<()> {
    match args.mode {
        Mode::Finalize => finalize(s),
        Mode::DryRun | Mode::Stage => stage(s, args, None, None, None),
    }
}

fn require_release(plan: &Plan, (version, build): (&str, &str)) -> Result<()> {
    let release = &plan.release;
    if release.version != version || release.build != build {
        refuse!(
            "restore image is macOS {} ({}), expected {version} ({build})",
            release.version, release.build
        );
    }
    Ok(())
}

/// Check the installed board's media before growth or disarm. Use strict
/// staging gates, but never personalize, open a writer or stage any files.
pub fn check_media(
    s: &Session,
    ipsw: Option<String>,
    basesystem: Option<PathBuf>,
    expected: (&str, &str),
) -> Result<()> {
    let current = installed(&s.stub)?;
    let args = Args { ipsw, basesystem, mode: Mode::Stage, personalize: None };
    let checked = plan(s, &current, &args, false)?;
    require_release(&checked, expected)?;
    check_live_plan(s, &checked)?;
    check_restore_path(&current, &checked)?;
    println!("Restore media checked. No personalization or disk changes.");
    Ok(())
}

/// Check the actual staging inputs again even if the caller checked media
/// earlier. A file or URL can change while waiting for confirmation.
pub fn stage_release(s: &mut Session, args: &Args, expected: (&str, &str)) -> Result<()> {
    if args.mode == Mode::Finalize {
        refuse!("cannot select a restore release during finalization");
    }
    stage(s, args, None, None, Some(expected))
}

/// Retain the verified Restore members for this invocation only. BaseSystem
/// remains a stream and personalization still runs against the live device.
pub(crate) struct UpgradeMedia {
    args: Args,
    plan: Plan,
    installed: Installed,
    system_firmware: String,
}

impl UpgradeMedia {
    /// Only upgrade-stub uses the data-driven qualification decision in
    /// place of the standalone kernel support list. Bind the loaded bundle
    /// to the exact version and build checked in that decision.
    pub(crate) fn prepare(
        s: &Session,
        args: Args,
        version: &str,
        build: &str,
        system_firmware: &str,
    ) -> Result<Self> {
        let installed = installed(&s.stub)?;
        let mut plan = plan(s, &installed, &args, true)?;
        plan.compress = true;
        check_live_plan(s, &plan)?;
        if plan.release.version != version || plan.release.build != build {
            refuse!("restore image changed after qualification. Check the IPSW and plan again");
        }
        Ok(Self {
            args,
            plan,
            installed,
            system_firmware: system_firmware.to_owned(),
        })
    }

    /// Refuse before anything is written if the stub can't hold the update,
    /// even with the old Recovery image moved out. `grown` is what the
    /// container will gain before staging.
    pub(crate) fn check_room(&self, s: &Session, grown: u64) -> Result<()> {
        let block = s.stub.cx.block_size() as u64;
        let need = needed(&self.plan, block) + HEADROOM_PERSONALIZED;
        let room =
            s.stub.free_bytes()? + s.stub.queued_bytes()? + grown + image_stored(&s.stub)?;
        if room < need {
            refuse!(
                "the stub has room for {} MB, but this update needs about {} MB. Nothing was changed",
                room >> 20,
                need >> 20
            );
        }
        Ok(())
    }

    /// Bytes the compressed images may take beside the backups.
    pub(crate) fn kept_bytes(&self, s: &Session) -> Result<u64> {
        let new = self.plan.basesystem.as_ref().map_or(0, |(source, len)| source.stored(*len));
        Ok(new + image_stored(&s.stub)?)
    }

    pub(crate) fn keep_in(&mut self, dir: &Path) {
        self.plan.keep_in = Some(dir.to_path_buf());
    }

    pub(crate) fn stage(self, s: &mut Session, incoming: StagedBootObject) -> Result<()> {
        let Self { args, plan, installed, system_firmware: expected } = self;
        if args.mode == Mode::Finalize || s.commit != (args.mode == Mode::Stage)
            || s.isc.as_deref().map(system_firmware_from_isc_only).transpose()?.flatten().as_deref() != Some(expected.as_str())
        {
            refuse!("upgrade mode or system firmware changed after preflight");
        }
        stage(s, &args, Some((installed, plan)), Some(incoming), None)
    }
}

/// The installed Recovery image, if there is one.
fn installed_image(stub: &Stub) -> Result<Option<(String, crate::stub::Node)>> {
    let path = format!("{}/{BASESYSTEM}", stub.vgid_text());
    let node = crate::stub::find(&stub.volume(Role::Recovery)?, &path)?;
    Ok(node.filter(|n| n.kind == crate::stub::Kind::File).map(|n| (path, n)))
}

/// Bytes the installed Recovery image occupies.
fn image_stored(stub: &Stub) -> Result<u64> {
    let Some((_, node)) = installed_image(stub)? else {
        return Ok(0);
    };
    let vol = stub.volume(Role::Recovery)?;
    Ok(vol.xattr_len(node.id, apfuse_fs::decmpfs::RESOURCE_FORK)?.unwrap_or(node.size))
}

/// Move the installed Recovery image out of the stub. Linux doesn't need it to
/// start, and undo puts it back.
pub(crate) fn set_image_aside(s: &mut Session, dir: &Path) -> Result<()> {
    let Some((path, node)) = installed_image(&s.stub)? else {
        refuse!("expected a regular shared Recovery BaseSystem");
    };
    println!("Keeping the installed Recovery image in {} to make room ...", dir.display());
    let saved = {
        let vol = s.stub.volume(Role::Recovery)?;
        let inode = vol.inode_required(node.id)?;
        pack::pack(&dir.join("recovery-old.lzfse"), node.size, |sink| {
            let mut buf = vec![0; 8 << 20];
            let mut at = 0;
            while at < node.size {
                let n = vol.read(&inode, at, &mut buf)?.min((node.size - at) as usize);
                if n == 0 {
                    refuse!("the installed Recovery image ended at {at} of {} bytes", node.size);
                }
                sink(&buf[..n])?;
                at += n as u64;
            }
            Ok(())
        })?
    };
    let mode = node.mode & 0o7777;
    s.step(Role::Recovery, "basesystem-set-aside", vec![Op::SetAside { path, saved, mode }])
}

/// The signed root hash belongs to a particular Recovery generation.
/// Several generations (including one named only by LocalPolicy) may
/// reference the same image. Move their links in the image transaction,
/// so neither a crash nor rollback exposes them to the incoming image.
///
/// With the old image set aside, the old links still move to a name of their
/// own: they must never lead to the incoming image.
pub(crate) fn basesystem_swap(stub: &Stub, build: &str, set_aside: bool) -> Result<Vec<Op>> {
    use crate::stub::{self, Kind};
    use crate::tss::RECOVERY_BASESYSTEM_LINK;

    let group = stub.vgid_text();
    let image = format!("{group}/{BASESYSTEM}");
    let vol = stub.volume(Role::Recovery)?;
    let mut ops = Vec::new();
    match stub::find(&vol, &image)? {
        Some(node) if node.kind == Kind::File && !set_aside => ops.push(Op::Rename {
            from: image.clone(),
            to: format!("{image}.prev-{build}"),
        }),
        None if set_aside => {}
        _ => refuse!("expected a regular shared Recovery BaseSystem"),
    }
    ops.push(Op::Rename {
        from: format!("{image}{NEXT}"),
        to: image,
    });
    for generation in boot::dirs(stub, Role::Recovery)? {
        let path = format!("{group}/boot/{generation}/{BASESYSTEM}");
        let Some(node) = stub::find(&vol, &path)? else {
            continue;
        };
        if node.kind == Kind::File {
            continue;
        }
        if node.kind != Kind::Symlink || stub::readlink(&vol, &node)? != RECOVERY_BASESYSTEM_LINK {
            refuse!("unexpected Recovery BaseSystem link in boot/{}", short(&generation));
        }
        let saved = format!("{path}.prev-{build}");
        if stub::find(&vol, &saved)?.is_some() {
            refuse!("a saved Recovery BaseSystem link already exists in boot/{}", short(&generation));
        }
        ops.push(Op::Rename {
            from: path.clone(),
            to: saved,
        });
        ops.push(Op::Symlink {
            path,
            target: format!("{RECOVERY_BASESYSTEM_LINK}.prev-{build}"),
        });
    }
    Ok(ops)
}

fn check_restore_path(current: &Installed, plan: &Plan) -> Result<()> {
    if !plan.restore_path.eq_ignore_ascii_case(&current.bundle) {
        refuse!(
            "incoming IPSW changes bless2.RestoreBundlePath from {:?} to {:?}; \
             in-place update-firmware does not migrate Restore bundle layout",
            current.bundle,
            plan.restore_path
        );
    }
    Ok(())
}

fn stage(
    s: &mut Session,
    args: &Args,
    prepared: Option<(Installed, Plan)>,
    stage1_override: Option<StagedBootObject>,
    expected: Option<(&str, &str)>,
) -> Result<()> {
    let sys = SystemState::read(&s.stub)?;
    let current = installed(&s.stub)?;
    let vgid = s.stub.vgid_text();
    let bundle = format!("{vgid}/{}", current.bundle);
    let old = current.release.build.clone();
    let old_active = boot::active(&s.stub, Role::Preboot)?.unwrap_or_default();
    if args.personalize.is_some() && old_active.is_empty() {
        refuse!("Preboot has no boot/active: there is no installed firmware to replace");
    }
    // A dry run must describe operations applicable to this image, including
    // the same marker and journal preconditions as staging.
    {
        s.check_open_update()?;
        if sys.markers() != Markers::Installed {
            refuse!(
                "stage firmware on an installed stub; this one is {:?}",
                sys.markers()
            );
        }
        sys.check_app(&s.stub)?;
        if sys.has_staged_stage1() {
            refuse!(
                "Stage 1 files are already staged; finish or roll back that update first; \
                 update-firmware preserves the current Stage 1"
            );
        }
        if !sys.staged.is_empty() {
            refuse!("version metadata is already staged; run `rollback` first");
        }
        let dmg = format!("{vgid}/{BASESYSTEM}");
        let mut taken = vec![
            (Role::Preboot, format!("{bundle}{NEXT}")),
            (Role::Preboot, format!("{bundle}.prev-{old}")),
            (Role::Recovery, format!("{dmg}{NEXT}")),
            (Role::Recovery, format!("{dmg}.prev-{old}")),
        ];
        taken.extend([SV, PLATFORM, BOOTCACHES].map(|f| (Role::System, format!("{f}.prev-{old}"))));
        for (role, path) in taken {
            if s.stub.find(role, &path)?.is_some() {
                refuse!(
                    "{}:/{path} exists from an earlier update; run `rollback` or `--finalize`",
                    role.name()
                );
            }
        }
    }
    let caller = if prepared.is_some() {
        StageCaller::UpgradeStub
    } else {
        StageCaller::Standalone
    };
    println!(
        "{}",
        caller.plan_text(&s.stub, &sys, stage1_override.as_ref())?
    );
    let mut plan = match prepared {
        Some((prior, plan)) => {
            if prior != current {
                refuse!("installed Restore bundle changed after preflight");
            }
            plan
        }
        None => plan(s, &current, args, false)?,
    };
    check_live_plan(s, &plan)?;
    if let Some(expected) = expected {
        require_release(&plan, expected)?;
    }
    check_restore_path(&current, &plan)?;
    if let Some(s1) = &stage1_override {
        check_fuos_alignment(
            s1.boot_bin.len(),
            None,
            &plan.release.version,
            "incoming Stage 1 boot.bin",
        )?;
        if let Some(nr) = &s1.native_recovery {
            check_fuos_alignment(
                nr.boot_macho.len(),
                None,
                &plan.release.version,
                "incoming Stage 1 boot.macho",
            )?;
        }
    } else {
        let active = boot::active(&s.stub, Role::Preboot)?;
        let policy_coih = s
            .isc
            .as_deref()
            .and_then(|isc| boot::boot_policy_coih(isc, &s.stub.vgid_text(), active.as_deref()));
        if let Some(enrolled) = boot::enrolled_for(&s.stub, policy_coih.as_deref())? {
            check_fuos_alignment(
                enrolled.payload_len,
                enrolled.uncompressed_len,
                &plan.release.version,
                &format!("enrolled Stage 1 fuos ({})", short(&enrolled.coih)),
            )?;
        }
        if let Some(boot_bin) = &sys.boot_bin {
            check_fuos_alignment(
                boot_bin.len(),
                None,
                &plan.release.version,
                "staged Finish Installation boot.bin",
            )?;
        }
        if let Some(boot_macho) = &sys.boot_macho {
            check_fuos_alignment(
                boot_macho.len(),
                None,
                &plan.release.version,
                "staged Finish Installation boot.macho",
            )?;
        }
    }

    let keep_in = plan.keep_in.clone().filter(|_| args.mode == Mode::Stage && s.commit);
    if let (Some(dir), Some((source, len))) = (&keep_in, &plan.basesystem) {
        println!("Fetching the Recovery image ({} MB) ...", source.stored(*len) >> 20);
        let fill = basesystem_fill(source, args.ipsw.clone().unwrap_or_default());
        let packed = pack::pack(&dir.join("recovery-new.lzfse"), *len, |sink| fill(sink))?;
        plan.basesystem = Some((BaseSystem::Packed(packed), *len));
    }

    let block = s.stub.cx.block_size() as u64;
    let personalized = match &args.personalize {
        Some(p) => Some(personalize(s, &mut plan, p)?),
        None => None,
    };
    let headroom = if personalized.is_some() {
        HEADROOM_PERSONALIZED
    } else {
        HEADROOM
    };
    let stage1_bytes = stage1_override.as_ref().map_or(0, |s1| {
        let blocks = |n: u64| n.div_ceil(block) * block + block;
        let comp: u64 = s1
            .companions
            .iter()
            .map(|c| blocks(c.bytes.len() as u64))
            .sum();
        let native = s1.native_recovery.as_ref().map_or(0, |nr| {
            blocks(nr.boot_macho.len() as u64)
                + blocks(nr.manifest_json.len() as u64)
                + nr.install_config_json
                    .as_ref()
                    .map_or(0, |cfg| blocks(cfg.len() as u64))
                + nr.expanded_bytes.unwrap_or(0)
        });
        blocks(s1.boot_bin.len() as u64)
            + s1.step2
                .as_ref()
                .map_or(0, |text| blocks(text.len() as u64))
            + comp
            + native
    });
    let need = needed(&plan, block)
        + stage1_bytes
        + personalized.as_ref().map_or(0, |p| p.needed_bytes(block));
    if plan.compress && args.mode == Mode::Stage && s.commit {
        crate::edit::settle(&mut s.stub, Role::Recovery, need + headroom)?;
    }
    let mut free = s.stub.free_bytes()?;
    println!(
        "  space: {} MB needed, {} MB free, {} MB must remain",
        need >> 20,
        free >> 20,
        headroom >> 20
    );
    if args.mode == Mode::DryRun {
        println!("dry run: nothing written. --stage plans and, with --commit, writes:");
    }
    let mut set_aside = false;
    if plan.compress && free < need + headroom {
        let old = image_stored(&s.stub)?;
        if free + old >= need + headroom {
            println!(
                "  the installed Recovery image ({} MB) moves into the backup to make room",
                old >> 20
            );
            if let Some(dir) = &keep_in {
                set_image_aside(s, dir)?;
                crate::edit::settle(&mut s.stub, Role::Recovery, need + headroom)?;
                free = s.stub.free_bytes()?;
                println!("  space: {} MB free now", free >> 20);
            } else {
                free += old;
            }
            set_aside = true;
        }
    }
    if free < need + headroom {
        if args.mode == Mode::Stage {
            refuse!("not enough free space in the stub container");
        }
        println!("  not enough free space: --stage would refuse");
    }

    // Write everything new beside what it replaces, then swap it in.
    let next = format!("{bundle}{NEXT}");
    let c = bundle_ops(&next, &plan.bundle);
    let e: Vec<Op> = plan
        .system
        .iter()
        .map(|(path, bytes)| Op::Write {
            path: format!("{path}{NEXT}"),
            content: Content::Bytes(bytes.clone()),
            mode: 0o644,
        })
        .collect();
    let d = vec![
        Op::Rename {
            from: bundle.clone(),
            to: format!("{bundle}.prev-{old}"),
        },
        Op::Rename {
            from: next,
            to: bundle.clone(),
        },
    ];
    let dmg = format!("{vgid}/{BASESYSTEM}");
    let recovery = if let Some((source, len)) = &plan.basesystem {
        let content = match source {
            BaseSystem::Packed(p) => Content::Packed(p.clone()),
            _ => Content::Stream {
                len: *len,
                fill: basesystem_fill(source, args.ipsw.clone().unwrap_or_default()),
            },
        };
        Some((
            vec![Op::Write {
                path: format!("{dmg}{NEXT}"),
                content,
                mode: 0o644,
            }],
            basesystem_swap(&s.stub, &old, set_aside && keep_in.is_some())?,
        ))
    } else {
        None
    };
    let (stage1_ops, b) = stage1_operations(
        s, &sys, stage1_override.as_ref(), &[SV, PLATFORM, BOOTCACHES],
    )?;

    if args.mode == Mode::DryRun {
        crate::edit::print_plan(Role::Preboot, "write the new Restore bundle", &c);
        if let Some((r1, _)) = &recovery {
            crate::edit::print_plan(Role::Recovery, "write the new BaseSystem", r1);
        }
        crate::edit::print_plan(Role::System, "write the new version metadata", &e);
        if let Some(s1_ops) = &stage1_ops {
            crate::edit::print_plan(Role::System, "stage-stage1", s1_ops);
        }
        crate::edit::print_plan(Role::Preboot, "swap the Restore bundle", &d);
        if let Some((_, r2)) = &recovery {
            crate::edit::print_plan(Role::Recovery, "swap the BaseSystem", r2);
        }
        if let Some(pb) = &personalized {
            let (write, swap) = boot_swap(pb.preboot_ops(&vgid), &vgid, &old_active);
            crate::edit::print_plan(Role::Preboot, "write the personalized boot directory", &write);
            let (write_r, swap_r) = boot_swap(pb.recovery_ops(&vgid), &vgid, &old_active);
            crate::edit::print_plan(Role::Recovery, "write the personalized boot directory", &write_r);
            crate::edit::print_plan(Role::Recovery, "make it the active one", &swap_r);
            crate::edit::print_plan(Role::Preboot, "make it the active one", &swap);
        }
        crate::edit::print_plan(Role::System, "arm-finish", &b);
        if let Some(steps) = caller.finish(personalized.is_some()) {
            println!("{steps}");
        }
        return Ok(());
    }
    s.step(Role::Preboot, "firmware-bundle", c)?;
    let recovery = match recovery {
        Some((r1, r2)) => {
            s.step(Role::Recovery, "firmware-basesystem", r1)?;
            // Written and read back. Undo deletes it from the stub, so nothing
            // needs this copy any more. The old image's copy stays.
            if let Some(dir) = &keep_in {
                std::fs::remove_file(dir.join("recovery-new.lzfse"))?;
            }
            Some(r2)
        }
        None => None,
    };
    s.step(Role::System, "firmware-metadata", e)?;
    if let Some(s1_ops) = stage1_ops {
        s.step(Role::System, "stage-stage1", s1_ops)?;
    }
    s.step(Role::Preboot, "firmware-swap", d)?;
    if let Some(r2) = recovery {
        s.step(Role::Recovery, "basesystem-swap", r2)?;
    }
    if let Some(pb) = &personalized {
        // The old policy still has its signed files and matching image.
        // Only the new generation uses the incoming shared BaseSystem.
        let (write, swap) = boot_swap(pb.preboot_ops(&vgid), &vgid, &old_active);
        let (write_r, swap_r) = boot_swap(pb.recovery_ops(&vgid), &vgid, &old_active);
        s.step(Role::Preboot, BOOT_STEP, write)?;
        s.step(Role::Recovery, BOOT_STEP, write_r)?;
        s.step(Role::Recovery, "firmware-active", swap_r)?;
        s.step(Role::Preboot, "firmware-active", swap)?;
    }
    s.step(Role::System, "arm-finish", b)?;
    if !s.commit {
        return Ok(());
    }
    if personalized.is_some() {
        verify_staged_boot(&s.stub)?;
    }
    check_bundle(&s.stub, &bundle, &plan)?;
    println!(
        "Staged macOS {} ({}); new nsih {}.",
        plan.release.version, plan.release.build, plan.nsih
    );
    if let Some(steps) = caller.finish(personalized.is_some()) {
        println!("{steps}");
    }
    Ok(())
}

/// Re-stitch `Preboot/<vgid>/boot/<nsih>` and `Recovery/<vgid>/boot/<nsih>`
/// (and swap `boot/active` on both volumes) from the stub's already-installed
/// `Restore` bundle using a personalized `IM4M` ticket file (for example, the
/// `snuf`-bound ticket saved by `policy --create-main-full --save-ticket`).
pub fn restitch_boot(s: &mut Session, isc: &Path, apticket_path: &Path) -> Result<()> {
    let ticket = std::fs::read(apticket_path)?;
    let id = crate::tss::identity_from_isc(isc)?;
    restitch_boot_bytes(s, &id, &ticket)
}

/// Same as [`restitch_boot`], taking an in-memory personalized `IM4M` ticket
/// and already-read [`crate::tss::IscIdentity`] so callers such as
/// `policy --create-main-full` and `upgrade-stub` can stage and verify the
/// `snuf`-bound `boot/<nsih>` tree inside `before_commit` while `iSCPreboot`
/// is already held open exclusively, before any `iSCPreboot` write or
/// irreversible `0x03` commit.
pub fn restitch_boot_bytes(
    s: &mut Session,
    id: &crate::tss::IscIdentity,
    ticket: &[u8],
) -> Result<()> {
    let manifest = Manifest::parse(ticket)?;
    let ticket_id = crate::tss::identity_from_apticket(ticket)?;
    if ticket_id.ecid != id.ecid
        || ticket_id.board_id != id.board_id
        || ticket_id.chip_id != id.chip_id
        || ticket_id.security_domain != id.security_domain
    {
        refuse!("--apticket hardware identity does not match iSCPreboot SFR ticket");
    }
    let (bundle, release) = installed_bundle(&s.stub)?;
    let identity = installed_identity(&s.stub)?;
    let bootcaches_xml = s.stub.read(Role::System, BOOTCACHES, 1 << 20)?;
    let vgid = s.stub.vgid_text();
    let Some(id_manifest) = identity.get("Manifest").and_then(Value::as_dict) else {
        refuse!("installed BuildManifest identity lacks Manifest");
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut items = Vec::new();
    for (_, entry) in id_manifest {
        let Some(src_path) = entry.string_at(&["Info", "Path"]) else {
            continue;
        };
        if !seen.insert(src_path.to_string()) {
            continue;
        }
        let rel = format!("{vgid}/{bundle}/{src_path}");
        if let Some(bytes) = s.stub.read_optional(Role::Preboot, &rel, 64 << 20)? {
            items.push(Item::File(src_path.to_string(), bytes));
        }
    }
    let pb = crate::tss::build_boot_dir(
        &bootcaches_xml,
        &identity,
        &items,
        ticket,
        &manifest,
        id.ecid,
    )?;
    let old_active_p = match s
        .stub
        .read_optional(Role::Preboot, &format!("{vgid}/boot/active"), 256)?
    {
        Some(b) => String::from_utf8_lossy(&b).trim().to_string(),
        None => String::new(),
    };
    let old_active_r = match s
        .stub
        .read_optional(Role::Recovery, &format!("{vgid}/boot/active"), 256)?
    {
        Some(b) => String::from_utf8_lossy(&b).trim().to_string(),
        None => String::new(),
    };
    println!(
        "restitch-boot: nsih={} ({} stitched + {} raw objects)",
        pb.nsih, pb.stitched_count, pb.raw_count
    );
    let ticket_path = format!(
        "{vgid}/{bundle}/{}",
        pb.restore_ticket_name(&release.device_class)
    );
    let ticket_exists = s
        .stub
        .read_optional(Role::Preboot, &ticket_path, 1 << 20)?;
    let (mut write_p, mut swap_p) = if old_active_p.is_empty() {
        (pb.preboot_ops(&vgid), Vec::new())
    } else {
        boot_swap(pb.preboot_ops(&vgid), &vgid, &old_active_p)
    };
    if let Some(old_ticket) = ticket_exists {
        let old_hash = hex_upper(&sha384(&old_ticket));
        let prev_tag = short(&old_hash);
        let ticket_next = format!("{ticket_path}{NEXT}");
        write_p.push(Op::Write {
            path: ticket_next.clone(),
            content: Content::Bytes(pb.ticket.clone()),
            mode: 0o644,
        });
        swap_p.push(Op::Rename {
            from: ticket_path.clone(),
            to: format!("{ticket_path}.prev-{prev_tag}"),
        });
        swap_p.push(Op::Rename {
            from: ticket_next,
            to: ticket_path,
        });
    } else {
        write_p.push(Op::Write {
            path: ticket_path,
            content: Content::Bytes(pb.ticket.clone()),
            mode: 0o644,
        });
    }
    let (write_r, swap_r) = if old_active_r.is_empty() {
        (pb.recovery_ops(&vgid), Vec::new())
    } else {
        boot_swap(pb.recovery_ops(&vgid), &vgid, &old_active_r)
    };
    if !s.commit {
        crate::edit::print_plan(Role::Preboot, "write restitched boot dir + ticket", &write_p);
        crate::edit::print_plan(Role::Recovery, "write restitched boot dir", &write_r);
        if !swap_r.is_empty() {
            crate::edit::print_plan(Role::Recovery, "swap boot/active", &swap_r);
        }
        if !swap_p.is_empty() {
            crate::edit::print_plan(Role::Preboot, "swap boot/active", &swap_p);
        }
        println!("plan only: nothing is written without --commit");
        return Ok(());
    }
    s.step(Role::Preboot, "restitch-boot", write_p)?;
    s.step(Role::Recovery, "restitch-boot", write_r)?;
    if !swap_r.is_empty() {
        s.step(Role::Recovery, "restitch-active", swap_r)?;
    }
    if !swap_p.is_empty() {
        s.step(Role::Preboot, "restitch-active", swap_p)?;
    }
    verify_staged_boot(&s.stub)?;
    println!("restitch-boot: active boot dir updated and verified");
    Ok(())
}

/// Ask Apple's signing server (or a saved ticket) to personalize `plan` for
/// this Mac, and add the ticket to its Restore bundle under its ECID name.
fn personalize(
    s: &Session,
    plan: &mut Plan,
    args: &Personalize,
) -> Result<crate::tss::PersonalizedBoot> {
    let Some(isc) = &s.isc else {
        refuse!("personalizing needs the Mac's identity: pass --isc <iSCPreboot partition>");
    };
    let id = crate::tss::identity_from_isc(isc)?;
    let target = crate::tss::TargetIdentity {
        ecid: id.ecid,
        board_id: Some(id.board_id),
        chip_id: Some(id.chip_id),
        security_domain: Some(id.security_domain),
        production_mode: id.production_mode,
        security_mode: id.security_mode,
        ap_nonce: crate::tss::random_bytes()?,
        sep_nonce: crate::tss::random_bytes()?,
        snuf: None,
    };
    let saved = match &args.apticket {
        Some(path) => Some(std::fs::read(path)?),
        None => None,
    };
    let pb = crate::tss::personalize(
        plan,
        Some(&target),
        saved.as_deref(),
        args.tss_url.as_deref().unwrap_or(crate::tss::DEFAULT_TSS_URL),
        args.tss_cacert.as_deref(),
    )?;
    println!(
        "  personalized boot/{}…: {} stitched IMG4 objects + {} unstitched (Preboot + Recovery)",
        short(&pb.nsih),
        pb.stitched_count,
        pb.raw_count
    );
    plan.bundle.push(Item::File(
        pb.restore_ticket_name(&plan.release.device_class),
        pb.ticket.clone(),
    ));
    Ok(pb)
}

/// Split the operations that fill a new stub's `boot/` into those that add
/// the new boot directory to an existing one, and the renames that then make
/// it the active one.
fn boot_swap(ops: Vec<Op>, vgid: &str, old_active: &str) -> (Vec<Op>, Vec<Op>) {
    let root = format!("{vgid}/boot");
    let active = format!("{root}/active");
    let next = format!("{active}{NEXT}");
    let write = ops
        .into_iter()
        .filter(|op| !matches!(op, Op::Mkdir { path } if *path == root))
        .map(|op| match op {
            Op::Write {
                path,
                content,
                mode,
            } if path == active => Op::Write {
                path: next.clone(),
                content,
                mode,
            },
            op => op,
        })
        .collect();
    let swap = vec![
        Op::Rename {
            from: active.clone(),
            to: format!("{active}.prev-{}", short(old_active)),
        },
        Op::Rename {
            from: next,
            to: active,
        },
    ];
    (write, swap)
}

// Only the standalone helper hands control to the operator here. In the
// integrated flow the policy transaction has not even started yet.
#[derive(Clone, Copy)]
enum StageCaller {
    Standalone,
    UpgradeStub,
}

impl StageCaller {
    fn plan_text(
        self,
        stub: &Stub,
        sys: &SystemState,
        incoming: Option<&StagedBootObject>,
    ) -> Result<String> {
        match self {
            Self::Standalone => recipe_report(stub, sys),
            Self::UpgradeStub => Ok(upgrade_payload_plan(incoming)),
        }
    }

    fn finish(self, personalized: bool) -> Option<&'static str> {
        match self {
            Self::Standalone => Some(handoff(personalized)),
            Self::UpgradeStub => None,
        }
    }
}

fn upgrade_payload_plan(incoming: Option<&StagedBootObject>) -> String {
    let Some(payload) = incoming else {
        return "Keep the installed boot.bin, step2.sh and Stage 2.".into();
    };
    if let Some(nr) = &payload.native_recovery {
        return format!(
            "Stage native Aurora Installer Stage 1 (raw {} bytes, Mach-O {} bytes) in Aurora/Recovery/InstallData. Keep Stage 2.",
            payload.boot_bin.len(),
            nr.boot_macho.len()
        );
    }
    let script = if payload.step2.is_some() {
        "Replace step2.sh."
    } else {
        "Keep step2.sh."
    };
    format!(
        "Replace boot.bin with the prepared Stage 1 ({} bytes). {script} Include {} additional launcher file(s). Keep Stage 2.",
        payload.boot_bin.len(),
        payload.companions.len()
    )
}

#[cfg(test)]
mod upgrade_message_tests {
    use super::*;

    #[test]
    fn integrated_staging_never_gives_early_recovery_instructions() {
        for personalized in [false, true] {
            assert!(StageCaller::UpgradeStub.finish(personalized).is_none());
            assert_eq!(
                StageCaller::Standalone.finish(personalized),
                Some(handoff(personalized))
            );
        }
    }

    #[test]
    fn plan_distinguishes_installed_files_from_the_incoming_payload() {
        assert!(upgrade_payload_plan(None).contains("Keep the installed boot.bin"));
        let mut incoming = StagedBootObject {
            boot_bin: vec![0; 917504],
            step2: None,
            companions: Vec::new(),
            native_recovery: None,
        };
        let object_only = upgrade_payload_plan(Some(&incoming));
        assert!(object_only.contains("917504 bytes"));
        assert!(object_only.contains("Keep step2.sh"));
        incoming.step2 = Some("updated script".into());
        incoming.companions.push(LauncherFile {
            name: "helper.sh".into(),
            bytes: vec![],
            mode: 0o755,
        });
        let bundle = upgrade_payload_plan(Some(&incoming));
        assert!(bundle.contains("Replace boot.bin"));
        assert!(bundle.contains("Replace step2.sh"));
        assert!(bundle.contains("Include 1 additional"));
        assert!(!bundle.contains("preserved byte-for-byte"));
    }
}

fn handoff(personalized: bool) -> &'static str {
    if personalized {
        PERSONALIZED_HANDOFF
    } else {
        FIRMWARE_HANDOFF
    }
}

const PERSONALIZED_HANDOFF: &str = "\nRemaining steps (not performed by update-firmware):
  Linux still boots from this stub, with the old firmware, until step 1.
  1. Make macOS or another stub the startup default, then: aurora-stub
     policy-retire (--from-this-stub if this is the only stub). The old boot
     policy does not pair with the new recoveryOS, so macOS has to make a new one.
     This stub cannot start Linux again until step 4; policy-restore undoes it.
  2. Create the stub's new LocalPolicy before expecting paired 1TR: while
     LocalPolicy is retired, no recovery.img4 exists for the new firmware, so
     holding power and picking the stub falls back to System Fallback Recovery
     (unpaired). Run `bless --mount /Volumes/<stub> --setBoot` from macOS or
     recoveryOS first to generate the new LocalPolicy and make the stub default.
  3. Shut down, hold power until Startup Options, and select this stub (now
     with its new LocalPolicy as default) to enter its paired 1TR.
  4. There, run bputil -nc and kmutil for Stage 1 with no reboot between them,
     and put the previous default startup volume back if desired.
  5. Boot Linux from the stub once and check its OS firmware version.";

// No default-disk change is authorized by staging. Selecting the paired 1TR
// and executing the enrol runner belong to the installer; never prescribe an
// unconditional --setBoot here.
const FIRMWARE_HANDOFF: &str = "\nRemaining steps (not performed by update-firmware):
  Personalize the new firmware, then enter the stub's paired 1TR. Startup Options
  ('Options') opens the paired 1TR of the DEFAULT startup volume only; a one-shot
  (bless --nextonly) or a picker selection of a non-default stub opens the default
  group's recovery, which reports this stub as Not Paired (J616s, 2026-12-07).
  If this stub is the default, hold power and choose Options. If it is not, the
  owner-run enrol runner makes it the temporary default (fallback armed: the old
  default stays bootable), the owner holds power and chooses Options, and the
  runner restores the previous default on success or failure.
  Refresh owner files from the current macOS Preboot with owner-sync before enrolment.
  In the stub's 1TR, run bputil -nc and kmutil together, with no reboot between them.
  Verify the existing on-disk Stage 1 supports the target; preserve its padding.
  Do not download repeated copies to the recoveryOS RAM disk.
  After booting Linux, run update-firmware --finalize to verify before cleanup.
  With --personalize, Linux personalizes the firmware and macOS is not needed.";

/// A non-secret audit of the seven upgrade invariants. Presence of an owner
/// file is deliberately not a claim that it still names the current owner.
pub(crate) fn recipe_report(stub: &Stub, sys: &SystemState) -> Result<String> {
    let vgid = stub.vgid_text();
    let mut missing = Vec::new();
    for name in [
        "AdminUserRecoveryInfo.plist",
        "AllUsersInfo.plist",
        "CryptoUserInfo.plist",
    ] {
        if !stub
            .find(Role::Preboot, &format!("{vgid}/var/db/{name}"))?
            .is_some_and(|n| n.kind == crate::stub::Kind::File)
        {
            missing.push(name);
        }
    }
    let owners = if missing.is_empty() {
        "present; freshness requires owner-sync against current macOS Preboot".into()
    } else {
        format!(
            "missing {}; run owner-sync before enrolment",
            missing.join(", ")
        )
    };
    let object = match sys.active_stage1() {
        Some(b) => format!(
            "{} bytes, 16 KiB aligned: {}; preserved byte-for-byte (padding and variables included)",
            b.len(),
            b.len().is_multiple_of(crate::m1n1::PAGE)
        ),
        None => "MISSING; provide and verify Stage 1 before enrolment".into(),
    };
    Ok(format!(
        "Upgrade recipe:\n  1. Keep existing group {vgid}, all volume UUIDs and Data encryption; Data is never written.\n  \
         2. Arm awaiting-install: .IAPhysicalMedia present, SystemVersion.plist disabled.\n  \
         3. Paired 1TR via Options on the default volume; a non-default stub becomes the temporary default only through the enrol runner, which restores the previous default.\n  \
         4. Owner files: {owners}; existing var/db is preserved.\n  \
         5. New Restore keeps the GLOBAL ticket; old global/ECID tickets stay in Restore.prev for rollback.\n  \
         6. Stage 1: {object}; step2.sh and ESP/Stage 2 are preserved.\n  \
         7. Address this container/group by UUID; no reboot between bputil and kmutil."
    ))
}

/// The swapped-in bundle holds exactly what was planned.
pub(crate) fn check_bundle(stub: &Stub, bundle: &str, plan: &Plan) -> Result<()> {
    let vol = stub.volume(Role::Preboot)?;
    let Some(root) = crate::stub::find(&vol, bundle)? else {
        refuse!("{bundle} is missing after the swap");
    };
    let found = crate::stub::walk(&vol, &root)?;
    let files = plan
        .bundle
        .iter()
        .filter(|i| matches!(i, Item::File(..)))
        .count();
    let found_files = found
        .iter()
        .filter(|(_, n)| n.kind == crate::stub::Kind::File)
        .count();
    if files != found_files {
        return Err(crate::Error::Verify(format!(
            "{bundle} holds {found_files} files, {files} planned"
        )));
    }
    for item in &plan.bundle {
        if let Item::File(rel, bytes) = item {
            let full = format!("{bundle}/{rel}");
            let Some(n) = crate::stub::find(&vol, &full)? else {
                return Err(crate::Error::Verify(format!(
                    "{} is missing",
                    crate::edit::redact_ecid_in_path(&full)
                )));
            };
            if crate::stub::sha256_of(&vol, &n)? != crate::hash::sha256(bytes) {
                return Err(crate::Error::Verify(format!(
                    "{} differs",
                    crate::edit::redact_ecid_in_path(&full)
                )));
            }
        }
    }
    if stub.read(
        Role::Preboot,
        &format!("{bundle}/apticket.{}.im4m", plan.release.device_class),
        1 << 20,
    )? != plan.ticket
    {
        return Err(crate::Error::Verify(
            "the bundle's ticket is not the planned one".into(),
        ));
    }
    Ok(())
}

pub(crate) fn basesystem_fill(source: &BaseSystem, ipsw: String) -> Fill {
    match source {
        BaseSystem::File(path) => {
            let path = path.clone();
            Box::new(move |sink| {
                use std::io::Read;
                let mut f = std::fs::File::open(&path)?;
                let mut buf = vec![0; 8 << 20];
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        return Ok(());
                    }
                    sink(&buf[..n])?;
                }
            })
        }
        BaseSystem::Member(entry) => {
            let entry = entry.clone();
            Box::new(move |sink| {
                let zip = Archive::open(source::open(&ipsw)?)?;
                zip.copy(&entry, |chunk| sink(chunk))
            })
        }
        BaseSystem::Packed(packed) => {
            let packed = packed.clone();
            Box::new(move |_| refuse!("{} is written as it is", packed.path.display()))
        }
        BaseSystem::Encrypted(entry, archive) => {
            let (entry, archive) = (entry.clone(), archive.clone());
            Box::new(move |sink| {
                let zip = Archive::open(source::open(&ipsw)?)?;
                archive.copy(&zip.stored(&entry)?, |chunk| sink(chunk))
            })
        }
    }
}

pub(crate) fn verify_paired_stage1(
    s: &Session, sys: &SystemState, active: &str, require_recovery: bool,
) -> Result<()> {
    let Some(isc) = &s.isc else { refuse!("paired policy verification needs --isc"); };
    let vgid = s.stub.vgid_text();
    let fail = |what: String| -> Result<()> { refuse!("{what}") };
    let generations = boot::policy_generations(isc, &vgid)?;
    let has_any_boot = generations.values().any(|g| g.boot.is_some());
    if !has_any_boot {
        return fail("no LocalPolicy for this volume group".into());
    }

    // Require ONE complete policy generation whose main `.img4`, `.fuos.im4m`,
    // and (when firmware swapped) `.recovery.img4` all belong to the SAME
    // generation and agree on `active` (`nsih`) and `enrolled` (`coih`).
    let mut matched: Option<(String, boot::Enrolled)> = None;
    let mut last_reason = String::from("no complete LocalPolicy generation matches Preboot");
    for (stem, group) in &generations {
        let Some((_, policy)) = &group.boot else {
            continue;
        };
        let policy_coih = boot::policy_hash(policy, "coih");
        let Some(enrolled) = boot::enrolled_for(&s.stub, policy_coih.as_deref())? else {
            last_reason = "no Stage 1 is enrolled".into();
            continue;
        };
        if !enrolled.consistent()? {
            last_reason = "the enrolled object does not match its own manifest".into();
            continue;
        }
        if !sys.matches_enrolled(&enrolled) {
            last_reason = if sys.boot_macho.is_some() {
                "the enrolled Stage 1 matches neither boot.bin nor boot.macho".into()
            } else {
                "the enrolled Stage 1 is not boot.bin".into()
            };
            continue;
        }
        if boot::policy_hash(policy, "nsih").as_deref() != Some(active) {
            last_reason = "the LocalPolicy's nsih is not Preboot's active boot directory".into();
            continue;
        }
        if policy_coih.as_deref() != Some(&enrolled.coih) {
            last_reason = "the LocalPolicy's coih is not the enrolled object".into();
            continue;
        }
        match &group.fuos {
            Some((_, m)) if hex_upper(&sha384(m)) == enrolled.coih => {}
            _ => {
                last_reason = "the policy's fuOS manifest does not hash to its coih".into();
                continue;
            }
        }
        if require_recovery
            && group
                .recovery
                .as_ref()
                .and_then(|(_, rec)| boot::policy_hash(rec, "nsih"))
                .as_deref()
                != Some(active)
        {
            last_reason = "the recovery LocalPolicy does not name the new firmware".into();
            continue;
        }
        matched = Some((stem.clone(), enrolled));
        break;
    }
    let Some((_gen_stem, enrolled)) = matched else {
        return fail(last_reason);
    };
    println!(
        "LocalPolicy: nsih {} and coih {} match Preboot",
        short(&active),
        short(&enrolled.coih)
    );

    Ok(())
}

pub(crate) fn stage1_operations(
    s: &Session,
    sys: &SystemState,
    stage1_override: Option<&StagedBootObject>,
    staged: &[&str],
) -> Result<(Option<Vec<Op>>, Vec<Op>)> {
    if let Some(s1) = stage1_override
        && let Some(nr) = &s1.native_recovery
    {
        let mut ops = Vec::new();
        let mut swaps = Vec::new();
        let mut queue_swap = |path: &str, new_bytes: Vec<u8>, limit: u64| -> Result<()> {
            let Some(existing) = s.stub.read_optional(Role::System, path, limit)? else {
                refuse!("{path} is missing on the stub System volume");
            };
            ops.push(Op::Write {
                path: format!("{path}{NEXT}"),
                content: Content::Bytes(new_bytes),
                mode: 0o600,
            });
            swaps.push(Op::Rename {
                from: path.into(),
                to: format!("{path}.prev-{}", crate::boot::sha8(&existing)),
            });
            swaps.push(Op::Rename {
                from: format!("{path}{NEXT}"),
                to: path.into(),
            });
            Ok(())
        };
        queue_swap(
            crate::system::NATIVE_RAW_STAGE1,
            s1.boot_bin.clone(),
            crate::boot::OBJECT_LIMIT,
        )?;
        queue_swap(
            crate::system::NATIVE_MACHO_STAGE1,
            nr.boot_macho.clone(),
            crate::boot::OBJECT_LIMIT,
        )?;
        queue_swap(
            crate::system::NATIVE_MANIFEST,
            nr.manifest_json.clone(),
            1 << 20,
        )?;
        if let Some(cfg) = &nr.install_config_json {
            queue_swap(crate::system::NATIVE_INSTALL_CONFIG, cfg.clone(), 65_536)?;
        }
        let mut b = stage1::arm_ops(sys, staged, (false, false))?;
        swaps.extend(b);
        b = swaps;
        return Ok((Some(ops), b));
    }

    let mut companion_swaps = Vec::new();
    let stage1_ops = match stage1_override {
        Some(s1) => {
            let mut ops = vec![Op::Write {
                path: format!("{}{NEXT}", crate::system::BOOT_BIN),
                content: Content::Bytes(s1.boot_bin.clone()),
                mode: 0o644,
            }];
            if let Some(text) = &s1.step2 {
                ops.push(Op::Write {
                    path: format!("{}{NEXT}", crate::system::STEP2),
                    content: Content::Bytes(text.as_bytes().to_vec()),
                    mode: 0o755,
                });
            }
            for comp in &s1.companions {
                let rel = format!("Finish Installation.app/Contents/Resources/{}", comp.name);
                if let Some(existing) = s.stub.read_optional(Role::System, &rel, 8 << 20)? {
                    ops.push(Op::Write {
                        path: format!("{rel}{NEXT}"),
                        content: Content::Bytes(comp.bytes.clone()),
                        mode: comp.mode,
                    });
                    companion_swaps.push(Op::Rename {
                        from: rel.clone(),
                        to: format!("{rel}.prev-{}", crate::boot::sha8(&existing)),
                    });
                    companion_swaps.push(Op::Rename {
                        from: format!("{rel}{NEXT}"),
                        to: rel,
                    });
                } else {
                    // New companion file: written directly in stage-stage1 so
                    // journal rollback removes it cleanly on pre-commit undo.
                    ops.push(Op::Write {
                        path: rel,
                        content: Content::Bytes(comp.bytes.clone()),
                        mode: comp.mode,
                    });
                }
            }
            Some(ops)
        }
        None => None,
    };
    let stage1_flags = match stage1_override {
        Some(s1) => (true, s1.step2.is_some()),
        None => (false, false),
    };
    let mut b = stage1::arm_ops(sys, staged, stage1_flags)?;
    if !companion_swaps.is_empty() {
        companion_swaps.extend(b);
        b = companion_swaps;
    }

    Ok((stage1_ops, b))
}

/// Read-only post-boot verification of a completed firmware / Stage 1 upgrade
/// (shared by `--finalize` and `upgrade-stub --verify`).
pub(crate) fn verify_post_boot(s: &Session) -> Result<String> {
    if s.journal.is_empty() {
        refuse!(
            "no update in progress ({} is empty)",
            s.journal.path().display()
        );
    }
    let Some(_) = &s.isc else {
        refuse!("verification checks the LocalPolicy: pass --isc <iSCPreboot partition>");
    };
    if s.baseline_unchanged()? {
        refuse!(
            "Finish Installation has not run yet: the stub still boots what it booted before the update"
        );
    }
    let sys = SystemState::read(&s.stub)?;
    if sys.markers() != Markers::Installed {
        refuse!(
            "Finish Installation has not completed: the stub is {:?}",
            sys.markers()
        );
    }
    let vgid = s.stub.vgid_text();
    let fail = |what: String| -> Result<String> { refuse!("{what}") };

    let Some(active) = boot::active(&s.stub, Role::Preboot)? else {
        return fail("Preboot has no boot/active".into());
    };
    let firmware = s.journal.steps.iter().any(|st| st.name == "firmware-swap");
    verify_paired_stage1(s, &sys, &active, firmware)?;
    if firmware {
        let current = installed(&s.stub)?;
        verify_staged_boot(&s.stub)?;
        if let Some(chosen) = boot::chosen(&vgid) {
            let os = chosen
                .iter()
                .find(|(k, _)| *k == "os-fw-version")
                .map(|(_, v)| v.as_str());
            if os != Some(current.release.version.as_str()) {
                return fail(format!(
                    "the running system booted OS firmware {os:?}, not {}",
                    current.release.version
                ));
            }
        }
        println!(
            "Firmware: Preboot and Recovery boot macOS {} ({})",
            current.release.version, current.release.build
        );
    }
    Ok(active)
}

/// After the owner's Finish Installation boot: check that the stub now boots
/// what was staged, then remove what the update set aside.
pub(crate) fn finalize_steps(s: &mut Session) -> Result<()> {
    let active = verify_post_boot(s)?;
    for (role, ops) in finalize_ops(s, &active)? {
        s.step(role, "finalize", ops)?;
    }
    Ok(())
}

fn finalize(s: &mut Session) -> Result<()> {
    finalize_steps(s)?;
    if s.commit {
        let kept = s.journal.close()?;
        println!("Update complete; its journal is kept as {}", kept.display());
    }
    Ok(())
}

pub(crate) fn finalize_ops(s: &Session, active: &str) -> Result<Vec<(Role, Vec<Op>)>> {
    // Drop the old image and its temporary links in one Recovery transaction.
    // The paired and main policies must both have moved off that generation.
    let vgid = s.stub.vgid_text();
    let mut by_role: Vec<(Role, Vec<Op>)> = Vec::new();
    for st in &s.journal.steps {
        for op in &st.ops {
            let path = match op {
                Done::Rename { to, .. } if to.contains(".prev-") => to,
                Done::Symlink { path, target }
                    if st.role == Role::Recovery
                        && st.name == "basesystem-swap"
                        && target.strip_prefix(crate::tss::RECOVERY_BASESYSTEM_LINK)
                            .is_some_and(|suffix| suffix.starts_with(".prev-")) =>
                {
                    if let Some(node) = s.stub.find(Role::Recovery, path)? {
                        let vol = s.stub.volume(Role::Recovery)?;
                        if node.kind != crate::stub::Kind::Symlink
                            || crate::stub::readlink(&vol, &node)? != *target
                            || path.eq_ignore_ascii_case(&format!("{vgid}/boot/{active}/{BASESYSTEM}"))
                        {
                            refuse!("the saved Recovery link changed; refusing to remove it");
                        }
                    }
                    path
                }
                _ => continue,
            };
            if s.stub.find(st.role, path)?.is_some() {
                let remove = Op::Remove { path: path.clone() };
                match by_role.iter_mut().find(|(r, _)| *r == st.role) {
                    Some((_, ops)) => ops.push(remove),
                    None => by_role.push((st.role, vec![remove])),
                }
            }
        }
    }
    Ok(by_role)
}

/// A macOS-personalized bundle keeps the global ticket at its global name;
/// boot/active names the ECID ticket beside it. Check both roles against that
/// selected ticket and its firmware digests against the staged global release,
/// so an old personalized generation cannot satisfy finalization.
pub(crate) fn verify_staged_boot(stub: &Stub) -> Result<()> {
    let current = installed(stub)?;
    let Some(active) = boot::active(stub, Role::Preboot)? else {
        refuse!("Preboot has no boot/active");
    };
    let ticket = booted_ticket(stub, &current)?;
    let global = Manifest::parse(&current.ticket)?;
    let selected = Manifest::parse(&ticket)?;
    verify_ticket_board_chip(
        &selected,
        "active ticket",
        &current.release.board,
        &current.release.chip,
    )?;
    let mut digests = 0;
    for tag in selected.objects.keys() {
        if let Some(digest) = selected.digest(tag) {
            if global.digest(tag) != Some(digest) {
                refuse!("the active ticket's {tag} digest is not the staged release's");
            }
            digests += 1;
        }
    }
    if digests == 0 {
        refuse!("the active ticket signs no firmware objects");
    }
    for role in [Role::Preboot, Role::Recovery] {
        if boot::active(stub, role)?.as_deref() != Some(&active) {
            refuse!("{}'s boot/active does not match Preboot", role.name());
        }
        let check = boot::check_dir(stub, role, &active)?;
        if !check.named_by_ticket || check.ticket != ticket || !check.mismatched.is_empty() {
            refuse!(
                "{} boot directory does not match the staged ticket",
                role.name()
            );
        }
    }
    Ok(())
}

/// Require a completed personalized firmware stage in `s.journal` for this
/// stub's volume group before `policy-retire` may set aside its LocalPolicy.
pub(crate) fn check_staged_for_retire(s: &Session) -> Result<()> {
    if s.journal.is_empty() {
        refuse!(
            "no firmware update is staged for this stub ({} is empty); \
             run `update-firmware --stage --personalize --commit` first",
            s.journal.path().display()
        );
    }
    for step in &s.journal.steps {
        if step.xid.is_none() {
            refuse!(
                "staged firmware update has an unsettled step ({}); \
                 settle or roll it back before retiring LocalPolicy",
                step.name
            );
        }
        if step.name.starts_with(crate::journal::UNDO) {
            refuse!(
                "journal contains an incomplete rollback step ({})",
                step.name
            );
        }
        if s.stub.vol(step.role).uuid != step.volume {
            refuse!("journal step {} names another volume", step.name);
        }
    }
    let Some(baseline) = &s.journal.baseline else {
        refuse!("journal has no pre-update baseline; cannot verify staged update");
    };
    let Some(active) = boot::active(&s.stub, Role::Preboot)? else {
        refuse!("Preboot has no boot/active");
    };
    if baseline.active.is_empty() || active == baseline.active {
        refuse!(
            "no personalized firmware update is staged (Preboot boot/active is still the pre-update generation)"
        );
    }
    let vgid = s.stub.vgid_text();
    let group_prefix = format!("{vgid}/");
    let boot_dir = format!("{vgid}/boot/{active}");
    let active_path = format!("{vgid}/boot/active");

    let has_swap = s.journal.steps.iter().any(|st| {
        st.role == Role::Preboot
            && st.name == "firmware-swap"
            && st
                .ops
                .iter()
                .any(|op| matches!(op, Done::Rename { to, .. } if to.starts_with(&group_prefix)))
    });
    let has_boot = |role| {
        s.journal.steps.iter().any(|st| {
            st.role == role
                && st.name == BOOT_STEP
                && st
                    .ops
                    .iter()
                    .any(|op| matches!(op, Done::Mkdir { path } if *path == boot_dir))
        })
    };
    let has_active = |role| {
        s.journal.steps.iter().any(|st| {
            st.role == role
                && st.name == "firmware-active"
                && st
                    .ops
                    .iter()
                    .any(|op| matches!(op, Done::Rename { to, .. } if *to == active_path))
        })
    };
    let has_arm = s
        .journal
        .steps
        .last()
        .is_some_and(|st| st.role == Role::System && st.name == "arm-finish");

    if !(has_swap
        && has_boot(Role::Preboot)
        && has_boot(Role::Recovery)
        && has_active(Role::Preboot)
        && has_active(Role::Recovery)
        && has_arm)
    {
        refuse!(
            "no completed personalized firmware stage is recorded for volume group {vgid}; \
             run `update-firmware --stage --personalize --commit` first"
        );
    }
    let sys = SystemState::read(&s.stub)?;
    if sys.markers() != Markers::Armed {
        refuse!(
            "the stub is not armed for 1TR ({:?}); cannot retire LocalPolicy",
            sys.markers()
        );
    }
    if !s.baseline_unchanged()? {
        refuse!(
            "the stub's LocalPolicy no longer matches the pre-update firmware; \
             cannot retire a replacement policy"
        );
    }
    Ok(())
}

/// Strict pre-commit verification for `upgrade-stub --full-main-policy` after
/// `restitch_boot_bytes` has updated `boot/<nsih>` and `boot/active` inside
/// the tracked staging journal. Unlike `check_staged_for_retire`, this runs
/// *after* policy retirement while `iSCPreboot` is held exclusively by the
/// open SEP transaction, so it never reopens `iSCPreboot`, while still
/// requiring strict journal proof for **both** the initial staged firmware
/// swap (`firmware-swap`/`firmware-boot`/`firmware-active`/`arm-finish`) and
/// the final `snuf`-bound restitch (`restitch-boot`/`restitch-active` on the
/// final active generation).
pub(crate) fn check_restitched_for_commit(s: &Session) -> Result<()> {
    if s.journal.is_empty() {
        refuse!(
            "no firmware update is staged for this stub ({} is empty)",
            s.journal.path().display()
        );
    }
    for step in &s.journal.steps {
        if step.xid.is_none() {
            refuse!(
                "staged firmware update has an unsettled step ({})",
                step.name
            );
        }
        if step.name.starts_with(crate::journal::UNDO) {
            refuse!(
                "journal contains an incomplete rollback step ({})",
                step.name
            );
        }
        if s.stub.vol(step.role).uuid != step.volume {
            refuse!("journal step {} names another volume", step.name);
        }
    }
    let Some(baseline) = &s.journal.baseline else {
        refuse!("journal has no pre-update baseline; cannot verify restitched update");
    };
    let Some(active) = boot::active(&s.stub, Role::Preboot)? else {
        refuse!("Preboot has no boot/active");
    };
    if baseline.active.is_empty() || active == baseline.active {
        refuse!(
            "Preboot boot/active is still the pre-update generation after pre-commit restitch"
        );
    }
    let vgid = s.stub.vgid_text();
    let group_prefix = format!("{vgid}/");
    let boot_dir = format!("{vgid}/boot/{active}");
    let active_path = format!("{vgid}/boot/active");

    let has_swap = s.journal.steps.iter().any(|st| {
        st.role == Role::Preboot
            && st.name == "firmware-swap"
            && st
                .ops
                .iter()
                .any(|op| matches!(op, Done::Rename { to, .. } if to.starts_with(&group_prefix)))
    });
    let has_initial_boot = |role| {
        s.journal.steps.iter().any(|st| {
            st.role == role
                && st.name == BOOT_STEP
                && st
                    .ops
                    .iter()
                    .any(|op| matches!(op, Done::Mkdir { path } if path.starts_with(&format!("{vgid}/boot/"))))
        })
    };
    let has_initial_active = |role| {
        s.journal.steps.iter().any(|st| {
            st.role == role
                && st.name == "firmware-active"
                && st
                    .ops
                    .iter()
                    .any(|op| matches!(op, Done::Rename { to, .. } if *to == active_path))
        })
    };
    let has_arm = s
        .journal
        .steps
        .iter()
        .any(|st| st.role == Role::System && st.name == "arm-finish");
    let has_restitch_boot = |role| {
        s.journal.steps.iter().any(|st| {
            st.role == role
                && st.name == "restitch-boot"
                && st
                    .ops
                    .iter()
                    .any(|op| matches!(op, Done::Mkdir { path } if *path == boot_dir))
        })
    };
    let has_restitch_active = |role| {
        s.journal.steps.iter().any(|st| {
            st.role == role
                && st.name == "restitch-active"
                && st
                    .ops
                    .iter()
                    .any(|op| matches!(op, Done::Rename { to, .. } if *to == active_path))
        })
    };
    let final_is_restitch_active = s
        .journal
        .steps
        .last()
        .is_some_and(|st| st.role == Role::Preboot && st.name == "restitch-active");

    if !(has_swap
        && has_initial_boot(Role::Preboot)
        && has_initial_boot(Role::Recovery)
        && has_initial_active(Role::Preboot)
        && has_initial_active(Role::Recovery)
        && has_arm
        && has_restitch_boot(Role::Preboot)
        && has_restitch_boot(Role::Recovery)
        && has_restitch_active(Role::Preboot)
        && has_restitch_active(Role::Recovery)
        && final_is_restitch_active)
    {
        refuse!(
            "cannot verify both initial firmware stage and final pre-commit restitch for volume group {vgid}"
        );
    }
    let sys = SystemState::read(&s.stub)?;
    if sys.markers() != Markers::Armed {
        refuse!(
            "the stub is not armed for 1TR ({:?}); cannot commit Full-Security policy pair",
            sys.markers()
        );
    }
    verify_staged_boot(&s.stub)?;
    Ok(())
}

#[cfg(test)]
mod ticket_board_chip_tests {
    use super::*;
    use crate::image4::Value as Im4Value;
    use std::collections::BTreeMap;

    #[test]
    fn pick_ticket_follows_boot_active() {
        let global = b"global ticket".to_vec();
        let ecid = b"ecid ticket".to_vec();
        let both = || {
            vec![
                ("apticket.j616sap.im4m".to_string(), global.clone()),
                ("apticket.j616sap.ABC.im4m".to_string(), ecid.clone()),
            ]
        };
        // Made by aurora-stub: boot/active is the global ticket's hash.
        assert_eq!(pick_ticket(&hex_upper(&sha384(&global)), both()).unwrap(), global);
        // Made by macOS: boot/active is the ECID ticket's hash, in any case.
        let lower = hex_upper(&sha384(&ecid)).to_lowercase();
        assert_eq!(pick_ticket(&lower, both()).unwrap(), ecid);
        // Neither: refused, with the names tried.
        assert_eq!(
            pick_ticket("00", both()).unwrap_err(),
            vec!["apticket.j616sap.im4m", "apticket.j616sap.ABC.im4m"]
        );
    }

    fn ticket(ecid: Option<u64>) -> Vec<u8> {
        use crate::image4::tests::{im4m, int, int_u64};
        let mut manp: Vec<(&[u8; 4], Vec<u8>)> = vec![(b"BORD", int(0x0a)), (b"CHIP", int(0x60))];
        if let Some(e) = ecid {
            manp.push((b"ECID", int_u64(e)));
        }
        im4m(&manp, &[])
    }

    #[test]
    fn inspect_selects_the_active_ticket_only_in_a_valid_bundle() {
        let global = ticket(None);
        let personal = ticket(Some(0x1A2B3C));
        let nsih = hex_upper(&sha384(&personal)).to_ascii_lowercase();
        let mut files = vec![
            ("apticket.j616sap.im4m".into(), global.clone()),
            ("apticket.j616sap.1a2b3c.im4m".into(), personal.clone()),
        ];
        let selected = |active| ticket_report("j616sap", &files, active).ticket;
        assert_eq!(selected(Some(&nsih)), Some(personal.clone()));
        assert_eq!(selected(None), Some(global.clone()));
        assert_eq!(selected(Some(&nsih[..16])), Some(global.clone()));
        assert_eq!(
            selected(Some(&hex_upper(&sha384(&global)))),
            Some(global.clone())
        );
        // Wrong class and backup names must never satisfy the comparison.
        files[1].0 = "apticket.j413ap.1a2b3c.im4m".into();
        files.push(("apticket.j616sap.old.im4m".into(), personal));
        assert_eq!(
            ticket_report("j616sap", &files, Some(&nsih)).ticket,
            Some(global)
        );
        files[1].0 = "apticket.j616sap.ffff.im4m".into();
        let bad = ticket_report("j616sap", &files, Some(&nsih));
        assert!(!bad.problems.is_empty());
        assert!(bad.ticket.is_none());
    }

    #[test]
    fn ticket_layout_global_at_class_name_ecid_beside_it() {
        let global = ticket(None);
        let personal = ticket(Some(0x1A2B3C));
        let ok = vec![
            ("apticket.j616sap.im4m".to_string(), global.clone()),
            ("apticket.j616sap.1A2B3C.im4m".to_string(), personal.clone()),
        ];
        assert!(ticket_layout_problems("j616sap", &ok).is_empty());
        // Lower-case hex, and a global-only bundle (made by create), are fine too.
        let ok2 = vec![
            ("apticket.j616sap.im4m".to_string(), global.clone()),
            ("apticket.j616sap.1a2b3c.im4m".to_string(), personal.clone()),
        ];
        assert!(ticket_layout_problems("j616sap", &ok2).is_empty());
        assert!(ticket_layout_problems("j616sap", &ok[..1]).is_empty());

        // The J616s 12-07 swap: the personalized ticket at the global name.
        let swapped = vec![
            ("apticket.j616sap.im4m".to_string(), personal.clone()),
            ("apticket.j616sap.1A2B3C.im4m".to_string(), personal.clone()),
        ];
        let p = ticket_layout_problems("j616sap", &swapped);
        assert_eq!(p.len(), 1, "{p:?}");
        assert!(p[0].contains("apticket.j616sap.im4m is personalized"), "{p:?}");
        assert!(!p[0].contains("1A2B3C"), "ECID leaked: {p:?}");

        // A global ticket under an ECID name, the wrong ECID, junk, no global.
        let bad = vec![
            ("apticket.j616sap.1A2B3C.im4m".to_string(), global.clone()),
            ("apticket.j616sap.FFFF.im4m".to_string(), personal.clone()),
            ("apticket.j616sap.ABCD.im4m".to_string(), b"junk".to_vec()),
            // Backups and other names are not judged.
            ("apticket.j616sap.im4m.ca18-orig".to_string(), personal.clone()),
            ("apticket.j616sap.fef5-swap.im4m".to_string(), personal.clone()),
        ];
        let p = ticket_layout_problems("j616sap", &bad);
        assert_eq!(p.len(), 4, "{p:?}");
        assert!(p[0].contains("apticket.j616sap.<redacted>.im4m is a global ticket under an ECID name"));
        assert!(p[1].contains("personalized to a different ECID than its name"));
        assert!(p[2].contains("not an IM4M"));
        assert!(p[3].contains("apticket.j616sap.im4m (the global ticket) is missing"));
        for line in &p {
            for ecid in ["1A2B3C", "FFFF", "ABCD"] {
                assert!(!line.to_uppercase().contains(ecid), "ECID leaked: {line}");
            }
        }
    }

    #[test]
    fn ticket_names() {
        assert!(is_ticket_name("apticket.j616sap.im4m"));
        assert!(is_ticket_name("APTicket.j616sap.1A2B3C.im4m"));
        assert!(!is_ticket_name("BuildManifest.plist"));
        assert!(!is_ticket_name("apticket.der"));
    }

    #[test]
    fn check_fuos_alignment_refuses_unaligned_for_26_plus_and_allows_aligned_or_pre_26() {
        let err = check_fuos_alignment(1_163_400, None, "27.2", "enrolled Stage 1 fuos (AA11BB22)")
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("not 16 KiB aligned"), "{msg}");
        assert!(msg.contains("1163400 bytes, rem 136"), "{msg}");
        assert!(msg.contains("kmutil configure-boot"), "{msg}");

        assert!(
            check_fuos_alignment(1_163_400, None, "26.2", "enrolled Stage 1 fuos (AA11BB22)")
                .is_err()
        );
        assert!(check_fuos_alignment(702_738, None, "27.2", "raw payload").is_err());

        let comp_err = check_fuos_alignment(
            702_738,
            Some(1_163_400),
            "27.2",
            "enrolled Stage 1 fuos (AA11BB22)",
        )
        .unwrap_err()
        .to_string();
        assert!(
            comp_err.contains("1163400 bytes uncompressed (702738 bytes compressed), rem 136"),
            "{comp_err}"
        );

        // Zero uncompressed_len falls back to raw payload_len (refused if unaligned).
        assert!(check_fuos_alignment(702_738, Some(0), "27.2", "zero uncomp").is_err());

        // Aligned raw (1,474,560 B) and compressed-Mach-O uncompressed size (153,190,400 B).
        check_fuos_alignment(1_474_560, None, "27.2", "enrolled Stage 1 fuos (CC33DD44)").unwrap();
        check_fuos_alignment(
            702_738,
            Some(153_190_400),
            "27.2",
            "enrolled Stage 1 fuos (CD98FDEC)",
        )
        .unwrap();
        // Pre-26 firmware does not require 16 KiB alignment.
        check_fuos_alignment(1_163_400, None, "14.8.3", "enrolled Stage 1 fuos (AA11BB22)").unwrap();
        check_fuos_alignment(1_163_400, None, "13.5", "enrolled Stage 1 fuos (AA11BB22)").unwrap();
    }

    #[test]
    fn accepts_uppercase_0x_and_rejects_missing_bord_or_chip() {
        let mut props = BTreeMap::new();
        props.insert("BORD".into(), Im4Value::Int(0x0a));
        props.insert("CHIP".into(), Im4Value::Int(0x8112));
        let valid = Manifest {
            properties: props,
            objects: BTreeMap::new(),
        };
        verify_ticket_board_chip(&valid, "apticket.j413ap.im4m", "0X0A", "0X8112").unwrap();

        // Missing BORD/CHIP in manifest must fail even if board/chip strings are malformed or uppercase.
        let empty = Manifest::default();
        assert!(verify_ticket_board_chip(&empty, "apticket.j413ap.im4m", "0X0A", "0X8112").is_err());
        assert!(verify_ticket_board_chip(&empty, "apticket.j413ap.im4m", "not-hex", "0x8112").is_err());
    }
}
