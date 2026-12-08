// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! `sysfw status` and `sysfw plan`: what system firmware a Mac runs, whether
//! it is new enough for a stub of a given macOS, and the steps that would
//! raise it. Both only read; this module has no write path.
//!
//! System firmware is what the Mac boots before any OS: LLB and the system
//! iBoot (iBoot1) on the SPI NOR, plus the records iSCPreboot keeps about the
//! release that wrote them (`SFR/current`) and about the system recoveryOS
//! (`SystemRecovery/<nsih>`). A stub's macOS must not be newer than it
//! (`create` and `policy` refuse that). Only Apple's restore/update flow
//! writes it today; `plan` lays out the routes we know and which of them is
//! proven.
//!
//! Sources, most trusted first: iSCPreboot `SFR/current/SystemVersion.plist`
//! (what the last firmware update recorded), then the running system's
//! `/proc/device-tree/chosen/asahi,system-fw-version` (what m1n1 read from
//! the ADT at this boot). A disagreement is reported, never resolved
//! silently.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use apfuse_fs::{Container, Volume};

use crate::error::{Result, refuse};
use crate::firmware::{parse_iboot_version, parse_version_parts, version_gt};
use crate::plist::{self, Value};
use crate::stub;

/// The macOS release every fleet stub is pinned to; the default `--target`.
/// A version policy, not a hardware gate: any Mac below it gets the same plan.
pub const DEFAULT_TARGET: &str = "27.2";

/// Exit status of `sysfw status` when the firmware is below the target.
pub const EXIT_BELOW: u8 = 3;
/// Exit status when no source names the system firmware version.
pub const EXIT_UNKNOWN: u8 = 4;
/// Exit status when iSCPreboot and the running system disagree.
pub const EXIT_INCONSISTENT: u8 = 5;

pub struct Args {
    pub action: String,
    pub isc: Option<PathBuf>,
    pub target: Option<String>,
    pub route: Option<String>,
    pub ipsw: Option<String>,
    /// Whole disk (block device) or GPT disk image, read only.
    pub disk: Option<PathBuf>,
}

/// A release record: `ProductVersion` and `ProductBuildVersion`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: String,
    pub build: String,
}

/// One MTD partition of the SPI NOR, from sysfs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mtd {
    pub dev: String,
    pub name: String,
    pub size: u64,
    pub writable: bool,
}

/// Everything `status` reports.
#[derive(Clone, Debug, Default)]
pub struct Facts {
    pub chosen_system_fw: Option<String>,
    pub chosen_iboot1: Option<String>,
    pub chosen_os_fw: Option<String>,
    pub chosen_iboot2: Option<String>,
    pub sfr: Option<Release>,
    pub system_recovery: Vec<Release>,
    /// `(board, chip)` from `SFR/current/apticket.der`.
    pub identity: Option<(u64, u64)>,
    pub nor: Vec<Mtd>,
    /// Why iSCPreboot could not be read, when it was named but failed.
    pub isc_error: Option<String>,
    /// The system recoveryOS container, when a disk was named (`--disk`).
    pub recovery_container: Option<RecoveryContainer>,
    /// Why the disk's GPT could not be read, when it was named but failed.
    pub disk_error: Option<String>,
}

/// Whether the disk has the partition Apple's restore writes the system
/// recoveryOS into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryContainer {
    Present { number: u32, bytes: u64 },
    Absent,
}

/// GPT type of the system recoveryOS container (`Apple_APFS_Recovery`,
/// 52637672-7900-11AA-AA11-00306543ECAC), in GPT wire byte order.
const RECOVERY_CONTAINER_TYPE: [u8; 16] = [
    0x72, 0x76, 0x63, 0x52, 0x00, 0x79, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac,
];

/// Find the recoveryOS container in the GPT of `disk`: a regular file is
/// scanned as a disk image, a block device with its logical sector size from
/// sysfs. Opened read only.
pub fn read_recovery_container(disk: &Path) -> Result<RecoveryContainer> {
    let dev = Arc::new(apfuse_fs::FileDevice::open(disk, true)?);
    let map = if std::fs::metadata(disk)?.is_file() {
        apfuse_fs::partition::Gpt::read_image(dev)?
    } else {
        read_block_gpt(dev, disk)?
    };
    let Some(map) = map else {
        refuse!(
            "{} has no GPT; name the whole disk, not a partition",
            disk.display()
        );
    };
    Ok(recovery_container_of(
        map.partitions()
            .iter()
            .map(|p| (p.number, p.type_guid, p.length)),
    ))
}

/// The first `(number, type GUID, length in bytes)` entry of the
/// recoveryOS container type.
pub fn recovery_container_of(
    entries: impl IntoIterator<Item = (u32, [u8; 16], u64)>,
) -> RecoveryContainer {
    entries
        .into_iter()
        .find(|(_, ty, _)| *ty == RECOVERY_CONTAINER_TYPE)
        .map_or(RecoveryContainer::Absent, |(number, _, bytes)| {
            RecoveryContainer::Present { number, bytes }
        })
}

#[cfg(target_os = "linux")]
fn read_block_gpt(
    dev: Arc<apfuse_fs::FileDevice>,
    disk: &Path,
) -> Result<Option<apfuse_fs::partition::Gpt>> {
    Ok(apfuse_fs::partition::Gpt::read_disk(
        dev,
        logical_sector_size(disk)?,
    )?)
}

#[cfg(not(target_os = "linux"))]
fn read_block_gpt(
    _dev: Arc<apfuse_fs::FileDevice>,
    disk: &Path,
) -> Result<Option<apfuse_fs::partition::Gpt>> {
    refuse!(
        "{}: block devices are read on Linux only; give a disk image",
        disk.display()
    )
}

#[cfg(target_os = "linux")]
fn logical_sector_size(disk: &Path) -> Result<usize> {
    let canon = std::fs::canonicalize(disk)?;
    let name = canon.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        crate::error::Error::Usage(format!("{}: not a disk name", disk.display()))
    })?;
    let sysfs = Path::new("/sys/class/block").join(name);
    if sysfs.join("partition").exists() {
        refuse!(
            "{} is a partition; name the whole disk (e.g. /dev/nvme0n1)",
            disk.display()
        );
    }
    match read_string(&sysfs.join("queue"), "logical_block_size").and_then(|s| s.parse().ok()) {
        Some(n) => Ok(n),
        None => refuse!("{}: no logical sector size in sysfs", disk.display()),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Meets,
    Below,
    Unknown,
    /// iSCPreboot's SFR record and the running iBoot1 name different
    /// releases: a firmware update did not finish (seen after a DFU update
    /// that stopped before it wrote the SFR plists).
    Inconsistent,
}

impl Facts {
    /// The system firmware version the verdict uses: iSCPreboot first. A
    /// source whose version does not parse (absent `ProductVersion`,
    /// `27.2.unknown`) is skipped, never compared.
    pub fn system_firmware(&self) -> Option<&str> {
        self.sfr
            .as_ref()
            .map(|r| r.version.as_str())
            .filter(|v| is_version(v))
            .or(self.chosen_system_fw.as_deref().filter(|v| is_version(v)))
    }

    pub fn verdict(&self, target: &str) -> Verdict {
        match self.system_firmware() {
            None => Verdict::Unknown,
            Some(_) if self.sources_disagree() => Verdict::Inconsistent,
            Some(v) if version_gt(target, v) => Verdict::Below,
            Some(_) => Verdict::Meets,
        }
    }

    /// iSCPreboot and the running system disagree on the version.
    /// `/chosen` may carry fewer components ("27.2" for an SFR of 27.2.1);
    /// that is agreement, not a conflict.
    pub fn sources_disagree(&self) -> bool {
        let (Some(r), Some(c)) = (&self.sfr, &self.chosen_system_fw) else {
            return false;
        };
        match (parse_version_parts(&r.version), parse_version_parts(c)) {
            (Some(a), Some(b)) => {
                let n = a.len().min(b.len());
                a[..n] != b[..n]
            }
            // An unparseable source is reported on its own and not used.
            _ => false,
        }
    }

    /// The firmware region of the NOR is exposed writable to Linux.
    pub fn nor_firmware_writable(&self) -> Option<bool> {
        self.nor
            .iter()
            .find(|m| m.name == "firmware")
            .map(|m| m.writable)
    }
}

/// Dotted decimal only, such as `27.2` or `27.2.1`.
fn is_version(v: &str) -> bool {
    parse_version_parts(v).is_some()
}

fn read_string(dir: &Path, name: &str) -> Option<String> {
    std::fs::read(dir.join(name))
        .ok()
        .map(|b| {
            String::from_utf8_lossy(&b)
                .trim_end_matches('\0')
                .trim()
                .to_string()
        })
        .filter(|s| !s.is_empty())
}

/// Read the `asahi,*` firmware versions from a `chosen` directory.
pub fn read_chosen(facts: &mut Facts, chosen: &Path) {
    facts.chosen_system_fw = read_string(chosen, "asahi,system-fw-version");
    facts.chosen_iboot1 = read_string(chosen, "asahi,iboot1-version");
    facts.chosen_os_fw = read_string(chosen, "asahi,os-fw-version");
    facts.chosen_iboot2 = read_string(chosen, "asahi,iboot2-version");
}

/// MTD_WRITEABLE in `include/uapi/mtd/mtd-abi.h`.
const MTD_WRITEABLE: u64 = 0x400;

/// Read the NOR partitions from a `/sys/class/mtd`-shaped directory.
pub fn read_mtd(class: &Path) -> Vec<Mtd> {
    let Ok(dir) = std::fs::read_dir(class) else {
        return Vec::new();
    };
    let mut out: Vec<Mtd> = dir
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let dev = e.file_name().to_string_lossy().into_owned();
            // mtdN only, not the mtdNro aliases.
            let n = dev.strip_prefix("mtd")?;
            if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let p = e.path();
            if read_string(&p, "type").as_deref() != Some("nor") {
                return None;
            }
            let num = |f: &str| -> Option<u64> {
                let s = read_string(&p, f)?;
                match s.strip_prefix("0x") {
                    Some(h) => u64::from_str_radix(h, 16).ok(),
                    None => s.parse().ok(),
                }
            };
            Some(Mtd {
                name: read_string(&p, "name")?,
                size: num("size")?,
                writable: num("flags")? & MTD_WRITEABLE != 0,
                dev,
            })
        })
        .collect();
    out.sort_by(|a, b| a.dev.cmp(&b.dev));
    out
}

fn release_of(bytes: &[u8]) -> Result<Release> {
    let v = plist::parse(bytes)?;
    let field = |k: &str| v.string_at(&[k]).unwrap_or("?").to_string();
    Ok(Release {
        version: field("ProductVersion"),
        build: field("ProductBuildVersion"),
    })
}

/// Read `SFR/current` and every `SystemRecovery/<nsih>` record from the
/// iSCPreboot container at `isc` (opened read only).
pub fn read_isc(facts: &mut Facts, isc: &Path) -> Result<()> {
    let dev = stub::open_device(isc, false)?;
    let cx = Arc::new(Container::open(dev)?);
    for (_, oid) in cx.volume_slots() {
        let Ok(vol) = Volume::open(&cx, oid) else {
            continue;
        };
        let Some(sv) = stub::find(&vol, "SFR/current/SystemVersion.plist")? else {
            continue;
        };
        facts.sfr = Some(release_of(&stub::read(&vol, &sv, 1 << 20)?)?);
        if let Some(t) = stub::find(&vol, "SFR/current/apticket.der")? {
            let id = crate::tss::identity_from_apticket(&stub::read(&vol, &t, 1 << 20)?)?;
            facts.identity = Some((id.board_id, id.chip_id));
        }
        if let Some(dir) = stub::find(&vol, "SystemRecovery")? {
            for (name, node) in stub::list(&vol, &dir)? {
                if !node.is_dir() {
                    continue;
                }
                let path = format!("SystemRecovery/{name}/SystemVersion.plist");
                if let Some(n) = stub::find(&vol, &path)? {
                    facts
                        .system_recovery
                        .push(release_of(&stub::read(&vol, &n, 1 << 20)?)?);
                }
            }
        }
        return Ok(());
    }
    refuse!(
        "no volume in {} has SFR/current/SystemVersion.plist; is it the iSCPreboot container?",
        isc.display()
    )
}

/// Gather the facts from the running system and, if named, iSCPreboot.
pub fn gather(isc: Option<&Path>, chosen: &Path, mtd: &Path) -> Facts {
    let mut f = Facts::default();
    read_chosen(&mut f, chosen);
    f.nor = read_mtd(mtd);
    if let Some(isc) = isc
        && let Err(e) = read_isc(&mut f, isc)
    {
        f.isc_error = Some(e.to_string());
    }
    f
}

fn opt(s: &Option<String>) -> &str {
    s.as_deref().unwrap_or("(absent)")
}

pub fn print_status(f: &Facts, target: &str) -> Verdict {
    println!("system firmware");
    match &f.sfr {
        Some(r) => println!(
            "  iSCPreboot SFR/current: macOS {} ({})",
            r.version, r.build
        ),
        None => match &f.isc_error {
            Some(e) => println!("  iSCPreboot: unreadable: {e}"),
            None => println!("  iSCPreboot: not given (--isc)"),
        },
    }
    println!(
        "  running (/chosen): system-fw {}  iBoot1 {}",
        opt(&f.chosen_system_fw),
        opt(&f.chosen_iboot1)
    );
    println!(
        "  booted OS firmware (/chosen): os-fw {}  iBoot2 {}",
        opt(&f.chosen_os_fw),
        opt(&f.chosen_iboot2)
    );
    if let (Some(a), Some(b)) = (
        f.chosen_iboot1.as_deref().and_then(parse_iboot_version),
        f.chosen_iboot2.as_deref().and_then(parse_iboot_version),
    ) && b > a
    {
        println!("  note: the booted OS's iBoot2 is newer than the system iBoot1");
    }
    for r in &f.system_recovery {
        println!(
            "  system recoveryOS record: macOS {} ({})",
            r.version, r.build
        );
    }
    match (&f.recovery_container, &f.disk_error) {
        (Some(RecoveryContainer::Present { number, bytes }), _) => println!(
            "  recoveryOS container (GPT): partition {number}, {:.1} GB",
            *bytes as f64 / 1e9
        ),
        (Some(RecoveryContainer::Absent), _) => {
            println!("  recoveryOS container (GPT): ABSENT (no Apple_APFS_Recovery partition)")
        }
        (None, Some(e)) => println!("  recoveryOS container: disk unreadable: {e}"),
        (None, None) => println!("  recoveryOS container: not checked (--disk)"),
    }
    if let Some((board, chip)) = f.identity {
        println!("  identity (SFR apticket): board {board:#x} chip {chip:#x}");
    }
    match f.nor_firmware_writable() {
        Some(true) => println!("  NOR firmware partition: WRITABLE from Linux (unexpected)"),
        Some(false) => println!("  NOR firmware partition: read only from Linux"),
        None => println!("  NOR firmware partition: not exposed"),
    }
    if let Some(r) = f.sfr.as_ref().filter(|r| !is_version(&r.version)) {
        println!(
            "  WARNING: iSCPreboot SFR version {:?} is not a version; ignored",
            r.version
        );
    }
    if let Some(c) = f.chosen_system_fw.as_deref().filter(|c| !is_version(c)) {
        println!("  WARNING: /chosen system-fw {c:?} is not a version; ignored");
    }
    let v = f.verdict(target);
    match v {
        Verdict::Meets => println!(
            "verdict: OK: system firmware {} >= target {target}",
            f.system_firmware().unwrap_or("?")
        ),
        Verdict::Below => println!(
            "verdict: BELOW: system firmware {} < target {target}; `aurora-stub sysfw plan` lists the ways to raise it",
            f.system_firmware().unwrap_or("?")
        ),
        Verdict::Inconsistent => println!(
            "verdict: INCONSISTENT: iSCPreboot SFR/current says {} but this boot's system firmware is {}: \
             the last firmware update did not finish. `create` and `policy` go by iSCPreboot; \
             finish the update (`sysfw plan`) before relying on either",
            f.sfr.as_ref().map(|r| r.version.as_str()).unwrap_or("?"),
            opt(&f.chosen_system_fw)
        ),
        Verdict::Unknown => println!(
            "verdict: UNKNOWN: no source names the system firmware (give --isc <iSCPreboot partition>)"
        ),
    }
    v
}

/// The routes `plan` knows, safest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// A non-erase DFU "update" restore driven by another host
    /// (idevicerestore). Proven on lab Macs.
    DfuUpdate,
    /// Apple's installer run in a recoveryOS, onto a new throwaway volume.
    RecoveryInstall,
    /// Software Update inside a macOS that is still installed on this Mac.
    MacosUpdate,
    /// Apple's installer app on an external USB disk built from Linux; its
    /// firmware-only update raises a Mac with no macOS left. Not yet proven
    /// on hardware.
    InstallerUsb,
    /// A Linux-made stub whose own recoveryOS installs the update.
    /// Refused: it does not work on hardware (see `route_steps`).
    StubFinish,
    /// Linux writes the NOR and iSCPreboot itself. Refused by design.
    LinuxNative,
}

impl Route {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "dfu-update" => Route::DfuUpdate,
            "recovery-install" => Route::RecoveryInstall,
            "macos-update" => Route::MacosUpdate,
            "installer-usb" => Route::InstallerUsb,
            "stub-finish" => Route::StubFinish,
            "linux-native" => Route::LinuxNative,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Route::DfuUpdate => "dfu-update",
            Route::RecoveryInstall => "recovery-install",
            Route::MacosUpdate => "macos-update",
            Route::InstallerUsb => "installer-usb",
            Route::StubFinish => "stub-finish",
            Route::LinuxNative => "linux-native",
        }
    }
}

/// The ordered steps of a route; every step names who acts and where.
/// `board` is this Mac's BuildManifest device class (`j700ap`) from its
/// devicetree, when known: the installer-usb recipe names it for a separate
/// Linux computer.
pub fn route_steps(route: Route, target: &str, board: Option<&str>) -> Result<Vec<String>> {
    let s = |x: &str| x.to_string();
    Ok(match route {
        Route::DfuUpdate => vec![
            s(
                "host: a second machine running Linux with idevicerestore + usbmuxd, cabled to the target's DFU port",
            ),
            format!(
                "host: fetch the signed UniversalMac IPSW (>= {target}); check it has an Update identity for this board/chip"
            ),
            s(
                "target: record `aurora-stub sysfw status --isc <iSCPreboot>`, the default boot entry and a GPT backup",
            ),
            s(
                "target: the disk must have a RecoveryOSContainer (Apple_APFS_Recovery) partition (`--disk` checks it); \
                 without one the update writes NOR and SEP firmware, then stops before the SFR records (INCONSISTENT)",
            ),
            s("host: put the target in DFU (VDM over the tether, or the key combination)"),
            s(
                "host: idevicerestore update (never erase): personalizes via TSS and writes system firmware + system recoveryOS",
            ),
            s(
                "target: the restore clears the startup disk choice, so the Mac may boot another OS (or sit at its \
                 setup) instead of this one; then hold power to Startup Options, pick this OS and choose Always Use",
            ),
            s(
                "target: run `sysfw status` again: SFR/current must name the new release, with a system recoveryOS record",
            ),
            s(
                "target: the raise also replaced the sepOS: check that aurora-sep.service is active before relying on \
                 SEP keys or Touch ID; a refused unlock while `sysfw status` says INCONSISTENT means the update did \
                 not finish: finish it, and keep the key bag",
            ),
        ],
        Route::RecoveryInstall => vec![
            s(
                "target: create a throwaway APFS volume for the installer to target (macOS diskutil in recoveryOS)",
            ),
            format!(
                "recoveryOS: run Apple's installer for macOS >= {target} onto that volume (owner authenticates)"
            ),
            s(
                "Apple's installer updates the system firmware as part of the install; the main macOS and Linux stay untouched",
            ),
            s(
                "target: back in Linux, `sysfw status` must name the new release; then delete the throwaway volume",
            ),
        ],
        Route::MacosUpdate => vec![
            s(
                "target: needs a macOS on this Mac that starts by itself (it has its own startup security \
                 policy); a whole-disk Aurora install has none: use installer-usb or recovery-install. \
                 Write down the startup disk and `sysfw status` first",
            ),
            s(
                "owner: shut down, hold the power button, pick the macOS volume in Startup Options, log in",
            ),
            format!(
                "owner: System Settings > General > Software Update: install macOS {target} or newer \
                 (an upgrade, not a smaller update of the current major version), owner password"
            ),
            s(
                "Apple's updater raises the system firmware and system recoveryOS with the macOS; \
                 Linux and the Aurora stubs stay untouched",
            ),
            s(
                "owner: the update leaves the updated macOS as the startup disk; to put back the one that was \
                 the startup disk before (written down in the first step), shut down, hold the power button, \
                 pick that volume, Option + 'Always Use'",
            ),
            s(
                "target: back in Linux, `sysfw status` must name the new release; the raise also replaced \
                 the sepOS: check that aurora-sep.service is active",
            ),
        ],
        Route::InstallerUsb => vec![
            s(
                "target: for a Mac with no macOS left (whole-disk Aurora); with a macOS, macos-update needs \
                 no USB disk. Write down the startup disk and `sysfw status` first",
            ),
            format!(
                "this Mac in Linux: `sudo aurora-restore media <version >= {target}> --device /dev/sdX` \
                 (aurora-installer; it reads the board from this Mac's devicetree); on a separate Linux \
                 computer name the board: `sudo aurora-restore media <version >= {target}> --for {board} \
                 --device /dev/sdX`. It builds the HFS+ 'Install macOS' volume from Apple's public \
                 InstallAssistant package (installer app + SharedSupport, checked against the package's \
                 SHA-1s) and writes it to an erasable EXTERNAL USB disk of 32 GB or more; the internal disk \
                 is not touched",
                board = board.map_or_else(
                    || "<BOARD, e.g. J700AP: `apple,j700` in this Mac's /proc/device-tree/compatible>".to_string(),
                    str::to_ascii_uppercase,
                ),
            ),
            s(
                "owner: plug the USB disk into the Mac, shut down, hold the power button, pick the \
                 'Install macOS' volume in Startup Options",
            ),
            s(
                "Apple's installer checks the system firmware: when it is too old for the new macOS it offers \
                 a firmware-only update; take that (not a full install), owner password; the Mac restarts by itself",
            ),
            s(
                "owner: shut down, hold the power button, pick the volume that was the startup disk before, \
                 Option + 'Always Use'",
            ),
            s(
                "target: back in Linux, `sysfw status` must name the new release; check that aurora-sep.service \
                 is active (new sepOS); then the USB disk can be erased",
            ),
        ],
        Route::StubFinish => refuse!(
            "stub-finish does not work: a stub newer than the system firmware, picked in Startup Options, \
             stalls at the Apple logo and never offers the update (T8140 on 26.6.2 system firmware with a 27.2 stub, \
             2026-12-07, with and without a Data volume); use macos-update, installer-usb or recovery-install"
        ),
        Route::LinuxNative => refuse!(
            "linux-native is not implemented and is refused by design: the NOR firmware region is read only \
             to Linux, and a firmware update also re-personalizes the SEP and peripheral firmware (DESIGN.md)"
        ),
    })
}

/// What `plan` checks in an IPSW's BuildManifest for this Mac.
pub fn update_identities(manifest: &Value, board: u64, chip: u64) -> Vec<(String, String)> {
    let num = |v: &str| crate::tss::parse_u64(v, "id").ok();
    let Some(ids) = manifest.get("BuildIdentities").and_then(Value::as_array) else {
        return Vec::new();
    };
    ids.iter()
        .filter(|i| {
            i.string_at(&["ApBoardID"]).and_then(num) == Some(board)
                && i.string_at(&["ApChipID"]).and_then(num) == Some(chip)
                && i.string_at(&["Info", "RestoreBehavior"]) == Some("Update")
        })
        .map(|i| {
            (
                i.string_at(&["Info", "Variant"]).unwrap_or("?").to_string(),
                i.string_at(&["Info", "DeviceClass"])
                    .unwrap_or("?")
                    .to_string(),
            )
        })
        .collect()
}

fn check_ipsw(location: &str, facts: &Facts, target: &str) -> Result<()> {
    let src = crate::source::open(location)?;
    let zip = crate::zip::Archive::open(src)?;
    let Some(e) = zip.entry("BuildManifest.plist") else {
        refuse!("{location} has no BuildManifest.plist");
    };
    let manifest = plist::parse(&zip.read(e)?)?;
    let version = manifest.string_at(&["ProductVersion"]).unwrap_or("?");
    let build = manifest.string_at(&["ProductBuildVersion"]).unwrap_or("?");
    println!("  IPSW: macOS {version} ({build})");
    if !is_version(version) {
        refuse!("the IPSW's ProductVersion {version:?} is not a version");
    }
    if version_gt(target, version) {
        refuse!("the IPSW's macOS {version} is older than the target {target}");
    }
    let Some((board, chip)) = facts.identity else {
        println!("  IPSW: identity unknown (give --isc); not matched against this Mac");
        return Ok(());
    };
    let ids = update_identities(&manifest, board, chip);
    if ids.is_empty() {
        refuse!("the IPSW has no Update identity for board {board:#x} chip {chip:#x}");
    }
    for (variant, class) in ids {
        println!("  IPSW: Update identity {class} \"{variant}\"");
    }
    Ok(())
}

pub fn run(a: &Args) -> Result<Verdict> {
    let target = a.target.as_deref().unwrap_or(DEFAULT_TARGET);
    if parse_version_parts(target).is_none() {
        refuse!("--target {target:?} is not a version such as 27.2");
    }
    let facts = gather(
        a.isc.as_deref(),
        Path::new("/proc/device-tree/chosen"),
        Path::new("/sys/class/mtd"),
    );
    let mut facts = facts;
    if let Some(disk) = a.disk.as_deref() {
        match read_recovery_container(disk) {
            Ok(rc) => facts.recovery_container = Some(rc),
            Err(e) => facts.disk_error = Some(e.to_string()),
        }
    }
    let verdict = print_status(&facts, target);
    if a.action == "status" {
        return Ok(verdict);
    }
    plan(
        &facts,
        verdict,
        a.route.as_deref(),
        a.ipsw.as_deref(),
        target,
    )
}

/// An update restore writes the NOR and SEP firmware, then the system
/// recoveryOS into the `Apple_APFS_Recovery` partition, and only then the SFR
/// records. On a disk without that partition it stops in between and leaves
/// the Mac INCONSISTENT, so the plan refuses such a disk. A disk that was not
/// named (or not readable) is reported, not refused: the step list says what
/// to check.
fn check_recovery_container(facts: &Facts) -> Result<()> {
    match (&facts.recovery_container, &facts.disk_error) {
        (Some(RecoveryContainer::Absent), _) => refuse!(
            "the disk has no recoveryOS container (Apple_APFS_Recovery): an update restore would write the NOR and \
             SEP firmware, then stop before the SFR records; make room for the container first"
        ),
        (Some(RecoveryContainer::Present { .. }), _) => {
            println!("  recoveryOS container: present, the update restore can finish");
        }
        (None, Some(_)) => println!("  recoveryOS container: NOT checked, the disk was unreadable"),
        (None, None) => println!("  recoveryOS container: NOT checked (give --disk <whole disk>)"),
    }
    Ok(())
}

/// The `plan` half of `run`, after the status report.
pub fn plan(
    facts: &Facts,
    verdict: Verdict,
    route: Option<&str>,
    ipsw: Option<&str>,
    target: &str,
) -> Result<Verdict> {
    let route = match route {
        None => Route::DfuUpdate,
        Some(r) => Route::parse(r).ok_or_else(|| {
            crate::Error::Usage(
                "--route is dfu-update, recovery-install, macos-update, installer-usb, stub-finish or linux-native"
                    .into(),
            )
        })?,
    };
    println!("plan ({}), dry run: this tool writes nothing", route.name());
    // The route and the IPSW are checked whatever the verdict, so a Mac that
    // already meets the target gets the same refusals as one below it.
    let steps = route_steps(route, target, crate::create::detect_device_class().as_deref())?;
    if let Some(ipsw) = ipsw {
        check_ipsw(ipsw, facts, target)?;
    }
    if route == Route::DfuUpdate {
        check_recovery_container(facts)?;
    }
    if verdict == Verdict::Meets {
        println!("  nothing to do: the system firmware already meets {target}");
        return Ok(verdict);
    }
    for (n, step) in steps.iter().enumerate() {
        println!("  {}. {step}", n + 1);
    }
    Ok(verdict)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("aurora-stub-sysfw-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn chosen_and_verdict() {
        let d = tmp("chosen");
        std::fs::write(d.join("asahi,system-fw-version"), b"26.2\0").unwrap();
        std::fs::write(d.join("asahi,iboot1-version"), b"iBoot-13822.61.10\0").unwrap();
        std::fs::write(d.join("asahi,os-fw-version"), b"13.5\0").unwrap();
        let mut f = Facts::default();
        read_chosen(&mut f, &d);
        assert_eq!(f.chosen_system_fw.as_deref(), Some("26.2"));
        assert_eq!(f.chosen_iboot2, None);
        assert_eq!(f.verdict("27.2"), Verdict::Below);
        assert_eq!(f.verdict("26.2"), Verdict::Meets);
        assert_eq!(f.verdict("13.5"), Verdict::Meets);
        // iSCPreboot wins over /chosen, and the disagreement is visible.
        f.sfr = Some(Release {
            version: "27.2.1".into(),
            build: "26B131".into(),
        });
        assert_eq!(f.verdict("27.2"), Verdict::Inconsistent);
        assert!(f.sources_disagree());
        f.chosen_system_fw = Some("27.2".into());
        assert!(!f.sources_disagree(), "/chosen truncates the patch level");
        assert_eq!(f.verdict("27.2"), Verdict::Meets);
        f.chosen_system_fw = Some("27.3".into());
        assert!(f.sources_disagree());
        // The j316s after a DFU update that stopped at 41%: NOR runs 27.2,
        // the SFR plist still says 26.2. Neither OK nor BELOW.
        f.sfr = Some(Release {
            version: "26.2".into(),
            build: "25C56".into(),
        });
        f.chosen_system_fw = Some("27.2".into());
        assert_eq!(f.verdict("27.2"), Verdict::Inconsistent);
        assert_eq!(f.verdict("13.5"), Verdict::Inconsistent);
        assert_eq!(Facts::default().verdict("27.2"), Verdict::Unknown);
        // A malformed or missing SFR version is skipped, never compared.
        for bad in ["?", "27.2.unknown", "", "27..2"] {
            f.sfr = Some(Release {
                version: bad.into(),
                build: "?".into(),
            });
            f.chosen_system_fw = Some("27.2".into());
            assert_eq!(f.verdict("27.2"), Verdict::Meets, "{bad:?} masked /chosen");
            assert!(!f.sources_disagree());
            f.chosen_system_fw = None;
            assert_eq!(f.verdict("27.2"), Verdict::Unknown, "{bad:?}");
            f.chosen_system_fw = Some("27.x".into());
            assert_eq!(f.verdict("27.2"), Verdict::Unknown, "{bad:?} + bad /chosen");
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn mtd_flags() {
        let d = tmp("mtd");
        for (dev, name, size, flags, ty) in [
            ("mtd3", "nvram", "1048576", "0xc00", "nor"),
            ("mtd4", "firmware", "7340032", "0x800", "nor"),
            ("mtd0", "aura_stage1.log", "16384", "0x1c00", "ram"),
        ] {
            let p = d.join(dev);
            std::fs::create_dir_all(&p).unwrap();
            for (f, v) in [
                ("name", name),
                ("size", size),
                ("flags", flags),
                ("type", ty),
            ] {
                std::fs::write(p.join(f), format!("{v}\n")).unwrap();
            }
        }
        std::fs::create_dir_all(d.join("mtd4ro")).unwrap();
        let m = read_mtd(&d);
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].name, "nvram");
        assert!(m[0].writable);
        assert_eq!(m[1].size, 0x700000);
        let f = Facts {
            nor: m,
            ..Default::default()
        };
        assert_eq!(f.nor_firmware_writable(), Some(false));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn plan_checks_route_and_ipsw_even_when_met() {
        let f = Facts {
            chosen_system_fw: Some("27.2".into()),
            ..Default::default()
        };
        let v = f.verdict("27.2");
        assert_eq!(v, Verdict::Meets);
        assert!(plan(&f, v, Some("linux-native"), None, "27.2").is_err());
        assert!(plan(&f, v, Some("nor"), None, "27.2").is_err());
        let missing = std::env::temp_dir().join("aurora-stub-sysfw-no-such.ipsw");
        assert!(plan(&f, v, None, Some(missing.to_str().unwrap()), "27.2").is_err());
        assert_eq!(plan(&f, v, None, None, "27.2").unwrap(), Verdict::Meets);
        let below = Facts {
            chosen_system_fw: Some("26.2".into()),
            ..Default::default()
        };
        assert!(plan(&below, Verdict::Below, Some("linux-native"), None, "27.2").is_err());
        assert_eq!(
            plan(&below, Verdict::Below, Some("dfu-update"), None, "27.2").unwrap(),
            Verdict::Below
        );
    }

    /// A 64-sector GPT image with 4 KiB sectors (the internal NVMe's
    /// logical size), one partition per `(type GUID, first, last)`.
    fn gpt_image(tag: &str, parts: &[([u8; 16], u64, u64)]) -> PathBuf {
        use apfuse_core::gpt::crc32;
        const BS: usize = 4096;
        const SECTORS: u64 = 64;
        let mut img = vec![0u8; BS * SECTORS as usize];
        // Protective MBR.
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&((SECTORS - 1) as u32).to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        let mut array = vec![0u8; 128 * 128];
        for (n, (ty, first, last)) in parts.iter().enumerate() {
            let e = &mut array[n * 128..(n + 1) * 128];
            e[..16].copy_from_slice(ty);
            e[16] = 0x10 + n as u8; // unique, nonzero partition GUID
            e[31] = 0x5a;
            e[32..40].copy_from_slice(&first.to_le_bytes());
            e[40..48].copy_from_slice(&last.to_le_bytes());
        }
        let array_crc = crc32(0, &array);
        let (first_usable, last_usable) = (6u64, SECTORS - 6);
        for (lba, other, array_lba) in [(1u64, SECTORS - 1, 2u64), (SECTORS - 1, 1, SECTORS - 5)] {
            let mut h = [0u8; 92];
            h[..8].copy_from_slice(b"EFI PART");
            h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes());
            h[12..16].copy_from_slice(&92u32.to_le_bytes());
            h[24..32].copy_from_slice(&lba.to_le_bytes());
            h[32..40].copy_from_slice(&other.to_le_bytes());
            h[40..48].copy_from_slice(&first_usable.to_le_bytes());
            h[48..56].copy_from_slice(&last_usable.to_le_bytes());
            h[56] = 0xd1; // nonzero disk GUID
            h[72..80].copy_from_slice(&array_lba.to_le_bytes());
            h[80..84].copy_from_slice(&128u32.to_le_bytes());
            h[84..88].copy_from_slice(&128u32.to_le_bytes());
            h[88..92].copy_from_slice(&array_crc.to_le_bytes());
            let crc = crc32(0, &h);
            h[16..20].copy_from_slice(&crc.to_le_bytes());
            let at = lba as usize * BS;
            img[at..at + 92].copy_from_slice(&h);
            let at = array_lba as usize * BS;
            img[at..at + array.len()].copy_from_slice(&array);
        }
        let path = tmp(tag).join("disk.img");
        std::fs::write(&path, img).unwrap();
        path
    }

    /// Apple APFS container type (7C3457EF-0000-11AA-AA11-00306543ECAC).
    const APFS_TYPE: [u8; 16] = [
        0xef, 0x57, 0x34, 0x7c, 0x00, 0x00, 0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec,
        0xac,
    ];

    #[test]
    fn recovery_container_from_gpt() {
        let with = gpt_image(
            "rc-with",
            &[(APFS_TYPE, 6, 40), (RECOVERY_CONTAINER_TYPE, 41, 58)],
        );
        assert_eq!(
            read_recovery_container(&with).unwrap(),
            RecoveryContainer::Present {
                number: 2,
                bytes: 18 * 4096
            }
        );
        // The j316s shape: containers, but no Apple_APFS_Recovery.
        let without = gpt_image("rc-without", &[(APFS_TYPE, 6, 40), (APFS_TYPE, 41, 58)]);
        assert_eq!(
            read_recovery_container(&without).unwrap(),
            RecoveryContainer::Absent
        );
        // A file with no GPT is refused, not reported as Absent.
        let blank = tmp("rc-blank").join("blank.img");
        std::fs::write(&blank, vec![0u8; 64 * 4096]).unwrap();
        assert!(read_recovery_container(&blank).is_err());
    }

    #[test]
    fn dfu_update_plan_refuses_a_disk_without_recovery_container() {
        let below = Facts {
            chosen_system_fw: Some("26.2".into()),
            ..Default::default()
        };
        assert_eq!(below.verdict("27.2"), Verdict::Below);
        let mut f = below.clone();
        f.recovery_container = Some(RecoveryContainer::Absent);
        assert!(plan(&f, Verdict::Below, None, None, "27.2").is_err());
        assert!(plan(&f, Verdict::Below, Some("dfu-update"), None, "27.2").is_err());
        // Other routes do not go through the update restore.
        assert!(plan(&f, Verdict::Below, Some("recovery-install"), None, "27.2").is_ok());
        // Refused even when the target is met: same rule as the IPSW check.
        assert!(plan(&f, Verdict::Meets, None, None, "27.2").is_err());
        f.recovery_container = Some(RecoveryContainer::Present {
            number: 7,
            bytes: 5_000_000_000,
        });
        assert_eq!(
            plan(&f, Verdict::Below, None, None, "27.2").unwrap(),
            Verdict::Below
        );
        // Not named or unreadable: reported, not refused.
        assert!(plan(&below, Verdict::Below, None, None, "27.2").is_ok());
        let mut unreadable = below.clone();
        unreadable.disk_error = Some("permission denied".into());
        assert!(plan(&unreadable, Verdict::Below, None, None, "27.2").is_ok());
    }

    #[test]
    fn routes() {
        assert!(route_steps(Route::DfuUpdate, "27.2", None).unwrap().len() > 3);
        assert!(route_steps(Route::LinuxNative, "27.2", None).is_err());
        assert!(route_steps(Route::StubFinish, "27.2", None).is_err());
        assert!(
            route_steps(Route::MacosUpdate, "27.2", None)
                .unwrap()
                .iter()
                .any(|l| l.contains("27.2"))
        );
        for r in [
            "dfu-update",
            "recovery-install",
            "macos-update",
            "installer-usb",
            "stub-finish",
            "linux-native",
        ] {
            assert_eq!(Route::parse(r).unwrap().name(), r);
        }
        assert!(Route::parse("nor").is_none());
        let usb = route_steps(Route::InstallerUsb, "27.2", Some("j700ap")).unwrap();
        assert!(usb.iter().any(|l| l.contains("--for J700AP --device /dev/sdX")));
        let usb_unknown = route_steps(Route::InstallerUsb, "27.2", None).unwrap();
        assert!(usb_unknown.iter().any(|l| l.contains("--for <BOARD")));
        assert!(
            usb.iter()
                .any(|l| l.contains("EXTERNAL") && l.contains("27.2"))
        );
        assert!(usb.iter().any(|l| l.contains("firmware-only")));
        assert!(usb.iter().any(|l| l.contains("aurora-restore media")));
    }

    #[test]
    fn manifest_update_identity() {
        let id = |board: &str, behavior: &str| {
            Value::Dict(vec![
                ("ApBoardID".into(), Value::String(board.into())),
                ("ApChipID".into(), Value::String("0x6000".into())),
                (
                    "Info".into(),
                    Value::Dict(vec![
                        ("RestoreBehavior".into(), Value::String(behavior.into())),
                        ("Variant".into(), Value::String("macOS Customer".into())),
                        ("DeviceClass".into(), Value::String("j316sap".into())),
                    ]),
                ),
            ])
        };
        let m = Value::Dict(vec![(
            "BuildIdentities".into(),
            Value::Array(vec![
                id("0x0A", "Erase"),
                id("0x0A", "Update"),
                id("0x08", "Update"),
            ]),
        )]);
        let got = update_identities(&m, 0x0a, 0x6000);
        assert_eq!(got, vec![("macOS Customer".into(), "j316sap".into())]);
        assert!(update_identities(&m, 0x0b, 0x6000).is_empty());
    }
}
