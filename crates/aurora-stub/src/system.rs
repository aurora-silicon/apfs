// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The stub's System volume: Finish Installation and the two marker pairs
//! that arm it.
//!
//! recoveryOS offers the app `.IAPhysicalMedia` names when that file is
//! present and `SystemVersion.plist` is hidden (as `SystemVersion-disabled.plist`).
//! `step2.sh` reverses both when it finishes, which is the installed state.

use crate::error::{Result, refuse};
use crate::plist;
use crate::stub::{Kind, Role, Stub};

pub const BOOT_BIN: &str = "Finish Installation.app/Contents/Resources/boot.bin";
pub const BOOT_MACHO: &str = "Finish Installation.app/Contents/Resources/boot.macho";
pub const STEP2: &str = "Finish Installation.app/Contents/Resources/step2.sh";
pub const IAPM: &str = ".IAPhysicalMedia";
pub const IAPM_OFF: &str = "IAPhysicalMedia-disabled.plist";
pub const SV: &str = "System/Library/CoreServices/SystemVersion.plist";
pub const SV_OFF: &str = "System/Library/CoreServices/SystemVersion-disabled.plist";
pub const PLATFORM: &str = "System/Library/CoreServices/PlatformSupport.plist";
pub const BOOTCACHES: &str = "usr/standalone/bootcaches.plist";

/// Native macOS Aurora Installer (`Aurora Installer.app`) recovery data paths.
pub const NATIVE_INSTALL_CONFIG: &str = "Aurora/Recovery/InstallData/install-config.json";
pub const NATIVE_MANIFEST: &str = "Aurora/Recovery/InstallData/AuraPayloads/manifest.json";
pub const NATIVE_RAW_STAGE1: &str = "Aurora/Recovery/InstallData/AuraPayloads/raw/aura-raw.bin";
pub const NATIVE_MACHO_STAGE1: &str =
    "Aurora/Recovery/InstallData/AuraPayloads/macho/aura-boot.macho";
pub const NATIVE_RECEIPT: &str = "Aurora/Recovery/State/installation.json";
pub const NATIVE_PENDING: &str = "Aurora/Recovery/State/installation.pending.json";

/// Files updated when staging a Stage 1 update for `Aurora Installer.app`.
pub const NATIVE_STAGED_FILES: [&str; 4] = [
    NATIVE_RAW_STAGE1,
    NATIVE_MACHO_STAGE1,
    NATIVE_MANIFEST,
    NATIVE_INSTALL_CONFIG,
];

/// Which Stage 1 file on the stub's System volume matches the enrolled `fuos`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrolledStage1Match {
    /// Legacy `Finish Installation.app` layout: `boot.bin` equals the enrolled payload.
    BootBin,
    /// Native `Aurora Installer.app` layout (M1–M3): unpadded `boot.macho` equals the enrolled payload.
    BootMacho,
    /// Native `Aurora Installer.app` layout (M4/M5/A18 Pro/Neo): execute-window-expanded
    /// `boot.macho` equals the enrolled payload.
    BootMachoExpanded,
}

/// The suffix of a staged file.
pub const NEXT: &str = ".next";

/// Apps a stub's recovery marker may launch.
pub const APPS: [&str; 2] = ["Finish Installation.app", "Aurora Installer.app"];

/// Which of a marker pair is present.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pair {
    /// Only the active name.
    On,
    /// Only the disabled name.
    Off,
    Both,
    Neither,
}

impl Pair {
    fn of(on: bool, off: bool) -> Self {
        match (on, off) {
            (true, false) => Pair::On,
            (false, true) => Pair::Off,
            (true, true) => Pair::Both,
            (false, false) => Pair::Neither,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Markers {
    /// Finish Installation has run: the stub boots its Stage 1.
    Installed,
    /// The next 1TR boot of the stub offers Finish Installation.
    Armed,
    Inconsistent,
}

pub struct SystemState {
    pub iapm: Pair,
    pub sv: Pair,
    /// The app the recovery marker names.
    pub app: Option<String>,
    pub app_exists: bool,
    pub boot_bin: Option<Vec<u8>>,
    pub boot_bin_next: Option<Vec<u8>>,
    /// Filled unpadded Mach-O Stage 1 written by the native macOS Aurora Installer.
    pub boot_macho: Option<Vec<u8>>,
    pub boot_macho_next: Option<Vec<u8>>,
    pub step2: Option<String>,
    pub step2_next: Option<String>,
    /// ProductVersion and ProductBuildVersion, from whichever SystemVersion
    /// is present.
    pub version: Option<(String, String)>,
    /// Version metadata staged by `update-firmware`.
    pub staged: Vec<&'static str>,
    /// Native `Aurora Installer.app` Recovery payload files with `.next` copies staged.
    pub native_staged: Vec<&'static str>,
}

/// The System's markers from which marker files exist; nothing else in the
/// System (boot objects, step2.sh, version files) is read.
pub fn read_markers(stub: &Stub) -> Result<Markers> {
    let exists = |p: &str| -> Result<bool> { Ok(stub.find(Role::System, p)?.is_some()) };
    let iapm = Pair::of(exists(IAPM)?, exists(IAPM_OFF)?);
    let sv = Pair::of(exists(SV)?, exists(SV_OFF)?);
    Ok(markers_of(iapm, sv))
}

fn markers_of(iapm: Pair, sv: Pair) -> Markers {
    match (iapm, sv) {
        (Pair::Off, Pair::On) => Markers::Installed,
        (Pair::On, Pair::Off) => Markers::Armed,
        _ => Markers::Inconsistent,
    }
}

impl SystemState {
    pub fn read(stub: &Stub) -> Result<Self> {
        let exists = |p: &str| -> Result<bool> { Ok(stub.find(Role::System, p)?.is_some()) };
        let read = |p: &str| stub.read_optional(Role::System, p, 16 << 20);
        let iapm = Pair::of(exists(IAPM)?, exists(IAPM_OFF)?);
        let sv = Pair::of(exists(SV)?, exists(SV_OFF)?);
        let marker = match iapm {
            Pair::On => read(IAPM)?,
            Pair::Off => read(IAPM_OFF)?,
            _ => None,
        };
        let app = match marker {
            Some(bytes) => plist::parse(&bytes)?
                .string_at(&["AppName"])
                .map(str::to_string),
            None => None,
        };
        let app_exists = match &app {
            Some(name) => stub.find(Role::System, name)?.is_some_and(|n| n.is_dir()),
            None => false,
        };
        let version_file = match sv {
            Pair::On => read(SV)?,
            Pair::Off => read(SV_OFF)?,
            _ => None,
        };
        let version = match version_file {
            Some(bytes) => {
                let v = plist::parse(&bytes)?;
                let field = |k: &str| v.string_at(&[k]).map(str::to_string);
                field("ProductVersion").zip(field("ProductBuildVersion"))
            }
            None => None,
        };
        let text = |b: Option<Vec<u8>>| b.map(|b| String::from_utf8_lossy(&b).into_owned());
        let mut staged = Vec::new();
        for f in [SV, PLATFORM, BOOTCACHES] {
            if exists(&format!("{f}{NEXT}"))? {
                staged.push(f);
            }
        }
        let mut native_staged = Vec::new();
        for f in NATIVE_STAGED_FILES {
            if exists(&format!("{f}{NEXT}"))? {
                native_staged.push(f);
            }
        }
        Ok(Self {
            iapm,
            sv,
            app,
            app_exists,
            // Execute-window padded Mach-O objects can exceed the metadata
            // limit. Read them without trimming their padding or variables.
            boot_bin: stub.read_optional(Role::System, BOOT_BIN, crate::boot::OBJECT_LIMIT)?,
            boot_bin_next: stub.read_optional(
                Role::System,
                &format!("{BOOT_BIN}{NEXT}"),
                crate::boot::OBJECT_LIMIT,
            )?,
            boot_macho: stub.read_optional(Role::System, BOOT_MACHO, crate::boot::OBJECT_LIMIT)?,
            boot_macho_next: stub.read_optional(
                Role::System,
                &format!("{BOOT_MACHO}{NEXT}"),
                crate::boot::OBJECT_LIMIT,
            )?,
            step2: text(read(STEP2)?),
            step2_next: text(read(&format!("{STEP2}{NEXT}"))?),
            version,
            staged,
            native_staged,
        })
    }

    pub fn markers(&self) -> Markers {
        markers_of(self.iapm, self.sv)
    }

    pub fn build(&self) -> Option<&str> {
        self.version.as_ref().map(|(_, b)| b.as_str())
    }

    /// Whether the stub's recovery marker launches the native macOS Aurora
    /// Installer (`Aurora Installer.app`) rather than legacy `Finish Installation.app`.
    pub fn is_native_installer_app(&self) -> bool {
        self.app.as_deref() == Some("Aurora Installer.app")
    }

    /// Whether any Stage 1 replacement file (legacy or native Recovery) is
    /// currently staged as a `.next` file on System.
    pub fn has_staged_stage1(&self) -> bool {
        self.boot_bin_next.is_some()
            || self.boot_macho_next.is_some()
            || self.step2_next.is_some()
            || !self.native_staged.is_empty()
    }

    /// The primary Stage 1 file on System representing the installed Stage 1:
    /// `boot.macho` on a native `Aurora Installer.app` stub when present,
    /// otherwise `boot.bin`.
    pub fn active_stage1(&self) -> Option<&[u8]> {
        if self.is_native_installer_app() && self.boot_macho.is_some() {
            self.boot_macho.as_deref()
        } else {
            self.boot_bin.as_deref().or(self.boot_macho.as_deref())
        }
    }

    /// Determine which Stage 1 file on System matches the enrolled `fuos`
    /// payload in Preboot, if any.
    pub fn enrolled_match(&self, enrolled: &crate::boot::Enrolled) -> Option<EnrolledStage1Match> {
        if self
            .boot_bin
            .as_deref()
            .is_some_and(|b| crate::hash::sha256(b) == enrolled.payload_sha256)
        {
            return Some(EnrolledStage1Match::BootBin);
        }
        if let Some(macho) = self.boot_macho.as_deref() {
            if crate::hash::sha256(macho) == enrolled.payload_sha256 {
                return Some(EnrolledStage1Match::BootMacho);
            }
            if enrolled.effective_payload_len() > macho.len() as u64
                && crate::window::expanded_sha256(macho) == Some(enrolled.payload_sha256)
            {
                return Some(EnrolledStage1Match::BootMachoExpanded);
            }
        }
        None
    }

    /// Whether the enrolled `fuos` payload matches `boot.bin` or `boot.macho`
    /// (including execute-window-expanded `boot.macho`).
    pub fn matches_enrolled(&self, enrolled: &crate::boot::Enrolled) -> bool {
        self.enrolled_match(enrolled).is_some()
    }

    fn recovery_app(&self) -> Result<&str> {
        match self.app.as_deref() {
            Some(app) if APPS.contains(&app) && self.app_exists => Ok(app),
            Some(app) => refuse!("the recovery marker names {app:?}, which is not a stub app here"),
            None => refuse!("no readable recovery marker (.IAPhysicalMedia)"),
        }
    }

    /// Check the on-disk launch path without executing any bundle content.
    /// Staging boot.bin alone also creates the app directory.
    pub fn check_launcher(&self, stub: &Stub) -> Result<()> {
        let app = self.recovery_app()?;
        let info = format!("{app}/Contents/Info.plist");
        let Some(bytes) = stub.read_optional(Role::System, &info, 1 << 20)? else {
            refuse!("{info} is missing");
        };
        let plist = plist::parse_any(&bytes)?;
        let Some(name) = plist.string_at(&["CFBundleExecutable"]) else {
            refuse!("{info} has no CFBundleExecutable");
        };
        if matches!(name, "" | "." | "..")
            || name.contains('/')
            || name.chars().any(char::is_control)
        {
            refuse!("{info} has an invalid CFBundleExecutable");
        }
        let path = format!("{app}/Contents/MacOS/{name}");
        if !stub
            .find(Role::System, &path)?
            .is_some_and(|node| node.kind == Kind::File && node.size > 0 && node.mode & 0o111 != 0)
        {
            refuse!("{path} must be a nonempty executable file");
        }
        // The standalone Aurora Installer does not use Finish Installation's script.
        if app == "Finish Installation.app" {
            self.check_app(stub)?;
            if self.step2.as_deref().is_none_or(|s| s.trim().is_empty()) {
                refuse!("{STEP2} is empty");
            }
            if self.boot_bin.as_ref().is_none_or(Vec::is_empty) {
                refuse!("{BOOT_BIN} is missing or empty");
            }
        }
        Ok(())
    }

    /// Check the app and the volume bindings used by step2.sh.
    pub fn check_app(&self, stub: &Stub) -> Result<()> {
        self.recovery_app()?;
        let Some(step2) = &self.step2 else {
            refuse!("{STEP2} is missing");
        };
        if let Some(vgid) = step2_value(step2, "VGID")
            && !vgid.eq_ignore_ascii_case(&stub.vgid_text())
        {
            refuse!(
                "step2.sh is for volume group {vgid}, not {}",
                stub.vgid_text()
            );
        }
        if let Some(preboot) = step2_value(step2, "PREBOOT")
            && !preboot.eq_ignore_ascii_case(&crate::stub::uuid_text(&stub.vol(Role::Preboot).uuid))
        {
            refuse!("step2.sh names Preboot volume {preboot}, not this container's");
        }
        Ok(())
    }
}

/// Whether iBoot can boot the stub at all, from its markers and whether a
/// Stage 1 is enrolled. A System in the installed state (SystemVersion.plist
/// visible, `.IAPhysicalMedia` disabled) with no Stage 1 is booted as full
/// macOS: the stub carries no macOS, so iBoot fails ("failed to load trust
/// cache: cryptex = os") and the Mac loops back to the picker. Such a stub must
/// be armed (awaiting Finish Installation) before anything makes it bootable.
pub fn check_bootable(markers: Markers, enrolled: bool) -> Result<()> {
    match (markers, enrolled) {
        (Markers::Armed, _) | (Markers::Installed, true) => Ok(()),
        (Markers::Installed, false) => refuse!(
            "the stub's System is in the installed state but no Stage 1 is enrolled: \
             iBoot would boot it as full macOS and fail (\"failed to load trust cache: \
             cryptex = os\"); run `aurora-stub arm-finish` first"
        ),
        (Markers::Inconsistent, _) => refuse!(
            "the stub's System markers disagree (.IAPhysicalMedia vs SystemVersion.plist); \
             fix them before anything makes the stub bootable"
        ),
    }
}

/// A `NAME="value"` assignment in step2.sh.
pub fn step2_value<'a>(script: &'a str, name: &str) -> Option<&'a str> {
    script
        .lines()
        .find_map(|l| l.strip_prefix(name)?.strip_prefix("=\"")?.strip_suffix('"'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_step2_assignments() {
        let s =
            "#!/bin/sh\nDISTRO=\"Asahi Linux\"\nVGID=\"11111111-2222-4333-8444-555555555555\"\n";
        assert_eq!(step2_value(s, "DISTRO"), Some("Asahi Linux"));
        assert_eq!(
            step2_value(s, "VGID"),
            Some("11111111-2222-4333-8444-555555555555")
        );
        assert_eq!(step2_value(s, "PREBOOT"), None);
    }

    #[test]
    fn bootable_needs_armed_or_an_enrolled_stage1() {
        assert!(check_bootable(Markers::Armed, false).is_ok());
        assert!(check_bootable(Markers::Armed, true).is_ok());
        assert!(check_bootable(Markers::Installed, true).is_ok());
        let e = check_bootable(Markers::Installed, false)
            .unwrap_err()
            .to_string();
        assert!(e.contains("arm-finish"), "{e}");
        assert!(check_bootable(Markers::Inconsistent, true).is_err());
        assert!(check_bootable(Markers::Inconsistent, false).is_err());
    }
}
