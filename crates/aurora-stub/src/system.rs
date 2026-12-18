// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The stub's System volume: Finish Installation and the two marker pairs
//! that arm it.
//!
//! recoveryOS offers the app `.IAPhysicalMedia` names when that file is
//! present and `SystemVersion.plist` is hidden (as `SystemVersion-disabled.plist`).
//! `step2.sh` reverses both when it finishes, which is the installed state.

use crate::error::{Result, refuse};
use crate::plist;
use crate::stub::{Role, Stub};

pub const BOOT_BIN: &str = "Finish Installation.app/Contents/Resources/boot.bin";
#[cfg(test)]
pub const STEP2: &str = "Finish Installation.app/Contents/Resources/step2.sh";
pub const IAPM: &str = ".IAPhysicalMedia";
pub const IAPM_OFF: &str = "IAPhysicalMedia-disabled.plist";
pub const SV: &str = "System/Library/CoreServices/SystemVersion.plist";
pub const SV_OFF: &str = "System/Library/CoreServices/SystemVersion-disabled.plist";
pub const PLATFORM: &str = "System/Library/CoreServices/PlatformSupport.plist";
pub const BOOTCACHES: &str = "usr/standalone/bootcaches.plist";

/// The suffix of a staged file.
pub const NEXT: &str = ".next";

/// Apps a stub's recovery marker may launch.
pub const APPS: [&str; 3] = [
    "Finish Installation.app",
    "Aurora Installer.app",
    "Omarchy Installer.app",
];

/// Path to `boot.bin` inside a stub app bundle (`app_name`).
pub fn boot_bin_path(app_name: &str) -> String {
    format!("{app_name}/Contents/Resources/boot.bin")
}

/// Path to `step2.sh` inside a stub app bundle (`app_name`).
pub fn step2_path(app_name: &str) -> String {
    format!("{app_name}/Contents/Resources/step2.sh")
}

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
    pub step2: Option<String>,
    pub step2_next: Option<String>,
    /// ProductVersion and ProductBuildVersion, from whichever SystemVersion
    /// is present.
    pub version: Option<(String, String)>,
    /// Version metadata staged by `update-firmware`.
    pub staged: Vec<&'static str>,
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

fn marker_app(stub: &Stub, iapm: Pair) -> Result<Option<String>> {
    let path = match iapm {
        Pair::On => IAPM,
        Pair::Off => IAPM_OFF,
        _ => return Ok(None),
    };
    let bytes = stub.read(Role::System, path, 16 << 20)?;
    Ok(plist::parse(&bytes)?.string_at(&["AppName"]).map(str::to_string))
}

/// Recheck the marker on a new device open without loading a padded object again.
pub fn check_marker_app(stub: &Stub, expected: Option<&str>) -> Result<()> {
    let Some(expected) = expected else { return Ok(()) };
    let pair = Pair::of(
        stub.find(Role::System, IAPM)?.is_some(),
        stub.find(Role::System, IAPM_OFF)?.is_some(),
    );
    let actual = marker_app(stub, pair)?;
    check_expected_name(actual.as_deref(), expected)
}

fn check_expected_name(actual: Option<&str>, expected: &str) -> Result<()> {
    if !APPS.contains(&expected) || actual != Some(expected) {
        refuse!("--app-name {expected:?} disagrees with the recovery marker {actual:?}");
    }
    Ok(())
}

impl SystemState {
    pub fn read(stub: &Stub) -> Result<Self> {
        let exists = |p: &str| -> Result<bool> { Ok(stub.find(Role::System, p)?.is_some()) };
        let read = |p: &str| stub.read_optional(Role::System, p, 16 << 20);
        let iapm = Pair::of(exists(IAPM)?, exists(IAPM_OFF)?);
        let sv = Pair::of(exists(SV)?, exists(SV_OFF)?);
        let app = marker_app(stub, iapm)?;
        // Unknown markers remain visible in inspect, but never supply a path.
        let known = app.as_deref().filter(|name| APPS.contains(name));
        let app_exists = match known {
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
        let resource = |file: &str, limit| match known {
            Some(name) => stub.read_optional(
                Role::System, &format!("{name}/Contents/Resources/{file}"), limit,
            ),
            None => Ok(None),
        };
        Ok(Self {
            iapm,
            sv,
            app_exists,
            // Padded Mach-O objects can exceed the metadata limit.
            boot_bin: resource("boot.bin", crate::boot::OBJECT_LIMIT)?,
            boot_bin_next: resource(&format!("boot.bin{NEXT}"), crate::boot::OBJECT_LIMIT)?,
            step2: text(resource("step2.sh", 16 << 20)?),
            step2_next: text(resource(&format!("step2.sh{NEXT}"), 16 << 20)?),
            app,
            version,
            staged,
        })
    }

    pub fn app_name(&self) -> Result<&str> {
        match self.app.as_deref() {
            Some(app) if APPS.contains(&app) && self.app_exists => Ok(app),
            Some(app) => refuse!("the recovery marker names {app:?}, which is not a stub app here"),
            None => refuse!("no readable recovery marker (.IAPhysicalMedia)"),
        }
    }

    pub fn expect_app(&self, expected: Option<&str>) -> Result<()> {
        if let Some(expected) = expected {
            check_expected_name(self.app.as_deref(), expected)?;
        }
        Ok(())
    }

    pub fn markers(&self) -> Markers {
        markers_of(self.iapm, self.sv)
    }

    pub fn build(&self) -> Option<&str> {
        self.version.as_ref().map(|(_, b)| b.as_str())
    }

    /// Refuse unless the recovery app is intact and belongs to this stub.
    pub fn check_app(&self, stub: &Stub) -> Result<()> {
        let app = self.app_name()?;
        let Some(step2) = &self.step2 else {
            refuse!("{} is missing", step2_path(app));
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

    #[test]
    fn app_paths_follow_configured_stub_app_name() {
        assert_eq!(boot_bin_path("Finish Installation.app"), BOOT_BIN);
        assert_eq!(step2_path("Finish Installation.app"), STEP2);
        assert_eq!(
            boot_bin_path("Aurora Installer.app"),
            "Aurora Installer.app/Contents/Resources/boot.bin"
        );
        assert_eq!(
            step2_path("Aurora Installer.app"),
            "Aurora Installer.app/Contents/Resources/step2.sh"
        );
    }
}
