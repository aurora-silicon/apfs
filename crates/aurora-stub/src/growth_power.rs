// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Shared power checks for container growth and offline relocation.
use crate::error::{Error, Result, refuse};
use std::{fs, io, path::Path};

/// Fail-closed chassis classification from Device Tree (`/proc/device-tree/chassis-type`)
/// or SMBIOS DMI (`/sys/class/dmi/id/chassis_type`).
///
/// Only explicit battery-free profiles (`desktop`, `all-in-one`, `server`, or
/// corresponding SMBIOS desktop/server codes) return `false`. Laptops, tablets,
/// and any missing/unknown chassis return `true` so an early initramfs without
/// battery drivers loaded can never be mistaken for a desktop.
pub fn detect_chassis_requires_battery(override_chassis: Option<&str>) -> bool {
    if let Some(raw) = override_chassis {
        return !is_explicit_battery_free_dt_chassis(raw);
    }
    if let Ok(bytes) = fs::read("/proc/device-tree/chassis-type") {
        if let Ok(text) = std::str::from_utf8(&bytes) {
            return !is_explicit_battery_free_dt_chassis(text);
        }
        return true;
    }
    if let Ok(text) = fs::read_to_string("/sys/class/dmi/id/chassis_type") {
        if let Ok(code) = text.trim().parse::<u32>() {
            return !matches!(code, 3 | 4 | 6 | 7 | 13 | 17 | 23 | 35);
        }
    }
    true
}

fn is_explicit_battery_free_dt_chassis(raw: &str) -> bool {
    matches!(
        raw.strip_suffix('\0').unwrap_or(raw),
        "desktop" | "all-in-one" | "server"
    )
}

pub fn is_external_power_type(kind: &str) -> bool {
    matches!(
        kind,
        "Mains" | "USB" | "USB_DCP" | "USB_CDP" | "USB_ACA" | "USB_C" | "USB_PD" | "USB_PD_DRP"
    )
}

pub fn read_supply(path: &Path) -> io::Result<String> {
    let text = fs::read_to_string(path)?;
    let value = text.trim_matches([' ', '\t', '\r', '\n']);
    if !value.bytes().all(|b| (b' '..=b'~').contains(&b)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid power supply reading",
        ));
    }
    Ok(value.to_owned())
}

/// Strict fail-closed power gate for growth and offline relocation:
/// - Skips peripheral supplies (`scope == Device`).
/// - Rejects unrecognized host power supply types.
/// - On laptops / unknown chassis (`require_battery == true`) or whenever any
///   host `Battery` exists:
///   - Requires at least one recognized host `Battery` (absent battery or empty
///     `/sys/class/power_supply` is REFUSED — wait for battery drivers in initramfs).
///   - Requires every host `Battery` to report `present == 1` (if `present` exists,
///     rejecting `present=0` stale capacity readings), NOT `status == Discharging`,
///     and a valid integer `capacity` strictly above 50 (`51..=100`).
///   - Requires at least one host external supply (`Mains`/`USB*`) with `online == 1`.
/// - On explicit battery-free desktops (`require_battery == false` and no host
///   battery): ignore USB ports. If host Mains is present, require online Mains.
pub fn check_growth_power_in(root: &Path, require_battery: bool) -> Result<()> {
    fn optional(path: &Path) -> io::Result<Option<String>> {
        match read_supply(path) {
            Ok(v) => Ok(Some(v)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    let unreadable = |err: io::Error| {
        Error::Refused(format!(
            "cannot inspect power supply state under {}: {err}",
            root.display()
        ))
    };

    let entries = fs::read_dir(root).map_err(unreadable)?;
    let mut has_battery = false;
    let mut has_mains = false;
    let mut mains_online = false;
    let mut ac_online = false;
    let mut min_battery: Option<u8> = None;

    for entry in entries {
        let p = entry.map_err(unreadable)?.path();
        if optional(&p.join("scope"))
            .map_err(unreadable)?
            .is_some_and(|s| s.trim() == "Device")
        {
            continue;
        }
        let kind_raw = read_supply(&p.join("type")).map_err(unreadable)?;
        let kind = kind_raw.trim();
        match kind {
            "Battery" => {
                has_battery = true;
                if let Some(pres) = optional(&p.join("present")).map_err(unreadable)? {
                    if pres.trim() != "1" {
                        refuse!(
                            "host battery {} reports present={:?} (absent); refusing stale capacity reading",
                            p.display(),
                            pres.trim()
                        );
                    }
                }
                if let Some(status) = optional(&p.join("status")).map_err(unreadable)? {
                    if status.trim().eq_ignore_ascii_case("Discharging") {
                        refuse!(
                            "host battery {} is discharging; AC power must supply the system before changing storage",
                            p.display()
                        );
                    }
                }
                let cap_raw = optional(&p.join("capacity")).map_err(unreadable)?;
                let Some(cap_text) = cap_raw else {
                    refuse!(
                        "host battery {} does not report capacity; AC power and battery > 50% are required for growth",
                        p.display()
                    );
                };
                if !(1..=3).contains(&cap_text.len())
                    || !cap_text.bytes().all(|b| b.is_ascii_digit())
                {
                    refuse!(
                        "host battery {} reported invalid capacity. Check the battery before retrying",
                        p.display()
                    );
                }
                let cap: u8 = cap_text.parse().map_err(|_| {
                    Error::Refused(format!(
                        "host battery {} reported invalid capacity {:?}; AC power and battery > 50% are required",
                        p.display(),
                        cap_text.trim()
                    ))
                })?;
                if cap > 100 {
                    refuse!(
                        "host battery {} reported out-of-range capacity {cap}%; refusing storage changes",
                        p.display()
                    );
                }
                min_battery = Some(min_battery.map_or(cap, |cur| cur.min(cap)));
            }
            kind if is_external_power_type(kind) => {
                has_mains |= kind == "Mains";
                if optional(&p.join("online"))
                    .map_err(unreadable)?
                    .is_some_and(|s| s.trim() == "1")
                {
                    ac_online = true;
                    mains_online |= kind == "Mains";
                }
            }
            other => {
                refuse!(
                    "unrecognized host power supply type {:?} at {}; refusing storage changes until host power telemetry is clear",
                    other,
                    p.display()
                );
            }
        }
    }

    if require_battery || has_battery {
        if !has_battery {
            refuse!(
                "no recognized host battery found under {}; wait for battery driver telemetry before changing storage (desktop/server chassis must be identified via device tree)",
                root.display()
            );
        }
        if !ac_online {
            refuse!(
                "AC power adapter is not connected; plug in AC power (with battery > 50%) before changing storage"
            );
        }
        let cap = min_battery.unwrap_or(0);
        if cap <= 50 {
            refuse!(
                "battery capacity is {cap}% (must be strictly above 50% with AC connected before changing storage)"
            );
        }
    } else if has_mains && !mains_online {
        // A desktop's idle USB ports do not measure AC input. Only Mains does.
        refuse!("AC power supply reports offline; refusing storage changes");
    }

    Ok(())
}
