// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Resolve the owner and fallback independently. A valid macOS install
//! supplies the owner. An existing default can instead be an enrolled stub.
use crate::error::{Error, Result, refuse};
use crate::session::{Options, Session};
use crate::stub::{Role, uuid_text};
use crate::system::{Markers, SystemState};
use crate::{boot, firmware, owner};
use apfuse_core::volume::VolumeRole;
use apfuse_fs::{Container, FileDevice, Volume};
use std::path::{Path, PathBuf};
use std::sync::Arc;

type Id = [u8; 16];

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Install {
    path: PathBuf,
    group: Id,
    data: Id,
    preboot: Id,
}

#[derive(Debug)]
struct System {
    name: String,
    group: Id,
    install: Option<Install>,
    enrolled: bool,
}

#[derive(Debug, Default)]
struct Inventory {
    systems: Vec<System>,
    names: Vec<(String, Id)>,
}

#[derive(Debug, PartialEq)]
pub struct Plan {
    pub owner: Install,
    pub fallback: String,
    pub group: Id,
}

fn enrolled(path: &Path, isc: &Path, group: Id) -> Result<()> {
    let s = Session::open(
        Options {
            device: path.into(),
            container: None,
            journal: None,
            isc: Some(isc.into()),
            commit: false,
        },
        false,
    )?;
    let sys = SystemState::read(&s.stub)?;
    let Some(active) = boot::active(&s.stub, Role::Preboot)? else {
        refuse!("missing fallback boot directory");
    };
    if s.stub.vgid != group
        || !s.journal.is_empty()
        || sys.markers() != Markers::Installed
        || boot::active(&s.stub, Role::Recovery)?.as_ref() != Some(&active)
    {
        refuse!("the fallback stub has an unfinished upgrade or mismatched boot directories");
    }
    firmware::verify_paired_stage1(&s, &sys, &active, true)
}

impl Inventory {
    fn add(&mut self, path: &Path, isc: &Path, paired: &[Id]) -> Result<()> {
        let cx = Container::open(Arc::new(FileDevice::open(path, true)?))?;
        let mut data = Vec::new();
        let mut preboot = Vec::new();
        let mut systems = Vec::new();
        for (_, oid) in cx.volume_slots() {
            let sb = Volume::superblock_of(&cx, oid, cx.xid())?;
            if sb.role() == VolumeRole::PREBOOT {
                preboot.push(sb.vol_uuid);
            }
            let Some(&group) = sb.group_id() else {
                continue;
            };
            let name = std::str::from_utf8(sb.name())
                .map_err(|_| Error::Refused("invalid volume name on the startup disk".into()))?
                .to_owned();
            self.names.push((name.clone(), group));
            if sb.role() == VolumeRole::DATA {
                data.push((group, sb.vol_uuid));
            } else if sb.role() == VolumeRole::SYSTEM {
                systems.push((name, group, sb.is_sealed()));
            }
        }
        drop(cx);
        for (name, group, sealed) in systems {
            if group == [0; 16] || self.systems.iter().any(|s| s.group == group) {
                refuse!("missing or duplicate System volume group on the startup disk");
            }
            let mut install = None;
            let mut usable_stub = false;
            if sealed && paired.contains(&group) {
                let volumes: Vec<_> = data.iter().filter(|(g, _)| *g == group).collect();
                let ([(_, volume)], [pb]) = (volumes.as_slice(), preboot.as_slice()) else {
                    refuse!("cannot identify a unique Data and Preboot volume for {name:?}");
                };
                if *pb == [0; 16] || *volume == [0; 16] {
                    refuse!("missing Data or Preboot volume UUID");
                }
                install = Some(Install {
                    path: path.into(),
                    group,
                    data: *volume,
                    preboot: *pb,
                });
            } else if !sealed && paired.contains(&group) {
                // An unfamiliar or incomplete unsealed install is never a fallback.
                usable_stub = enrolled(path, isc, group).is_ok();
            }
            self.systems.push(System {
                name,
                group,
                install,
                enrolled: usable_stub,
            });
        }
        Ok(())
    }

    fn unique_name(&self, name: &str, group: Id) -> bool {
        !self
            .names
            .iter()
            .any(|(other, id)| *id != group && other.to_lowercase() == name.to_lowercase())
    }

    fn plan(
        &self,
        target: Id,
        name: &str,
        current: Id,
        requested_owner: Option<Id>,
        requested_fallback: Option<&str>,
    ) -> Result<Plan> {
        if !self.unique_name(name, target) || self.systems.iter().any(|s| s.group == target) {
            refuse!("another volume aliases the booted stub name or group");
        }
        let owners: Vec<_> = self
            .systems
            .iter()
            .filter_map(|s| s.install.as_ref())
            .filter(|i| requested_owner.is_none_or(|id| i.group == id))
            .collect();
        let [owner] = owners.as_slice() else {
            refuse!(
                "expected one sealed macOS install with paired policies. Use --owner-volume-group to select one of several"
            );
        };
        let mut choices: Vec<_> = self
            .systems
            .iter()
            .filter(|s| {
                (s.enrolled || s.install.is_some())
                    && self.unique_name(&s.name, s.group)
                    && (current == target || current == s.group)
                    && requested_fallback.is_none_or(|n| n == s.name)
            })
            .collect();
        if requested_fallback.is_none() && current == target && choices.iter().any(|s| s.enrolled) {
            choices.retain(|s| s.enrolled);
        }
        let [fallback] = choices.as_slice() else {
            refuse!(
                "cannot confirm a unique paired fallback. Use --fallback to choose a listed volume if several are eligible"
            );
        };
        Ok(Plan {
            owner: (*owner).clone(),
            fallback: fallback.name.clone(),
            group: fallback.group,
        })
    }
}

pub fn resolve(
    peers: &[PathBuf],
    args: &crate::upgrade_stub::Args,
    paired: &[Id],
    target: Id,
    name: &str,
    current: Id,
) -> Result<Plan> {
    let mut inventory = Inventory::default();
    for path in peers {
        inventory.add(path, &args.isc, paired)?;
    }
    let plan = inventory.plan(
        target,
        name,
        current,
        args.owner_volume_group,
        args.fallback.as_deref(),
    )?;
    plan.owner.verify()?;
    Ok(plan)
}

impl Install {
    fn verify(&self) -> Result<()> {
        if owner::macos_data_volume(&self.path, Some(self.group))? != (self.data, self.group) {
            refuse!("the selected macOS install changed during preflight");
        }
        Ok(())
    }

    pub fn read(&self, user: Option<Id>) -> Result<(owner::OwnerFiles, Vec<u8>, Vec<u8>)> {
        self.verify()?;
        with_preboot(&self.path, self.preboot, |mount| {
            let user = owner::choose_owner(mount, &self.group, user)?;
            let files =
                owner::OwnerFiles::read(&mount.join(uuid_text(&self.group)).join("var/db"), user)?;
            let (unlock, key) = owner::records(mount, &self.data, &self.group, &user)?;
            Ok((files, unlock, key))
        })
    }
}

#[cfg(any(target_os = "linux", test))]
fn check_mount(info: &str, device: &Path, mount: &Path, uuid: Id) -> Result<()> {
    let mut matches = info.lines().filter_map(|line| {
        let (before, after) = line.split_once(" - ")?;
        let mut fields = before.split_whitespace().skip(3);
        let root = fields.next()?;
        if Path::new(fields.next()?) != mount {
            return None;
        }
        let options = fields.next()?;
        let mut fs = after.split_whitespace();
        Some((root, options, fs.next()?, fs.next()?, fs.next()?))
    });
    let expected = format!("volume_uuid={}", uuid_text(&uuid));
    if let Some(("/", options, "apfs", source, super_options)) = matches.next()
        && matches.next().is_none()
        && Path::new(source) == device
        && ["ro", "nodev", "nosuid", "noexec"]
            .iter()
            .all(|flag| options.split(',').any(|v| v == *flag))
        && super_options
            .split(',')
            .any(|v| v.eq_ignore_ascii_case(&expected))
        && super_options.split(',').any(|v| v == "ro")
    {
        return Ok(());
    }
    refuse!("cannot verify the read-only owner Preboot mount and volume UUID")
}

#[cfg(target_os = "linux")]
fn ensure_apfs(
    registered: impl Fn() -> std::io::Result<String>,
    load: impl FnOnce() -> std::io::Result<std::process::ExitStatus>,
) -> Result<()> {
    let available = || -> Result<bool> {
        Ok(registered()?.lines().any(|line| line.split_whitespace().last() == Some("apfs")))
    };
    if available()? {
        return Ok(());
    }
    let result = load();
    if available()? {
        return Ok(());
    }
    let reason = match result {
        Ok(status) if status.success() => "succeeded but APFS is still unavailable".to_owned(),
        Ok(status) => format!("failed ({status})"),
        Err(error) => format!("could not run ({error})"),
    };
    refuse!(
        "Cannot read the owner's Preboot volume. modprobe apfs {reason}. Install the APFS driver for the running kernel or boot a kernel with APFS support, then retry."
    )
}

#[cfg(target_os = "linux")]
fn with_preboot<T>(device: &Path, uuid: Id, read: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    use std::os::unix::fs::{DirBuilderExt, FileTypeExt};
    use std::{fs, process::Command, ptr};

    if !fs::metadata(device)?.file_type().is_block_device() {
        refuse!("owner Preboot needs a physical partition");
    }
    // This is a single-command process. Confine the read-only mount to it,
    // including when an interruption prevents a clean unmount.
    // SAFETY: no pointers are needed to create the private mount namespace.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: propagation-only change on a static C path in our namespace.
    if unsafe {
        libc::mount(
            ptr::null(),
            c"/".as_ptr(),
            ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            ptr::null(),
        )
    } != 0
    {
        return Err(std::io::Error::last_os_error().into());
    }
    ensure_apfs(
        || fs::read_to_string("/proc/filesystems"),
        || Command::new("modprobe").arg("apfs").status(),
    )?;
    let mount = PathBuf::from(format!("/run/aurora-stub-preboot-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&mount)?;
    let status = Command::new("mount")
        .args(["-i", "-n", "-t", "apfs", "-o"])
        .arg(format!(
            "ro,nodev,nosuid,noexec,volume_uuid={}",
            uuid_text(&uuid)
        ))
        .arg(device)
        .arg(&mount)
        .status();
    if !status.as_ref().is_ok_and(|s| s.success()) {
        fs::remove_dir(&mount)?;
        status?;
        refuse!("could not mount the owner's Preboot volume read only by UUID");
    }
    let result = (|| {
        let info = fs::read_to_string("/proc/self/mountinfo")?;
        check_mount(&info, device, &mount, uuid)?;
        read(&mount)
    })();
    if !Command::new("umount")
        .args(["-i", "-n"])
        .arg(&mount)
        .status()?
        .success()
    {
        refuse!("could not release the owner's read-only Preboot mount");
    }
    fs::remove_dir(mount)?;
    result
}

#[cfg(not(target_os = "linux"))]
fn with_preboot<T>(_: &Path, _: Id, _: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    refuse!("automatic owner selection requires Linux")
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: Id = [1; 16];
    const MAC: Id = [2; 16];
    const ALT: Id = [3; 16];

    #[cfg(target_os = "linux")]
    #[test]
    fn owner_preboot_checks_driver_registration_before_mounting() {
        use std::os::unix::process::ExitStatusExt;
        use std::process::ExitStatus;

        let loaded = || Ok("nodev\tsysfs\n\tapfs\n".to_owned());
        ensure_apfs(loaded, || panic!("driver already available")).unwrap();
        let missing = || Ok("\tapfs_other\nnodev\tfuse.apfs\n".to_owned());
        let ready = std::cell::Cell::new(false);
        ensure_apfs(
            || if ready.get() { loaded() } else { missing() },
            || {
                ready.set(true);
                Ok(ExitStatus::from_raw(0))
            },
        ).unwrap();
        for (result, reason) in [
            (Ok(ExitStatus::from_raw(256)), "failed"),
            (Ok(ExitStatus::from_raw(0)), "succeeded but APFS is still unavailable"),
            (Err(std::io::ErrorKind::NotFound.into()), "could not run"),
        ] {
            let error = ensure_apfs(missing, || result).unwrap_err().to_string();
            assert!(error.contains(&format!("modprobe apfs {reason}")), "{error}");
            assert!(error.contains("running kernel"));
        }
    }

    #[test]
    fn requires_exact_read_only_preboot_mount() {
        let line = format!(
            "9 2 1:1 / /run/owner ro,nodev,nosuid,noexec - apfs /dev/d ro,volume_uuid={}",
            uuid_text(&MAC).to_lowercase()
        );
        let check =
            |info: &str| check_mount(info, Path::new("/dev/d"), Path::new("/run/owner"), MAC);
        check(&line).unwrap();
        for bad in [
            line.replace("ro,", "rw,"),
            line.replace("/dev/d", "/dev/e"),
            line.replace("noexec", "exec"),
            line.replace("volume_uuid=", "other="),
            line.replace(" / /run", " /folder /run"),
            format!("{line}\n{line}"),
        ] {
            assert!(check(&bad).is_err());
        }
    }

    fn inventory() -> Inventory {
        let mut inv = Inventory::default();
        for (name, group, mac, stub) in [
            ("Owner", MAC, true, false),
            ("Linux", ALT, false, true),
            ("Pending", [4; 16], false, false),
        ] {
            inv.names.push((name.into(), group));
            inv.systems.push(System {
                name: name.into(),
                group,
                install: mac.then(|| Install {
                    path: "/dev/example".into(),
                    group,
                    data: [5; 16],
                    preboot: [6; 16],
                }),
                enrolled: stub,
            });
        }
        inv
    }

    #[test]
    fn preserves_existing_default_and_prefers_enrolled_stub_for_temporary_swap() {
        let mut inv = inventory();
        for (current, expected) in [(MAC, MAC), (ALT, ALT), (TARGET, ALT)] {
            let plan = inv.plan(TARGET, "Aurora", current, None, None).unwrap();
            assert_eq!(plan.owner.group, MAC);
            assert_eq!(plan.group, expected);
        }
        assert!(
            inv.plan(TARGET, "Aurora", MAC, None, Some("Linux"))
                .is_err()
        );
        assert!(
            inv.plan(TARGET, "Aurora", TARGET, None, Some("Pending"))
                .is_err()
        );
        assert!(inv.plan(TARGET, "Aurora", [4; 16], None, None).is_err());
        inv.systems[1].enrolled = false;
        assert_eq!(
            inv.plan(TARGET, "Aurora", TARGET, None, None)
                .unwrap()
                .group,
            MAC
        );
        assert!(inv.plan(TARGET, "Aurora", ALT, None, None).is_err());
    }

    #[test]
    fn names_and_group_ids_cannot_alias_a_different_install() {
        let mut inv = inventory();
        inv.names.push(("LiNuX".into(), [7; 16]));
        assert!(inv.plan(TARGET, "Aurora", ALT, None, None).is_err());
        inv.names.push(("aUrOrA".into(), MAC));
        assert!(inv.plan(TARGET, "Aurora", MAC, None, None).is_err());
        let inv = inventory();
        assert!(inv.plan(MAC, "other", ALT, None, None).is_err());
        assert!(inv.plan(TARGET, "Aurora", MAC, Some(ALT), None).is_err());
    }

    #[test]
    fn multiple_owners_and_fallbacks_require_independent_choices() {
        let mut inv = inventory();
        let second = [4; 16];
        inv.systems[2].enrolled = true;
        assert!(inv.plan(TARGET, "Aurora", TARGET, None, None).is_err());
        assert_eq!(
            inv.plan(TARGET, "Aurora", TARGET, None, Some("Linux"))
                .unwrap()
                .group,
            ALT
        );
        inv.systems[2].enrolled = false;
        inv.systems[2].install = Some(Install {
            path: "/dev/another".into(),
            group: second,
            data: [8; 16],
            preboot: [9; 16],
        });
        assert!(
            inv.plan(TARGET, "Aurora", ALT, None, Some("Linux"))
                .is_err()
        );
        let plan = inv.plan(TARGET, "Aurora", ALT, Some(second), None).unwrap();
        assert_eq!(plan.owner.group, second);
        assert_eq!(plan.group, ALT);
    }

    #[test]
    fn unsealed_images_are_neither_owner_sources_nor_authority_to_mount() {
        let dir = owner::TestDir::new("owner-source");
        let path = dir.0.join("container");
        owner::test_macos_container(&path, &[("Other", [5; 16], MAC)]);
        let mut inv = Inventory::default();
        let isc = dir.0.join("missing");
        inv.add(&path, &isc, &[MAC]).unwrap();
        assert_eq!(inv.systems.len(), 1);
        assert!(inv.systems[0].install.is_none());
        assert!(inv.add(&path, &isc, &[MAC]).is_err());
        assert!(inv.plan(TARGET, "Aurora", TARGET, None, None).is_err());
        let mut install = Install {
            path,
            group: MAC,
            data: [5; 16],
            preboot: [6; 16],
        };
        install.verify().unwrap();
        assert!(install.read(None).is_err());
        install.data = [7; 16];
        assert!(install.verify().is_err());
    }
}
