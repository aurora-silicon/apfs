// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Does a kernel's graphics driver know the stub's new firmware?
//!
//! After an upgrade to 27.2 only Aurora's driver can run the GPU. A kernel
//! that leaves the GPU to another driver (Asahi's `asahi`) would start into a
//! system without graphics, and the upgrade can't be undone after Recovery.
//! The kernel's own module table says which driver claims this Mac's GPU, so
//! no list of kernel versions is needed.

use std::fs;
use std::path::Path;
use std::process::Command;

use crate::error::{Error, Result, refuse};

const DRIVERS: [&str; 2] = ["aurora", "drm_aurora"];
const MODULES: [&str; 3] = [
    "/lib/modules",
    "/usr/lib/modules",
    "/run/booted-system/kernel-modules/lib/modules",
];

/// The names the device tree gives the GPU.
fn gpu_names(soc: &Path) -> Result<Vec<String>> {
    for entry in fs::read_dir(soc)? {
        let entry = entry?;
        if !entry.file_name().to_string_lossy().starts_with("gpu@") {
            continue;
        }
        let names: Vec<String> = fs::read(entry.path().join("compatible"))?
            .split(|&b| b == 0)
            .filter_map(|n| std::str::from_utf8(n).ok().filter(|n| !n.is_empty()))
            .map(str::to_owned)
            .collect();
        if !names.is_empty() {
            return Ok(names);
        }
    }
    refuse!("cannot find this Mac's GPU in the device tree")
}

/// Whether one of Aurora's drivers claims the GPU in this `modules.alias`.
fn drives(aliases: &str, gpu: &[String]) -> bool {
    aliases.lines().any(|line| {
        let mut words = line.split_whitespace();
        let (Some("alias"), Some(pattern), Some(module)) = (words.next(), words.next(), words.next())
        else {
            return false;
        };
        DRIVERS.contains(&module)
            && pattern.starts_with("of:")
            && pattern
                .split_once('C')
                .is_some_and(|(_, name)| gpu.iter().any(|g| g == name))
    })
}

fn check(release: &str, what: &str, gpu: &[String], roots: &[&Path]) -> Result<()> {
    let aliases = roots
        .iter()
        .find_map(|root| fs::read_to_string(root.join(release).join("modules.alias")).ok());
    let Some(aliases) = aliases else {
        refuse!("cannot check {what} {release}: its modules are not installed. Nothing was changed");
    };
    if !drives(&aliases, gpu) {
        refuse!(
            "{what} {release} has no graphics support for macOS 27.2 firmware on this Mac. Update \
             your system, restart into the Aurora kernel, then run this again. Nothing was changed"
        );
    }
    Ok(())
}

/// The release in a kernel path such as `/boot/vmlinuz-7.4.0-aurora27`.
fn release_of(path: &str) -> Option<&str> {
    let name = path.trim().rsplit('/').next()?;
    name.strip_prefix("vmlinuz-").filter(|r| !r.is_empty())
}

/// Refuse unless the running kernel, and the one started by default where
/// that can be asked, can run this Mac's graphics on 27.2.
pub fn require() -> Result<()> {
    let gpu = gpu_names(Path::new("/proc/device-tree/soc"))?;
    let roots = MODULES.map(Path::new);
    let running = fs::read_to_string("/proc/sys/kernel/osrelease")
        .map_err(|e| Error::Refused(format!("cannot read the running kernel's version: {e}")))?;
    let running = running.trim();
    check(running, "the running kernel", &gpu, &roots)?;
    let default = Command::new("grubby")
        .arg("--default-kernel")
        .output()
        .ok()
        .filter(|out| out.status.success())
        .and_then(|out| release_of(&String::from_utf8_lossy(&out.stdout)).map(str::to_owned));
    if let Some(default) = default.filter(|d| d != running) {
        check(&default, "the kernel started by default,", &gpu, &roots)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_auroras_driver_for_this_gpu_counts() {
        let m1 = ["apple,agx-t6000".to_string(), "apple,agx-g13x".into()];
        let aurora = "alias of:N*T*Capple,agx-t8103 aurora\nalias of:N*T*Capple,agx-t6000C* aurora\n\
                      alias of:N*T*Capple,agx-t6000 aurora\n";
        assert!(drives(aurora, &m1));
        assert!(drives("alias of:N*T*Capple,agx-t6000 drm_aurora\n", &m1));
        // Asahi's driver, another chip, another kind of device, nothing.
        assert!(!drives("alias of:N*T*Capple,agx-t6000 asahi\n", &m1));
        assert!(!drives("alias of:N*T*Capple,agx-t8103 aurora\n", &m1));
        assert!(!drives("alias platform:apple,agx-t6000 aurora\n", &m1));
        assert!(!drives("# alias of:N*T*Capple,agx-t6000 aurora\nalias\n", &m1));
    }

    #[test]
    fn checks_the_named_kernel_and_says_what_to_do() {
        let dir = std::env::temp_dir().join(format!("aurora-kernel-{}", std::process::id()));
        for (release, driver) in [("7.4.0-aurora27", "aurora"), ("7.3.4-401.asahi", "asahi")] {
            fs::create_dir_all(dir.join(release)).unwrap();
            fs::write(
                dir.join(release).join("modules.alias"),
                format!("alias of:N*T*Capple,agx-t8103 {driver}\n"),
            )
            .unwrap();
        }
        let gpu = ["apple,agx-t8103".to_string()];
        let missing = dir.join("none");
        let roots = [missing.as_path(), dir.as_path()];
        check("7.4.0-aurora27", "the running kernel", &gpu, &roots).unwrap();
        let why = check("7.3.4-401.asahi", "the running kernel", &gpu, &roots).unwrap_err().to_string();
        assert!(why.contains("restart into the Aurora kernel") && why.contains("Nothing was changed"));
        assert!(check("6.0", "the running kernel", &gpu, &roots).is_err());

        let node = dir.join("soc/gpu@406400000");
        assert!(gpu_names(&dir).is_err());
        fs::create_dir_all(&node).unwrap();
        fs::write(node.join("compatible"), b"apple,agx-t6000\0apple,agx-g13x\0").unwrap();
        assert_eq!(gpu_names(&dir.join("soc")).unwrap(), ["apple,agx-t6000", "apple,agx-g13x"]);
        fs::remove_dir_all(&dir).unwrap();

        assert_eq!(release_of("/boot/vmlinuz-7.4.0-aurora27\n"), Some("7.4.0-aurora27"));
        assert_eq!(release_of("/boot/Image"), None);
    }
}
