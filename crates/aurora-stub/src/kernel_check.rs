// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Does a kernel's graphics driver know the stub's new firmware?
//!
//! After an upgrade to 27.2 only Aurora's driver can run the GPU. A kernel
//! that leaves the GPU to another driver (Asahi's `asahi`) would start into a
//! system without graphics, and the upgrade can't be undone after Recovery.
//! The kernel's own module table says which driver claims this Mac's GPU, so
//! no list of kernel versions is needed.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{Error, Result, refuse};

/// This driver runs a GPU only on 27.2, and names a chip once it has that
/// chip's 27.2 data. The other one, `aurora`, also drives M1 and M2 on 13.5,
/// in kernels that don't know 27.2.
const DRIVER: &str = "drm_aurora";
const MODULES: [&str; 3] = [
    "/lib/modules",
    "/usr/lib/modules",
    "/run/booted-system/kernel-modules/lib/modules",
];

/// The names the device tree gives the GPU. It sits under `/soc`, under
/// `/soc@...` (Ultra, M5 Max) or directly under the root (M4 Pro, M4 Max).
fn gpu_names(root: &Path) -> Result<Vec<String>> {
    let children = |dir: &Path| -> Result<Vec<(String, PathBuf)>> {
        let mut out = Vec::new();
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            out.push((entry.file_name().to_string_lossy().into_owned(), entry.path()));
        }
        Ok(out)
    };
    let top = children(root)?;
    let mut nodes: Vec<PathBuf> = Vec::new();
    let mut take = |entries: &[(String, PathBuf)]| {
        nodes.extend(entries.iter().filter(|(n, _)| n.starts_with("gpu@")).map(|(_, p)| p.clone()));
    };
    take(&top);
    for (name, path) in &top {
        if name == "soc" || name.starts_with("soc@") {
            take(&children(path)?);
        }
    }
    let mut names = Vec::new();
    for node in nodes {
        let raw = fs::read(node.join("compatible"))?;
        let list = raw.split(|&b| b == 0).filter_map(|n| std::str::from_utf8(n).ok());
        names.extend(list.filter(|n| !n.is_empty()).map(str::to_owned));
    }
    if names.is_empty() {
        refuse!("cannot find this Mac's GPU in the device tree");
    }
    Ok(names)
}

/// A built-in driver has no line in `modules.alias`. Give its record in
/// `modules.builtin.modinfo` (`module.alias=pattern`) the same form.
fn builtin_aliases(modinfo: &[u8]) -> String {
    modinfo
        .split(|&b| b == 0)
        .filter_map(|r| std::str::from_utf8(r).ok()?.split_once(".alias="))
        .map(|(module, pattern)| format!("alias {pattern} {module}\n"))
        .collect()
}

/// Whether the 27.2 driver claims the GPU in this `modules.alias`.
fn drives(aliases: &str, gpu: &[String]) -> bool {
    aliases.lines().any(|line| {
        let mut words = line.split_whitespace();
        let (Some("alias"), Some(pattern), Some(module)) = (words.next(), words.next(), words.next())
        else {
            return false;
        };
        module == DRIVER
            && pattern.starts_with("of:")
            && pattern
                .split_once('C')
                .is_some_and(|(_, name)| gpu.iter().any(|g| g == name))
    })
}

fn check(release: &str, what: &str, gpu: &[String], roots: &[&Path]) -> Result<()> {
    let aliases = roots.iter().find_map(|root| {
        let dir = root.join(release);
        let mut text = fs::read_to_string(dir.join("modules.alias")).ok()?;
        if let Ok(modinfo) = fs::read(dir.join("modules.builtin.modinfo")) {
            text.push('\n');
            text += &builtin_aliases(&modinfo);
        }
        Some(text)
    });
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
    let gpu = gpu_names(Path::new("/proc/device-tree"))?;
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
        let current = "alias of:N*T*Capple,agx-t6000 aurora\nalias of:N*T*Capple,agx-t8103 drm_aurora\n\
                       alias of:N*T*Capple,agx-t6000C* drm_aurora\nalias of:N*T*Capple,agx-t6000 drm_aurora\n";
        assert!(drives(current, &m1));
        // Aurora's kernels before 23 December: this driver knows 13.5 only,
        // and the other one doesn't name this chip yet.
        assert!(!drives("alias of:N*T*Capple,agx-t6000 aurora\nalias of:N*T*Capple,agx-t8122 drm_aurora\n", &m1));
        // Asahi's driver, another chip, another kind of device, nothing.
        assert!(!drives("alias of:N*T*Capple,agx-t6000 asahi\n", &m1));
        assert!(!drives("alias of:N*T*Capple,agx-t8103 drm_aurora\n", &m1));
        assert!(!drives("alias platform:apple,agx-t6000 drm_aurora\n", &m1));
        assert!(!drives("# alias of:N*T*Capple,agx-t6000 drm_aurora\nalias\n", &m1));
    }

    /// Every GPU node of the 54 open models, from the device trees of kernel
    /// 7.4.0-aurora27.
    #[test]
    fn finds_the_gpu_in_every_models_device_tree() {
        let layouts = [
            ("soc/gpu@406400000", "apple,agx-t6000,apple,agx-g13x"),
            ("soc/gpu@406400000", "apple,agx-t6001,apple,agx-g13c,apple,agx-g13s"),
            ("soc@200000000/gpu@406400000", "apple,agx-t6002,apple,agx-g13d,apple,agx-g13s"),
            ("soc/gpu@406400000", "apple,agx-t6020,apple,agx-g14x,apple,agx-g14s"),
            ("soc/gpu@406400000", "apple,agx-t6021,apple,agx-g14x,apple,agx-g14c,apple,agx-g14s"),
            ("soc@200000000/gpu@406400000", "apple,agx-t6022,apple,agx-g14x,apple,agx-g14d,apple,agx-g14s"),
            ("soc/gpu@292400000", "apple,agx-t6030,apple,agx-g15x,apple,agx-g15s"),
            ("soc/gpu@40a400000", "apple,agx-t6031"),
            ("gpu@288000000", "apple,agx-t6040"),
            ("gpu@288000000", "apple,agx-t6041"),
            ("soc@2300000000/gpu@2302600000", "apple,agx-g17c,apple,agx-g17s"),
            ("soc/gpu@2300000000", "apple,agx-g17s"),
            ("soc@2300000000/gpu@2302600000", "apple,agx-g17c,apple,agx-g17s,apple,agx-t6050"),
            ("soc/gpu@206400000", "apple,agx-t8103,apple,agx-g13g"),
            ("soc/gpu@206400000", "apple,agx-t8112,apple,agx-g14g"),
            ("soc/gpu@292400000", "apple,agx-t8122"),
            ("soc/gpu@302600000", "apple,agx-t8132"),
            ("soc/gpu@482600000", "apple,agx-t8140"),
            ("soc/gpu@582600000", "apple,agx-t8142"),
            ("soc/gpu@580000000", "apple,agx-t8152"),
        ];
        // The names our driver's own table lists.
        let ours: String = [
            "t8103", "t6000", "t6001", "t6002", "t8112", "t6020", "t6021", "t6022", "t8122", "t6030",
            "t6031", "t6032", "t6034", "t8132", "t6040", "t6041", "t8140", "t8142", "t6050", "g17s", "t8152",
        ]
        .iter()
        .map(|c| format!("alias of:N*T*Capple,agx-{c} drm_aurora\n"))
        .collect();
        let dir = std::env::temp_dir().join(format!("aurora-gpu-node-{}", std::process::id()));
        for (path, names) in layouts {
            let names: Vec<String> = names.split("apple,").skip(1).map(|n| format!("apple,{}", n.trim_end_matches(','))).collect();
            let _ = fs::remove_dir_all(&dir);
            // A tree always has other nodes, and `/soc` need not hold the GPU.
            fs::create_dir_all(dir.join("soc/serial@1")).unwrap();
            fs::create_dir_all(dir.join(path)).unwrap();
            assert!(gpu_names(&dir).is_err(), "no compatible yet");
            fs::write(dir.join(path).join("compatible"), names.join("\0") + "\0").unwrap();
            assert_eq!(gpu_names(&dir).unwrap(), names, "{path}");
            assert!(drives(&ours, &names), "{names:?}");
        }
        fs::remove_dir_all(dir.join("soc")).unwrap();
        assert!(gpu_names(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_built_in_driver_counts_too() {
        let gpu = ["apple,agx-t8103".to_string()];
        let info = b"drm_aurora.license=GPL\0drm_aurora.alias=of:N*T*Capple,agx-t8103\0asahi.alias=of:N*T*Capple,agx-t6000\0";
        assert!(drives(&builtin_aliases(info), &gpu));
        assert!(!drives(&builtin_aliases(info), &["apple,agx-t6000".to_string()]));
        assert!(!drives(&builtin_aliases(b"asahi.alias=of:N*T*Capple,agx-t8103\0"), &gpu));
    }

    #[test]
    fn checks_the_named_kernel_and_says_what_to_do() {
        let dir = std::env::temp_dir().join(format!("aurora-kernel-{}", std::process::id()));
        for (release, driver) in [("7.4.0-aurora27", "drm_aurora"), ("7.3.4-401.asahi", "asahi")] {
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

        fs::remove_dir_all(&dir).unwrap();

        assert_eq!(release_of("/boot/vmlinuz-7.4.0-aurora27\n"), Some("7.4.0-aurora27"));
        assert_eq!(release_of("/boot/Image"), None);
    }
}
