// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Explicit local Aura boot objects. The size exception is for the layout
//! emitted by Aura tools/macho_boot_object.py --execute-window only.
//! Downloaded objects and archives retain their separate limits.

use crate::error::{Result, refuse};
use crate::m1n1::PAGE;
use crate::stage1::OBJECT_LIMIT;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const HEADER: usize = 2 * PAGE;
const CODE: usize = 2 * HEADER;
const SLOT: usize = 16 << 20;
const EXEC: usize = SLOT + (2 << 20) - PAGE + (128 << 20);
const SIZE: usize = CODE + EXEC + 3 * PAGE;

pub fn read_local(path: &Path) -> Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)?;
    let meta = file.metadata()?;
    let len = meta.len();
    if !meta.is_file() || (len > OBJECT_LIMIT as u64 && len != SIZE as u64) {
        refuse!(
            "Stage 1 must be a regular file within {OBJECT_LIMIT} bytes or a configured Aura execute-window object"
        );
    }
    let mut bytes = Vec::with_capacity(len as usize);
    file.take(len + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != len {
        refuse!("Stage 1 length changed during read");
    }
    if bytes.len() > OBJECT_LIMIT && !valid_object(&bytes) {
        refuse!("invalid Aura execute-window boot object");
    }
    Ok(bytes)
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

// Only called with a complete, fixed-size header. Check every command
// boundary before reading fields and require both headers to agree.
fn code_address(header: &[u8], kind: u32) -> Option<u64> {
    if u32_at(header, 0) != 0xfeedfacf
        || u32_at(header, 4) != 0x0100000c
        || u32_at(header, 12) != kind
    {
        return None;
    }
    let mut cmds = header[32..].get(..u32_at(header, 20) as usize)?;
    let mut code = None;
    let mut entry = None;
    for _ in 0..u32_at(header, 16) {
        if cmds.len() < 8 {
            return None;
        }
        let len = u32_at(cmds, 4) as usize;
        if len < 8 || len % 8 != 0 {
            return None;
        }
        let cmd = cmds.get(..len)?;
        match u32_at(cmd, 0) {
            0x19 => {
                if len < 72 {
                    return None;
                }
                let name = cmd[8..24].split(|&b| b == 0).next()?;
                if name == b"__TEXT_BOOT_EXEC" {
                    return None;
                }
                if name == b"__TEXT_EXEC" {
                    if code.is_some()
                        || u64_at(cmd, 32) != EXEC as u64
                        || u64_at(cmd, 40) != CODE as u64
                        || u64_at(cmd, 48) != EXEC as u64
                        || u32_at(cmd, 60) != 5
                    {
                        return None;
                    }
                    code = Some(u64_at(cmd, 24));
                }
            }
            5 => {
                if len != 288 || u32_at(cmd, 8) != 6 || entry.is_some() {
                    return None;
                }
                entry = Some(u64_at(cmd, 272));
            }
            _ => {}
        }
        cmds = &cmds[len..];
    }
    if !cmds.is_empty() || entry? != code?.checked_add(0x800)? {
        return None;
    }
    code
}

fn valid_object(bytes: &[u8]) -> bool {
    if bytes.len() != SIZE || &bytes[CODE + 0x808..CODE + 0x810] != b"AURALOAD" {
        return false;
    }
    let raw = u64_at(bytes, CODE + 0x818);
    if !(PAGE as u64..=SLOT as u64).contains(&raw) || raw % PAGE as u64 != 0 {
        return false;
    }
    let Some(code) = code_address(&bytes[..HEADER], 12) else {
        return false;
    };
    let image = &bytes[CODE..CODE + raw as usize];
    code_address(&bytes[HEADER..CODE], 2) == Some(code)
        && image.windows(16).any(|s| s == b"AURORA-S1-CFG01\0")
        && crate::m1n1::variables(image).is_some_and(|v| !v.is_empty())
        && bytes[CODE + raw as usize..CODE + EXEC]
            .iter()
            .all(|&b| b == 0)
}

// Deliberately support only the direct, single-line launcher here.
// Reject ambiguous scripts instead of inferring flags from prose or comments.
fn compressed_launcher(template: &str) -> bool {
    let mut found = false;
    for line in template.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if !line.contains("kmutil configure-boot") || line.starts_with("echo ") {
            continue;
        }
        let line = line.strip_prefix("while ! ").unwrap_or(line);
        let Some(args) = line.strip_prefix("kmutil configure-boot ") else {
            return false;
        };
        let args = args.strip_suffix("; do").unwrap_or(args);
        let words: Vec<_> = args.split_whitespace().collect();
        let object = match words.as_slice() {
            ["--compress", "-v", _, "-c", file] | ["--compress", "-c", file, "-v", _] => *file,
            _ => return false,
        };
        if found
            || args.contains([';', '|', '&'])
            || !matches!(object, "boot.bin" | "\"$BOOT_BIN\"")
        {
            return false;
        }
        found = true;
    }
    found
}

pub fn check(chip: &str, bytes: &[u8], launcher: &str) -> Result<()> {
    // Offline targets expose ApChipID but no live execute-window probe.
    // Use Aura data/execute-window.json v1 (b8c198bd) for the target.
    let id = crate::tss::parse_u64(chip, "ApChipID")?;
    if matches!(id, 0x8130..=0x8fff | 0x6040..=0x6fff) {
        if !valid_object(bytes) {
            refuse!("chip {chip} requires a configured Aura Mach-O built with --execute-window");
        }
        if !compressed_launcher(launcher) {
            refuse!(
                "execute-window Stage 1 requires a direct kmutil configure-boot --compress launcher"
            );
        }
    } else if bytes.len() > OBJECT_LIMIT {
        refuse!("chip {chip} does not use the Aura execute-window layout");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_launcher_requires_compression() {
        let line = "while ! kmutil configure-boot --compress -v \"$SYS_VOL\" -c \"$BOOT_BIN\"; do";
        assert!(compressed_launcher(line));
        for bad in [
            "# kmutil configure-boot --compress",
            "echo kmutil configure-boot --compress",
            "kmutil configure-boot -c boot.bin # --compress",
            "kmutil configure-boot --compress --raw",
            "kmutil configure-boot --compress -v /Volumes/System -c other.bin",
            "kmutil configure-boot -c boot.bin; echo --compress",
        ] {
            assert!(!compressed_launcher(bad));
        }
        assert!(!compressed_launcher(&format!("{line}\n{line}")));
    }

    fn header(kind: u32, exec: usize) -> Vec<u8> {
        let mut h = vec![0u8; HEADER];
        for (at, value) in [
            (0, 0xfeedfacfu32),
            (4, 0x0100000c),
            (12, kind),
            (16, 2),
            (20, 360),
            (32, 0x19),
            (36, 72),
            (92, 5),
            (104, 5),
            (108, 288),
            (112, 6),
        ] {
            h[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        h[40..51].copy_from_slice(b"__TEXT_EXEC");
        for (at, value) in [
            (56, 0x10000u64),
            (64, exec as u64),
            (72, CODE as u64),
            (80, exec as u64),
            (376, 0x10800),
        ] {
            h[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        h
    }

    // Reproduce the sizes and layout of the J316s and J616s objects built
    // with Aura b8c198bd. Use synthetic code and an invented ESP identity.
    const SLIM_SIZE: usize = 802_816;

    fn configured_wrapper(padded: bool) -> Vec<u8> {
        use crate::m1n1::{self, Format};

        let mut raw = vec![0u8; SLIM_SIZE];
        raw[0x808..0x810].copy_from_slice(b"AURALOAD");
        let len = raw.len();
        raw[0x818..0x820].copy_from_slice(&(len as u64).to_le_bytes());
        let version = b"chosen.aurora,aura-stage1-version=1.0.0b20-179-gb8c198bd\0";
        raw[0x900..0x900 + version.len()].copy_from_slice(version);
        raw[0xa00..0xa14].copy_from_slice(b"mcc,t6040\0mcc,t6000\0");
        raw[0x1000..0x1010].copy_from_slice(b"AURORA-S1-CFG01\0");
        raw[0x1010] = 1;
        raw[len - 8..].copy_from_slice(b"STACKBOT");
        let uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let vars = [
            format!("chosen.asahi,efi-system-partition={uuid}"),
            format!("chainload={uuid};aura/stage2.bin"),
        ];
        let configured = m1n1::prepare(&raw, Format::Raw, &vars).unwrap();
        let exec = if padded { EXEC } else { len };
        let mut bytes = header(12, exec);
        bytes.extend(header(2, exec));
        bytes.extend(configured);
        bytes.resize(CODE + exec + 3 * PAGE, 0);
        bytes
    }

    fn select_local(bytes: Vec<u8>, soc: &str) -> Vec<u8> {
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("aurora-window-{}", std::process::id()));
        let mut file = std::fs::File::create_new(&path).unwrap();
        // All data after the synthetic code is zero. Leave the padding sparse.
        file.write_all(&bytes[..CODE + SLIM_SIZE]).unwrap();
        file.set_len(bytes.len() as u64).unwrap();
        drop(file);
        let selected = crate::stage1_release::resolve_custom(path.to_str().unwrap(), soc, true);
        std::fs::remove_file(path).unwrap();
        let selected = selected.unwrap();
        assert_eq!(selected.format, crate::m1n1::Format::MachO);
        assert!(selected.bytes == bytes);
        selected.bytes
    }

    #[test]
    fn configured_wrappers_follow_the_target_and_launcher() {
        let line = "kmutil configure-boot --compress -c boot.bin -v /Volumes/System";
        let plain = "kmutil configure-boot -c boot.bin -v /Volumes/System";
        let small = select_local(configured_wrapper(false), "t6000");
        assert_eq!(small.len(), 917_504);
        check("0x6000", &small, plain).unwrap();
        assert!(check("0x6040", &small, line).is_err());

        let mut padded = select_local(configured_wrapper(true), "t6040");
        assert_eq!(padded.len(), 153_190_400);
        check("0x6040", &padded, line).unwrap();
        assert!(check("0x6040", &padded, plain).is_err());
        assert!(check("0x6000", &padded, line).is_err());
        for offset in [HEADER + 40, CODE + 0x1018, CODE + EXEC - 1] {
            padded[offset] ^= 1;
            assert!(check("0x6040", &padded, line).is_err());
            padded[offset] ^= 1;
        }
    }

    #[test]
    fn header_requires_exact_executable_range_and_entry() {
        let mut h = header(12, EXEC);
        assert_eq!(code_address(&h, 12), Some(0x10000));
        assert_eq!(code_address(&h, 2), None);
        for at in [
            0, 4, 12, 16, 20, 32, 36, 40, 56, 64, 72, 80, 92, 104, 108, 112, 376,
        ] {
            h[at] ^= 1;
            assert_eq!(code_address(&h, 12), None);
            h[at] ^= 1;
        }
        h[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(code_address(&h, 12), None);
    }

    #[test]
    fn chip_boundaries_do_not_accept_a_short_wrapper() {
        for chip in ["0x6040", "0x6fff", "0x8130", "0x8132", "0x8fff"] {
            assert!(check(chip, &[0; PAGE], "kmutil configure-boot --compress").is_err());
        }
        for chip in ["0x6000", "0x603f", "0x7000", "0x812f", "0x9000"] {
            check(chip, &[0; PAGE], "").unwrap();
        }
    }
}
