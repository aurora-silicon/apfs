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
    // Aura data/execute-window.json, version 1.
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

    #[test]
    fn header_requires_exact_executable_range_and_entry() {
        let mut h = vec![0u8; HEADER];
        for (at, value) in [
            (0, 0xfeedfacfu32),
            (4, 0x0100000c),
            (12, 12),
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
            (64, EXEC as u64),
            (72, CODE as u64),
            (80, EXEC as u64),
            (376, 0x10800),
        ] {
            h[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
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
