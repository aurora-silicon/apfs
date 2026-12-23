// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Explicit local Aura boot objects. The size exception is for the layout
//! emitted by Aura tools/macho_boot_object.py --execute-window only.
//! Downloaded objects and archives retain their separate limits.

use crate::error::{Result, refuse};
use crate::hash::Sha256;
use crate::m1n1::PAGE;
use crate::stage1::OBJECT_LIMIT;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

const HEADER: usize = 2 * PAGE;
const CODE: usize = 2 * HEADER;
const SLOT: usize = 16 << 20;
const EXEC: usize = SLOT + (2 << 20) - PAGE + (128 << 20);
const SIZE: usize = CODE + EXEC + 3 * PAGE;
const RAW_ENTRY_OFFSET: u64 = 0x800;
const LOAD_HEADER_OFFSET: usize = 0x808;
/// Maximum unpadded Mach-O Stage 1 size accepted by Recovery (`Stage1Reenrollment.maximumBytes`).
pub const UNPADDED_LIMIT: usize = 64 << 20;
/// Execute window size recorded in native Recovery receipts (`ExecuteWindow.size`).
pub const EXECUTE_WINDOW_SIZE: u64 = 128 << 20;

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

pub(crate) fn valid_object(bytes: &[u8]) -> bool {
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
// After enrolling, the launcher must leave the installing state as the Finish
// Installation app does; otherwise the stub stays armed, its 1TR keeps
// offering Finish Installation and the upgrade can't be finalized.
// recoveryOS mounts the volume read-only, so bare renames fail there (K114s,
// 23 December). Only this whole block, taken from the shipped launcher, counts.
const LEAVE_START: &str = "leave_installing() {";
const LEAVE_LOOP: &str = "while ! leave_installing; do";

fn code_lines(script: &str) -> impl Iterator<Item = &str> {
    script
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
}

/// The lines of the shipped launcher that leave the installing state.
fn leave_block() -> Vec<&'static str> {
    let mut lines: Vec<_> = code_lines(EXECUTE_WINDOW_STEP2)
        .skip_while(|l| *l != LEAVE_START)
        .collect();
    // Up to the end of the retry loop: a script cut inside it enrolls and dies.
    let end = lines
        .iter()
        .position(|l| *l == LEAVE_LOOP)
        .and_then(|at| Some(at + lines[at..].iter().position(|l| *l == "done")? + 1))
        .unwrap_or(0);
    lines.truncate(end);
    lines
}

/// The direct launcher used when the target pads and no `--step2` is given.
pub const EXECUTE_WINDOW_STEP2: &str = include_str!("../data/step2-execute-window.sh.in");

/// The launcher to stage when the user gives no `--step2`: the shipped
/// direct launcher for a padded Mach-O on an execute-window chip, else none
/// (the stub keeps its current step2.sh).
pub fn default_step2(chip: &str, format: crate::m1n1::Format) -> Result<Option<&'static str>> {
    Ok((format == crate::m1n1::Format::MachO && uses_execute_window(chip)?).then_some(EXECUTE_WINDOW_STEP2))
}

fn compressed_launcher(template: &str) -> bool {
    let block = leave_block();
    let lines: Vec<_> = code_lines(template).collect();
    let mut starts = (0..lines.len()).filter(|&i| !block.is_empty() && lines[i..].starts_with(&block));
    let (Some(start), None) = (starts.next(), starts.next()) else {
        return false;
    };
    let mut found = false;
    for (i, &line) in lines.iter().enumerate() {
        if (start..start + block.len()).contains(&i) {
            // Marker edits only after enrollment.
            if !found {
                return false;
            }
            continue;
        }
        if (line.contains("IAPhysicalMedia") || line.contains("SystemVersion")) && !line.starts_with("echo ") {
            return false;
        }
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

/// Execute-window chips on which a release Stage 1, padded by this tool, was
/// enrolled in Recovery and started Linux. Add a chip only with such a run: a
/// pass on one chip says nothing about the next.
const ENROLLED_ON_HARDWARE: &[&str] = &["0x6050"];

/// Refuse to pad a release Stage 1 for a chip nobody has tried it on.
pub fn check_tried(chip: &str) -> Result<()> {
    if uses_execute_window(chip)? && !ENROLLED_ON_HARDWARE.contains(&chip) {
        refuse!(
            "upgrading Stage 1 from Linux has not been tried on this chip ({chip}) yet, so \
             nothing was changed. Update the boot loader with the Aurora Installer in macOS instead"
        );
    }
    Ok(())
}

/// Whether this chip requires a padded execute-window Mach-O Stage 1
/// (`AuraStage1Format.usesExecuteWindow` / `data/execute-window.json` v1).
pub fn uses_execute_window(chip: &str) -> Result<bool> {
    let id = crate::tss::parse_u64(chip, "ApChipID")?;
    Ok(matches!(id, 0x8130..=0x8fff | 0x6040..=0x6fff))
}

const VA_BASE: u64 = 0xFFFF_FE00_0700_4000;
const LC_SYMTAB: u32 = 0x2;
const LC_UNIXTHREAD: u32 = 0x5;
const LC_DYSYMTAB: u32 = 0xB;
const LC_SEGMENT_64: u32 = 0x19;
const LC_UUID: u32 = 0x1B;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const LC_FILESET_ENTRY: u32 = 0x8000_0035;
const PROT_R: u32 = 1;
const PROT_W: u32 = 2;
const PROT_X: u32 = 4;
const S_ATTR_INSTRUCTIONS: u32 = 0x8000_0400;
const PRIMARY_MEMBER: &[u8] = b"com.apple.kernel";

fn put32(out: &mut Vec<u8>, values: &[u32]) {
    for v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn put64(out: &mut Vec<u8>, values: &[u64]) {
    for v in values {
        out.extend_from_slice(&v.to_le_bytes());
    }
}

fn name16(out: &mut Vec<u8>, name: &str) {
    let mut field = [0u8; 16];
    field[..name.len()].copy_from_slice(name.as_bytes());
    out.extend_from_slice(&field);
}

/// A fully file-backed segment whose file offset equals its virtual offset.
fn segment(name: &str, vmaddr: u64, size: u64, prot: u32, sections: &[(&str, u64, u64, u32)]) -> Vec<u8> {
    let mut c = Vec::new();
    put32(&mut c, &[LC_SEGMENT_64, 72 + 80 * sections.len() as u32]);
    name16(&mut c, name);
    put64(&mut c, &[vmaddr, size, vmaddr - VA_BASE, size]);
    put32(&mut c, &[prot, prot, sections.len() as u32, 0]);
    for &(section, address, length, flags) in sections {
        name16(&mut c, section);
        name16(&mut c, name);
        put64(&mut c, &[address, length]);
        put32(&mut c, &[(address - VA_BASE) as u32, 0, 0, 0, flags, 0, 0, 0]);
    }
    c
}

fn header(filetype: u32, flags: u32, commands: &[Vec<u8>]) -> Vec<u8> {
    let payload: Vec<u8> = commands.concat();
    let mut h = Vec::new();
    put32(
        &mut h,
        &[0xfeedfacf, 0x0100000c, 0xC000_0002, filetype, commands.len() as u32, payload.len() as u32, flags, 0],
    );
    h.extend_from_slice(&payload);
    h
}

/// Build the configured Aura boot object for the execute window from a
/// filled raw image, as Aura `tools/macho_boot_object.py --execute-window`
/// does for a raw input: wrap it in a fileset without __TEXT_BOOT_EXEC and
/// pad __TEXT_EXEC to hold Aura's 16 MiB slot and an aligned 128 MiB window.
/// The result is byte for byte that tool's output (the padding is zeros).
pub fn wrap_execute_window(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.starts_with(&0xfeedfacfu32.to_le_bytes()) {
        refuse!("Stage 1 is already a Mach-O image; pass the raw aura.bin to pad it");
    }
    if raw.get(0x808..0x810) != Some(b"AURALOAD".as_slice()) {
        refuse!("raw image lacks Aura's load header after its entry point");
    }
    let loaded = u64_at(raw, 0x818);
    if raw.len() > SLOT || loaded > SLOT as u64 {
        refuse!("Aura does not fit the 16 MiB room kept for it in the execute window");
    }
    let identity: [u8; 16] = crate::hash::sha256(raw)[..16].try_into().unwrap();
    let text = VA_BASE;
    let kernel = VA_BASE + HEADER as u64;
    let image = VA_BASE + CODE as u64;
    let info = image + EXEC as u64;
    let data = info + PAGE as u64;
    let linkedit = data + PAGE as u64;
    let end = linkedit + PAGE as u64;
    let entry = image + 0x800;

    let prelink = crate::plist::to_xml(&crate::plist::Value::Dict(vec![
        ("KMBuildVersion".into(), crate::plist::Value::String("Aura".into())),
        ("ManagerVersion".into(), crate::plist::Value::Integer(1)),
        ("OSPrelinkInfoContainsUUIDs".into(), crate::plist::Value::Bool(true)),
        ("_PrelinkInfoDictionary".into(), crate::plist::Value::Array(vec![])),
        ("_PrelinkKCID".into(), crate::plist::Value::Data(identity.to_vec())),
    ]));
    if prelink.len() > PAGE {
        refuse!("prelink information does not fit its page");
    }
    let segments = [
        segment("__TEXT", text, HEADER as u64, PROT_R, &[]),
        segment(
            "__PRELINK_TEXT",
            kernel,
            HEADER as u64,
            PROT_R,
            &[("__text", kernel, HEADER as u64, S_ATTR_INSTRUCTIONS)],
        ),
        segment("__TEXT_EXEC", image, EXEC as u64, PROT_R | PROT_X, &[]),
        segment(
            "__PRELINK_INFO",
            info,
            PAGE as u64,
            PROT_R | PROT_W,
            &[("__info", info, prelink.len() as u64, 0)],
        ),
        segment("__DATA", data, PAGE as u64, PROT_R | PROT_W, &[]),
        segment("__LINKEDIT", linkedit, PAGE as u64, PROT_R, &[]),
    ];
    // A valid fixup table with no fixups: Aura relocates itself at entry.
    let mut fixups = Vec::new();
    let count = segments.len() as u32;
    let starts_len = 4 + 4 * count;
    put32(&mut fixups, &[0, 28, 28 + starts_len, 28 + starts_len, 0, 1, 0, count]);
    put32(&mut fixups, &vec![0; segments.len()]);

    let member_size = ((32 + PRIMARY_MEMBER.len() + 1 + 7) & !7) as u32;
    let mut member = Vec::new();
    put32(&mut member, &[LC_FILESET_ENTRY, member_size]);
    put64(&mut member, &[kernel, kernel - VA_BASE]);
    put32(&mut member, &[32, 0]);
    member.extend_from_slice(PRIMARY_MEMBER);
    member.resize(member_size as usize, 0);

    let mut uuid = Vec::new();
    put32(&mut uuid, &[LC_UUID, 24]);
    uuid.extend_from_slice(&identity);
    let mut build = Vec::new();
    put32(&mut build, &[LC_BUILD_VERSION, 24, 0, 0, 0, 0]);
    // kmutil 27.2 records x16 as kcev; point it at __TEXT_EXEC like the BootKC.
    let mut registers = [0u64; 34];
    registers[16] = image;
    registers[32] = entry;
    let mut thread = Vec::new();
    put32(&mut thread, &[LC_UNIXTHREAD, 16 + 34 * 8, 6, 0x44]);
    put64(&mut thread, &registers);
    let common = [uuid, build, thread];

    let mut chained = Vec::new();
    put32(&mut chained, &[LC_DYLD_CHAINED_FIXUPS, 16, (linkedit - VA_BASE) as u32, fixups.len() as u32]);
    let mut outer_cmds: Vec<Vec<u8>> = common.to_vec();
    outer_cmds.push(chained);
    outer_cmds.extend(segments.iter().cloned());
    outer_cmds.push(member);
    let outer = header(12, 0, &outer_cmds);

    let mut symtab = Vec::new();
    put32(&mut symtab, &[LC_SYMTAB, 24, 0, 0, 0, 0]);
    let mut dysymtab = Vec::new();
    put32(&mut dysymtab, &[LC_DYSYMTAB, 80]);
    put32(&mut dysymtab, &[0; 18]);
    let mut primary_cmds = vec![
        segment("__TEXT", kernel, HEADER as u64, PROT_R, &[]),
        segments[2].clone(),
        segments[4].clone(),
        segments[5].clone(),
        symtab,
        dysymtab,
    ];
    primary_cmds.extend(common.iter().cloned());
    let primary = header(2, 0x8020_0001, &primary_cmds);
    if outer.len() > HEADER || primary.len() > HEADER {
        refuse!("Mach-O headers do not fit their pages");
    }

    let mut out = vec![0u8; (end - VA_BASE) as usize];
    out[..outer.len()].copy_from_slice(&outer);
    out[HEADER..HEADER + primary.len()].copy_from_slice(&primary);
    out[CODE..CODE + raw.len()].copy_from_slice(raw);
    let at = (info - VA_BASE) as usize;
    out[at..at + prelink.len()].copy_from_slice(&prelink);
    let at = (linkedit - VA_BASE) as usize;
    out[at..at + fixups.len()].copy_from_slice(&fixups);
    if out.len() != SIZE || !valid_object(&out) {
        refuse!("the padded Stage 1 object failed its own layout check");
    }
    Ok(out)
}

pub fn check(chip: &str, bytes: &[u8], launcher: &str) -> Result<()> {
    // Offline targets expose ApChipID but no live execute-window probe.
    // Use Aura data/execute-window.json v1 (b8c198bd) for the target.
    if uses_execute_window(chip)? {
        if !valid_object(bytes) {
            refuse!("chip {chip} requires a configured Aura Mach-O built with --execute-window");
        }
        if !compressed_launcher(launcher) {
            refuse!(
                "execute-window Stage 1 requires a direct kmutil configure-boot --compress launcher followed by the leave_installing step of Aurora's own. upgrade-aura brings one; for other commands pass crates/aurora-stub/data/step2-execute-window.sh.in with --step2"
            );
        }
    } else if bytes.len() > OBJECT_LIMIT {
        refuse!("chip {chip} does not use the Aura execute-window layout");
    }
    Ok(())
}

#[derive(Clone, Copy, Debug)]
struct MachOSegment {
    vmaddr: u64,
    vmsize: u64,
    fileoff: u64,
    filesize: u64,
}

fn checked_u32(bytes: &[u8], at: usize) -> Option<u32> {
    let slice = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn checked_u64(bytes: &[u8], at: usize) -> Option<u64> {
    let slice = bytes.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn put_u32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put_u64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

fn seg_name(bytes: &[u8], at: usize) -> Option<String> {
    let raw = bytes.get(at..at.checked_add(16)?)?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Some(String::from_utf8_lossy(&raw[..end]).into_owned())
}

/// Validate the 64-bit arm64 Mach-O boot object layout matching
/// `aurora-installer`'s `MachOBootObject.layout`.
fn macho_layout(bytes: &[u8], file_size: u64) -> Result<(BTreeMap<String, MachOSegment>, u64)> {
    let bad = |why: &str| crate::Error::Refused(format!("invalid Mach-O Stage 1: {why}"));
    if bytes.len() < 32 {
        return Err(bad("truncated Mach-O header"));
    }
    if checked_u32(bytes, 0) != Some(0xfeed_facf) || checked_u32(bytes, 4) != Some(0x0100_000c) {
        return Err(bad("not a 64-bit arm64 Mach-O"));
    }
    let filetype = checked_u32(bytes, 12).unwrap_or(0);
    if !matches!(filetype, 2 | 12) {
        return Err(bad("unsupported Mach-O filetype"));
    }
    let ncmds = checked_u32(bytes, 16).unwrap_or(0) as usize;
    let sizeofcmds = checked_u32(bytes, 20).unwrap_or(0) as usize;
    let cmds_end = 32usize
        .checked_add(sizeofcmds)
        .filter(|&end| end <= bytes.len())
        .ok_or_else(|| bad("load commands exceed header"))?;

    let mut segments = BTreeMap::new();
    let mut entry = None;
    let mut offset = 32usize;
    for _ in 0..ncmds {
        let cmd = checked_u32(bytes, offset).ok_or_else(|| bad("malformed load command"))?;
        let len = checked_u32(bytes, offset + 4).ok_or_else(|| bad("malformed load command"))?
            as usize;
        if len < 8 || len % 8 != 0 || offset.checked_add(len).is_none_or(|e| e > cmds_end) {
            return Err(bad("malformed load command"));
        }
        if cmd == 0x19 {
            // LC_SEGMENT_64
            if len < 72 {
                return Err(bad("malformed segment"));
            }
            let name = seg_name(bytes, offset + 8).ok_or_else(|| bad("malformed segment"))?;
            if segments.contains_key(&name) {
                return Err(bad("duplicate segment"));
            }
            segments.insert(
                name,
                MachOSegment {
                    vmaddr: checked_u64(bytes, offset + 24).unwrap(),
                    vmsize: checked_u64(bytes, offset + 32).unwrap(),
                    fileoff: checked_u64(bytes, offset + 40).unwrap(),
                    filesize: checked_u64(bytes, offset + 48).unwrap(),
                },
            );
        } else if cmd == 0x5 {
            // LC_UNIXTHREAD
            if len < 16 + 34 * 8 || checked_u32(bytes, offset + 8) != Some(6) {
                return Err(bad("malformed entry thread"));
            }
            entry = checked_u64(bytes, offset + 16 + 32 * 8);
        }
        offset += len;
    }
    if offset != cmds_end {
        return Err(bad("load command sizes disagree"));
    }
    if let Some(boot) = segments.get("__TEXT_BOOT_EXEC")
        && (boot.vmsize != 0 || boot.filesize != 0)
    {
        return Err(bad("it has __TEXT_BOOT_EXEC, so iBoot would start SPTM"));
    }
    for req in ["__TEXT", "__TEXT_EXEC", "__PRELINK_INFO"] {
        if !segments.contains_key(req) {
            return Err(bad("missing required Mach-O segment"));
        }
    }
    let text = segments["__TEXT"];
    if text.fileoff != 0 {
        return Err(bad("__TEXT is not at offset 0"));
    }
    let base = text.vmaddr;
    for seg in segments.values().filter(|s| s.vmsize != 0) {
        if seg.vmaddr < base
            || seg.fileoff != seg.vmaddr - base
            || seg.filesize != seg.vmsize
            || seg.fileoff > file_size
            || seg.filesize > file_size - seg.fileoff
        {
            return Err(bad("segment is not file-backed at its virtual offset"));
        }
    }
    let code = segments["__TEXT_EXEC"];
    let Some(entry) = entry else {
        return Err(bad("missing entry point"));
    };
    if entry < code.vmaddr || entry - code.vmaddr >= code.vmsize {
        return Err(bad("entry point is outside __TEXT_EXEC"));
    }
    Ok((segments, entry))
}

/// Validate an unpadded Mach-O Stage 1 boot object (`<= 64 MiB`).
pub fn validate_unpadded_macho(object: &[u8]) -> Result<()> {
    if object.is_empty() || object.len() > UNPADDED_LIMIT {
        refuse!(
            "Mach-O Stage 1 must be non-empty and within {UNPADDED_LIMIT} bytes (got {})",
            object.len()
        );
    }
    let (segments, entry) = macho_layout(object, object.len() as u64)?;
    let code = segments["__TEXT_EXEC"];
    if entry - code.vmaddr != RAW_ENTRY_OFFSET {
        refuse!("invalid Mach-O Stage 1: does not enter at raw Stage 1 entry point");
    }
    Ok(())
}

/// Fill an unpadded Mach-O boot object `object` carrying `raw` with `filled`,
/// matching `aurora-installer`'s `MachOBootObject.fill`.
pub fn fill_macho(object: &[u8], raw: &[u8], filled: &[u8]) -> Result<Vec<u8>> {
    validate_unpadded_macho(object)?;
    let (segments, _) = macho_layout(object, object.len() as u64)?;
    let code = segments["__TEXT_EXEC"];
    if raw.is_empty() || filled.len() != raw.len() || raw.len() as u64 > code.filesize {
        refuse!("Mach-O Stage 1 does not carry this raw Stage 1");
    }
    let start = usize::try_from(code.fileoff)
        .map_err(|_| crate::Error::Refused("Mach-O __TEXT_EXEC offset overflow".into()))?;
    let end = start
        .checked_add(raw.len())
        .ok_or_else(|| crate::Error::Refused("Mach-O __TEXT_EXEC end overflow".into()))?;
    let seg_end = start
        .checked_add(code.filesize as usize)
        .ok_or_else(|| crate::Error::Refused("Mach-O __TEXT_EXEC size overflow".into()))?;
    if object.get(start..end) != Some(raw)
        || !object[end..seg_end].iter().all(|&b| b == 0)
    {
        refuse!("Mach-O Stage 1 __TEXT_EXEC does not match the paired raw Stage 1");
    }
    let mut out = object.to_vec();
    out[start..end].copy_from_slice(filled);
    Ok(out)
}

/// Extract the embedded raw Aura Stage 1 image from `__TEXT_EXEC` of a Mach-O
/// Stage 1 boot object, matching `aurora-installer`'s `MachOBootObject.extractRaw`.
pub fn extract_macho_raw(object: &[u8]) -> Result<Vec<u8>> {
    validate_unpadded_macho(object)?;
    let (segments, _) = macho_layout(object, object.len() as u64)?;
    let code = segments["__TEXT_EXEC"];
    let start = usize::try_from(code.fileoff)
        .map_err(|_| crate::Error::Refused("Mach-O __TEXT_EXEC offset overflow".into()))?;
    let len = usize::try_from(code.filesize)
        .map_err(|_| crate::Error::Refused("Mach-O __TEXT_EXEC size overflow".into()))?;
    let slice = object
        .get(start..start.checked_add(len).unwrap_or(usize::MAX))
        .ok_or_else(|| crate::Error::Refused("Mach-O __TEXT_EXEC is truncated".into()))?;
    let trailer = b"STACKBOT";
    let Some(pos) = slice.windows(trailer.len()).rposition(|w| w == trailer) else {
        refuse!("Mach-O Stage 1 has no STACKBOT trailer in __TEXT_EXEC");
    };
    let raw_end = pos + trailer.len();
    if !slice[raw_end..].iter().all(|&b| b == 0) {
        refuse!("Mach-O Stage 1 has unexpected non-zero bytes after STACKBOT");
    }
    let raw = &slice[..raw_end];
    let magic = b"AURORA-S1-CFG01\0";
    let block_len = magic.len() + 244;
    let Some(first) = raw.windows(magic.len()).position(|w| w == magic) else {
        refuse!("Mach-O Stage 1 has no AURORA-S1-CFG01 block");
    };
    if raw[first + magic.len()..]
        .windows(magic.len())
        .any(|w| w == magic)
        || first + block_len + trailer.len() > raw.len()
        || raw.get(first + magic.len()..first + magic.len() + 4) != Some(&[1, 0, 0, 0])
    {
        refuse!("Mach-O Stage 1 has an invalid AURORA-S1-CFG01 block");
    }
    Ok(raw.to_vec())
}

fn expand_parts(object: &[u8]) -> Option<(Vec<u8>, u64, &[u8], u64)> {
    let (segments, _) = macho_layout(object, object.len() as u64).ok()?;
    let code = segments["__TEXT_EXEC"];
    let start = usize::try_from(code.fileoff).ok()?;
    let load_hdr = start.checked_add(LOAD_HEADER_OFFSET)?;
    if object.get(load_hdr..load_hdr.checked_add(8)?)? != b"AURALOAD" {
        return None;
    }
    let load_size = checked_u64(object, start.checked_add(LOAD_HEADER_OFFSET + 16)?)?;
    if load_size > SLOT as u64 || code.vmsize > SLOT as u64 {
        return None;
    }
    let code_size = EXEC as u64;
    let growth = code_size.checked_sub(code.vmsize)?;
    let code_end = code.vmaddr.checked_add(code.vmsize)?;
    let file_end = code.fileoff.checked_add(code.filesize)?;
    if file_end % PAGE as u64 != 0 || code.vmaddr % PAGE as u64 != 0 {
        return None;
    }
    let file_end_usize = usize::try_from(file_end).ok()?;
    if file_end_usize > object.len() {
        return None;
    }

    let moved32 = |off: u32| -> Option<u32> {
        u32::try_from(u64::from(off).checked_add(growth)?).ok()
    };

    let mut head = object[..file_end_usize].to_vec();
    let tail = &object[file_end_usize..];
    let total_size = u64::try_from(head.len()).ok()?
        .checked_add(growth)?
        .checked_add(u64::try_from(tail.len()).ok()?)?;

    let mut headers = vec![0usize];
    let mut seen = BTreeSet::new();
    let mut idx = 0usize;
    while idx < headers.len() {
        let hdr = headers[idx];
        idx += 1;
        if !seen.insert(hdr) {
            return None;
        }
        if checked_u32(&head, hdr)? != 0xfeed_facf {
            return None;
        }
        let ncmds = checked_u32(&head, hdr.checked_add(16)?)? as usize;
        let mut offset = hdr.checked_add(32)?;
        for _ in 0..ncmds {
            let cmd = checked_u32(&head, offset)?;
            let len = checked_u32(&head, offset.checked_add(4)?)? as usize;
            if len < 8 || offset.checked_add(len)? > head.len() {
                return None;
            }
            match cmd {
                0x19 => {
                    // LC_SEGMENT_64
                    if len < 72 {
                        return None;
                    }
                    let vmaddr = checked_u64(&head, offset + 24)?;
                    let vmsize = checked_u64(&head, offset + 32)?;
                    let name = seg_name(&head, offset + 8)?;
                    if name == "__TEXT_EXEC" {
                        if vmaddr != code.vmaddr || vmsize != code.vmsize {
                            return None;
                        }
                        put_u64(&mut head, offset + 32, code_size);
                        put_u64(&mut head, offset + 48, code_size);
                    } else if vmaddr >= code_end {
                        put_u64(&mut head, offset + 24, vmaddr.checked_add(growth)?);
                        let fo = checked_u64(&head, offset + 40)?;
                        put_u64(&mut head, offset + 40, fo.checked_add(growth)?);
                        let nsects = checked_u32(&head, offset + 64)? as usize;
                        if len != 72usize.checked_add(80usize.checked_mul(nsects)?)? {
                            return None;
                        }
                        for s in 0..nsects {
                            let entry = offset + 72 + 80 * s;
                            let saddr = checked_u64(&head, entry + 32)?;
                            put_u64(&mut head, entry + 32, saddr.checked_add(growth)?);
                            let soff = checked_u32(&head, entry + 48)?;
                            if soff != 0 {
                                put_u32(&mut head, entry + 48, moved32(soff)?);
                            }
                        }
                    } else if vmaddr.checked_add(vmsize)? > code.vmaddr {
                        return None;
                    }
                }
                0x8000_0034 => {
                    // LC_DYLD_CHAINED_FIXUPS
                    let data = checked_u32(&head, offset + 8)?;
                    let data_usize = data as usize;
                    let starts_rel = checked_u32(object, data_usize.checked_add(4)?)? as usize;
                    let starts = data_usize.checked_add(starts_rel)?;
                    let seg_count = checked_u32(object, starts)? as usize;
                    for seg in 0..seg_count {
                        let slot = starts.checked_add(4usize.checked_add(4usize.checked_mul(seg)?)?)?;
                        if checked_u32(object, slot)? != 0 {
                            return None;
                        }
                    }
                    if u64::from(data) >= file_end {
                        put_u32(&mut head, offset + 8, moved32(data)?);
                    }
                }
                0x8000_0035 => {
                    // LC_FILESET_ENTRY
                    let entry_vm = checked_u64(&head, offset + 8)?;
                    let entry_fo = checked_u64(&head, offset + 16)?;
                    if entry_vm >= code.vmaddr || entry_fo >= code.fileoff {
                        return None;
                    }
                    headers.push(usize::try_from(entry_fo).ok()?);
                }
                0x2 | 0xb => {
                    // LC_SYMTAB, LC_DYSYMTAB
                    if !head[offset + 8..offset + len].iter().all(|&b| b == 0) {
                        return None;
                    }
                }
                0x5 | 0x1b | 0x32 => {
                    // LC_UNIXTHREAD, LC_UUID, LC_BUILD_VERSION
                }
                _ => return None,
            }
            offset += len;
        }
    }

    macho_layout(&head, total_size).ok()?;
    Some((head, growth, tail, total_size))
}

/// Compute the SHA-256 and total byte size of `object` after applying
/// `aurora-installer`'s `MachOBootObject.expandExecuteWindow` (128 MiB execute
/// window), streaming the zero padding without allocating ~153 MiB.
pub fn expanded_sha256_and_size(object: &[u8]) -> Option<([u8; 32], u64)> {
    let (head, growth, tail, total_size) = expand_parts(object)?;
    let mut hasher = Sha256::new();
    hasher.update(&head);
    let zeros = [0u8; 64 << 10];
    let mut rem = growth;
    while rem > 0 {
        let chunk = usize::try_from(rem.min(zeros.len() as u64)).unwrap();
        hasher.update(&zeros[..chunk]);
        rem -= chunk as u64;
    }
    hasher.update(tail);
    Some((hasher.finish(), total_size))
}

pub fn expanded_sha256(object: &[u8]) -> Option<[u8; 32]> {
    expanded_sha256_and_size(object).map(|(sha, _)| sha)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Local check against Aura's own tools: AURA_RAW = a release aura.bin,
    // AURA_PADDED = tools/macho_boot_object.py --execute-window output for
    // the same image filled by tools/fill_stage1_config.py.
    #[test]
    #[ignore]
    fn release_image_pads_like_aura_tools() {
        let raw = std::fs::read(std::env::var("AURA_RAW").unwrap()).unwrap();
        let want = std::fs::read(std::env::var("AURA_PADDED").unwrap()).unwrap();
        let vars = crate::m1n1::variables(&want[CODE..CODE + raw.len()]).unwrap();
        let filled = crate::m1n1::prepare(&raw, crate::m1n1::Format::Raw, &vars).unwrap();
        let got = wrap_execute_window(&filled).unwrap();
        assert_eq!(got.len(), want.len());
        assert!(got == want, "first difference at {:?}", got.iter().zip(&want).position(|(a, b)| a != b));
    }

    /// `line` opens a retry loop, as in the shipped launcher.
    fn with_markers(line: &str) -> String {
        format!("{line}\nread x\ndone\n{}\n", leave_block().join("\n"))
    }

    #[test]
    fn only_tried_chips_get_a_padded_release() {
        check_tried("0x6050").unwrap();
        // No execute window: nothing to pad, nothing to refuse.
        for chip in ["0x8103", "0x6000", "0x8112", "0x8122"] {
            check_tried(chip).unwrap();
        }
        for chip in ["0x8132", "0x8140", "0x8142", "0x6040", "0x6041", "0x6051"] {
            let e = check_tried(chip).unwrap_err().to_string();
            assert!(e.contains(chip) && e.contains("nothing was changed"), "{e}");
        }
    }

    #[test]
    fn launcher_must_leave_the_installing_state_after_enrolling() {
        let line = "while ! kmutil configure-boot --compress -v \"$SYS_VOL\" -c boot.bin; do";
        assert!(compressed_launcher(&with_markers(line)));
        let sound = std::process::Command::new("sh").args(["-nc", &with_markers(line)]).status().unwrap();
        assert!(sound.success());
        // A launcher cut off anywhere before the end of the step is refused.
        let shipped: Vec<_> = EXECUTE_WINDOW_STEP2.lines().collect();
        let end = shipped.iter().rposition(|l| *l == "done").unwrap();
        for cut in 0..end {
            assert!(!compressed_launcher(&shipped[..=cut].join("\n")), "{}", shipped[cut]);
        }
        // Enrolling alone leaves the stub armed (J616s, 17 December).
        assert!(!compressed_launcher(line));
        // So do bare renames: recoveryOS mounts the volume read-only.
        let renames: Vec<_> = leave_block()
            .into_iter()
            .filter_map(|l| l.strip_suffix(" || return 1"))
            .filter(|l| l.starts_with("mv -f "))
            .collect();
        assert_eq!(renames.len(), 2);
        assert!(!compressed_launcher(&format!("{line}\n{}\n", renames.join("\n"))));
        // Each line of the step counts, above all the remount.
        let block = leave_block();
        assert_eq!(block[1], "mount -u -w \"$SYS_VOL\" || return 1");
        for skip in 0..block.len() {
            let mut cut = block.clone();
            cut.remove(skip);
            assert!(!compressed_launcher(&format!("{line}\n{}\n", cut.join("\n"))), "{}", block[skip]);
        }
        // Before enrollment, twice, or with other marker edits: refused.
        assert!(!compressed_launcher(&format!("{}\n{line}\n", block.join("\n"))));
        assert!(!compressed_launcher(&format!("{}{}\n", with_markers(line), block.join("\n"))));
        assert!(!compressed_launcher(&format!(
            "{}rm -f \"$SYS_VOL/.IAPhysicalMedia\"\n",
            with_markers(line)
        )));
        // The shipped launcher passes and is what users get by default.
        assert!(compressed_launcher(EXECUTE_WINDOW_STEP2));
        assert!(EXECUTE_WINDOW_STEP2.contains("bputil -nc -v \"$VGID\""));
        // Pairing is read like the installer's enrolment gate, never by substring.
        assert!(EXECUTE_WINDOW_STEP2.contains(r#"if (pairing == "Paired" && env == "one true recoveryos") print "paired""#));
        assert!(EXECUTE_WINDOW_STEP2.contains("if (current > 1 || count != 1) exit 1"));
        assert!(!EXECUTE_WINDOW_STEP2.contains("/: Paired/"));
        use crate::m1n1::Format;
        assert_eq!(default_step2("0x6040", Format::MachO).unwrap(), Some(EXECUTE_WINDOW_STEP2));
        assert_eq!(default_step2("0x8132", Format::MachO).unwrap(), Some(EXECUTE_WINDOW_STEP2));
        assert_eq!(default_step2("0x6000", Format::MachO).unwrap(), None);
        assert_eq!(default_step2("0x6040", Format::Raw).unwrap(), None);
    }

    #[derive(Clone, Copy, PartialEq)]
    pub(crate) enum Fault {
        None,
        /// The volume can't be made writable.
        Mount,
        /// The second rename fails.
        SecondMv,
        /// `mv` reports success and does nothing.
        IdleMv,
    }

    /// Runs a launcher against a volume that starts read-only, as
    /// recoveryOS mounts it. Returns its output and the commands it ran.
    /// `renamed`: how many markers an earlier try already renamed. `fault`:
    /// what goes wrong. `real`: mount the volume read-only for real (needs
    /// user namespaces) instead of a failing `mv`.
    pub(crate) fn run_launcher(name: &str, script: &str, renamed: u8, fault: Fault, real: bool) -> (std::path::PathBuf, String, String) {
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("aurora-stub-launcher-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (vol, bin) = (dir.join("My Linux"), dir.join("bin"));
        let app = vol.join("Finish Installation.app/Contents/Resources");
        let core = vol.join("System/Library/CoreServices");
        for d in [&app, &core, &bin] {
            std::fs::create_dir_all(d).unwrap();
        }
        let first = if renamed > 0 { "IAPhysicalMedia-disabled.plist" } else { ".IAPhysicalMedia" };
        std::fs::write(vol.join(first), "app").unwrap();
        let second = if renamed > 1 { "SystemVersion.plist" } else { "SystemVersion-disabled.plist" };
        std::fs::write(core.join(second), "version").unwrap();
        std::fs::write(app.join("step2.sh"), script.replace("##DISTRO##", "Test Linux")).unwrap();
        let log = "echo \"${0##*/} $*\" >> \"$T/log\"\n";
        let remount = match (fault != Fault::Mount, real) {
            (false, _) => "exit 1",
            (true, false) => ": > \"$T/rw\"",
            (true, true) => "[ \"$1 $2\" = \"-u -w\" ] && exec \"$REAL_MOUNT\" -o remount,bind,rw \"$3\"",
        };
        let mv = if fault == Fault::SecondMv {
            "case \"$2\" in *SystemVersion*) exit 1 ;; esac\nexec \"$REAL_MV\" \"$@\""
        } else if fault == Fault::IdleMv {
            "exit 0"
        } else if real {
            "exec \"$REAL_MV\" \"$@\""
        } else {
            "[ -e \"$T/rw\" ] || { echo \"mv: Read-only file system\" >&2; exit 1; }\nexec \"$REAL_MV\" \"$@\""
        };
        for (tool, body) in [
            ("bputil", "[ \"$1\" = -d ] && printf 'Current OS environment: One True recoveryOS\\nOS Pairing Status: Paired\\n'\nexit 0"),
            ("kmutil", "exit 0"),
            ("mount", remount),
            ("mv", mv),
            ("sleep", "exit 0"),
            ("reboot", "exit 0"),
            ("shutdown", "exit 0"),
        ] {
            let path = bin.join(tool);
            std::fs::write(&path, format!("#!/bin/sh\n{log}{body}\n")).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let find = |tool: &str| {
            std::env::split_paths(&std::env::var_os("PATH").unwrap())
                .map(|d| d.join(tool))
                .find(|p| p.is_file())
                .unwrap_or_else(|| panic!("no {tool}"))
        };
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
        let mut cmd = if real {
            let mut c = std::process::Command::new("unshare");
            c.args(["-rm", "sh", "-ec"]).arg(
                "\"$REAL_MOUNT\" --bind \"$T/My Linux\" \"$T/My Linux\"; \"$REAL_MOUNT\" -o remount,bind,ro \"$T/My Linux\"\n\
                 if touch \"$T/My Linux/probe\" 2>/dev/null; then echo NOT READ-ONLY; exit 9; fi\n\
                 PATH=\"$T/bin:$PATH\" sh \"$T/My Linux/Finish Installation.app/Contents/Resources/step2.sh\"",
            );
            c
        } else {
            let mut c = std::process::Command::new("sh");
            c.arg(app.join("step2.sh")).env("PATH", path);
            c
        };
        let mut child = cmd
            .env("T", &dir)
            .env("REAL_MV", find("mv"))
            .env("REAL_MOUNT", if real { find("mount") } else { "/nonexistent".into() })
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::inherit())
            .spawn()
            .unwrap();
        // One more try, then give up.
        let _ = child.stdin.take().unwrap().write_all(b"\nr\n");
        let out = child.wait_with_output().unwrap();
        let log = std::fs::read_to_string(dir.join("log")).unwrap_or_default();
        (dir, String::from_utf8_lossy(&out.stdout).into_owned(), log)
    }

    pub(crate) fn assert_finished((dir, out, log): (std::path::PathBuf, String, String)) {
        let vol = dir.join("My Linux");
        let core = vol.join("System/Library/CoreServices");
        assert!(out.contains("Done. Restarting into Test Linux."), "{out}\n{log}");
        assert!(!vol.join(".IAPhysicalMedia").exists() && !core.join("SystemVersion-disabled.plist").exists());
        assert_eq!(std::fs::read(vol.join("IAPhysicalMedia-disabled.plist")).unwrap(), b"app");
        assert_eq!(std::fs::read(core.join("SystemVersion.plist")).unwrap(), b"version");
        let at = |what: &str| log.lines().position(|l| l.starts_with(what)).unwrap_or_else(|| panic!("no {what}: {log}"));
        assert!(at("kmutil configure-boot ") < at("mount -u -w ") && log.lines().position(|l| l.starts_with("mv -f ")).is_none_or(|mv| at("mount -u -w ") < mv));
        assert_eq!(log.lines().filter(|l| *l == "reboot ").count(), 1, "{log}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn launcher_finishes_on_a_read_only_volume() {
        assert_finished(run_launcher("ro", EXECUTE_WINDOW_STEP2, 0, Fault::None, false));
        // An earlier try stopped between the two renames.
        assert_finished(run_launcher("half", EXECUTE_WINDOW_STEP2, 1, Fault::None, false));
        assert_finished(run_launcher("again", EXECUTE_WINDOW_STEP2, 2, Fault::None, false));
    }

    /// The same on a real read-only mount: `cargo test -- --ignored real_read_only`.
    #[test]
    #[ignore = "needs unprivileged user namespaces"]
    fn launcher_finishes_on_a_real_read_only_mount() {
        assert_finished(run_launcher("real", EXECUTE_WINDOW_STEP2, 0, Fault::None, true));
        assert_finished(run_launcher("real-half", EXECUTE_WINDOW_STEP2, 1, Fault::None, true));
    }

    #[test]
    fn launcher_never_reports_success_while_the_stub_is_armed() {
        for (name, fault) in [("mount", Fault::Mount), ("second", Fault::SecondMv), ("idle", Fault::IdleMv)] {
            let (dir, out, log) = run_launcher(name, EXECUTE_WINDOW_STEP2, 0, fault, false);
            assert!(!out.contains("Done.") && out.contains("still marked as being installed"), "{name}: {out}");
            assert!(dir.join("My Linux/System/Library/CoreServices/SystemVersion-disabled.plist").exists());
            // Tried twice, then restarted because the user asked for it.
            assert_eq!(log.lines().filter(|l| l.starts_with("mount ")).count(), 2, "{name}: {log}");
            assert_eq!(log.lines().filter(|l| *l == "reboot ").count(), 1, "{name}: {log}");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn direct_launcher_requires_compression() {
        let line = "while ! kmutil configure-boot --compress -v \"$SYS_VOL\" -c \"$BOOT_BIN\"; do";
        assert!(compressed_launcher(&with_markers(line)));
        for bad in [
            "# kmutil configure-boot --compress",
            "echo kmutil configure-boot --compress",
            "kmutil configure-boot -c boot.bin # --compress",
            "kmutil configure-boot --compress --raw",
            "kmutil configure-boot --compress -v /Volumes/System -c other.bin",
            "kmutil configure-boot -c boot.bin; echo --compress",
        ] {
            assert!(!compressed_launcher(&with_markers(bad)));
        }
        assert!(!compressed_launcher(&with_markers(&format!("{line}\n{line}"))));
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

    #[test]
    fn raw_release_images_are_wrapped_for_the_window() {
        let configured = configured_wrapper(true);
        let filled = &configured[CODE..CODE + SLIM_SIZE];
        let padded = wrap_execute_window(filled).unwrap();
        assert_eq!(padded.len(), 153_190_400);
        assert!(valid_object(&padded));
        let line = &with_markers("kmutil configure-boot --compress -c boot.bin -v /Volumes/System");
        check("0x6040", &padded, line).unwrap();
        assert_eq!(&padded[CODE..CODE + SLIM_SIZE], filled);
        assert!(padded[CODE + SLIM_SIZE..CODE + EXEC].iter().all(|&b| b == 0));
        // An unfilled image, a Mach-O and an oversized image are refused.
        let mut raw = filled.to_vec();
        raw[0x1010..0x1100].fill(0);
        raw[0x1010] = 1;
        assert!(wrap_execute_window(&raw).is_err());
        assert!(wrap_execute_window(&padded).is_err());
        let mut big = filled.to_vec();
        big.resize(SLOT + PAGE, 0);
        assert!(wrap_execute_window(&big).is_err());
        assert!(uses_execute_window("0x6040").unwrap() && uses_execute_window("0x8132").unwrap() && !uses_execute_window("0x6000").unwrap());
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
        let line = &with_markers("kmutil configure-boot --compress -c boot.bin -v /Volumes/System");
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

    #[test]
    fn fill_extract_and_expand_macho_match_native_installer_layout() {
        use crate::m1n1::{self, Format};

        let mut raw = vec![0u8; 0x18000];
        let raw_len = raw.len();
        raw[0x808..0x810].copy_from_slice(b"AURALOAD");
        raw[0x810..0x814].copy_from_slice(&1u32.to_le_bytes());
        raw[0x814..0x818].copy_from_slice(&1u32.to_le_bytes());
        raw[0x818..0x820].copy_from_slice(&(raw_len as u64).to_le_bytes());
        let ver = b"chosen.aurora,aura-stage1-version=1.0.0b23\0";
        raw[0x900..0x900 + ver.len()].copy_from_slice(ver);
        raw[0x1000..0x1010].copy_from_slice(b"AURORA-S1-CFG01\0");
        raw[0x1010..0x1014].copy_from_slice(&1u32.to_le_bytes());
        raw[raw_len - 8..].copy_from_slice(b"STACKBOT");

        let unfilled_macho = build_test_aura_macho(&raw);
        validate_unpadded_macho(&unfilled_macho).unwrap();
        assert_eq!(extract_macho_raw(&unfilled_macho).unwrap(), raw);

        let uuid = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
        let vars = [
            format!("chosen.asahi,efi-system-partition={uuid}"),
            format!("chainload={uuid};m1n1/boot-ctxr.bin"),
        ];
        let filled_raw = m1n1::prepare(&raw, Format::Raw, &vars).unwrap();
        let filled_macho = fill_macho(&unfilled_macho, &raw, &filled_raw).unwrap();
        assert_eq!(extract_macho_raw(&filled_macho).unwrap(), filled_raw);
        assert_eq!(m1n1::variables(&filled_macho).unwrap(), vars);
        assert_eq!(m1n1::version(&filled_macho).as_deref(), Some("1.0.0b23"));

        // Mismatched raw refused.
        let mut wrong_raw = raw.clone();
        wrong_raw[0x900] ^= 1;
        assert!(fill_macho(&unfilled_macho, &wrong_raw, &filled_raw).is_err());

        // Execute-window streaming hash matches exact expected total size and
        // fails closed when fixups or non-zero padding corrupt the object.
        let (exp_sha, exp_size) = expanded_sha256_and_size(&filled_macho).unwrap();
        assert_eq!(exp_size, SIZE as u64);
        assert_ne!(exp_sha, crate::hash::sha256(&filled_macho));

        let mut bad_fixup = filled_macho.clone();
        let linkedit = 0x10000 + raw.len() + 0x8000;
        // Set segment 2 fixup offset to non-zero (word index 10 in fixup table).
        bad_fixup[linkedit + 40..linkedit + 44].copy_from_slice(&1u32.to_le_bytes());
        assert!(expanded_sha256_and_size(&bad_fixup).is_none());
    }
}

/// Build a realistic Mach-O boot object matching `aura`'s `macho_boot_object.py`
/// and `aurora-installer`'s `MachOBootObjectCheck.auraObject(raw:)`.
#[cfg(test)]
pub(crate) fn build_test_aura_macho(raw: &[u8]) -> Vec<u8> {
    const BASE: u64 = 0xffff_fe00_0700_4000;
    fn cmd_seg(name: &str, offset: u64, size: u64, section: Option<(&str, u64)>) -> Vec<u8> {
        let mut out = Vec::new();
        let cmd_len: u32 = if section.is_some() { 72 + 80 } else { 72 };
        out.extend_from_slice(&0x19u32.to_le_bytes());
        out.extend_from_slice(&cmd_len.to_le_bytes());
        let mut n = [0u8; 16];
        n[..name.len()].copy_from_slice(name.as_bytes());
        out.extend_from_slice(&n);
        out.extend_from_slice(&(BASE + offset).to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&u32::from(section.is_some()).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        if let Some((sec_name, sec_size)) = section {
            let mut sn = [0u8; 16];
            sn[..sec_name.len()].copy_from_slice(sec_name.as_bytes());
            out.extend_from_slice(&sn);
            out.extend_from_slice(&n);
            out.extend_from_slice(&(BASE + offset).to_le_bytes());
            out.extend_from_slice(&sec_size.to_le_bytes());
            out.extend_from_slice(&(offset as u32).to_le_bytes());
            out.extend_from_slice(&[0u8; 28]);
        }
        out
    }
    fn hdr(filetype: u32, cmds: &[Vec<u8>]) -> Vec<u8> {
        let payload: Vec<u8> = cmds.iter().flat_map(|c| c.iter().copied()).collect();
        let mut out = Vec::new();
        out.extend_from_slice(&0xfeed_facfu32.to_le_bytes());
        out.extend_from_slice(&0x0100_000cu32.to_le_bytes());
        out.extend_from_slice(&0xc000_0002u32.to_le_bytes());
        out.extend_from_slice(&filetype.to_le_bytes());
        out.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
        out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&payload);
        out
    }

    let size = raw.len() as u64;
    let info = 0x10000 + size;
    let data = info + 0x4000;
    let linkedit = data + 0x4000;

    let mut thread = Vec::new();
    thread.extend_from_slice(&5u32.to_le_bytes());
    thread.extend_from_slice(&(16u32 + 34 * 8).to_le_bytes());
    thread.extend_from_slice(&6u32.to_le_bytes());
    thread.extend_from_slice(&0x44u32.to_le_bytes());
    let mut regs = [0u64; 34];
    regs[16] = BASE + 0x10000;
    regs[32] = BASE + 0x10800;
    for r in regs {
        thread.extend_from_slice(&r.to_le_bytes());
    }
    let mut uuid_cmd = Vec::new();
    uuid_cmd.extend_from_slice(&0x1bu32.to_le_bytes());
    uuid_cmd.extend_from_slice(&24u32.to_le_bytes());
    uuid_cmd.extend_from_slice(&[0x5au8; 16]);
    let mut build_cmd = Vec::new();
    build_cmd.extend_from_slice(&0x32u32.to_le_bytes());
    build_cmd.extend_from_slice(&24u32.to_le_bytes());
    build_cmd.extend_from_slice(&[0u8; 16]);
    let code = cmd_seg("__TEXT_EXEC", 0x10000, size, None);
    let data_seg = cmd_seg("__DATA", data, 0x4000, None);
    let linkedit_seg = cmd_seg("__LINKEDIT", linkedit, 0x4000, None);
    let mut member = b"com.apple.kernel".to_vec();
    member.extend_from_slice(&[0u8; 8]);
    let mut fileset = Vec::new();
    fileset.extend_from_slice(&0x8000_0035u32.to_le_bytes());
    fileset.extend_from_slice(&(32 + member.len() as u32).to_le_bytes());
    fileset.extend_from_slice(&(BASE + 0x8000).to_le_bytes());
    fileset.extend_from_slice(&0x8000u64.to_le_bytes());
    fileset.extend_from_slice(&32u32.to_le_bytes());
    fileset.extend_from_slice(&0u32.to_le_bytes());
    fileset.extend_from_slice(&member);
    let mut fixups = Vec::new();
    fixups.extend_from_slice(&0x8000_0034u32.to_le_bytes());
    fixups.extend_from_slice(&16u32.to_le_bytes());
    fixups.extend_from_slice(&(linkedit as u32).to_le_bytes());
    fixups.extend_from_slice(&56u32.to_le_bytes());

    let outer = hdr(
        12,
        &[
            uuid_cmd.clone(),
            build_cmd.clone(),
            thread.clone(),
            fixups,
            cmd_seg("__TEXT", 0, 0x8000, None),
            cmd_seg("__PRELINK_TEXT", 0x8000, 0x8000, Some(("__text", 0x8000))),
            code.clone(),
            cmd_seg("__PRELINK_INFO", info, 0x4000, Some(("__info", 0x20))),
            data_seg.clone(),
            linkedit_seg.clone(),
            fileset,
        ],
    );
    let mut symtab = vec![0u8; 24];
    symtab[..4].copy_from_slice(&2u32.to_le_bytes());
    symtab[4..8].copy_from_slice(&24u32.to_le_bytes());
    let mut dysymtab = vec![0u8; 80];
    dysymtab[..4].copy_from_slice(&0xbu32.to_le_bytes());
    dysymtab[4..8].copy_from_slice(&80u32.to_le_bytes());
    let primary = hdr(
        2,
        &[
            cmd_seg("__TEXT", 0x8000, 0x8000, None),
            code,
            data_seg,
            linkedit_seg,
            symtab,
            dysymtab,
            uuid_cmd,
            build_cmd,
            thread,
        ],
    );
    let mut out = vec![0u8; (linkedit + 0x4000) as usize];
    out[..outer.len()].copy_from_slice(&outer);
    out[0x8000..0x8000 + primary.len()].copy_from_slice(&primary);
    out[0x10000..0x10000 + raw.len()].copy_from_slice(raw);
    out[info as usize..info as usize + 4].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
    let table: [u32; 14] = [0, 28, 56, 56, 0, 1, 0, 6, 0, 0, 0, 0, 0, 0];
    for (i, word) in table.iter().enumerate() {
        out[linkedit as usize + i * 4..linkedit as usize + (i + 1) * 4]
            .copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// Encode the execute-window expansion of `object` as a valid LZFSE stream
/// (raw `bvx-` blocks for `head`/`tail` + a `bvxn` LZVN zero-run block for
/// the zero padding + `bvx$`), returning `(compressed_bytes, total_size)`.
#[cfg(test)]
pub(crate) fn test_expand_macho_lzfse(object: &[u8]) -> (Vec<u8>, u64) {
    let (head, growth, tail, total_size) = expand_parts(object).expect("expandable Mach-O");
    let growth_u32 = u32::try_from(growth).expect("growth fits in u32");
    assert!(growth >= 4);
    let mut lzvn = Vec::with_capacity((growth as usize / 271) * 2 + 24);
    // 1 literal 0x00, then 3-byte match at distance 1 (sets dist = 1).
    lzvn.extend_from_slice(&[0xe1, 0x00, 0x00, 0x01]);
    let mut rem = growth as usize - 4;
    while rem >= 271 {
        lzvn.extend_from_slice(&[0xf0, 0xff]);
        rem -= 271;
    }
    if rem >= 16 {
        lzvn.extend_from_slice(&[0xf0, (rem - 16) as u8]);
    } else if rem > 0 {
        lzvn.push(0xf0 | (rem as u8));
    }
    // End-of-stream opcode (8 bytes).
    lzvn.extend_from_slice(&[0x06, 0, 0, 0, 0, 0, 0, 0]);

    let mut out = Vec::with_capacity(head.len() + tail.len() + lzvn.len() + 32);
    out.extend_from_slice(b"bvx-");
    out.extend_from_slice(&(head.len() as u32).to_le_bytes());
    out.extend_from_slice(&head);
    out.extend_from_slice(b"bvxn");
    out.extend_from_slice(&growth_u32.to_le_bytes());
    out.extend_from_slice(&(lzvn.len() as u32).to_le_bytes());
    out.extend_from_slice(&lzvn);
    out.extend_from_slice(b"bvx-");
    out.extend_from_slice(&(tail.len() as u32).to_le_bytes());
    out.extend_from_slice(tail);
    out.extend_from_slice(b"bvx$");
    (out, total_size)
}
