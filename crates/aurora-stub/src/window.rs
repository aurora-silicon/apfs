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
// After enrolling, the launcher must leave the installing state exactly as
// the Finish Installation app does; otherwise the stub stays armed, its 1TR
// keeps offering Finish Installation and the upgrade can't be finalized.
const RESTORE_MARKERS: [&str; 2] = [
    "mv -f \"$SYS_VOL/.IAPhysicalMedia\" \"$SYS_VOL/IAPhysicalMedia-disabled.plist\"",
    "mv -f \"$SYS_VOL/System/Library/CoreServices/SystemVersion-disabled.plist\" \"$SYS_VOL/System/Library/CoreServices/SystemVersion.plist\"",
];

/// The direct launcher used when the target pads and no `--step2` is given.
pub const EXECUTE_WINDOW_STEP2: &str = include_str!("../data/step2-execute-window.sh.in");

/// The launcher to stage when the user gives no `--step2`: the shipped
/// direct launcher for a padded Mach-O on an execute-window chip, else none
/// (the stub keeps its current step2.sh).
pub fn default_step2(chip: &str, format: crate::m1n1::Format) -> Result<Option<&'static str>> {
    Ok((format == crate::m1n1::Format::MachO && pads(chip)?).then_some(EXECUTE_WINDOW_STEP2))
}

fn compressed_launcher(template: &str) -> bool {
    let mut found = false;
    let mut restored = [false; 2];
    for line in template.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        // Checks before and after a retry use the exact same pair, but
        // neither counts as the rename required after enrollment.
        if let Some(paths) = line.strip_prefix("check_marker ")
            .or_else(|| line.strip_prefix("check_restored "))
            && RESTORE_MARKERS.iter().any(|m| m.strip_prefix("mv -f ") == Some(paths))
        {
            continue;
        }
        // The built-in launcher retries only the failed rename. Previously
        // staged direct launchers use the same two commands without a loop.
        let marker = line.strip_prefix("while ! ")
            .and_then(|cmd| cmd.strip_suffix("; do")).unwrap_or(line);
        if found && let Some(i) = RESTORE_MARKERS.iter().position(|m| *m == marker) {
            if restored[i] {
                return false;
            }
            restored[i] = true;
            continue;
        }
        if line.contains("IAPhysicalMedia") || line.contains("SystemVersion") {
            // Marker edits only in the exact form, after enrollment.
            if !line.starts_with("echo ") {
                return false;
            }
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
    found && restored == [true; 2]
}

/// Whether Aura pads the boot object on this ApChipID
/// (Aura data/execute-window.json v1: 0x8130-0x8fff and 0x6040-0x6fff).
pub fn pads(chip: &str) -> Result<bool> {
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
    if pads(chip)? {
        if !valid_object(bytes) {
            refuse!("chip {chip} requires a configured Aura Mach-O built with --execute-window");
        }
        if !compressed_launcher(launcher) {
            refuse!(
                "execute-window Stage 1 requires a direct kmutil configure-boot --compress launcher that then restores the installation markers"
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

    fn with_markers(line: &str) -> String {
        format!("{line}\n{}\n{}\n", RESTORE_MARKERS[0], RESTORE_MARKERS[1])
    }

    #[test]
    fn launcher_must_leave_the_installing_state_after_enrolling() {
        let line = "while ! kmutil configure-boot --compress -v \"$SYS_VOL\" -c boot.bin; do";
        assert!(compressed_launcher(&with_markers(line)));
        // Enrolling alone leaves the stub armed (J616s, 17 December).
        assert!(!compressed_launcher(line));
        assert!(!compressed_launcher(&format!("{line}\n{}\n", RESTORE_MARKERS[0])));
        assert!(!compressed_launcher(&format!("{line}\n{}\n", RESTORE_MARKERS[1])));
        // Marker edits before enrollment, twice, or in another form are refused.
        assert!(!compressed_launcher(&format!("{}\n{}\n{line}\n", RESTORE_MARKERS[0], RESTORE_MARKERS[1])));
        assert!(!compressed_launcher(&format!("{}{}\n", with_markers(line), RESTORE_MARKERS[0])));
        assert!(!compressed_launcher(&format!(
            "{}rm -f \"$SYS_VOL/.IAPhysicalMedia\"\n",
            with_markers(line)
        )));
        // The shipped launcher passes and is what users get by default.
        assert!(compressed_launcher(EXECUTE_WINDOW_STEP2));
        for command in RESTORE_MARKERS {
            let missing = EXECUTE_WINDOW_STEP2.replace(command, "true");
            assert!(!compressed_launcher(&missing));
        }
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
        assert!(pads("0x6040").unwrap() && pads("0x8132").unwrap() && !pads("0x6000").unwrap());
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
}
