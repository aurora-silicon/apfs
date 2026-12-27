// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The Stage 1 boot object: m1n1 (or aura) with its variables.
//!
//! Legacy m1n1 images end in a `STACKBOT` marker with variables appended after
//! it, one per line and ended by four zero bytes (asahi-installer's `m1n1.py`).
//! Slim aura Stage 1 images carry a fixed 260-byte `AURORA-S1-CFG01` block in
//! `.data.stage1_config` (aura's `src/stage1_config.c` and
//! `tools/fill_stage1_config.py`) instead of appending after `STACKBOT`.

use crate::Error;

const MARKER: &[u8] = b"STACKBOT";
const VERSION: &[u8] = b"##m1n1_ver##";
const AURA_VERSION: &[u8] = b"##aura_ver##";
const AURA_STAGE1_VERSION: &[u8] = b"chosen.aurora,aura-stage1-version=";
pub(crate) const MACHO_MAGIC: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe];
const AURA_SIG_TRAILER_MAGIC: &[u8] = b"AURSIGT1";
const AURA_SIG_HEADER_MAGIC: &[u8] = b"aura_sig";

const CFG_MAGIC: &[u8; 16] = b"AURORA-S1-CFG01\0";
const CFG_VERSION: u32 = 1;
const CFG_WINDOW_MAX: u32 = 99_999;
const CFG_UUID_LEN: usize = 40;
const CFG_PATH_LEN: usize = 192;
const CFG_BODY_LEN: usize = 4 + 4 + CFG_UUID_LEN + CFG_PATH_LEN;
const CFG_BLOCK_LEN: usize = 16 + CFG_BODY_LEN + 4;

/// kmutil maps a raw boot object in Apple's 16 KiB pages.
pub const PAGE: usize = 0x4000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// A raw image, enrolled with `kmutil configure-boot --raw`.
    Raw,
    /// A Mach-O object, enrolled without `--raw`.
    MachO,
}

impl Format {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "raw" => Some(Self::Raw),
            "macho" => Some(Self::MachO),
            _ => None,
        }
    }
}

pub fn version(object: &[u8]) -> Option<String> {
    if let Some(i) = find(object, VERSION) {
        let text = &object[i + VERSION.len()..];
        let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
        return Some(String::from_utf8_lossy(&text[..end]).into_owned());
    }
    let i = find(object, AURA_STAGE1_VERSION)?;
    let text = &object[i + AURA_STAGE1_VERSION.len()..];
    let end = text.iter().position(|&b| b == 0)?;
    (end > 0).then(|| String::from_utf8_lossy(&text[..end]).into_owned())
}

/// Strip an optional `AURSIGT1` signature trailer from a composed Stage 2 image.
pub fn strip_aura_sig_trailer(image: &[u8]) -> &[u8] {
    if image.len() >= 16 && &image[image.len() - 8..] == AURA_SIG_TRAILER_MAGIC {
        let raw_off = u64::from_le_bytes(
            image[image.len() - 16..image.len() - 8]
                .try_into()
                .unwrap_or([0; 8]),
        );
        if let Some(end_u64) = raw_off.checked_add(8)
            && let (Ok(off), Ok(end)) = (usize::try_from(raw_off), usize::try_from(end_u64))
            && end <= image.len() - 16
            && &image[off..end] == AURA_SIG_HEADER_MAGIC
        {
            return &image[..off];
        }
    }
    image
}

/// Extract the `##aura_ver##` version marker from a Stage 2 image, if present.
pub fn aura_stage2_version(object: &[u8]) -> Option<String> {
    let body = strip_aura_sig_trailer(object);
    let i = find(body, AURA_VERSION)?;
    let text = &body[i + AURA_VERSION.len()..];
    let limit = text.len().min(129);
    let end = text[..limit].iter().position(|&b| b == 0)?;
    if end == 0 {
        return None;
    }
    let tag = &text[..end];
    tag.iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
        .then(|| String::from_utf8_lossy(tag).into_owned())
}

/// Extract the Stage 2 version marker (`##aura_ver##`, falling back to legacy `##m1n1_ver##`).
pub fn stage2_version(object: &[u8]) -> Option<String> {
    aura_stage2_version(object).or_else(|| version(strip_aura_sig_trailer(object)))
}

/// The variables carried by `object`, from an `AURORA-S1-CFG01` in-image
/// config block when present or after the `STACKBOT` marker otherwise.
/// Returns `None` when neither is present or when an `AURORA-S1-CFG01` block
/// is malformed.
pub fn variables(object: &[u8]) -> Option<Vec<String>> {
    if find(object, CFG_MAGIC).is_some() {
        let off = find_cfg(object).ok()??;
        return match parse_cfg(&object[off..off + CFG_BLOCK_LEN]) {
            CfgState::Empty { .. } => Some(Vec::new()),
            CfgState::Filled { uuid, path } => Some(cfg_vars(&uuid, &path)),
            CfgState::Invalid(_) => None,
        };
    }
    let at = find(object, MARKER)? + MARKER.len();
    let text = &object[at..];
    let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
    Some(
        String::from_utf8_lossy(&text[..end])
            .split('\n')
            .filter(|l| !l.is_empty())
            .map(str::to_string)
            .collect(),
    )
}

/// The ESP partition UUID and the Stage 2 path a `chainload=` variable names.
pub fn chainload(vars: &[String]) -> Option<(String, String)> {
    let value = vars.iter().find_map(|v| v.strip_prefix("chainload="))?;
    let (uuid, path) = value.split_once(';')?;
    Some((uuid.to_ascii_lowercase(), path.to_string()))
}

fn esp_hint(var: &str) -> Option<&str> {
    var.strip_prefix("chosen.asahi,efi-system-partition=")
        .or_else(|| var.strip_prefix("chosen.aurora,efi-system-partition="))
}

/// Unlike a display hint, a migration needs one unambiguous destination.
/// Legacy installations can have just the chainload line.
pub fn migration_target(vars: &[String]) -> Result<(String, String), Error> {
    let mut hints = vars.iter().filter_map(|v| esp_hint(v));
    if let Some((uuid, path)) = chainload(vars)
        && vars.iter().filter(|v| v.starts_with("chainload=")).count() == 1
        && is_canonical_lower_uuid(&uuid)
        && is_valid_stage2_path(&path)
        && hints
            .next()
            .is_none_or(|hint| hint.eq_ignore_ascii_case(&uuid))
        && hints.next().is_none()
    {
        return Ok((uuid, path));
    }
    Err(Error::Refused(
        "missing or ambiguous Stage 2 partition UUID or path".into(),
    ))
}

/// A slim image stores the partition once, even when the old chainload
/// line had no separate hint. Only translate a confirmed destination.
/// Never discard other variables to fit the slim config block.
pub fn migration_vars(
    incoming: &[u8],
    vars: Vec<String>,
    enrolled: &[String],
) -> Result<Vec<String>, Error> {
    let target = migration_target(&vars)?;
    if target != migration_target(enrolled)? {
        return Err(Error::Refused(
            "the Recovery app and enrolled Stage 1 start different Stage 2 files. Check the ESP partition UUID and path".into(),
        ));
    }
    if find_cfg(incoming)?.is_none() {
        return Ok(vars);
    }
    if !vars
        .iter()
        .chain(enrolled)
        .all(|v| v.starts_with("chainload=") || esp_hint(v).is_some())
    {
        return Err(Error::Refused(
            "AURORA-S1-CFG01 cannot preserve additional boot variables".into(),
        ));
    }
    Ok(cfg_vars(&target.0, &target.1))
}

/// Early Aura Stage 1 used the Aura banner and the legacy chosen property.
/// Recognize that pair only on installed objects, never on release inputs.
pub fn installed_version(object: &[u8]) -> Option<(String, bool)> {
    if let Some(label) = version(object) {
        let aura = find(object, AURA_STAGE1_VERSION).is_some() || find(object, CFG_MAGIC).is_some();
        return Some((label, aura));
    }
    let label = aura_stage2_version(object)?;
    let property = format!("chosen.asahi,m1n1-stage1-version={label}\0");
    find(object, property.as_bytes()).map(|_| (label, true))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn cfg_vars(uuid: &str, path: &str) -> Vec<String> {
    vec![
        format!("chosen.asahi,efi-system-partition={uuid}"),
        format!("chainload={uuid};{path}"),
    ]
}

fn ieee_crc32(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn is_canonical_lower_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    b.iter().enumerate().all(|(i, &c)| match i {
        8 | 13 | 18 | 23 => c == b'-',
        _ => c.is_ascii_digit() || (b'a'..=b'f').contains(&c),
    })
}

fn is_valid_stage2_path(path: &str) -> bool {
    if path.is_empty() || path.starts_with('/') {
        return false;
    }
    if !path
        .bytes()
        .all(|c| (0x20..0x7f).contains(&c) && c != b';' && c != b'\\')
    {
        return false;
    }
    path.split('/')
        .all(|comp| !comp.is_empty() && comp != "." && comp != "..")
}

fn nul_padded_str(field: &[u8]) -> Option<&str> {
    let end = field.iter().position(|&b| b == 0)?;
    if !field[end..].iter().all(|&b| b == 0) {
        return None;
    }
    std::str::from_utf8(&field[..end]).ok()
}

enum CfgState {
    Empty { window_ms: u32 },
    Filled { uuid: String, path: String },
    Invalid(&'static str),
}

fn find_cfg(object: &[u8]) -> Result<Option<usize>, Error> {
    let Some(first) = find(object, CFG_MAGIC) else {
        return Ok(None);
    };
    if find(&object[first + CFG_MAGIC.len()..], CFG_MAGIC).is_some() {
        return Err(Error::Refused(
            "the object carries more than one AURORA-S1-CFG01 block".into(),
        ));
    }
    if first + CFG_BLOCK_LEN > object.len() {
        return Err(Error::Refused(
            "the object's AURORA-S1-CFG01 block is truncated".into(),
        ));
    }
    Ok(Some(first))
}

fn parse_cfg(block: &[u8]) -> CfgState {
    let version = u32::from_le_bytes(block[16..20].try_into().unwrap());
    if version != CFG_VERSION {
        return CfgState::Invalid("unsupported config version");
    }
    let window_ms = u32::from_le_bytes(block[20..24].try_into().unwrap());
    if window_ms > CFG_WINDOW_MAX {
        return CfgState::Invalid("proxy window out of range");
    }
    let uuid_field = &block[24..24 + CFG_UUID_LEN];
    let path_field = &block[24 + CFG_UUID_LEN..24 + CFG_UUID_LEN + CFG_PATH_LEN];
    let stored_crc = u32::from_le_bytes(block[256..260].try_into().unwrap());

    if uuid_field.iter().all(|&b| b == 0)
        && path_field.iter().all(|&b| b == 0)
        && stored_crc == 0
    {
        return CfgState::Empty { window_ms };
    }
    if stored_crc != ieee_crc32(&block[16..256]) {
        return CfgState::Invalid("CRC-32 mismatch");
    }
    let Some(uuid) = nul_padded_str(uuid_field).filter(|u| is_canonical_lower_uuid(u)) else {
        return CfgState::Invalid("invalid ESP UUID");
    };
    let Some(raw_path) = nul_padded_str(path_field) else {
        return CfgState::Invalid("invalid Stage 2 path padding");
    };
    let path = raw_path.strip_prefix(';').unwrap_or(raw_path);
    if !is_valid_stage2_path(path) {
        return CfgState::Invalid("invalid Stage 2 path");
    }
    CfgState::Filled {
        uuid: uuid.to_string(),
        path: path.to_string(),
    }
}

fn parse_cfg_target_vars(vars: &[String]) -> Result<(String, String), Error> {
    let refuse = |why: &str| Err(Error::Refused(why.into()));
    let (Some((chain_uuid, path)), Some(esp_uuid)) = (
        chainload(vars),
        vars.iter()
            .find_map(|v| v.strip_prefix("chosen.asahi,efi-system-partition=")),
    ) else {
        return refuse("AURORA-S1-CFG01 requires efi-system-partition and chainload variables");
    };
    if vars.len() != 2 || !esp_uuid.eq_ignore_ascii_case(&chain_uuid) {
        return refuse("AURORA-S1-CFG01 supports only matching efi-system-partition and chainload variables");
    }
    let uuid = esp_uuid.to_ascii_lowercase();
    if !is_canonical_lower_uuid(&uuid) {
        return refuse("ESP UUID must be canonical lowercase hex");
    }
    if !is_valid_stage2_path(&path) || path.len() + 1 >= CFG_PATH_LEN {
        return refuse("Stage 2 path is invalid or too long for AURORA-S1-CFG01");
    }
    Ok((uuid, path))
}

/// The object to enroll, built from `object` with the current install's
/// variables.
///
/// A raw m1n1 that ends at its `STACKBOT` marker gets `vars` appended, as the
/// installer does; a raw slim aura image carrying an empty `AURORA-S1-CFG01`
/// block gets that block filled in place. A raw or Mach-O object that already
/// carries variables must carry exactly `vars`, so that the new Stage 1 still
/// finds this install's ESP and Stage 2. A raw result is padded to whole
/// 16 KiB pages.
pub fn prepare(object: &[u8], format: Format, vars: &[String]) -> Result<Vec<u8>, Error> {
    let refuse = |why: String| Err(Error::Refused(why));
    let is_macho = object.starts_with(&MACHO_MAGIC);
    match format {
        Format::Raw if is_macho => {
            return refuse("the object is Mach-O; use --format macho".into());
        }
        Format::MachO if !is_macho => return refuse("the object is not a 64-bit Mach-O".into()),
        _ => {}
    }
    if let Some(off) = find_cfg(object)? {
        let mut out = match parse_cfg(&object[off..off + CFG_BLOCK_LEN]) {
            CfgState::Filled { uuid, path } => {
                let carried = cfg_vars(&uuid, &path);
                if carried != vars {
                    return refuse(format!(
                        "the object carries variables {carried:?}, but this install's are {vars:?}"
                    ));
                }
                object.to_vec()
            }
            CfgState::Empty { window_ms } => {
                if format != Format::Raw {
                    return refuse(
                        "the Mach-O object carries an unfilled AURORA-S1-CFG01 block; \
                         fill it before wrapping as Mach-O"
                            .into(),
                    );
                }
                if !object.ends_with(MARKER) || off + CFG_BLOCK_LEN > object.len() - MARKER.len() {
                    return refuse(
                        "raw AURORA-S1-CFG01 image must end at STACKBOT after the config block"
                            .into(),
                    );
                }
                let (uuid, path) = parse_cfg_target_vars(vars)?;
                let mut out = object.to_vec();
                let block = &mut out[off..off + CFG_BLOCK_LEN];
                block[16..20].copy_from_slice(&CFG_VERSION.to_le_bytes());
                block[20..24].copy_from_slice(&window_ms.to_le_bytes());
                block[24..24 + CFG_UUID_LEN].fill(0);
                block[24..24 + uuid.len()].copy_from_slice(uuid.as_bytes());
                let path_dst = &mut block[24 + CFG_UUID_LEN..24 + CFG_UUID_LEN + CFG_PATH_LEN];
                path_dst.fill(0);
                path_dst[0] = b';';
                path_dst[1..1 + path.len()].copy_from_slice(path.as_bytes());
                let crc = ieee_crc32(&block[16..256]);
                block[256..260].copy_from_slice(&crc.to_le_bytes());
                out
            }
            CfgState::Invalid(why) => {
                return refuse(format!(
                    "the object carries an invalid AURORA-S1-CFG01 block: {why}"
                ));
            }
        };
        if format == Format::Raw {
            out.resize(out.len().next_multiple_of(PAGE), 0);
        }
        return Ok(out);
    }
    let Some(carried) = variables(object) else {
        return refuse("the object has no STACKBOT variable block".into());
    };
    let mut out = if object.ends_with(MARKER) && format == Format::Raw {
        let mut out = object.to_vec();
        for v in vars {
            out.extend_from_slice(v.as_bytes());
            out.push(b'\n');
        }
        out.extend_from_slice(&[0; 4]);
        out
    } else if carried == vars {
        object.to_vec()
    } else {
        return refuse(format!(
            "the object carries variables {carried:?}, but this install's are {vars:?}"
        ));
    };
    if format == Format::Raw {
        out.resize(out.len().next_multiple_of(PAGE), 0);
    }
    Ok(out)
}

/// Whether a `step2.sh` enrolls the object in this format.
pub fn step2_enrolls(step2: &str, format: Format) -> bool {
    let Some(line) = step2.lines().find(|l| l.contains("kmutil configure-boot")) else {
        return false;
    };
    let raw = line.split_whitespace().any(|w| w == "--raw");
    raw == (format == Format::Raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars() -> Vec<String> {
        vec![
            "chosen.asahi,efi-system-partition=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
            "chainload=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee;m1n1/boot.bin".into(),
        ]
    }

    fn base() -> Vec<u8> {
        let mut m1n1 = b"code ##m1n1_ver##v1.6.1\0 more code ".to_vec();
        m1n1.resize(PAGE - MARKER.len(), 0x11);
        m1n1.extend_from_slice(MARKER);
        m1n1
    }

    #[test]
    fn builds_as_the_installer_does_and_pads() {
        let built = prepare(&base(), Format::Raw, &vars()).unwrap();
        assert_eq!(built.len(), 2 * PAGE);
        assert_eq!(variables(&built).unwrap(), vars());
        assert_eq!(version(&built).as_deref(), Some("v1.6.1"));
        let tail = &built[PAGE..];
        let text = b"chosen.asahi,efi-system-partition=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\n\
chainload=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee;m1n1/boot.bin\n\0\0\0\0";
        assert!(tail.starts_with(text));
        assert!(tail[text.len()..].iter().all(|&b| b == 0));
        assert_eq!(
            chainload(&vars()),
            Some((
                "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into(),
                "m1n1/boot.bin".into()
            ))
        );
    }

    #[test]
    fn keeps_a_built_object_only_with_this_installs_variables() {
        let built = prepare(&base(), Format::Raw, &vars()).unwrap();
        assert_eq!(prepare(&built, Format::Raw, &vars()).unwrap(), built);
        let mut other = vars();
        other[1] = "chainload=00000000-0000-0000-0000-000000000000;m1n1/boot.bin".into();
        assert!(prepare(&built, Format::Raw, &other).is_err());
        assert!(prepare(&built, Format::MachO, &vars()).is_err());
        assert!(prepare(b"no marker", Format::Raw, &vars()).is_err());
    }

    #[test]
    fn checks_the_enrollment_flags() {
        let raw = "kmutil configure-boot -c boot.bin --raw --entry-point 2048 -v \"$d\"; do";
        let macho = "kmutil configure-boot -c boot.bin -v \"$d\"; do";
        assert!(step2_enrolls(raw, Format::Raw));
        assert!(!step2_enrolls(raw, Format::MachO));
        assert!(step2_enrolls(macho, Format::MachO));
        assert!(!step2_enrolls("echo", Format::Raw));
    }

    fn cfg_block(version: u32, window_ms: u32, uuid: &[u8], path: &[u8], crc: Option<u32>) -> Vec<u8> {
        let mut block = vec![0u8; CFG_BLOCK_LEN];
        block[..16].copy_from_slice(CFG_MAGIC);
        block[16..20].copy_from_slice(&version.to_le_bytes());
        block[20..24].copy_from_slice(&window_ms.to_le_bytes());
        block[24..24 + uuid.len()].copy_from_slice(uuid);
        block[64..64 + path.len()].copy_from_slice(path);
        let c = crc.unwrap_or_else(|| ieee_crc32(&block[16..256]));
        block[256..260].copy_from_slice(&c.to_le_bytes());
        block
    }

    fn slim_raw(block: &[u8]) -> Vec<u8> {
        let mut img = b"code STACKBOT\0 chosen.aurora,aura-stage1-version=1.0.0b20-179-gb8c198bd\0".to_vec();
        img.extend_from_slice(block);
        img.resize(PAGE - MARKER.len(), 0x22);
        img.extend_from_slice(MARKER);
        img
    }

    fn slim_macho(block: &[u8]) -> Vec<u8> {
        let mut img = MACHO_MAGIC.to_vec();
        img.extend_from_slice(b" STACKBOT\0 chosen.aurora,aura-stage1-version=1.0.0b20-179-gb8c198bd\0");
        img.extend_from_slice(block);
        img.resize(PAGE, 0);
        img
    }

    #[test]
    fn migration_translates_only_the_confirmed_slim_destination() {
        let raw = slim_raw(&cfg_block(1, 0, b"", b"", Some(0)));
        let chain = vars()[1].replace("aaaaaaaa", "AAAAAAAA");
        let hint = vars()[0].replace("chosen.asahi,", "chosen.aurora,");
        let legacy = vec![chain.clone()];
        let hinted = vec![hint.clone(), chain.clone()];
        assert_eq!(
            migration_vars(&raw, legacy.clone(), &vars()).unwrap(),
            vars()
        );
        assert_eq!(
            migration_vars(&raw, hinted.clone(), &legacy).unwrap(),
            vars()
        );
        assert_eq!(
            migration_vars(&base(), legacy.clone(), &vars()).unwrap(),
            legacy
        );
        assert!(migration_vars(&raw, legacy.clone(), &["chainload=other".into()]).is_err());
        assert!(
            migration_vars(
                &raw,
                vec![hint.replace("aaaaaaaa", "00000000"), chain.clone()],
                &vars()
            )
            .is_err()
        );
        let extra = vec!["chosen.foo=1".into(), chain.clone()];
        assert!(migration_vars(&raw, legacy.clone(), &extra).is_err());
        assert!(migration_vars(&raw, extra, &vars()).is_err());
        let other = chain.replace("boot.bin", "other.bin");
        assert!(migration_vars(&raw, legacy.clone(), std::slice::from_ref(&other)).is_err());
        let other_vars = vec![vars()[0].clone(), other];
        let filled = prepare(&raw, Format::Raw, &other_vars).unwrap();
        let keep = migration_vars(&filled, legacy.clone(), &vars()).unwrap();
        assert!(prepare(&filled, Format::Raw, &keep).is_err());
        assert!(prepare(&raw, Format::Raw, &legacy).is_err());
    }

    #[test]
    fn fills_unfilled_raw_cfg01_in_place_without_growing_past_stackbot() {
        let empty = cfg_block(1, 0, b"", b"", Some(0));
        let raw = slim_raw(&empty);
        assert_eq!(variables(&raw).unwrap(), Vec::<String>::new());
        assert_eq!(version(&raw).as_deref(), Some("1.0.0b20-179-gb8c198bd"));

        let built = prepare(&raw, Format::Raw, &vars()).unwrap();
        assert_eq!(built.len(), raw.len());
        assert!(built.ends_with(MARKER));
        assert_eq!(variables(&built).unwrap(), vars());
        assert_eq!(prepare(&built, Format::Raw, &vars()).unwrap(), built);
    }

    #[test]
    fn accepts_filled_macho_cfg01_and_rejects_unfilled_or_mismatch() {
        let filled = cfg_block(
            1,
            0,
            b"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            b";m1n1/boot.bin",
            None,
        );
        let macho = slim_macho(&filled);
        assert_eq!(variables(&macho).unwrap(), vars());
        assert_eq!(prepare(&macho, Format::MachO, &vars()).unwrap(), macho);

        // Legacy filled path without leading ';' also parses.
        let filled_no_semi = cfg_block(
            1,
            0,
            b"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            b"m1n1/boot.bin",
            None,
        );
        let macho_no_semi = slim_macho(&filled_no_semi);
        assert_eq!(variables(&macho_no_semi).unwrap(), vars());

        // Mismatched variables are refused.
        let mut other = vars();
        other[1] = "chainload=aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee;aurora/stage2.bin".into();
        assert!(prepare(&macho, Format::MachO, &other).is_err());

        // Unfilled Mach-O is refused (must be filled before wrapping as Mach-O).
        let empty = cfg_block(1, 0, b"", b"", Some(0));
        let unfilled_macho = slim_macho(&empty);
        assert_eq!(variables(&unfilled_macho).unwrap(), Vec::<String>::new());
        assert!(prepare(&unfilled_macho, Format::MachO, &vars()).is_err());
    }

    #[test]
    fn rejects_corrupt_or_duplicate_cfg01_blocks() {
        // Bad CRC
        let bad_crc = cfg_block(
            1,
            0,
            b"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            b";m1n1/boot.bin",
            Some(0x1234_5678),
        );
        let img = slim_macho(&bad_crc);
        assert!(variables(&img).is_none());
        assert!(prepare(&img, Format::MachO, &vars()).is_err());

        // Bad version
        let bad_ver = cfg_block(2, 0, b"", b"", Some(0));
        assert!(variables(&slim_raw(&bad_ver)).is_none());
        assert!(prepare(&slim_raw(&bad_ver), Format::Raw, &vars()).is_err());

        // Traversal path
        let bad_path = cfg_block(
            1,
            0,
            b"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            b";../m1n1/boot.bin",
            None,
        );
        assert!(variables(&slim_macho(&bad_path)).is_none());
        assert!(prepare(&slim_macho(&bad_path), Format::MachO, &vars()).is_err());

        // Duplicate magic
        let filled = cfg_block(
            1,
            0,
            b"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            b";m1n1/boot.bin",
            None,
        );
        let mut dup = slim_macho(&filled);
        dup.extend_from_slice(&filled);
        assert!(variables(&dup).is_none());
        assert!(prepare(&dup, Format::MachO, &vars()).is_err());

        // Truncated block
        let mut trunc = MACHO_MAGIC.to_vec();
        trunc.extend_from_slice(CFG_MAGIC);
        trunc.extend_from_slice(&[0u8; 32]);
        assert!(variables(&trunc).is_none());
        assert!(prepare(&trunc, Format::MachO, &vars()).is_err());
    }
}
