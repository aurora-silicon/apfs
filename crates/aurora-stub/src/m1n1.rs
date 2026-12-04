// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The Stage 1 boot object: m1n1 (or aura) with its variables.
//!
//! m1n1 ends in a `STACKBOT` marker, and the installer appends the variables
//! Stage 1 needs after it, one per line and ended by four zero bytes: which
//! ESP is this install's and which Stage 2 to chainload from it. This is the
//! layout of asahi-installer's `m1n1.py`.

use crate::Error;

const MARKER: &[u8] = b"STACKBOT";
const VERSION: &[u8] = b"##m1n1_ver##";
const MACHO_MAGIC: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe];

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
    let at = find(object, VERSION)? + VERSION.len();
    let text = &object[at..];
    let end = text.iter().position(|&b| b == 0).unwrap_or(text.len());
    Some(String::from_utf8_lossy(&text[..end]).into_owned())
}

/// The variables after the first marker, or `None` when there is no marker.
pub fn variables(object: &[u8]) -> Option<Vec<String>> {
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

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// The object to enroll, built from `object` with the current install's
/// variables.
///
/// A raw m1n1 that ends at its marker gets `vars` appended, as the installer
/// does; a raw or Mach-O object that already carries variables must carry
/// exactly `vars`, so that the new Stage 1 still finds this install's ESP and
/// Stage 2. A raw result is padded to whole 16 KiB pages.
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
}
