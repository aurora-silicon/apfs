// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Verified Stage 1 Aura release resolution, checksum verification, format
//! detection, and anti-downgrade checks for `aurora-stub upgrade-stub`.
//!
//! Supports:
//! - Direct local Stage 1 binaries (`aura.bin` / `aura-boot.macho`) with
//!   optional `--stage1-sha256 <hex>` verification.
//! - Local or HTTPS `.zip` release archives verified against an expected outer
//!   archive SHA-256 and inner member SHA-256.
//! - Named release channel versions (`latest` or a tag such as `v1.0.0b21`)
//!   resolved from a JSON release manifest (`--stage1-manifest <path|url>`).
//! - Anti-downgrade refusal: refuses to replace a newer already-enrolled Stage 1
//!   (e.g., slim `1.0.0b20-179-gb8c198bd`) with an older release channel build
//!   (e.g., `v1.0.0b18` or `v1.0.0b20`) unless `--allow-downgrade`.

use std::path::Path;

use crate::error::{Error, Result, refuse};
use crate::hash::{hex, parse_hex, sha256};
use crate::json::{self, Value};
use crate::m1n1::{self, Format};
use crate::source;
use crate::stage1::OBJECT_LIMIT;
use crate::zip::Archive;

const MACHO_MAGIC: [u8; 4] = [0xcf, 0xfa, 0xed, 0xfe];
/// Maximum Stage 1 release archive size read into memory (64 MiB).
const ARCHIVE_LIMIT: u64 = 64 << 20;

/// A resolved and cryptographically verified Stage 1 payload ready to prepare
/// with the target stub's variables.
#[derive(Clone, Debug)]
pub struct ResolvedStage1 {
    pub bytes: Vec<u8>,
    /// Paired Mach-O boot object (`aura-boot.macho`) when the resolved release
    /// archive or directory provides one alongside raw `aura.bin`.
    pub macho_bytes: Option<Vec<u8>>,
    pub format: Format,
    #[allow(dead_code)]
    pub sha256: [u8; 32],
    pub version: Option<String>,
    pub source_label: String,
    pub verified_digest: bool,
}

/// Inputs describing where to obtain the Stage 1 Aura payload.
#[derive(Clone, Debug, Default)]
pub struct Stage1Spec {
    /// Local path, HTTPS URL, or release tag / `"latest"`.
    pub spec: String,
    /// Optional explicit format override (`raw` or `macho`). Auto-detected if `None`.
    pub format: Option<Format>,
    /// Optional expected SHA-256 hex digest of the Stage 1 binary (or zip archive).
    pub expected_sha256: Option<String>,
    /// Optional release channel manifest JSON path (for tag / `"latest"` resolution).
    pub manifest: Option<std::path::PathBuf>,
    /// Allow unverified URLs (dev override only).
    pub allow_unqualified: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ChannelEntry {
    tag: String,
    fallback_version: String,
    url: String,
    archive_sha256: Option<[u8; 32]>,
    member: String,
    member_sha256: [u8; 32],
    member_size: Option<usize>,
    format: Format,
}

/// Resolve and verify the Stage 1 Aura binary according to `spec`.
pub fn resolve(spec: &Stage1Spec) -> Result<ResolvedStage1> {
    let target = spec.spec.trim();
    if target.is_empty() {
        refuse!("--stage1 must not be empty");
    }

    let expected_override = match &spec.expected_sha256 {
        Some(h) => Some(parse_sha256_hex(h, "--stage1-sha256")?),
        None => None,
    };

    // 1. Local path on disk (raw binary, Mach-O, or .zip release archive).
    let local_path = Path::new(target);
    // Reserve the channel selector even if the working directory has a file
    // named latest. An explicit ./latest remains a local path.
    let latest = target.eq_ignore_ascii_case("latest");
    // Likewise a release tag (v1.0.0b20) names a release, never a file in
    // the working directory; ./v1.0.0b20 does.
    let tag = !custom_path(target) && parse_aura_version(target).is_some();
    if !latest && !tag && !target.contains("://") && local_path.exists() {
        return resolve_local_path(local_path, spec.format, expected_override);
    }

    // 2. Direct HTTPS URL (must carry an expected SHA-256 unless dev override).
    if target.starts_with("https://") {
        if expected_override.is_none() && !spec.allow_unqualified {
            refuse!(
                "refusing unverified Stage 1 URL {target}: pass --stage1-sha256 <hex> or use --stage1-manifest"
            );
        }
        return resolve_remote_url(target, spec.format, expected_override, None);
    }

    if target.contains("://") {
        refuse!("unsupported Stage 1 URL scheme in {target:?} (only https:// is allowed)");
    }

    // 3. Release channel tag (`latest` or `v1.0.0bXX`) via `--stage1-manifest`.
    let Some(manifest_path) = &spec.manifest else {
        if latest {
            refuse!("the latest Stage 1 needs a trusted --stage1-manifest <path> or an explicit --stage1 <path> override");
        }
        refuse!(
            "Stage 1 {target:?} is not an existing local file; pass --stage1-manifest <path> to resolve a release channel version, or pass a local aura.bin/zip path"
        );
    };
    let text = std::fs::read_to_string(manifest_path)?;
    let entry = lookup_channel_entry(&text, target, spec.format)?;
    let expected_member = entry.member_sha256;
    if expected_override.is_some_and(|hash| hash != expected_member) {
        refuse!("--stage1-sha256 disagrees with the Stage 1 release manifest");
    }

    let url = entry.url.trim();
    if url.starts_with("https://") {
        let mut resolved = resolve_remote_url(
            url,
            Some(entry.format),
            entry.archive_sha256,
            Some((&entry.member, expected_member, entry.member_size)),
        )?;
        resolved.source_label = format!("release {} ({})", entry.tag, entry.member);
        if resolved.version.is_none() {
            resolved.version = Some(entry.fallback_version);
        }
        Ok(resolved)
    } else {
        // Manifest may reference a local path (relative to manifest dir or absolute)
        // for offline/air-gapped channel testing.
        let path = if Path::new(url).is_absolute() {
            Path::new(url).to_path_buf()
        } else {
            manifest_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(url)
        };
        let mut resolved = resolve_zip_or_raw_with_member(
            &path,
            Some(entry.format),
            entry.archive_sha256,
            Some((&entry.member, expected_member, entry.member_size)),
        )?;
        resolved.source_label = format!("release {} ({})", entry.tag, entry.member);
        if resolved.version.is_none() {
            resolved.version = Some(entry.fallback_version);
        }
        Ok(resolved)
    }
}

/// Only explicit paths may select unsigned builds. A file in the current
/// directory with the same name as a release cannot shadow that release.
pub fn custom_path(value: &str) -> bool {
    value.starts_with("./") || value.starts_with("../") || value.starts_with('/')
}

pub fn resolve_custom(value: &str, soc: &str, acknowledged: bool) -> Result<ResolvedStage1> {
    use std::io::{IsTerminal, Write};

    if !custom_path(value) || value.chars().any(char::is_control) {
        refuse!("use an explicit path such as ./build/ for a custom Stage 1");
    }
    let mut path = Path::new(value).to_owned();
    let is_dir = path.is_dir();
    if is_dir {
        path.push("aura.bin");
    }
    let bytes = crate::window::read_local(&path)?;
    let (format, version) = check_custom_image(&bytes, soc)?;
    let macho_bytes = if is_dir && format == Format::Raw {
        let sibling = Path::new(value).join("aura-boot.macho");
        if sibling.is_file() {
            let m = crate::window::read_local(&sibling)?;
            let (m_fmt, m_ver) = check_custom_image(&m, soc)?;
            if m_fmt != Format::MachO || m_ver != version {
                refuse!("custom aura-boot.macho does not match aura.bin");
            }
            Some(m)
        } else {
            None
        }
    } else {
        None
    };
    let digest = sha256(&bytes);
    eprintln!("UNSIGNED custom Stage 1 {version} for {soc} from {}", path.display());
    eprintln!("SHA-256 {}", hex(&digest));
    if !acknowledged {
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            refuse!("an unsigned build requires --i-know-this-is-custom or interactive confirmation");
        }
        eprint!("Trust this unsigned Stage 1 to boot this Mac? Type yes to proceed: ");
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if answer.trim() != "yes" {
            refuse!("custom Stage 1 declined");
        }
    }
    Ok(ResolvedStage1 {
        source_label: format!("UNSIGNED custom {}", path.display()),
        bytes, macho_bytes, format, sha256: digest, version: Some(version), verified_digest: false,
    })
}

fn check_custom_image(bytes: &[u8], soc: &str) -> Result<(Format, String)> {
    if bytes.len() < m1n1::PAGE || bytes.len() % m1n1::PAGE != 0 {
        refuse!("custom Stage 1 must use complete 16 KiB pages within the size limit");
    }
    let format = resolve_format(bytes, None)?;
    match format {
        Format::Raw => {
            // AArch64 Aura entry loads the boot context and branches to startup.
            if bytes[7] & 0xfc != 0x14 || !bytes.ends_with(b"STACKBOT") {
                refuse!("invalid raw Aura entry or missing STACKBOT");
            }
        }
        Format::MachO => {
            if bytes[4..8] != 0x0100000cu32.to_le_bytes() {
                refuse!("custom Stage 1 must be an arm64 Mach-O image");
            }
        }
    }
    if !bytes.windows(16).any(|w| w == b"AURORA-S1-CFG01\0") {
        refuse!("custom Aura image lacks the Stage 1 configuration block");
    }
    let Some(version) = m1n1::version(bytes).filter(|v| parse_aura_version(v).is_some()) else {
        refuse!("a custom Stage 1 must carry a comparable Aura version");
    };
    let marker = format!("chosen.aurora,aura-stage1-version={version}\0");
    if !bytes.windows(marker.len()).any(|w| w == marker.as_bytes()) {
        refuse!("custom Stage 1 has inconsistent Aura version information");
    }
    if !fits_chip(bytes, soc) {
        refuse!(
            "this custom Stage 1 doesn't name this Mac's {soc} as a chip it supports. Nothing was \
             changed. Use a release build, or build Stage 1 with support for this chip"
        );
    }
    Ok((format, version))
}

/// The chips a Stage 1 build names in its drivers' compatible strings.
///
/// Universal builds contain exact, NUL-terminated strings. A substring of
/// another one doesn't count.
fn named_chips(bytes: &[u8]) -> std::collections::BTreeSet<&str> {
    bytes
        .split(|b| *b == 0)
        .filter_map(|s| std::str::from_utf8(s).ok()?.split_once(','))
        .filter(|(driver, soc)| {
            ["mcc", "apcie", "atc-phy", "usb-drd", "pmgr2"].contains(driver)
                && soc.len() == 5
                && soc.starts_with('t')
                && soc.bytes().skip(1).all(|b| b.is_ascii_hexdigit())
        })
        .map(|(_, soc)| soc)
        .collect()
}

/// Whether a Stage 1 build names `soc`, or the chip whose drivers it shares:
/// Max and Ultra chips have no strings of their own where the drivers are the
/// same.
fn fits_chip(bytes: &[u8], soc: &str) -> bool {
    let shared = match soc {
        "t6001" | "t6002" => "t6000",
        "t6021" | "t6022" => "t6020",
        "t6032" | "t6034" => "t6031",
        _ => soc,
    };
    let named = named_chips(bytes);
    named.contains(soc) || named.contains(shared)
}

/// Refuse a Stage 1 build that names other chips but not this one. A build
/// that names none is let through: nothing is known about it.
pub fn check_chip(bytes: &[u8], soc: &str) -> Result<()> {
    let named = named_chips(bytes);
    if !named.is_empty() && !fits_chip(bytes, soc) {
        let named: Vec<_> = named.into_iter().collect();
        refuse!(
            "this Stage 1 is for {}, not for this Mac's {soc}. Nothing was changed. \
             Use a release build of Stage 1",
            named.join(", ")
        );
    }
    Ok(())
}


fn resolve_local_path(
    path: &Path,
    format_override: Option<Format>,
    expected_sha256: Option<[u8; 32]>,
) -> Result<ResolvedStage1> {
    resolve_zip_or_raw_with_member(path, format_override, expected_sha256, None)
}

fn resolve_zip_or_raw_with_member(
    path: &Path,
    format_override: Option<Format>,
    expected_outer: Option<[u8; 32]>,
    expected_member: Option<(&str, [u8; 32], Option<usize>)>,
) -> Result<ResolvedStage1> {
    use std::io::Read;

    // Open once, check metadata size, and read bounded bytes from that single
    // file descriptor so a concurrent file swap cannot bypass SHA-256 checks
    // (TOCTOU) and oversized inputs are rejected before unbounded allocation.
    let file = std::fs::File::open(path)?;
    let meta_len = file.metadata()?.len();
    if meta_len > ARCHIVE_LIMIT {
        refuse!(
            "Stage 1 file {} is {meta_len} bytes; maximum is {ARCHIVE_LIMIT}",
            path.display()
        );
    }
    let mut raw = Vec::with_capacity(meta_len as usize);
    file.take(ARCHIVE_LIMIT + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > ARCHIVE_LIMIT {
        refuse!(
            "Stage 1 file {} exceeds maximum size {ARCHIVE_LIMIT}",
            path.display()
        );
    }
    let is_zip = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("zip"))
        || raw.starts_with(b"PK\x03\x04");
    if is_zip {
        if let Some(want) = expected_outer {
            let got = sha256(&raw);
            if got != want {
                refuse!(
                    "Stage 1 archive {} SHA-256 mismatch: expected {}, got {}",
                    path.display(),
                    hex(&want),
                    hex(&got)
                );
            }
        }
        let zip = Archive::open(Box::new(MemSource(raw)))?;
        extract_from_archive(
            &zip,
            &path.display().to_string(),
            format_override,
            expected_member,
            expected_outer.is_some(),
        )
    } else {
        if raw.len() > OBJECT_LIMIT {
            refuse!(
                "Stage 1 {} is {} bytes; maximum is {OBJECT_LIMIT}",
                path.display(),
                raw.len()
            );
        }
        let got = sha256(&raw);
        let verified = match expected_member.map(|(_, d, _)| d).or(expected_outer) {
            Some(want) => {
                if got != want {
                    refuse!(
                        "Stage 1 {} SHA-256 mismatch: expected {}, got {}",
                        path.display(),
                        hex(&want),
                        hex(&got)
                    );
                }
                true
            }
            None => false,
        };
        let format = resolve_format(&raw, format_override)?;
        let version = m1n1::version(&raw);
        Ok(ResolvedStage1 {
            bytes: raw,
            macho_bytes: None,
            format,
            sha256: got,
            version,
            source_label: path.display().to_string(),
            verified_digest: verified,
        })
    }
}

fn resolve_remote_url(
    url: &str,
    format_override: Option<Format>,
    expected_outer: Option<[u8; 32]>,
    expected_member: Option<(&str, [u8; 32], Option<usize>)>,
) -> Result<ResolvedStage1> {
    let src = source::open(url)?;
    if src.len() > OBJECT_LIMIT as u64 {
        refuse!(
            "remote Stage 1 {url} is {} bytes; maximum is {OBJECT_LIMIT}",
            src.len()
        );
    }
    let mut raw = vec![0u8; src.len() as usize];
    src.read_at(0, &mut raw)?;

    if let Some(want) = expected_outer {
        let got = sha256(&raw);
        if got != want {
            refuse!(
                "remote Stage 1 {url} SHA-256 mismatch: expected {}, got {}",
                hex(&want),
                hex(&got)
            );
        }
    }

    if raw.starts_with(b"PK\x03\x04") || url.to_ascii_lowercase().ends_with(".zip") {
        let zip = Archive::open(Box::new(MemSource(raw)))?;
        extract_from_archive(
            &zip,
            url,
            format_override,
            expected_member,
            expected_outer.is_some(),
        )
    } else {
        let got = sha256(&raw);
        let verified = match expected_member.map(|(_, d, _)| d).or(expected_outer) {
            Some(want) => {
                if got != want {
                    refuse!(
                        "remote Stage 1 {url} SHA-256 mismatch: expected {}, got {}",
                        hex(&want),
                        hex(&got)
                    );
                }
                true
            }
            None => false,
        };
        let format = resolve_format(&raw, format_override)?;
        let version = m1n1::version(&raw);
        Ok(ResolvedStage1 {
            bytes: raw,
            macho_bytes: None,
            format,
            sha256: got,
            version,
            source_label: url.to_string(),
            verified_digest: verified,
        })
    }
}

fn extract_from_archive(
    zip: &Archive,
    label: &str,
    format_override: Option<Format>,
    expected_member: Option<(&str, [u8; 32], Option<usize>)>,
    outer_verified: bool,
) -> Result<ResolvedStage1> {
    let candidates: Vec<&str> = match (expected_member.map(|(m, _, _)| m), format_override) {
        (Some(m), _) => vec![m],
        (None, Some(Format::MachO)) => vec!["aura-boot.macho", "aura.macho"],
        (None, Some(Format::Raw)) | (None, None) => vec!["aura.bin", "m1n1.bin"],
    };
    let (member_name, entry) = candidates
        .into_iter()
        .find_map(|name| zip.entry(name).map(|e| (name, e)))
        .ok_or_else(|| {
            Error::Refused(format!(
                "Stage 1 archive {label} contains no recognized Stage 1 member"
            ))
        })?;
    if entry.size > OBJECT_LIMIT as u64 {
        refuse!(
            "Stage 1 archive member {member_name} is {} bytes; maximum is {OBJECT_LIMIT}",
            entry.size
        );
    }
    let bytes = zip.read(entry)?;
    let got = sha256(&bytes);
    let mut verified = outer_verified;
    if let Some((_, want_sha, want_size)) = expected_member {
        if let Some(sz) = want_size
            && bytes.len() != sz
        {
            refuse!(
                "Stage 1 member {member_name} size mismatch: expected {sz} bytes, got {}",
                bytes.len()
            );
        }
        if got != want_sha {
            refuse!(
                "Stage 1 member {member_name} SHA-256 mismatch: expected {}, got {}",
                hex(&want_sha),
                hex(&got)
            );
        }
        verified = true;
    }
    let format = resolve_format(&bytes, format_override)?;
    let version = m1n1::version(&bytes);
    let macho_bytes = if format == Format::Raw
        && (outer_verified || expected_member.is_none())
        && let Some(m_entry) = zip.entry("aura-boot.macho")
        && !m_entry.is_dir()
        && !m_entry.is_symlink()
        && m_entry.size <= OBJECT_LIMIT as u64
    {
        Some(zip.read(m_entry)?)
    } else {
        None
    };
    Ok(ResolvedStage1 {
        bytes,
        macho_bytes,
        format,
        sha256: got,
        version,
        source_label: format!("{label}#{member_name}"),
        verified_digest: verified,
    })
}

fn lookup_channel_entry(
    manifest_json: &str,
    want_tag: &str,
    format_override: Option<Format>,
) -> Result<ChannelEntry> {
    let doc = json::parse(manifest_json)?;
    let format = format_override.unwrap_or(Format::Raw);
    let default_member = match format {
        Format::Raw => "aura.bin",
        Format::MachO => "aura-boot.macho",
    };

    // Format A: `releases` array (explicit channel manifest).
    if let Some(arr) = doc.get("releases").and_then(Value::as_array) {
        let pick = if want_tag.eq_ignore_ascii_case("latest") {
            let latest_tag = doc.str_field("latest");
            match latest_tag {
                Some(t) => arr.iter().find(|r| r.str_field("tag") == Some(t)),
                None => arr.first(),
            }
        } else {
            arr.iter().find(|r| r.str_field("tag") == Some(want_tag))
        };
        let Some(entry) = pick else {
            refuse!("Stage 1 manifest has no release matching {want_tag:?}");
        };
        return parse_release_object(entry, format, default_member);
    }

    // Format B: `RELEASE-STABLE` `stage-releases.json` (`latest` / `most_recent_versioned`).
    let section = if want_tag.eq_ignore_ascii_case("latest") {
        doc.get("latest")
    } else {
        ["latest", "most_recent_versioned"]
            .into_iter()
            .filter_map(|k| doc.get(k))
            .find(|s| s.str_field("tag") == Some(want_tag))
    };
    let Some(sec) = section else {
        refuse!("Stage 1 manifest has no release matching {want_tag:?}");
    };
    parse_release_object(sec, format, default_member)
}

/// Aura maintenance tags v<VERSION>.<n> keep VERSION in the image and
/// identify its build with the first eight hex digits of the release commit.
/// Do not use the tag revision to rank the embedded Stage 1 version.
fn maintenance_version(obj: &Value, tag: &str) -> Result<Option<String>> {
    let Some(version) = tag.strip_prefix('v') else { return Ok(None) };
    if version.contains('-') || version.matches('.').count() != 3 {
        return Ok(None);
    }
    let (base, revision) = version.rsplit_once('.').unwrap();
    if parse_aura_version(base).is_none()
        || revision.starts_with('0')
        || !revision.bytes().all(|c| c.is_ascii_digit())
        || revision.parse::<u32>().is_err()
    {
        refuse!("invalid Aura maintenance tag {tag}");
    }
    let commit = obj.str_field("commit").unwrap_or_default();
    if commit.len() != 40 || !commit.bytes().all(|c| c.is_ascii_hexdigit()) {
        refuse!("expected a full release commit for Aura maintenance tag {tag}");
    }
    Ok(Some(format!("{base}-g{}", &commit[..8])))
}

/// A release page identifies the tag. Only the matching listed archive
/// supplies Stage 1. Direct asset URLs and offline paths remain valid.
fn release_asset_url(
    obj: &Value, tag: &str, version: &str, location: &str, has_digest: bool,
) -> Result<String> {
    const BASE: &str = "https://github.com/aurora-silicon/aura/releases";
    let location = location.trim();
    if !location.starts_with(&format!("{BASE}/tag/")) {
        return Ok(location.to_string());
    }
    if location != format!("{BASE}/tag/{tag}")
        || !tag.starts_with('v')
        || !tag.bytes().all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
        || parse_aura_version(version).is_none()
        || !has_digest
    {
        refuse!("expected a matching Aura release tag and a Stage 1 archive SHA-256");
    }
    let name = format!("aura-{}-stage1.zip", version.strip_prefix('v').unwrap_or(version));
    let assets = obj.get("assets").and_then(Value::as_array).unwrap_or_default();
    if assets.iter().filter(|a| a.as_str() == Some(name.as_str())).count() != 1 {
        refuse!("expected exactly one {name} in the release assets");
    }
    Ok(format!("{BASE}/download/{tag}/{name}"))
}

fn parse_release_object(
    obj: &Value,
    format: Format,
    default_member: &str,
) -> Result<ChannelEntry> {
    let tag = obj
        .str_field("tag")
        .ok_or_else(|| Error::Refused("Stage 1 manifest entry missing tag".into()))?
        .to_string();
    let stage1 = obj.get("stage1").unwrap_or(obj);
    let member = stage1
        .str_field("member")
        .unwrap_or(default_member)
        .to_string();

    let archive_sha256 = match stage1.str_field("archive").or_else(|| stage1.str_field("archive_sha256")) {
        Some(h) => Some(parse_sha256_hex(h, "manifest archive SHA-256")?),
        None => None,
    };
    let location = stage1.str_field("archive_url")
        .or_else(|| obj.str_field("archive_url"))
        .or_else(|| stage1.str_field("url"))
        .or_else(|| obj.str_field("url"))
        .ok_or_else(|| Error::Refused(format!("Stage 1 manifest entry {tag:?} missing url")))?;
    // Older binaries can lack a version marker. Keep the channel tag for
    // display and use the release build label only after digest verification.
    let fallback_version = match maintenance_version(obj, &tag)? {
        Some(label) if archive_sha256.is_some() => label,
        Some(_) => refuse!("expected a Stage 1 archive SHA-256 for {tag}"),
        None => tag.clone(),
    };
    let url = release_asset_url(obj, &tag, &fallback_version, location, archive_sha256.is_some())?;

    let (member_sha256, member_size) = if let Some(files) = stage1.get("files").and_then(Value::as_object)
        && let Some(meta) = files.get(&member)
    {
        let h = meta
            .str_field("sha256")
            .ok_or_else(|| Error::Refused(format!("Stage 1 manifest {tag} files.{member} missing sha256")))?;
        let sz = meta.get("size").and_then(Value::as_u64).map(|n| n as usize);
        (parse_sha256_hex(h, "manifest member sha256")?, sz)
    } else if let Some(h) = stage1.str_field("sha256").or_else(|| stage1.str_field("member_sha256")) {
        let sz = stage1.get("size").and_then(Value::as_u64).map(|n| n as usize);
        (parse_sha256_hex(h, "manifest sha256")?, sz)
    } else {
        refuse!("Stage 1 manifest entry {tag:?} missing verified SHA-256 for {member:?}");
    };

    Ok(ChannelEntry {
        tag,
        fallback_version,
        url,
        archive_sha256,
        member,
        member_sha256,
        member_size,
        format,
    })
}

fn resolve_format(bytes: &[u8], explicit: Option<Format>) -> Result<Format> {
    let is_macho = bytes.starts_with(&MACHO_MAGIC);
    match explicit {
        Some(Format::MachO) => {
            if !is_macho {
                refuse!("--stage1-format macho given, but Stage 1 binary is not a 64-bit Mach-O");
            }
            Ok(Format::MachO)
        }
        Some(Format::Raw) => {
            if is_macho {
                refuse!("--stage1-format raw given, but Stage 1 binary is a Mach-O image");
            }
            Ok(Format::Raw)
        }
        None => Ok(if is_macho { Format::MachO } else { Format::Raw }),
    }
}

fn parse_sha256_hex(raw: &str, label: &str) -> Result<[u8; 32]> {
    let s = raw.trim();
    if s.len() != 64 {
        refuse!("{label} must be 64 hex characters");
    }
    parse_hex(s).ok_or_else(|| Error::Refused(format!("{label} is not valid hex")))
}

/// Parsed Aura/m1n1 semantic version for anti-downgrade comparison:
/// e.g. `v1.0.0b18`, `v1.0.0b20`, `1.0.0b20-179-gb8c198bd`, `v1.0.0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuraVersion {
    pub major: u32,
    pub minor: u32,
    pub patch: u32,
    /// `0` for beta (`bN`), `1` for final release (so `1.0.0` > `1.0.0b20`).
    pub is_final: u8,
    pub beta: u32,
    pub maintenance: u32,
    pub commits_ahead: u32,
}

pub fn parse_aura_version(raw: &str) -> Option<AuraVersion> {
    let s = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    if s.is_empty() {
        return None;
    }
    fn number(s: &str) -> Option<u32> {
        if !s.bytes().all(|b| b.is_ascii_digit()) || (s.len() > 1 && s.starts_with('0')) {
            return None;
        }
        s.parse().ok()
    }
    // Installed development builds use git describe. Never silently truncate
    // malformed versions to their release prefix for the downgrade check.
    let (base, commits_ahead) = match s.split_once('-') {
        // A release build label names a commit but gives no distance
        // from the base version. Do not infer one from the tag revision.
        Some((base, rest)) if rest.starts_with('g') => {
            let hash = &rest[1..];
            if hash.len() != 8 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            (base, 0)
        }
        Some((base, rest)) => {
            let (count, hash) = rest.split_once("-g")?;
            let hash = hash.strip_suffix("-dirty").unwrap_or(hash);
            if !(4..=64).contains(&hash.len()) || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            (base, number(count)?)
        }
        None => (s, 0),
    };
    let (nums, is_final, beta, maintenance) = match base.split_once('b') {
        Some((n, b)) => {
            let (beta, maintenance) = match b.split_once('.') {
                Some((beta, rev)) => (beta, number(rev).filter(|&x| x > 0)?),
                None => (b, 0),
            };
            (n, 0, number(beta)?, maintenance)
        }
        None => (base, 1, 0, 0),
    };
    let mut parts = nums.split('.');
    let major = number(parts.next()?)?;
    let minor = number(parts.next()?)?;
    let patch = number(parts.next()?)?;
    if parts.next().is_some() {
        return None;
    }
    Some(AuraVersion {
        major,
        minor,
        patch,
        is_final,
        beta,
        maintenance,
        commits_ahead,
    })
}

/// Distinguish Aura Stage 1 versions from legacy Asahi `m1n1` versions so
/// migrating from `m1n1` (e.g. `v1.5.2`) to slim Aura (`1.0.0b20-179-gb8c198bd`)
/// is never misclassified as a downgrade, while Aura-to-Aura downgrades and
/// unknown candidates targeting an Aura install are refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stage1Identity {
    Aura(AuraVersion),
    LegacyM1n1(String),
    Unknown,
}

pub fn classify_stage1_bytes(bytes: &[u8], fallback_version: Option<&str>) -> Stage1Identity {
    let has_aura_marker = bytes
        .windows(b"AURORA-S1-CFG01\0".len())
        .any(|w| w == b"AURORA-S1-CFG01\0")
        || bytes
            .windows(b"chosen.aurora,aura-stage1-version=".len())
            .any(|w| w == b"chosen.aurora,aura-stage1-version=");
    let detected = m1n1::version(bytes).or_else(|| fallback_version.map(str::to_string));
    classify_stage1_version(detected.as_deref(), has_aura_marker)
}

pub fn classify_stage1_version(raw: Option<&str>, force_aura: bool) -> Stage1Identity {
    let Some(ver) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Stage1Identity::Unknown;
    };
    let lower = ver.to_ascii_lowercase();
    let looks_aura = force_aura
        || lower.contains("aura")
        || parse_aura_version(ver).is_some_and(|v| v.is_final == 0);
    if looks_aura {
        return parse_aura_version(ver).map_or(Stage1Identity::Unknown, Stage1Identity::Aura);
    }
    if ver.starts_with('v') || ver.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        // Explicit `aura` or `1.0.0bN` is Aura; plain `v1.5.2` without beta/aura
        // marker is legacy m1n1 unless `force_aura` was set.
        return Stage1Identity::LegacyM1n1(ver.to_string());
    }
    Stage1Identity::Unknown
}

/// Refuse to downgrade an already-enrolled Aura Stage 1 (such as slim
/// `1.0.0b20-179-gb8c198bd`) to an older Aura build (such as `v1.0.0b18` or
/// `v1.0.0b20`) or to an unversioned/unknown candidate, while allowing clean
/// forward migration from legacy `m1n1` (e.g. `v1.5.2`) to Aura.
pub fn check_no_downgrade_identity(
    current: &Stage1Identity,
    current_label: Option<&str>,
    candidate: &Stage1Identity,
    candidate_label: Option<&str>,
    allow_downgrade: bool,
) -> Result<()> {
    match (current, candidate) {
        (Stage1Identity::Aura(cur), Stage1Identity::Aura(cand)) if cand < cur => {
            let cs = current_label.unwrap_or("installed Aura");
            let ns = candidate_label.unwrap_or("candidate Aura");
            if allow_downgrade {
                println!(
                    "WARNING: --allow-downgrade permitting Stage 1 downgrade from {cs} to {ns}"
                );
                return Ok(());
            }
            refuse!(
                "refusing Stage 1 downgrade: installed Aura Stage 1 is {cs}, candidate is {ns}; \
                 pass a newer Stage 1 or --allow-downgrade"
            );
        }
        (Stage1Identity::Aura(_), Stage1Identity::Unknown | Stage1Identity::LegacyM1n1(_)) => {
            let cs = current_label.unwrap_or("installed Aura");
            let ns = candidate_label.unwrap_or("unknown");
            if allow_downgrade {
                println!(
                    "WARNING: --allow-downgrade permitting replacement of Aura Stage 1 ({cs}) with unverified/legacy candidate ({ns})"
                );
                return Ok(());
            }
            refuse!(
                "refusing to replace Aura Stage 1 ({cs}) with candidate ({ns}) that has no newer Aura version; \
                 pass a versioned Aura Stage 1 or --allow-downgrade"
            );
        }
        // Migrating from legacy Asahi m1n1 (e.g. v1.5.2) to Aura is a valid forward migration.
        (Stage1Identity::LegacyM1n1(_), Stage1Identity::Aura(_)) => Ok(()),
        _ => Ok(()),
    }
}

/// Convenience wrapper for string-only version checks in tests.
#[cfg(test)]
pub fn check_no_downgrade(
    current_version: Option<&str>,
    candidate_version: Option<&str>,
    allow_downgrade: bool,
) -> Result<()> {
    let cur = classify_stage1_version(current_version, false);
    let cand = classify_stage1_version(candidate_version, false);
    check_no_downgrade_identity(&cur, current_version, &cand, candidate_version, allow_downgrade)
}

pub(crate) struct MemSource(pub(crate) Vec<u8>);

impl source::Source for MemSource {
    fn len(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let start = offset as usize;
        let end = start
            .checked_add(buf.len())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        let slice = self
            .0
            .get(start..end)
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        buf.copy_from_slice(slice);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn chip_check_knows_which_chips_share_drivers() {
        // The strings of a release build. It names no Max or Ultra of M1 and M2,
        // nor the smaller M3 Max and the M3 Ultra.
        let build = b"x\0mcc,t6000\0apcie,t6020\0mcc,t6031\0atc-phy,t8112\0usb-drd,t6050\0";
        for soc in ["t6000", "t6001", "t6002", "t6020", "t6021", "t6022", "t6031", "t6032",
                    "t6034", "t6050", "t8112"] {
            assert!(fits_chip(build, soc), "{soc}");
            check_chip(build, soc).unwrap();
        }
        for soc in ["t6030", "t6040", "t6041", "t8103", "t8132"] {
            assert!(!fits_chip(build, soc), "{soc}");
            assert!(check_chip(build, soc).is_err(), "{soc}");
        }
        // Only whole strings count, and a build that names no chip isn't refused.
        for build in [&b"\0mcc,t8112x\0"[..], b"\0other,t8112\0", b"\0xmcc,t8112\0", b""] {
            assert!(!fits_chip(build, "t8112"));
            check_chip(build, "t8103").unwrap();
        }
    }

    #[test]
    fn parses_and_orders_aura_versions_for_anti_downgrade() {
        let b18 = parse_aura_version("v1.0.0b18").unwrap();
        let b20 = parse_aura_version("v1.0.0b20").unwrap();
        let slim = parse_aura_version("1.0.0b20-179-gb8c198bd").unwrap();
        let final_100 = parse_aura_version("v1.0.0").unwrap();
        let maintenance = parse_aura_version("v1.0.0b21.1").unwrap();
        assert_eq!(parse_aura_version("1.0.0b21.1"), Some(maintenance.clone()));
        assert!(parse_aura_version("1.0.0b21").unwrap() < maintenance);
        assert!(maintenance < parse_aura_version("1.0.0b22").unwrap());
        assert!(check_no_downgrade(Some("1.0.0b21.1"), Some("1.0.0b21"), false).is_err());
        for bad in ["1.0.0b21.", "1.0.0b21.0", "1.0.0b21.01", "1.0.0b21.1.2",
                    "1.0.0b21-oops", "1.0.0b+21", "1.0.0b21-1-gxxx", "1.0.0b21.4294967296"] {
            assert_eq!(classify_stage1_version(Some(bad), true), Stage1Identity::Unknown);
        }
        assert!(b18 < b20);
        assert!(b20 < slim);
        assert!(slim < final_100);

        // Must refuse downgrading slim b8c198bd back to v1.0.0b18 or v1.0.0b20.
        assert!(check_no_downgrade(Some("1.0.0b20-179-gb8c198bd"), Some("v1.0.0b18"), false).is_err());
        assert!(check_no_downgrade(Some("1.0.0b20-179-gb8c198bd"), Some("v1.0.0b20"), false).is_err());
        assert!(check_no_downgrade(Some("1.0.0b20-179-gb8c198bd"), Some("v1.0.0b20"), true).is_ok());
        assert!(check_no_downgrade(Some("v1.0.0b18"), Some("1.0.0b20-179-gb8c198bd"), false).is_ok());
    }

    #[test]
    fn maintenance_release_uses_commit_label_for_both_members() {
        let tag = "v1.0.0b14.1";
        let commit = "3ff77894567239362a116e7fcbb214c55dccf5a4";
        let name = "aura-1.0.0b14-g3ff77894-stage1.zip";
        let digest = "a".repeat(64);
        let doc = format!(r#"{{"latest":{{
            "tag":"{tag}","commit":"{commit}",
            "url":"https://github.com/aurora-silicon/aura/releases/tag/{tag}",
            "assets":["aura-1.0.0b14-g3ff77894-stage1-debug.zip","{name}"],
            "stage1":{{"archive":"{digest}","files":{{
                "aura.bin":{{"sha256":"{digest}"}},
                "aura-boot.macho":{{"sha256":"{digest}"}}
            }}}}
        }}}}"#);
        for selector in ["latest", tag] {
            for format in [Format::Raw, Format::MachO] {
                let entry = lookup_channel_entry(&doc, selector, Some(format)).unwrap();
                assert_eq!(entry.tag, tag);
                assert_eq!(entry.fallback_version, "1.0.0b14-g3ff77894");
                assert_eq!(entry.url, format!(
                    "https://github.com/aurora-silicon/aura/releases/download/{tag}/{name}"
                ));
                assert_eq!(entry.member, if format == Format::Raw { "aura.bin" } else { "aura-boot.macho" });
            }
        }
        for bad in [
            doc.replace("commit", "missing"),
            doc.replace(commit, &commit[..8]),
            doc.replace(commit, &"f".repeat(40)),
            doc.replace(commit, &format!("{}z", &commit[..39])),
            doc.replace(name, "aura-1.0.0b14.1-stage1.zip"),
            doc.replace(name, &format!(r#"{name}","{name}"#)),
            doc.replace("archive", "missing"),
            doc.replace(tag, "v1.0.0b14."),
            doc.replace(tag, "v1.0.0b14.x"),
            doc.replace(tag, "v1.0.0b14.0"),
            doc.replace(tag, "v1.0.0b14.01"),
            doc.replace(tag, "v1.0.0b14.1.2"),
        ] {
            assert!(lookup_channel_entry(&bad, "latest", None).is_err());
        }
    }

    #[test]
    fn maintenance_label_does_not_override_installed_build_order() {
        let label = Some("1.0.0b20-gb8c198bd");
        assert_eq!(parse_aura_version(label.unwrap()), parse_aura_version("1.0.0b20"));
        for bad in ["1.0.0b20-g1234", "1.0.0b20-g1234567z", "1.0.0b20-g12345678-extra"] {
            assert!(parse_aura_version(bad).is_none());
        }
        assert!(check_no_downgrade(Some("v1.5.2"), label, false).is_ok());
        assert!(check_no_downgrade(Some("v1.0.0b18"), label, false).is_ok());
        assert!(check_no_downgrade(Some("1.0.0b20-179-gb8c198bd"), label, false).is_err());
    }

    #[test]
    fn release_pages_select_one_digested_stage1_archive() {
        let digest = "a".repeat(64);
        for (key, selector) in [("latest", "latest"), ("most_recent_versioned", "v1.0.0b20")] {
            let tag = "v1.0.0b20";
            let name = "aura-1.0.0b20-stage1.zip";
            let page = format!("https://github.com/aurora-silicon/aura/releases/tag/{tag}");
            let doc = format!(r#"{{
                "{key}": {{
                    "tag":"{tag}", "url":"{page}",
                    "assets":["aura-1.0.0b20-stage1-debug.zip","{name}"],
                    "stage1":{{"archive":"{digest}","files":{{
                        "aura.bin":{{"sha256":"{digest}"}},
                        "aura-boot.macho":{{"sha256":"{digest}"}}
                    }}}}
                }}
            }}"#);
            for format in [Format::Raw, Format::MachO] {
                let entry = lookup_channel_entry(&doc, selector, Some(format)).unwrap();
                assert_eq!(entry.url, format!(
                    "https://github.com/aurora-silicon/aura/releases/download/{tag}/{name}"
                ));
                let expected = if format == Format::Raw { "aura.bin" } else { "aura-boot.macho" };
                assert_eq!(entry.member, expected);
            }
            for bad in [
                doc.replace(name, "other.zip"),
                doc.replace(name, &format!(r#"{name}","{name}"#)),
                doc.replace(&page, &format!("{page}0")),
                doc.replace("archive", "missing"),
            ] {
                assert!(lookup_channel_entry(&bad, selector, None).is_err());
            }
        }
    }

    #[test]
    fn verifies_local_stage1_digest_and_detects_format() {
        let dir = std::env::temp_dir().join(format!("aurora-stage1-rel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut raw = vec![0u8; m1n1::PAGE];
        raw[..12].copy_from_slice(b"##m1n1_ver##");
        raw[12..34].copy_from_slice(b"1.0.0b20-179-gb8c198bd");
        let p = dir.join("aura.bin");
        std::fs::write(&p, &raw).unwrap();
        let digest = hex(&sha256(&raw));

        let ok = resolve(&Stage1Spec {
            spec: p.display().to_string(),
            format: None,
            expected_sha256: Some(digest.clone()),
            manifest: None,
            allow_unqualified: false,
        })
        .unwrap();
        assert_eq!(ok.format, Format::Raw);
        assert!(ok.verified_digest);
        assert_eq!(ok.version.as_deref(), Some("1.0.0b20-179-gb8c198bd"));

        // Tampered digest must be refused.
        let bad = resolve(&Stage1Spec {
            spec: p.display().to_string(),
            format: None,
            expected_sha256: Some("0".repeat(64)),
            manifest: None,
            allow_unqualified: false,
        });
        assert!(bad.is_err());

        // Remote URL without digest is refused unless dev override.
        let unverified_url = resolve(&Stage1Spec {
            spec: "https://example.invalid/aura.bin".into(),
            format: None,
            expected_sha256: None,
            manifest: None,
            allow_unqualified: false,
        });
        assert!(unverified_url.is_err());

        // Manifest resolution against local file path verifies SHA-256 cleanly.
        let manifest_path = dir.join("stage1-manifest.json");
        let manifest = format!(
            r#"{{
              "latest": "v1.0.0b21",
              "releases": [
                {{
                  "tag": "v1.0.0b21",
                  "url": "aura.bin",
                  "sha256": "{digest}",
                  "size": {}
                }}
              ]
            }}"#,
            raw.len()
        );
        std::fs::write(&manifest_path, manifest).unwrap();
        let from_manifest = resolve(&Stage1Spec {
            spec: "latest".into(),
            format: None,
            expected_sha256: None,
            manifest: Some(manifest_path),
            allow_unqualified: false,
        })
        .unwrap();
        assert!(from_manifest.verified_digest);
        assert_eq!(from_manifest.bytes, raw);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Removes a file in the working directory when the test ends.
    struct CwdFile(PathBuf);

    impl Drop for CwdFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    #[test]
    fn a_release_tag_is_resolved_from_the_manifest_not_the_working_directory() {
        let dir = std::env::temp_dir().join(format!("aurora-stage1-tag-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut raw = vec![0u8; m1n1::PAGE];
        raw[..12].copy_from_slice(b"##m1n1_ver##");
        raw[12..34].copy_from_slice(b"1.0.0b20-179-gb8c198bd");
        std::fs::write(dir.join("aura.bin"), &raw).unwrap();
        let digest = hex(&sha256(&raw));

        // A tag no other test uses, and a different file under that name in
        // the working directory.
        let tag = format!("v9.9.9b{}", std::process::id());
        let other = CwdFile(PathBuf::from(&tag));
        let mut different = raw.clone();
        different[m1n1::PAGE - 1] = 1;
        std::fs::write(&other.0, &different).unwrap();

        let manifest_path = dir.join("stage1-manifest.json");
        let manifest = format!(
            r#"{{"releases":[{{"tag":"{tag}","url":"aura.bin","sha256":"{digest}","size":{}}}]}}"#,
            raw.len()
        );
        std::fs::write(&manifest_path, manifest).unwrap();
        let spec = |spec: String, manifest: Option<PathBuf>| Stage1Spec {
            spec,
            format: None,
            expected_sha256: None,
            manifest,
            allow_unqualified: false,
        };

        let got = resolve(&spec(tag.clone(), Some(manifest_path))).unwrap();
        assert!(got.verified_digest);
        assert_eq!(got.bytes, raw);
        // Without a manifest the tag names no release, and no local file.
        assert!(resolve(&spec(tag.clone(), None)).is_err());
        // An explicit path still names the local file.
        let local = resolve(&spec(format!("./{tag}"), None)).unwrap();
        assert_eq!(local.bytes, different);

        drop(other);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        !crc
    }

    fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        let name_b = name.as_bytes();
        let crc = crc32(data);
        // Local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name_b);
        out.extend_from_slice(data);
        let cd_off = out.len() as u32;
        // Central directory header
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(name_b);
        let cd_size = (out.len() as u32) - cd_off;
        // End of central directory
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    #[test]
    fn local_zip_verified_in_memory_and_bounded() {
        let dir = std::env::temp_dir().join(format!("aurora-stage1-zip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mut payload = b"m1n1_ver=1.0.0b20-179-gb8c198bd\0".to_vec();
        payload.resize(4096, 0);
        let zip_bytes = stored_zip("aura.bin", &payload);
        let zip_sha = sha256(&zip_bytes);

        let zip_path = dir.join("aura-stage1.zip");
        std::fs::write(&zip_path, &zip_bytes).unwrap();
        let ok = resolve_zip_or_raw_with_member(&zip_path, None, Some(zip_sha), None).unwrap();
        assert!(ok.verified_digest);
        assert_eq!(ok.bytes, payload);

        // Wrong outer SHA-256 is refused.
        assert!(
            resolve_zip_or_raw_with_member(&zip_path, None, Some([0u8; 32]), None).is_err()
        );

        // Oversized sparse file is rejected before unbounded read.
        let huge = dir.join("huge.zip");
        let f = std::fs::File::create(&huge).unwrap();
        f.set_len(ARCHIVE_LIMIT + 4096).unwrap();
        drop(f);
        let err = resolve_zip_or_raw_with_member(&huge, None, None, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("maximum is"), "{err}");

        // Non-UTF-8 path works natively without to_string_lossy().
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let raw_name = OsStr::from_bytes(b"stage1-\xff.zip");
            let non_utf8 = dir.join(raw_name);
            std::fs::write(&non_utf8, &zip_bytes).unwrap();
            let got =
                resolve_zip_or_raw_with_member(&non_utf8, None, Some(zip_sha), None).unwrap();
            assert!(got.verified_digest);
            assert_eq!(got.bytes, payload);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
