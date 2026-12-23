// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Authenticated, channel-bound Stage 1 release metadata.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::DateTime;
mod hybrid;

use crate::error::{Error, Result, refuse};
use crate::hash::{hex, sha256};
use crate::json::{self, Value};
use crate::stage1_release::{MemSource, ResolvedStage1, parse_aura_version};
use crate::{firmware, m1n1, source, zip::Archive};

const DOMAIN: &str = "aurora-stage1-release-metadata-v1";
const CHANNELS: [&str; 4] = ["stable", "beta", "nightly", "edge"];
const MEMBERS: [&str; 6] = [
    "aura.bin",
    "aura.macho",
    "aura-boot.macho",
    "build_cfg.h",
    "build_tag.h",
    "data/execute-window.json",
];
const MAX_SIZE: u64 = 64 << 20;
fn invalid() -> Error {
    Error::Refused("invalid signed Stage 1 metadata".into())
}

fn keys(value: &Value, required: &[&str]) -> Result<()> {
    let fields = value.as_object().ok_or_else(invalid)?;
    if fields.len() != required.len() || required.iter().any(|k| !fields.contains_key(*k)) {
        return Err(invalid());
    }
    Ok(())
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value.str_field(key).ok_or_else(invalid)
}

fn number(value: &Value, key: &str) -> Result<u64> {
    value.get(key).and_then(Value::as_u64).ok_or_else(invalid)
}

fn parse(bytes: &[u8]) -> Result<Value> {
    json::parse(std::str::from_utf8(bytes).map_err(|_| invalid())?)
}

fn timestamp(value: &str) -> Result<i64> {
    if !value.ends_with('Z') || value.len() != 20 {
        return Err(invalid());
    }
    DateTime::parse_from_rfc3339(value)
        .map(|v| v.timestamp())
        .map_err(|_| invalid())
}

fn tag(value: &str) -> Result<String> {
    let v = value.strip_prefix('v').unwrap_or(value);
    if v.starts_with('v') || v.contains('-') || v != v.trim() || parse_aura_version(v).is_none() {
        refuse!("expected a channel, an exact Aura tag or an explicit local path");
    }
    Ok(format!("v{v}"))
}

fn digest(text: &str, len: usize) -> bool {
    text.len() == len
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

fn check_file(item: &Value, bytes: Option<&[u8]>) -> Result<()> {
    let size = number(item, "size")?;
    let hash = field(item, "sha256")?;
    if !(1..=MAX_SIZE).contains(&size) || !digest(hash, 64) {
        return Err(invalid());
    }
    if let Some(bytes) = bytes
        && (bytes.len() as u64 != size || hex(&sha256(bytes)) != hash)
    {
        refuse!("Stage 1 size or SHA-256 differs from the signed metadata");
    }
    Ok(())
}

fn check_release(r: &Value) -> Result<()> {
    keys(
        r,
        &[
            "tag",
            "version",
            "commit",
            "prerelease",
            "release_url",
            "format",
            "min_firmware",
            "socs",
            "archive",
            "members",
        ],
    )?;
    let version = field(r, "version")?;
    let name = field(r, "tag")?;
    let base = "https://github.com/aurora-silicon/aura/releases";
    let min = field(r, "min_firmware")?;
    if version.starts_with('v')
        || tag(version)? != name
        || !digest(field(r, "commit")?, 40)
        || r.get("prerelease").and_then(Value::as_bool).is_none()
        || field(r, "release_url")? != format!("{base}/tag/{name}")
        || field(r, "format")? != "slim-stage1-v1"
        || firmware::parse_version_parts(min).is_none()
        || firmware::version_gt("27.2", min)
    {
        return Err(invalid());
    }
    let socs = r
        .get("socs")
        .and_then(Value::as_array)
        .ok_or_else(invalid)?;
    let mut seen = std::collections::BTreeSet::new();
    if socs.is_empty() {
        return Err(invalid());
    }
    for soc in socs {
        let id = soc.as_str().ok_or_else(invalid)?;
        if !seen.insert(id)
            || !(4..=16).contains(&id.len())
            || !id.starts_with('t')
            || !id
                .bytes()
                .skip(1)
                .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase())
        {
            return Err(invalid());
        }
    }
    let archive = r.get("archive").ok_or_else(invalid)?;
    keys(archive, &["name", "url", "size", "sha256"])?;
    let filename = format!("aura-{version}-stage1.zip");
    if field(archive, "name")? != filename
        || field(archive, "url")? != format!("{base}/download/{name}/{filename}")
    {
        return Err(invalid());
    }
    check_file(archive, None)?;
    let members = r.get("members").ok_or_else(invalid)?;
    keys(members, &MEMBERS)?;
    for name in MEMBERS {
        let item = members.get(name).ok_or_else(invalid)?;
        keys(item, &["size", "sha256"])?;
        check_file(item, None)?;
    }
    Ok(())
}

struct Catalog {
    entries: Vec<Value>,
    default: Option<String>,
    sequence: u64,
    hash: String,
}

impl Catalog {
    fn verify(raw: &[u8], channel: &str, pair: &hybrid::Pair, now: i64) -> Result<Self> {
        if !CHANNELS.contains(&channel) {
            return Err(invalid());
        }
        if raw.len() > 1_500_000 {
            return Err(invalid());
        }
        let envelope = parse(raw)?;
        keys(
            &envelope,
            &[
                "schema_version",
                "domain",
                "channel",
                "key_fingerprint",
                "manifest",
                "signature",
                "key_fingerprint_mldsa65",
                "signature_mldsa65",
            ],
        )?;
        if number(&envelope, "schema_version")? != 2
            || field(&envelope, "domain")? != DOMAIN
            || field(&envelope, "channel")? != channel
            || field(&envelope, "key_fingerprint")? != hex(&sha256(&pair.ed))
            || field(&envelope, "key_fingerprint_mldsa65")? != hex(&sha256(&pair.ml))
        {
            return Err(invalid());
        }
        let decode = |name| {
            STANDARD
                .decode(field(&envelope, name)?)
                .map_err(|_| invalid())
        };
        let bytes = decode("manifest")?;
        if !(1..=1_048_576).contains(&bytes.len()) {
            return Err(invalid());
        }
        let message = [DOMAIN.as_bytes(), b"\0", channel.as_bytes(), b"\0", &bytes].concat();
        pair.verify(
            &message,
            &decode("signature")?,
            &decode("signature_mldsa65")?,
        )?;
        let doc = parse(&bytes)?;
        keys(
            &doc,
            &[
                "schema_version",
                "channel",
                "sequence",
                "issued_at",
                "expires_at",
                "default_tag",
                "releases",
            ],
        )?;
        let sequence = number(&doc, "sequence")?;
        if number(&doc, "schema_version")? != 1
            || field(&doc, "channel")? != channel
            || sequence == 0
        {
            return Err(invalid());
        }
        let issued = timestamp(field(&doc, "issued_at")?)?;
        let expires = timestamp(field(&doc, "expires_at")?)?;
        if issued > now || expires <= now {
            refuse!("Stage 1 release metadata is expired or not yet valid");
        }
        if !pair.validity.contains(&issued) || !pair.validity.contains(&now) {
            refuse!("Stage 1 release metadata outside signing certificate validity");
        }
        let days = match channel {
            "stable" => 90,
            "beta" => 30,
            "edge" | "nightly" => 14,
            _ => return Err(invalid()),
        };
        if expires - issued > days * 86400 {
            refuse!("Stage 1 release metadata exceeds channel lifetime");
        }
        let entries = doc
            .get("releases")
            .and_then(Value::as_array)
            .ok_or_else(invalid)?;
        let mut tags = std::collections::BTreeSet::new();
        for r in entries {
            check_release(r)?;
            if !tags.insert(field(r, "tag")?) {
                return Err(invalid());
            }
        }
        let default = match doc.get("default_tag") {
            Some(Value::Null) => None,
            Some(Value::Str(name)) if tags.contains(name.as_str()) => Some(name.clone()),
            _ => return Err(invalid()),
        };
        Ok(Self {
            entries: entries.to_vec(),
            default,
            sequence,
            hash: hex(&sha256(&bytes)),
        })
    }

    fn select(&self, requested: Option<&str>, soc: &str, target: &str) -> Result<&Value> {
        let wanted = requested
            .map(tag)
            .transpose()?
            .or_else(|| self.default.clone())
            .ok_or_else(|| Error::Refused("no default Stage 1 on this channel".into()))?;
        let release = self
            .entries
            .iter()
            .find(|r| r.str_field("tag") == Some(&wanted))
            .ok_or_else(|| {
                Error::Refused("requested tag is absent from this signed channel".into())
            })?;
        let socs = release
            .get("socs")
            .and_then(Value::as_array)
            .ok_or_else(invalid)?;
        if !socs.iter().any(|s| s.as_str() == Some(soc))
            || firmware::parse_version_parts(target).is_none()
            || firmware::version_gt(field(release, "min_firmware")?, target)
        {
            refuse!("the signed Stage 1 does not support this SoC or target firmware");
        }
        Ok(release)
    }

    fn check_sequence(&self, path: &Path, saved: &[u8]) -> Result<()> {
        let malformed = || {
            Error::Refused(format!(
                "invalid local Stage 1 sequence record at {}",
                path.display()
            ))
        };
        let saved = std::str::from_utf8(saved).map_err(|_| malformed())?;
        let (n, hash) = saved.trim_end().split_once(' ').ok_or_else(malformed)?;
        let n = n.parse::<u64>().map_err(|_| malformed())?;
        if !digest(hash, 64) {
            return Err(malformed());
        }
        if self.sequence < n || (self.sequence == n && self.hash != hash) {
            refuse!("stale or conflicting Stage 1 release metadata");
        }
        Ok(())
    }

    fn sequence_guard(&self, channel: &str, commit: bool) -> Result<()> {
        let dir = Path::new("/var/lib/aurora-stub/stage1");
        let path = dir.join(channel);
        let lock = if commit {
            fs::create_dir_all(dir)?;
            let f = OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(dir.join("sequence.lock"))?;
            f.lock()?;
            Some(f)
        } else {
            None
        };
        match fs::read(&path) {
            Ok(saved) => self.check_sequence(&path, &saved)?,
            Err(e) if e.kind() == ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        if lock.is_some() {
            let tmp = path.with_extension("new");
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)?;
            writeln!(f, "{} {}", self.sequence, self.hash)?;
            f.sync_all()?;
            fs::rename(tmp, path)?;
            fs::File::open(dir)?.sync_all()?;
        }
        Ok(())
    }
}

fn unpack(release: &Value, archive: Vec<u8>) -> Result<ResolvedStage1> {
    check_file(release.get("archive").ok_or_else(invalid)?, Some(&archive))?;
    let zip = Archive::open(Box::new(MemSource(archive)))?;
    if zip
        .under("")
        .any(|e| e.name.ends_with(".elf") || e.name.ends_with("-debug.zip"))
    {
        refuse!("debug artifact in Stage 1 archive");
    }
    let mut raw = None;
    let mut macho = None;
    let mut remaining = MAX_SIZE;
    for name in MEMBERS {
        let item = release
            .get("members")
            .and_then(|m| m.get(name))
            .ok_or_else(invalid)?;
        let entry = zip.entry(name).ok_or_else(invalid)?;
        if entry.is_dir()
            || entry.is_symlink()
            || entry.size != number(item, "size")?
            || entry.size > remaining
        {
            return Err(invalid());
        }
        remaining -= entry.size;
        let bytes = zip.read(entry)?;
        check_file(item, Some(&bytes))?;
        if name == "aura.bin" {
            raw = Some(bytes);
        } else if name == "aura-boot.macho" {
            macho = Some(bytes);
        }
    }
    let bytes = raw.ok_or_else(invalid)?;
    let macho_bytes = Some(macho.ok_or_else(invalid)?);
    let version = field(release, "version")?;
    if bytes.len() % m1n1::PAGE != 0
        || !bytes.ends_with(b"STACKBOT")
        || !bytes.windows(16).any(|w| w == b"AURORA-S1-CFG01\0")
        || m1n1::version(&bytes)
            .as_deref()
            .map(|s| s.strip_prefix('v').unwrap_or(s))
            != Some(version)
    {
        refuse!("the signed archive does not contain the expected slim Stage 1");
    }
    Ok(ResolvedStage1 {
        sha256: sha256(&bytes),
        bytes,
        macho_bytes,
        format: m1n1::Format::Raw,
        version: Some(version.to_owned()),
        source_label: format!("signed Aura {version}"),
        verified_digest: true,
    })
}

fn download(url: &str, limit: u64) -> Result<Vec<u8>> {
    if !url.starts_with("https://") {
        return Err(invalid());
    }
    let src = source::open(url)?;
    if src.len() == 0 || src.len() > limit {
        refuse!("Stage 1 download outside the size limit");
    }
    let mut buf = vec![0; src.len() as usize];
    src.read_at(0, &mut buf)?;
    Ok(buf)
}

fn configured_channel() -> Result<String> {
    match fs::read_to_string("/etc/aurora/channel") {
        Ok(s) if CHANNELS.contains(&s.trim()) => Ok(s.trim().to_owned()),
        Ok(_) => refuse!("unknown channel in /etc/aurora/channel"),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok("stable".to_owned()),
        Err(e) => Err(e.into()),
    }
}

fn fetch(channel: &str) -> Result<Catalog> {
    if channel != "beta" {
        refuse!("no packaged signing key pin for the {channel} Stage 1 channel");
    }
    let dir = Path::new("/usr/share/aurora-stub/keys/stage1-metadata");
    let now = || -> Result<i64> {
        Ok(SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid())?
            .as_secs() as i64)
    };
    // Refuse incomplete packages before making any network request.
    hybrid::load(dir, channel, now()?)?;
    let url = format!(
        "https://aurorasilicon.org/aurora-distributions/stage1/channels/{channel}/manifest.signed.json"
    );
    let raw = download(&url, 1_500_000)?;
    // The certificate can expire or be revoked during the download.
    // Authenticate the installed pair and envelope at one instant.
    let verified_at = now()?;
    let pair = hybrid::load(dir, channel, verified_at)?;
    let catalog = Catalog::verify(&raw, channel, &pair, verified_at)?;
    catalog.sequence_guard(channel, false)?;
    Ok(catalog)
}

pub fn resolve(
    selector: Option<&str>,
    soc: &str,
    target: &str,
    commit: bool,
) -> Result<ResolvedStage1> {
    let (channel, requested) = match selector {
        Some(id) if CHANNELS.contains(&id) => (id.to_owned(), None),
        Some(version) => (configured_channel()?, Some(tag(version)?)),
        None => (configured_channel()?, None),
    };
    let catalog = fetch(&channel)?;
    let release = catalog.select(requested.as_deref(), soc, target)?;
    let archive = release.get("archive").ok_or_else(invalid)?;
    let data = download(field(archive, "url")?, number(archive, "size")?)?;
    let resolved = unpack(release, data)?;
    catalog.sequence_guard(&channel, commit)?;
    Ok(resolved)
}

pub fn list() -> Result<()> {
    let installed = ["aurora,aura-stage1-version", "asahi,m1n1-stage1-version"]
        .iter()
        .find_map(|name| fs::read_to_string(format!("/proc/device-tree/chosen/{name}")).ok())
        .map(|v| v.trim_end_matches(char::from(0)).to_owned())
        .unwrap_or_else(|| "unknown".into());
    println!("Installed Stage 1: {installed}");
    println!("Configured channel: {}", configured_channel()?);
    let mut available = false;
    for channel in CHANNELS {
        match fetch(channel) {
            Ok(catalog) => {
                let tags = catalog
                    .entries
                    .iter()
                    .filter_map(|v| v.str_field("tag"))
                    .collect::<Vec<_>>();
                println!(
                    "{channel}: default {}  tags {}",
                    catalog.default.as_deref().unwrap_or("unavailable"),
                    tags.join(", ")
                );
                available |= !tags.is_empty();
            }
            Err(e) => println!("{channel}: unavailable ({e})"),
        }
    }
    if !available {
        refuse!("no verified Stage 1 releases available");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn test_keys() -> (SigningKey, hybrid::Pair) {
        let signer = SigningKey::from_bytes(&[42; 32]);
        let pair = hybrid::test_pair(signer.verifying_key().to_bytes());
        (signer, pair)
    }

    fn signed(channel: &str, manifest: &str, key: &SigningKey) -> Vec<u8> {
        let bytes = [
            DOMAIN.as_bytes(),
            b"\0",
            channel.as_bytes(),
            b"\0",
            manifest.as_bytes(),
        ]
        .concat();
        let sig = key.sign(&bytes);
        let fingerprint = hex(&sha256(&key.verifying_key().to_bytes()));
        let (ml, ml_sig) = hybrid::test_signature(&bytes);
        let ml_fp = hex(&sha256(&ml));
        format!(r#"{{"schema_version":2,"domain":"{DOMAIN}","channel":"{channel}","key_fingerprint":"{fingerprint}","key_fingerprint_mldsa65":"{ml_fp}","manifest":"{}","signature":"{}","signature_mldsa65":"{}"}}"#,
            STANDARD.encode(manifest),STANDARD.encode(sig.to_bytes()),STANDARD.encode(ml_sig)).into_bytes()
    }

    fn fixture(version: &str) -> (Vec<u8>, String) {
        let mut raw = vec![0; m1n1::PAGE];
        let marker = format!("chosen.aurora,aura-stage1-version={version}\0");
        raw[..marker.len()].copy_from_slice(marker.as_bytes());
        raw[128..144].copy_from_slice(b"AURORA-S1-CFG01\0");
        raw[m1n1::PAGE - 8..].copy_from_slice(b"STACKBOT");
        let files = MEMBERS
            .iter()
            .map(|&k| {
                (
                    k,
                    if k == "aura.bin" {
                        raw.as_slice()
                    } else {
                        k.as_bytes()
                    },
                    0o100644,
                )
            })
            .collect::<Vec<_>>();
        let archive = crate::zip::tests::archive(&files);
        let members = files
            .iter()
            .map(|(name, data, _)| {
                format!(
                    r#""{name}":{{"size":{},"sha256":"{}"}}"#,
                    data.len(),
                    hex(&sha256(data))
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let payload = format!(
            r#"{{
            "schema_version":1,"channel":"beta","sequence":7,
            "issued_at":"2026-06-01T00:00:00Z","expires_at":"2026-06-15T00:00:00Z",
            "default_tag":"v{version}","releases":[{{
                "tag":"v{version}","version":"{version}","commit":"{}","prerelease":true,
                "release_url":"https://github.com/aurora-silicon/aura/releases/tag/v{version}",
                "format":"slim-stage1-v1","min_firmware":"27.2","socs":["t6000"],
                "archive":{{"name":"aura-{version}-stage1.zip","size":{},"sha256":"{}",
                "url":"https://github.com/aurora-silicon/aura/releases/download/v{version}/aura-{version}-stage1.zip"}},
                "members":{{{members}}}
            }}]}}"#,
            "a".repeat(40),
            archive.len(),
            hex(&sha256(&archive))
        );
        (archive, payload)
    }

    #[test]
    fn beta_default_and_named_b23_resolve_the_same_stage1() {
        let (archive, doc) = fixture("1.0.0b23");
        let (signer, key) = test_keys();
        let now = timestamp("2026-06-01T00:00:00Z").unwrap();
        let bytes = signed("beta", &doc, &signer);
        let catalog = Catalog::verify(&bytes, "beta", &key, now).unwrap();
        for requested in [None, Some("v1.0.0b23"), Some("1.0.0b23")] {
            let entry = catalog.select(requested, "t6000", "27.2").unwrap();
            let image = unpack(entry, archive.clone()).unwrap();
            assert_eq!(image.version.as_deref(), Some("1.0.0b23"));
            assert_eq!(
                image.macho_bytes.as_deref(),
                Some(b"aura-boot.macho".as_slice())
            );
        }
        assert!(catalog.select(Some("v1.0.0b21"), "t6000", "27.2").is_err());
    }

    #[test]
    fn authenticated_channels_tags_and_archive() {
        let (archive, doc) = fixture("1.0.0b21.1");
        let (signer, key) = test_keys();
        let now = timestamp("2026-06-01T00:00:00Z").unwrap();
        for channel in CHANNELS {
            let bytes = signed(channel, &doc.replace("beta", channel), &signer);
            let catalog = Catalog::verify(&bytes, channel, &key, now).unwrap();
            for version in [None, Some("1.0.0b21.1"), Some("v1.0.0b21.1")] {
                let entry = catalog.select(version, "t6000", "27.2").unwrap();
                assert_eq!(
                    unpack(entry, archive.clone()).unwrap().version.as_deref(),
                    Some("1.0.0b21.1")
                );
            }
            assert!(catalog.select(None, "t8112", "27.2").is_err());
            assert!(catalog.select(None, "t6000", "27.1").is_err());
            for bad in [
                "v1.0.0b21",
                "vv1.0.0b21.1",
                "1.0.0b21.1-1-gabcd",
                "https://example.org",
            ] {
                assert!(catalog.select(Some(bad), "t6000", "27.2").is_err());
            }
            let path = Path::new("/var/lib/aurora-stub/stage1/beta");
            for bad in [b"oops".as_slice(), b"x bad", b"7 bad", b"\xff"] {
                let err = catalog.check_sequence(path, bad).unwrap_err().to_string();
                assert!(err.contains("invalid local Stage 1 sequence record"));
                assert!(err.contains(path.to_str().unwrap()));
            }
            for saved in [
                format!("8 {}", catalog.hash),
                format!("7 {}", "a".repeat(64)),
            ] {
                let err = catalog.check_sequence(path, saved.as_bytes()).unwrap_err();
                assert!(err.to_string().contains("stale or conflicting"));
            }
            catalog
                .check_sequence(path, format!("7 {}", catalog.hash).as_bytes())
                .unwrap();
            let mut other = archive.clone();
            other[0] ^= 1;
            assert!(unpack(&catalog.entries[0], other).is_err());
        }
    }

    #[test]
    fn beta_delegation_at_issue_and_lifetime() {
        let (_, doc) = fixture("1.0.0b21.1");
        let (signer, mut pair) = test_keys();
        pair.validity =
            timestamp("2026-12-10T00:00:00Z").unwrap()..timestamp("2027-02-01T00:00:00Z").unwrap();
        let now = timestamp("2026-12-18T00:00:00Z").unwrap();
        for (issued, expires, accepted) in [
            ("2026-12-09", "2027-01-05T00:00:00Z", false),
            ("2026-12-10", "2027-01-10T00:00:00Z", false),
            ("2026-12-10", "2027-01-09T00:00:01Z", false),
            ("2026-12-10", "2027-01-09T00:00:00Z", true),
        ] {
            let body = doc
                .replace("2026-06-01", issued)
                .replace("2026-06-15T00:00:00Z", expires);
            let raw = signed("beta", &body, &signer);
            assert_eq!(
                Catalog::verify(&raw, "beta", &pair, now).is_ok(),
                accepted,
                "{issued} to {expires}"
            );
        }
    }

    #[test]
    fn refuses_wrong_key_time_channel_signature_or_member() {
        let (archive, doc) = fixture("1.0.0b21.1");
        let (signer, key) = test_keys();
        let now = timestamp("2026-06-01T00:00:00Z").unwrap();
        let sig = signed("beta", &doc, &signer);
        let mut wrong = hybrid::test_pair(key.ed);
        wrong.ed[0] ^= 1;
        assert!(Catalog::verify(&sig, "beta", &wrong, now).is_err());
        assert!(Catalog::verify(&sig, "edge", &key, now).is_err());
        for t in ["2025-12-31T23:59:59Z", "2027-01-01T00:00:00Z"] {
            assert!(Catalog::verify(&sig, "beta", &key, timestamp(t).unwrap()).is_err());
        }
        let text = std::str::from_utf8(&sig).unwrap();
        for name in ["signature", "signature_mldsa65"] {
            let marker = format!("\"{name}\":\"");
            let pos = text.find(&marker).unwrap() + marker.len();
            let mut forged = sig.clone();
            forged[pos] = if forged[pos] == b'A' { b'B' } else { b'A' };
            assert!(Catalog::verify(&forged, "beta", &key, now).is_err());
            let missing = text.replace(&marker, "\"missing\":\"");
            assert!(Catalog::verify(missing.as_bytes(), "beta", &key, now).is_err());
        }
        let mut damaged = String::from_utf8(sig).unwrap();
        damaged = damaged.replace(
            &STANDARD.encode(&doc),
            &STANDARD.encode(doc.replace("t6000", "t8112")),
        );
        assert!(Catalog::verify(damaged.as_bytes(), "beta", &key, now).is_err());
        for bad in [
            doc.replace("v1.0.0b21.1", "v1.0.0b20"),
            doc.replace("27.2", "26.6.2"),
            doc.replace("stage1.zip", "stage1-debug.zip"),
            doc.replace("build_tag.h", "missing.h"),
            doc.replace("\"sequence\":7", "\"sequence\":7,\"sequence\":9"),
        ] {
            assert!(Catalog::verify(&signed("beta", &bad, &signer), "beta", &key, now).is_err());
        }
        let bad = doc.replace(&hex(&sha256(b"build_cfg.h")), &"a".repeat(64));
        let verified = Catalog::verify(&signed("beta", &bad, &signer), "beta", &key, now).unwrap();
        assert!(unpack(&verified.entries[0], archive).is_err());
    }
}
