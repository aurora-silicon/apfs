// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Authenticate the release channel before consuming the signed catalog.

use super::{invalid, timestamp};
use crate::error::{Error, Result, refuse};
use crate::hash::{hex, sha256, sha384};
use ed25519_dalek::{Signature, VerifyingKey};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

const ED_SPKI: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
const ML65_SPKI: &[u8] =
    b"\x30\x82\x07\xb2\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x12\x03\x82\x07\xa1\x00";
const ML87_SPKI: &[u8] =
    b"\x30\x82\x0a\x32\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x13\x03\x82\x0a\x21\x00";

fn openssl_command() -> Command {
    #[cfg(test)]
    if let Some(path) = std::env::var_os("AURORA_TEST_OPENSSL") {
        return Command::new(path);
    }
    Command::new("/usr/bin/openssl")
}

fn packaged(dir: &Path, name: &str) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(name))
        .map_err(|e| {
            Error::Refused(format!(
                "cannot open packaged Stage 1 trust file {name}: {e}"
            ))
        })?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.uid() != 0 || meta.gid() != 0 || meta.mode() & 0o7777 != 0o644 {
        refuse!("invalid packaged Stage 1 trust file {name}");
    }
    let mut data = Vec::new();
    file.take(65537).read_to_end(&mut data)?;
    if data.is_empty() || data.len() > 65536 || data.len() as u64 != meta.len() {
        return Err(invalid());
    }
    Ok(data)
}

// Pass the exact checked bytes to OpenSSL. Never reopen a package path after
// verifying its digest. The descriptors stay alive until pkeyutl exits.
fn snapshot(bytes: &[u8]) -> Result<File> {
    // SAFETY: the static name is NUL-terminated. A successful call returns a fresh fd.
    let fd = unsafe { libc::memfd_create(c"aurora-public".as_ptr(), libc::MFD_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // SAFETY: this File takes sole ownership of the descriptor returned above.
    let mut file = unsafe { File::from_raw_fd(fd) };
    file.write_all(bytes)?;
    Ok(file)
}

fn fd_path(file: &File) -> String {
    format!("/proc/{}/fd/{}", std::process::id(), file.as_raw_fd())
}

pub(super) struct Pair {
    pub(super) ed: [u8; 32],
    pub(super) ml: Vec<u8>,
    signature_len: usize,
    pub(super) validity: std::ops::Range<i64>,
}

impl Pair {
    fn new(ed: &[u8], ml: Vec<u8>, root: bool) -> Result<Self> {
        let (prefix, len, signature_len) = if root {
            (ML87_SPKI, 2592, 4627)
        } else {
            (ML65_SPKI, 1952, 3309)
        };
        if !ml.starts_with(prefix) || ml.len() != prefix.len() + len {
            return Err(invalid());
        }
        Ok(Self {
            ed: ed.try_into().map_err(|_| invalid())?,
            ml,
            signature_len,
            validity: i64::MIN..i64::MAX,
        })
    }

    pub(super) fn verify(&self, msg: &[u8], ed: &[u8], ml: &[u8]) -> Result<()> {
        if ml.len() != self.signature_len {
            return Err(invalid());
        }
        VerifyingKey::from_bytes(&self.ed)
            .map_err(|_| invalid())?
            .verify_strict(msg, &Signature::from_slice(ed).map_err(|_| invalid())?)
            .map_err(|_| Error::Refused("Stage 1 Ed25519 signature did not verify".into()))?;
        let key = snapshot(&self.ml)?;
        let signature = snapshot(ml)?;
        let message = snapshot(msg)?;
        let status = openssl_command()
            .env_clear()
            .args([
                "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey",
            ])
            .arg(fd_path(&key))
            .arg("-sigfile")
            .arg(fd_path(&signature))
            .arg("-in")
            .arg(fd_path(&message))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            refuse!("Stage 1 ML-DSA verification failed. OpenSSL 3.5 or newer is required.");
        }
        Ok(())
    }
}

struct Anchor<'a> {
    id: &'a str,
    ed_sha384: &'a str,
    ml_sha384: &'a str,
}

const ROOT: Anchor<'static> = Anchor {
    id: "aurora-production-ryan-20261216T081419Z",
    ed_sha384: "8ce697c94e52eede8a24411870ffb04ef3b78a72c34c2fea508eec6a91bab3bf276fdb3b27f8c101aaf81b472ac808a0",
    ml_sha384: "d261ad107709a18c8bfd85dc1a2ca092e8174a1b531987b1dd59835d1d6e2bcb26f102adbafe585e53b19345372368c0",
};

pub(super) fn load(dir: &Path, channel: &str, now: i64) -> Result<Pair> {
    authenticate(|name| packaged(dir, name), &ROOT, channel, now)
}

fn authenticate(
    read: impl Fn(&str) -> Result<Vec<u8>>,
    root: &Anchor,
    channel: &str,
    now: i64,
) -> Result<Pair> {
    if channel != "beta" {
        return Err(invalid());
    }
    let ed = read("root-ed25519.der")?;
    let ml = read("root-mldsa87.der")?;
    if hex(&sha384(&ed)) != root.ed_sha384 || hex(&sha384(&ml)) != root.ml_sha384 {
        refuse!("Stage 1 production root mismatch");
    }
    let pins = read("root-pins.sha384")?;
    if pins
        != format!(
            "{}  ED25519.der\n{}  ML-DSA-87.der\n",
            root.ed_sha384, root.ml_sha384
        )
        .as_bytes()
    {
        refuse!("Stage 1 root pin list mismatch");
    }
    let authority = Pair::new(ed.strip_prefix(ED_SPKI).ok_or_else(invalid)?, ml, true)?;
    let signed = |name: &str| -> Result<Vec<u8>> {
        let data = read(&format!("{name}.txt"))?;
        authority.verify(
            &data,
            &read(&format!("{name}.root-ed25519.sig"))?,
            &read(&format!("{name}.root-mldsa87.sig"))?,
        )?;
        Ok(data)
    };
    let cert = signed("beta-subkey-cert")?;
    let revoked = signed("revoked-subkeys")?;
    let mut pair = Pair::new(&read("beta.pub")?, read("beta-mldsa65.der")?, false)?;
    let ed_hash = hex(&sha256(&pair.ed));
    let ml_hash = hex(&sha256(&pair.ml));
    let text = std::str::from_utf8(&cert).map_err(|_| invalid())?;
    let mut lines = text.split_terminator('\n');
    for line in [
        "AURORA-SUBKEY-CERT-V1".to_owned(),
        "purpose=stage1-metadata".to_owned(),
        format!("channel={channel}"),
        format!("subkey-ed25519-raw-sha256={ed_hash}"),
        format!("subkey-mldsa65-der-sha256={ml_hash}"),
        format!("root={}", root.id),
        format!("root-pins-file-sha384={}", hex(&sha384(&pins))),
    ] {
        if lines.next() != Some(&line) {
            return Err(invalid());
        }
    }
    let mut time = |prefix: &str| {
        timestamp(
            lines
                .next()
                .and_then(|s| s.strip_prefix(prefix))
                .ok_or_else(invalid)?,
        )
    };
    let start = time("not-before=")?;
    let end = time("not-after=")?;
    if !text.ends_with('\n') || lines.next().is_some() || now < start || now >= end {
        refuse!("Stage 1 certificate is invalid or out of date");
    }
    let text = std::str::from_utf8(&revoked).map_err(|_| invalid())?;
    let mut entries = text.split_terminator('\n');
    if !text.ends_with('\n') || entries.next() != Some("AURORA-REVOKED-SUBKEYS-V1") {
        return Err(invalid());
    }
    for fp in entries {
        if fp.len() != 64
            || !fp
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(invalid());
        }
        if fp == ed_hash || fp == ml_hash {
            refuse!("Stage 1 signing key revoked");
        }
    }
    pair.validity = start..end;
    Ok(pair)
}

#[cfg(test)]
fn disposable(algorithm: &str) -> (File, Vec<u8>) {
    let openssl = |args: &[&str]| {
        let o = openssl_command().args(args).output().unwrap();
        assert!(o.status.success(), "OpenSSL 3.5+ required for hybrid tests");
        o.stdout
    };
    let private = snapshot(&openssl(&["genpkey", "-algorithm", algorithm])).unwrap();
    let public = openssl(&[
        "pkey",
        "-in",
        &fd_path(&private),
        "-pubout",
        "-outform",
        "DER",
    ]);
    (private, public)
}

#[cfg(test)]
fn sign_ml(key: &File, bytes: &[u8]) -> Vec<u8> {
    let msg = snapshot(bytes).unwrap();
    let result = openssl_command()
        .args([
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            &fd_path(key),
            "-in",
            &fd_path(&msg),
        ])
        .output()
        .unwrap();
    assert!(result.status.success());
    result.stdout
}

#[cfg(test)]
static TEST_ML: std::sync::LazyLock<(File, Vec<u8>)> =
    std::sync::LazyLock::new(|| disposable("ML-DSA-65"));

#[cfg(test)]
pub(super) fn test_pair(ed: [u8; 32]) -> Pair {
    Pair::new(&ed, TEST_ML.1.clone(), false).unwrap()
}

#[cfg(test)]
pub(super) fn test_signature(msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
    (TEST_ML.1.clone(), sign_ml(&TEST_ML.0, msg))
}

#[test]
fn both_roots_must_authorize_current_unrevoked_beta_keys() {
    use ed25519_dalek::{Signer, SigningKey};
    use std::collections::BTreeMap;
    let signer = SigningKey::from_bytes(&[7; 32]);
    let ed = [ED_SPKI, signer.verifying_key().as_bytes()].concat();
    let (private, ml) = disposable("ML-DSA-87");
    let root = Anchor {
        id: "test",
        ed_sha384: &hex(&sha384(&ed)),
        ml_sha384: &hex(&sha384(&ml)),
    };
    let pins = format!(
        "{}  ED25519.der\n{}  ML-DSA-87.der\n",
        root.ed_sha384, root.ml_sha384
    );
    let sub = SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes();
    let a = hex(&sha256(&sub));
    let b = hex(&sha256(&TEST_ML.1));
    let cert = format!(
        "AURORA-SUBKEY-CERT-V1\npurpose=stage1-metadata\nchannel=beta\nsubkey-ed25519-raw-sha256={a}\nsubkey-mldsa65-der-sha256={b}\nroot=test\nroot-pins-file-sha384={}\nnot-before=2026-01-01T00:00:00Z\nnot-after=2027-01-01T00:00:00Z\n",
        hex(&sha384(pins.as_bytes()))
    );
    let build = |cert: &str, revoked: &str| {
        let mut files = BTreeMap::<String, Vec<u8>>::new();
        files.insert("root-ed25519.der".into(), ed.clone());
        files.insert("root-mldsa87.der".into(), ml.clone());
        files.insert("root-pins.sha384".into(), pins.as_bytes().to_vec());
        files.insert("beta.pub".into(), sub.to_vec());
        files.insert("beta-mldsa65.der".into(), TEST_ML.1.clone());
        let list = format!("AURORA-REVOKED-SUBKEYS-V1\n{revoked}");
        for (name, text) in [
            ("beta-subkey-cert", cert),
            ("revoked-subkeys", list.as_str()),
        ] {
            files.insert(format!("{name}.txt"), text.as_bytes().to_vec());
            files.insert(
                format!("{name}.root-ed25519.sig"),
                signer.sign(text.as_bytes()).to_bytes().to_vec(),
            );
            files.insert(
                format!("{name}.root-mldsa87.sig"),
                sign_ml(&private, text.as_bytes()),
            );
        }
        files
    };
    let check = |files: &BTreeMap<String, Vec<u8>>, now| {
        authenticate(
            |n| files.get(n).cloned().ok_or_else(invalid),
            &root,
            "beta",
            now,
        )
    };
    let now = timestamp("2026-06-01T00:00:00Z").unwrap();
    let valid = build(&cert, "");
    let certified = check(&valid, now).unwrap();
    assert_eq!(
        certified.validity.start,
        timestamp("2026-01-01T00:00:00Z").unwrap()
    );
    assert_eq!(
        certified.validity.end,
        timestamp("2027-01-01T00:00:00Z").unwrap()
    );
    for name in valid.keys() {
        let mut changed = valid.clone();
        changed.get_mut(name).unwrap()[0] ^= 1;
        assert!(check(&changed, now).is_err(), "{name}");
        changed.remove(name);
        assert!(check(&changed, now).is_err(), "{name}");
    }
    for time in ["2025-12-31T23:59:59Z", "2027-01-01T00:00:00Z"] {
        assert!(check(&valid, timestamp(time).unwrap()).is_err());
    }
    for fp in [&a, &b] {
        assert!(check(&build(&cert, &format!("{fp}\n")), now).is_err());
    }
    for altered in [
        cert.replace("channel=beta", "channel=edge"),
        cert.replace(&a, &b),
        cert.replace(&b, &a),
        cert.replace("purpose=stage1-metadata", "purpose=other"),
    ] {
        assert!(check(&build(&altered, ""), now).is_err());
    }
}
