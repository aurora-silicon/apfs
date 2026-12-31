// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The disk image inside an Apple Encrypted Archive.
//!
//! The Recovery image of a current restore image is one. Its key isn't secret:
//! the archive names a file at Apple's public key service that opens the
//! wrapped key next to it (HPKE base mode, DHKEM P-256, HKDF-SHA256,
//! AES-256-GCM). Follows the range reader of aurora-installer's
//! `asahi_firmware/aea_ro.py`, after Eryk Wieliczko's macos-firmware-extract.
//!
//! Every header and segment is authenticated before it is used, and every
//! decoded segment is checked against its SHA-256.

use std::collections::BTreeMap;
use std::thread;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine as _;
use ctr::cipher::{KeyIvInit, StreamCipher};
use hmac::{Hmac, Mac};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::pkcs8::DecodePrivateKey;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result, refuse};
use crate::json;
use crate::source::Source;

/// Segment size and segments per cluster.
#[derive(Clone, Copy)]
pub struct Profile {
    segment: usize,
    width: usize,
}

pub const RESTORE_IMAGE: Profile = Profile {
    segment: 1 << 20,
    width: 256,
};

const MAX_METADATA: usize = 1 << 20;
const ENTRY: usize = 40;
const MAC: usize = 32;
/// Segments fetched with one request and decoded side by side.
const BATCH: usize = 16;
const KEY_HOSTS: [&str; 2] = [
    "https://wkms-public.apple.com/fcs-keys/",
    "https://fcs-keys-pub-prod.cdn-apple.com/fcs-keys/",
];

fn malformed(what: &str) -> Error {
    Error::Refused(format!("the encrypted Recovery image is malformed ({what})"))
}

fn unauthentic(what: &str) -> Error {
    Error::Refused(format!(
        "the encrypted Recovery image failed its integrity check ({what})"
    ))
}

fn u32_at(b: &[u8], at: usize) -> usize {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for part in parts {
        mac.update(part);
    }
    mac
}

fn extract(salt: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    hmac(salt, parts).finalize().into_bytes().into()
}

fn expand(prk: &[u8], info: &[&[u8]], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len.next_multiple_of(32));
    let mut block: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut mac = hmac(prk, &[&block]);
        for part in info {
            mac.update(part);
        }
        mac.update(&[counter]);
        block = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&block);
        counter += 1;
    }
    out.truncate(len);
    out
}

fn derive(key: &[u8], salt: &[u8], info: &[&[u8]], len: usize) -> Vec<u8> {
    expand(&extract(salt, &[key]), info, len)
}

fn check_mac(material: &[u8], data: &[u8], salt: &[&[u8]], expected: &[u8], what: &str) -> Result<()> {
    let salted: usize = salt.iter().map(|s| s.len()).sum();
    let mut mac = hmac(&material[..32], salt);
    mac.update(data);
    mac.update(&(salted as u64).to_le_bytes());
    mac.verify_slice(expected).map_err(|_| unauthentic(what))
}

fn decrypt(material: &[u8], data: &mut [u8]) {
    ctr::Ctr128BE::<aes::Aes256>::new_from_slices(&material[32..64], &material[64..80])
        .expect("AES-256-CTR key and counter lengths")
        .apply_keystream(data);
}

fn metadata(data: &[u8]) -> Result<BTreeMap<&str, &[u8]>> {
    let mut out = BTreeMap::new();
    let mut rest = data;
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(malformed("metadata"));
        }
        let size = u32_at(rest, 0);
        if size < 6 || size > rest.len() {
            return Err(malformed("metadata"));
        }
        let entry = &rest[4..size];
        let split = entry.iter().position(|&b| b == 0).filter(|&at| at > 0);
        let name = split.and_then(|at| std::str::from_utf8(&entry[..at]).ok());
        let (Some(at), Some(name)) = (split, name) else {
            return Err(malformed("metadata"));
        };
        if out.insert(name, &entry[at + 1..]).is_some() {
            return Err(malformed("metadata"));
        }
        rest = &rest[size..];
    }
    Ok(out)
}

/// The address of the archive's key file, at Apple's key service only.
fn key_url<'a>(meta: &BTreeMap<&str, &'a [u8]>) -> Result<&'a str> {
    let url = meta
        .get("com.apple.wkms.fcs-key-url")
        .and_then(|raw| std::str::from_utf8(raw).ok())
        .ok_or_else(|| malformed("no key address"))?;
    let name = KEY_HOSTS.iter().find_map(|host| url.strip_prefix(host));
    let valid = name.and_then(|n| n.strip_suffix('=')).is_some_and(|n| {
        n.len() == 43 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    });
    if !valid {
        refuse!("the Recovery image names a key outside Apple's key service");
    }
    Ok(url)
}

/// Open the wrapped archive key with the key file (RFC 9180, base mode).
fn unwrap_key(response: &[u8], key_file: &[u8]) -> Result<Vec<u8>> {
    let pem = std::str::from_utf8(key_file).map_err(|_| malformed("key file"))?;
    let secret = p256::SecretKey::from_pkcs8_pem(pem.trim()).map_err(|_| malformed("key file"))?;
    let doc = std::str::from_utf8(response)
        .map_err(|_| malformed("wrapped key"))
        .and_then(json::parse)?;
    let field = |name: &str| {
        doc.str_field(name)
            .and_then(|v| base64::engine::general_purpose::STANDARD.decode(v).ok())
            .ok_or_else(|| malformed("wrapped key"))
    };
    let (enc, wrapped) = (field("enc-request")?, field("wrapped-key")?);
    if enc.len() != 65 || wrapped.len() != 48 {
        return Err(malformed("wrapped key"));
    }
    let peer = p256::PublicKey::from_sec1_bytes(&enc).map_err(|_| malformed("wrapped key"))?;
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
    let own = secret.public_key().to_encoded_point(false);

    let labeled_extract = |suite: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]| {
        extract(salt, &[b"HPKE-v1", suite, label, ikm])
    };
    let labeled_expand = |suite: &[u8], prk: &[u8], label: &[u8], info: &[&[u8]], len: usize| {
        let size = (len as u16).to_be_bytes();
        let mut parts: Vec<&[u8]> = vec![&size, b"HPKE-v1", suite, label];
        parts.extend_from_slice(info);
        expand(prk, &parts, len)
    };
    let kem = b"KEM\x00\x10";
    let eae = labeled_extract(kem, b"", b"eae_prk", shared.raw_secret_bytes());
    let shared = labeled_expand(kem, &eae, b"shared_secret", &[&enc, own.as_bytes()], 32);
    let suite = b"HPKE\x00\x10\x00\x01\x00\x02";
    let psk_id = labeled_extract(suite, b"", b"psk_id_hash", b"");
    let info = labeled_extract(suite, b"", b"info_hash", b"");
    let context: [&[u8]; 3] = [b"\0", &psk_id, &info];
    let secret = labeled_extract(suite, &shared, b"secret", b"");
    let key = labeled_expand(suite, &secret, b"key", &context, 32);
    let nonce = labeled_expand(suite, &secret, b"base_nonce", &context, 12);
    Aes256Gcm::new_from_slice(&key)
        .expect("AES-256 key length")
        .decrypt(Nonce::from_slice(&nonce), wrapped.as_slice())
        .ok()
        .filter(|k| k.len() == 32)
        .ok_or_else(|| unauthentic("archive key"))
}

struct Segment {
    size: usize,
    plain: usize,
    digest: [u8; 32],
    mac: [u8; 32],
}

/// What the checked root header says about an archive.
pub struct Archive {
    main: Vec<u8>,
    /// Decoded size of the image.
    pub size: u64,
    encoded: u64,
    start: u64,
    first_mac: [u8; 32],
    profile: Profile,
}

impl Archive {
    /// Read the headers of `src` and get its key with `fetch`.
    pub fn open(src: &dyn Source, fetch: impl Fn(&str) -> Result<Vec<u8>>) -> Result<Self> {
        Self::open_with(src, RESTORE_IMAGE, |meta| {
            let response = meta
                .get("com.apple.wkms.fcs-response")
                .ok_or_else(|| malformed("no wrapped key"))?;
            unwrap_key(response, &fetch(key_url(meta)?)?)
        })
    }

    fn open_with(
        src: &dyn Source,
        profile: Profile,
        key: impl Fn(&BTreeMap<&str, &[u8]>) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let mut head = [0; 12];
        if src.len() < head.len() as u64 {
            return Err(malformed("header"));
        }
        src.read_at(0, &mut head)?;
        let auth_len = u32_at(&head, 8);
        if &head[..4] != b"AEA1" || u32_at(&head, 4) != 1 {
            refuse!("the encrypted Recovery image has an unknown format");
        }
        let start = (12 + auth_len + 32 + 112) as u64;
        if auth_len == 0 || auth_len > MAX_METADATA || start > src.len() {
            return Err(malformed("header"));
        }
        let mut rest = vec![0; start as usize - 12];
        src.read_at(12, &mut rest)?;
        let (auth, rest) = rest.split_at(auth_len);
        let (salt, root) = rest.split_at(32);

        let key = key(&metadata(auth)?)?;
        let main = derive(&key, salt, &[b"AEA_AMK", &head[4..8]], 32);
        let material = derive(&main, b"", &[b"AEA_RHEK"], 80);
        check_mac(&material, &root[32..80], &[&root[80..], auth], &root[..32], "root")?;
        let mut plain = root[32..80].to_vec();
        decrypt(&material, &mut plain);
        let (size, encoded) = (u64_at(&plain, 0), u64_at(&plain, 8));
        if size == 0
            || encoded != src.len()
            || u32_at(&plain, 16) != profile.segment
            || u32_at(&plain, 20) != profile.width
            || plain[24] != b'e'
            || plain[25] != 2
        {
            return Err(malformed("root"));
        }
        Ok(Self {
            main,
            size,
            encoded,
            start,
            first_mac: root[80..112].try_into().unwrap(),
            profile,
        })
    }

    /// Check one cluster header. Returns its key, its segments and the MAC
    /// the next cluster must have.
    fn cluster(
        &self,
        src: &dyn Source,
        index: u64,
        at: u64,
        mac: &[u8; 32],
    ) -> Result<(Vec<u8>, Vec<Segment>, [u8; 32])> {
        let Profile { segment, width } = self.profile;
        let split = width * ENTRY;
        let mut data = vec![0; split + MAC + width * MAC];
        if at + data.len() as u64 > self.encoded {
            return Err(malformed("cluster"));
        }
        src.read_at(at, &mut data)?;
        let (headers, trailer) = data.split_at_mut(split);
        let key = derive(&self.main, b"", &[b"AEA_CK", &(index as u32).to_le_bytes()], 32);
        let material = derive(&key, b"", &[b"AEA_CHEK"], 80);
        check_mac(&material, headers, &[trailer], mac, "cluster")?;
        decrypt(&material, headers);
        let first = index * width as u64 * segment as u64;
        let segments = (0..width)
            .map(|i| {
                let e = &headers[i * ENTRY..][..ENTRY];
                let (plain, size) = (u32_at(e, 0), u32_at(e, 4));
                let before = first + (i * segment) as u64;
                let want = self.size.saturating_sub(before).min(segment as u64) as usize;
                if plain != want || size > plain || (plain > 0 && size == 0) {
                    return Err(malformed("segment"));
                }
                Ok(Segment {
                    size,
                    plain,
                    digest: e[8..].try_into().unwrap(),
                    mac: trailer[MAC + i * MAC..][..MAC].try_into().unwrap(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok((key, segments, trailer[..MAC].try_into().unwrap()))
    }

    fn decode(key: &[u8], index: usize, segment: &Segment, data: &mut [u8]) -> Result<Vec<u8>> {
        let material = derive(key, b"", &[b"AEA_SK", &(index as u32).to_le_bytes()], 80);
        check_mac(&material, data, &[], &segment.mac, "segment")?;
        decrypt(&material, data);
        let plain = if segment.size == segment.plain {
            data.to_vec()
        } else {
            let mut out = vec![0; segment.plain];
            apfuse_compress::lzfse::decompress_exact(data, &mut out)
                .map_err(|_| unauthentic("compressed segment"))?;
            out
        };
        if Sha256::digest(&plain)[..] != segment.digest {
            return Err(unauthentic("segment digest"));
        }
        Ok(plain)
    }

    /// Hand the segments `pick` wants to `sink`, in order. All cluster headers
    /// are read and checked either way.
    fn walk(
        &self,
        src: &dyn Source,
        pick: impl Fn(u64) -> bool,
        mut sink: impl FnMut(&[u8]) -> Result<()>,
    ) -> Result<()> {
        if src.len() != self.encoded {
            refuse!("the restore image changed while it was read");
        }
        let Profile { segment, width } = self.profile;
        let clusters = self.size.div_ceil(segment as u64).div_ceil(width as u64);
        let (mut at, mut mac) = (self.start, self.first_mac);
        for c in 0..clusters {
            let (key, segments, next) = self.cluster(src, c, at, &mac)?;
            at += (width * ENTRY + MAC + width * MAC) as u64;
            let used: u64 = segments.iter().map(|s| s.size as u64).sum();
            if at.checked_add(used).is_none_or(|end| end > self.encoded) {
                return Err(malformed("segment"));
            }
            for (b, batch) in segments.chunks(BATCH).enumerate() {
                let bytes: usize = batch.iter().map(|s| s.size).sum();
                let first = b * BATCH;
                let wanted = |i: usize| pick(c * width as u64 + (first + i) as u64);
                if bytes > 0 && (0..batch.len()).any(wanted) {
                    let mut data = vec![0; bytes];
                    src.read_at(at, &mut data)?;
                    let mut rest = data.as_mut_slice();
                    let key = &key;
                    let decoded: Vec<Result<Vec<u8>>> = thread::scope(|scope| {
                        let mut jobs = Vec::with_capacity(batch.len());
                        for (i, s) in batch.iter().enumerate() {
                            let (body, tail) = std::mem::take(&mut rest).split_at_mut(s.size);
                            rest = tail;
                            if s.plain > 0 && wanted(i) {
                                jobs.push(scope.spawn(move || Self::decode(key, first + i, s, body)));
                            }
                        }
                        jobs.into_iter()
                            .map(|j| j.join().unwrap_or_else(|_| Err(malformed("segment"))))
                            .collect()
                    });
                    for plain in decoded {
                        sink(&plain?)?;
                    }
                }
                at += bytes as u64;
            }
            mac = next;
        }
        // What follows up to the length the root names is padding (Apple's
        // 27.2 images have some). It's never read.
        Ok(())
    }

    /// The whole image, in order.
    pub fn copy(&self, src: &dyn Source, sink: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        self.walk(src, |_| true, sink)
    }

    /// The last `n` bytes of the image, at most one segment.
    pub fn tail(&self, src: &dyn Source, n: usize) -> Result<Vec<u8>> {
        let segment = self.profile.segment as u64;
        let last = (self.size - 1) / segment;
        let mut out = Vec::new();
        self.walk(src, |s| s + 1 >= last, |plain| {
            out.extend_from_slice(plain);
            Ok(())
        })?;
        Ok(out.split_off(out.len().saturating_sub(n)))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io;

    pub(crate) struct Memory(pub Vec<u8>);

    impl Source for Memory {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let at = offset as usize;
            let src = self
                .0
                .get(at..at + buf.len())
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            buf.copy_from_slice(src);
            Ok(())
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// aurora-installer's archives: each refusing one is wrong in one place.
    #[test]
    fn reads_the_shared_archives_and_refuses_every_damaged_one() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/aea");
        let text = std::fs::read_to_string(dir.join("expected.json")).unwrap();
        let doc = json::parse(&text).unwrap();
        let cases = doc.as_object().unwrap();
        assert_eq!(cases.len(), 36);
        let mut good = 0;
        for (name, case) in cases {
            let profile = match case.str_field("profile").unwrap() {
                "restore" => RESTORE_IMAGE,
                _ => Profile { segment: 1024, width: 4 },
            };
            let key = hex(case.str_field("key").unwrap());
            let src = Memory(std::fs::read(dir.join(format!("{name}.aea"))).unwrap());
            let mut out = Vec::new();
            let result = Archive::open_with(&src, profile, |_| Ok(key.clone())).and_then(|a| {
                a.copy(&src, |chunk| {
                    out.extend_from_slice(chunk);
                    Ok(())
                })?;
                a.tail(&src, 512)
            });
            match case.str_field("expect").unwrap() {
                "ok" => {
                    let tail = result.unwrap_or_else(|e| panic!("{name}: {e}"));
                    assert_eq!(Sha256::digest(&out)[..], hex(case.str_field("sha256").unwrap()), "{name}");
                    assert_eq!(tail, out[out.len().saturating_sub(512)..], "{name}");
                    good += 1;
                }
                want => {
                    let why = result.expect_err(name).to_string();
                    let kind = if want == "invalidArchive" {
                        why.contains("malformed") || why.contains("unknown format")
                    } else {
                        why.contains("integrity")
                    };
                    assert!(kind, "{name}: wanted {want}, got {why}");
                }
            }
        }
        assert_eq!(good, 8);
    }

    #[test]
    fn a_damaged_image_never_reaches_the_sink_past_the_damage() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/aea");
        let mut data = std::fs::read(dir.join("clusters-stored.aea")).unwrap();
        let last = data.len() - 1;
        data[last] ^= 1;
        let src = Memory(data);
        let key: Vec<u8> = (0..32).collect();
        let small = Profile { segment: 1024, width: 4 };
        let archive = Archive::open_with(&src, small, |_| Ok(key.clone())).unwrap();
        let mut got = 0;
        assert!(archive.copy(&src, |c| { got += c.len(); Ok(()) }).is_err());
        assert!(got < 9339, "{got}");
    }

    /// RFC 9180, A.3.1 has the same KEM and KDF with AES-128, so check the
    /// whole opening against a key wrapped here by the standard's own steps.
    #[test]
    fn opens_a_wrapped_key_and_refuses_a_foreign_one() {
        use p256::pkcs8::EncodePrivateKey;
        let secret = |n: u8| p256::SecretKey::from_slice(&[n; 32]).unwrap();
        let pem = |n| secret(n).to_pkcs8_pem(Default::default()).unwrap().to_string();
        let response = include_str!("aea/wrapped.json");
        assert_eq!(unwrap_key(response.as_bytes(), pem(7).as_bytes()).unwrap(), [0x5a; 32]);
        let why = unwrap_key(response.as_bytes(), pem(8).as_bytes()).unwrap_err().to_string();
        assert!(why.contains("integrity"), "{why}");
        for bad in ["", "{}", r#"{"enc-request":"AAAA","wrapped-key":"AAAA"}"#] {
            assert!(unwrap_key(bad.as_bytes(), pem(7).as_bytes()).is_err(), "{bad}");
        }
        assert!(unwrap_key(response.as_bytes(), b"-----BEGIN PRIVATE KEY-----").is_err());
    }

    #[test]
    fn takes_a_key_only_from_apples_key_service() {
        let name = format!("{}=", "B".repeat(43));
        let check = |url: String| {
            let meta = BTreeMap::from([("com.apple.wkms.fcs-key-url", url.as_bytes())]);
            key_url(&meta).is_ok()
        };
        for host in KEY_HOSTS {
            assert!(check(format!("{host}{name}")));
        }
        for bad in [
            format!("http://wkms-public.apple.com/fcs-keys/{name}"),
            format!("https://wkms-public.apple.com.example.org/fcs-keys/{name}"),
            format!("https://example.org/fcs-keys/{name}"),
            format!("{}{name}?x", KEY_HOSTS[0]),
            format!("{}../{name}", KEY_HOSTS[0]),
            KEY_HOSTS[0].to_string(),
        ] {
            assert!(!check(bad.clone()), "{bad}");
        }
        assert!(key_url(&BTreeMap::new()).is_err());
    }
}
