// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Reading members out of a zip archive (an IPSW), with ZIP64.
//!
//! Stored and deflated members only, which is all an IPSW holds. Every
//! member's CRC-32 is checked as it is read.

use std::collections::BTreeMap;

use crate::Error;
use crate::source::Source;

/// Largest deflated member inflated in memory. Restore firmware is tens of
/// megabytes; anything bigger is a disk image, which an IPSW stores.
const INFLATE_LIMIT: u64 = 512 << 20;

/// How much of a stored member is handed on at a time.
const CHUNK: usize = 8 << 20;

#[derive(Clone, Debug)]
pub struct Entry {
    pub name: String,
    method: u16,
    crc: u32,
    compressed: u64,
    pub size: u64,
    header_at: u64,
    /// Unix mode bits when the archiver recorded them.
    mode: Option<u32>,
}

impl Entry {
    pub fn is_dir(&self) -> bool {
        self.name.ends_with('/')
    }

    pub fn is_symlink(&self) -> bool {
        self.mode.is_some_and(|m| m & 0o170000 == 0o120000)
    }
}

pub struct Archive {
    src: Box<dyn Source>,
    entries: BTreeMap<String, Entry>,
}

fn bad(what: &'static str) -> Error {
    Error::Zip(what)
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

fn u64_at(b: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(b[at..at + 8].try_into().unwrap())
}

impl Archive {
    pub fn open(src: Box<dyn Source>) -> Result<Self, Error> {
        let len = src.len();
        if len < 22 {
            return Err(bad("archive too short"));
        }
        // The end record is 22 bytes plus a comment of up to 64 KiB.
        let tail_len = len.min(22 + 0xffff + 20);
        let mut tail = vec![0; tail_len as usize];
        src.read_at(len - tail_len, &mut tail)?;
        let eocd = (0..=tail.len() - 22)
            .rev()
            .find(|&i| {
                u32_at(&tail, i) == 0x0605_4b50
                    && usize::from(u16_at(&tail, i + 20)) == tail.len() - (i + 22)
            })
            .ok_or_else(|| bad("no end of central directory"))?;
        let mut count = u64::from(u16_at(&tail, eocd + 10));
        let mut cd_len = u64::from(u32_at(&tail, eocd + 12));
        let mut cd_at = u64::from(u32_at(&tail, eocd + 16));
        if eocd >= 20 && u32_at(&tail, eocd - 20) == 0x0706_4b50 {
            let at = u64_at(&tail, eocd - 12);
            let mut record = [0u8; 56];
            src.read_at(at, &mut record)?;
            if u32_at(&record, 0) != 0x0606_4b50 {
                return Err(bad("bad ZIP64 end record"));
            }
            count = u64_at(&record, 32);
            cd_len = u64_at(&record, 40);
            cd_at = u64_at(&record, 48);
        }
        if cd_at.checked_add(cd_len).is_none_or(|end| end > len) || cd_len > 64 << 20 {
            return Err(bad("central directory out of range"));
        }
        let mut cd = vec![0; cd_len as usize];
        src.read_at(cd_at, &mut cd)?;

        let mut entries = BTreeMap::new();
        let mut at = 0;
        for _ in 0..count {
            let header = cd
                .get(at..at + 46)
                .ok_or_else(|| bad("short central directory"))?;
            if u32_at(header, 0) != 0x0201_4b50 {
                return Err(bad("bad central directory entry"));
            }
            let made_by = u16_at(header, 4);
            let flags = u16_at(header, 8);
            let method = u16_at(header, 10);
            let crc = u32_at(header, 16);
            let mut compressed = u64::from(u32_at(header, 20));
            let mut size = u64::from(u32_at(header, 24));
            let name_len = usize::from(u16_at(header, 28));
            let extra_len = usize::from(u16_at(header, 30));
            let comment_len = usize::from(u16_at(header, 32));
            let external = u32_at(header, 38);
            let mut header_at = u64::from(u32_at(header, 42));
            let name = cd
                .get(at + 46..at + 46 + name_len)
                .ok_or_else(|| bad("short entry name"))?;
            let name = String::from_utf8(name.to_vec()).map_err(|_| bad("entry name not UTF-8"))?;
            let mut extra = cd
                .get(at + 46 + name_len..at + 46 + name_len + extra_len)
                .ok_or_else(|| bad("short extra field"))?;
            while extra.len() >= 4 {
                let (id, n) = (u16_at(extra, 0), usize::from(u16_at(extra, 2)));
                let body = extra
                    .get(4..4 + n)
                    .ok_or_else(|| bad("short extra field"))?;
                if id == 1 {
                    // Each 64-bit value is present only where the 32-bit
                    // field is saturated, in this order.
                    let mut values = body.chunks_exact(8).map(|c| u64_at(c, 0));
                    for field in [&mut size, &mut compressed, &mut header_at] {
                        if *field == 0xffff_ffff {
                            *field = values.next().ok_or_else(|| bad("short ZIP64 field"))?;
                        }
                    }
                }
                extra = &extra[4 + n..];
            }
            if flags & 1 != 0 {
                return Err(bad("encrypted member"));
            }
            let mode = (made_by >> 8 == 3).then_some(external >> 16);
            at += 46 + name_len + extra_len + comment_len;
            let entry = Entry {
                name: name.clone(),
                method,
                crc,
                compressed,
                size,
                header_at,
                mode,
            };
            if entries.insert(name, entry).is_some() {
                return Err(bad("duplicate member name"));
            }
        }
        Ok(Self { src, entries })
    }

    pub fn entry(&self, name: &str) -> Option<&Entry> {
        self.entries.get(name)
    }

    /// Members whose names start with `prefix`, in name order.
    pub fn under<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = &'a Entry> + 'a {
        self.entries
            .range(prefix.to_string()..)
            .take_while(move |(name, _)| name.starts_with(prefix))
            .map(|(_, e)| e)
    }

    fn data_at(&self, e: &Entry) -> Result<u64, Error> {
        let mut header = [0u8; 30];
        self.src.read_at(e.header_at, &mut header)?;
        if u32_at(&header, 0) != 0x0403_4b50 {
            return Err(bad("bad local header"));
        }
        let skip = 30 + u64::from(u16_at(&header, 26)) + u64::from(u16_at(&header, 28));
        let at = e.header_at + skip;
        if at
            .checked_add(e.compressed)
            .is_none_or(|end| end > self.src.len())
        {
            return Err(bad("member out of range"));
        }
        Ok(at)
    }

    /// A whole member, in memory.
    pub fn read(&self, e: &Entry) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        match e.method {
            0 => {
                if e.size > INFLATE_LIMIT || e.compressed > INFLATE_LIMIT {
                    return Err(bad("stored member too large to read in memory"));
                }
                self.copy(e, |chunk| {
                    out.extend_from_slice(chunk);
                    Ok(())
                })?;
            }
            8 => {
                if e.size > INFLATE_LIMIT || e.compressed > INFLATE_LIMIT {
                    return Err(bad("deflated member too large to inflate in memory"));
                }
                let mut packed = vec![0; e.compressed as usize];
                self.src.read_at(self.data_at(e)?, &mut packed)?;
                out = vec![0; e.size as usize];
                let n = apfuse_compress::inflate::inflate(&packed, &mut out)
                    .map_err(|_| bad("bad deflate stream"))?;
                if n != out.len() {
                    return Err(bad("deflate stream ended early"));
                }
                if crc32(&out) != e.crc {
                    return Err(bad("CRC mismatch"));
                }
            }
            _ => return Err(bad("unsupported compression method")),
        }
        Ok(out)
    }

    /// A stored member as a source of its own.
    pub fn stored(&self, e: &Entry) -> Result<Member<'_>, Error> {
        if e.method != 0 || e.compressed != e.size {
            return Err(bad("only a stored member can be read in part"));
        }
        Ok(Member { src: &*self.src, start: self.data_at(e)?, len: e.size })
    }

    /// The last `n` bytes of a stored member.
    pub fn tail(&self, e: &Entry, n: u64) -> Result<Vec<u8>, Error> {
        if e.method != 0 || e.compressed != e.size {
            return Err(bad("only a stored member can be read in part"));
        }
        let n = n.min(e.size);
        let mut out = vec![0; n as usize];
        self.src.read_at(self.data_at(e)? + e.size - n, &mut out)?;
        Ok(out)
    }

    /// A stored member, handed to `sink` in order without holding all of it.
    pub fn copy(
        &self,
        e: &Entry,
        mut sink: impl FnMut(&[u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if e.method != 0 {
            return Err(bad("only a stored member can be streamed"));
        }
        if e.compressed != e.size {
            return Err(bad("stored member sizes disagree"));
        }
        let start = self.data_at(e)?;
        let mut crc = Crc32::default();
        let mut buf = vec![0; e.size.min(CHUNK as u64) as usize];
        let mut done = 0;
        while done < e.size {
            let n = (e.size - done).min(buf.len() as u64) as usize;
            self.src.read_at(start + done, &mut buf[..n])?;
            crc.update(&buf[..n]);
            sink(&buf[..n])?;
            done += n as u64;
        }
        if crc.finish() != e.crc {
            return Err(bad("CRC mismatch"));
        }
        Ok(())
    }
}

pub struct Member<'a> {
    src: &'a dyn Source,
    start: u64,
    len: u64,
}

impl Source for Member<'_> {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        if offset.checked_add(buf.len() as u64).is_none_or(|end| end > self.len) {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        self.src.read_at(self.start + offset, buf)
    }
}

const CRC_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// The zip format's CRC-32 (IEEE 802.3, reflected).
#[derive(Default)]
struct Crc32(u32);

impl Crc32 {
    fn update(&mut self, data: &[u8]) {
        let mut c = !self.0;
        for &b in data {
            c = CRC_TABLE[((c ^ u32::from(b)) & 0xff) as usize] ^ (c >> 8);
        }
        self.0 = !c;
    }

    fn finish(self) -> u32 {
        self.0
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut c = Crc32::default();
    c.update(data);
    c.finish()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::io;

    struct Memory(Vec<u8>);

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

    /// A stored-only archive, with a symlink and a ZIP64 end record.
    pub fn archive(members: &[(&str, &[u8], u32)]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut cd = Vec::new();
        for (name, data, mode) in members {
            let at = out.len() as u32;
            let crc = crc32(data);
            let local = [
                &0x0403_4b50u32.to_le_bytes()[..],
                &20u16.to_le_bytes(),
                &0u16.to_le_bytes(),
                &0u16.to_le_bytes(),
                &[0; 4],
                &crc.to_le_bytes(),
                &(data.len() as u32).to_le_bytes(),
                &(data.len() as u32).to_le_bytes(),
                &(name.len() as u16).to_le_bytes(),
                &0u16.to_le_bytes(),
            ]
            .concat();
            out.extend(local);
            out.extend(name.as_bytes());
            out.extend(*data);
            cd.extend(
                [
                    &0x0201_4b50u32.to_le_bytes()[..],
                    &(0x0300u16 | 20).to_le_bytes(),
                    &20u16.to_le_bytes(),
                    &0u16.to_le_bytes(),
                    &0u16.to_le_bytes(),
                    &[0; 4],
                    &crc.to_le_bytes(),
                    &(data.len() as u32).to_le_bytes(),
                    &(data.len() as u32).to_le_bytes(),
                    &(name.len() as u16).to_le_bytes(),
                    &0u16.to_le_bytes(),
                    &0u16.to_le_bytes(),
                    &0u16.to_le_bytes(),
                    &0u16.to_le_bytes(),
                    &(mode << 16).to_le_bytes(),
                    &at.to_le_bytes(),
                ]
                .concat(),
            );
            cd.extend(name.as_bytes());
        }
        let cd_at = out.len() as u64;
        out.extend(&cd);
        let eocd64_at = out.len() as u64;
        out.extend(0x0606_4b50u32.to_le_bytes());
        out.extend(44u64.to_le_bytes());
        out.extend([0; 12]);
        out.extend((members.len() as u64).to_le_bytes());
        out.extend((members.len() as u64).to_le_bytes());
        out.extend((cd.len() as u64).to_le_bytes());
        out.extend(cd_at.to_le_bytes());
        out.extend(0x0706_4b50u32.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(eocd64_at.to_le_bytes());
        out.extend(1u32.to_le_bytes());
        out.extend(0x0605_4b50u32.to_le_bytes());
        out.extend([0; 4]);
        out.extend(0xffffu16.to_le_bytes());
        out.extend(0xffffu16.to_le_bytes());
        out.extend(0xffff_ffffu32.to_le_bytes());
        out.extend(0xffff_ffffu32.to_le_bytes());
        out.extend(0u16.to_le_bytes());
        out
    }

    #[test]
    fn reads_members_symlinks_and_zip64() {
        let bytes = archive(&[
            ("BuildManifest.plist", b"manifest", 0o100644),
            ("Bootability/Link", b"Versions/Current/Link", 0o120755),
            ("Firmware/", b"", 0o40755),
        ]);
        let zip = Archive::open(Box::new(Memory(bytes))).unwrap();
        let manifest = zip.entry("BuildManifest.plist").unwrap();
        assert_eq!(zip.read(manifest).unwrap(), b"manifest");
        let link = zip.entry("Bootability/Link").unwrap();
        assert!(link.is_symlink());
        assert_eq!(zip.read(link).unwrap(), b"Versions/Current/Link");
        assert!(zip.entry("Firmware/").unwrap().is_dir());
        let names: Vec<_> = zip.under("Bootability/").map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["Bootability/Link"]);
    }

    #[test]
    fn detects_corruption() {
        let mut bytes = archive(&[("a", b"hello", 0o100644)]);
        let at = bytes.windows(5).position(|w| w == b"hello").unwrap();
        bytes[at] = b'j';
        let zip = Archive::open(Box::new(Memory(bytes))).unwrap();
        assert!(zip.read(zip.entry("a").unwrap()).is_err());
    }

    #[test]
    fn crc32_matches_reference() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    #[test]
    fn short_archives_and_oversized_stored_members_return_err_without_panic() {
        for short in [
            Vec::new(),
            vec![0u8; 3],
            b"PK\x05\x06".to_vec(),
            b"PK\x05\x060123456789abcdef".to_vec(),
        ] {
            assert!(Archive::open(Box::new(Memory(short))).is_err());
        }

        // EOCD signature inside a trailing comment must not fool EOCD lookup.
        let mut with_comment = archive(&[("a", b"hello", 0o100644)]);
        let comment = b"fake\x50\x4b\x05\x06tail";
        let comment_len_at = with_comment.len() - 2;
        with_comment[comment_len_at..comment_len_at + 2]
            .copy_from_slice(&(comment.len() as u16).to_le_bytes());
        with_comment.extend_from_slice(comment);
        let zip = Archive::open(Box::new(Memory(with_comment))).unwrap();
        assert_eq!(zip.read(zip.entry("a").unwrap()).unwrap(), b"hello");

        // Archive::read must refuse stored members exceeding INFLATE_LIMIT before allocating.
        let fake_large = Entry {
            name: "huge.bin".into(),
            method: 0,
            crc: 0,
            compressed: INFLATE_LIMIT + 1,
            size: INFLATE_LIMIT + 1,
            header_at: 0,
            mode: Some(0o100644),
        };
        assert!(zip.read(&fake_large).is_err());
    }
}
