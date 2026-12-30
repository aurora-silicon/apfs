// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! A file packed the way macOS stores its own system files: 64 KiB pieces,
//! each LZFSE-compressed, behind a table of their offsets (decmpfs type 12).
//!
//! Apple's tools store the Recovery image of a stub like this. It takes about
//! three quarters of the space, which decides whether an Asahi stub has room.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Seek, SeekFrom, Write};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::thread;

use apfuse_compress::format::{CHUNK, HEADER_LEN};

use crate::error::{Error, Result, refuse};
use crate::hash::Sha256;

const TYPE_LZFSE_FORK: u32 = 12;
/// Marks a piece that is stored as it is.
const STORED: u8 = 0xff;
/// How much is compressed side by side.
const BATCH: usize = 256 * CHUNK;

/// A packed file on disk, and what it unpacks to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packed {
    pub path: PathBuf,
    /// Size and SHA-256 of the contents.
    pub size: u64,
    pub sha256: [u8; 32],
    /// Bytes of `path`.
    pub stored: u64,
}

impl Packed {
    pub fn header(&self) -> [u8; HEADER_LEN] {
        let mut out = [0; HEADER_LEN];
        out[..4].copy_from_slice(b"fpmc");
        out[4..8].copy_from_slice(&TYPE_LZFSE_FORK.to_le_bytes());
        out[8..].copy_from_slice(&self.size.to_le_bytes());
        out
    }

    /// Open the packed file, if it still has the size it was written with.
    pub fn open(&self) -> Result<File> {
        let file = File::open(&self.path).map_err(|e| {
            Error::Refused(format!("cannot open the saved file {}: {e}", self.path.display()))
        })?;
        if file.metadata()?.len() != self.stored {
            refuse!("the saved file {} has changed", self.path.display());
        }
        Ok(file)
    }

    /// Unpack everything and compare it with what was packed.
    pub fn verify(&self) -> Result<()> {
        let file = self.open()?;
        let c = apfuse_compress::format::parse(&self.header()).expect("own header");
        let mut table = apfuse_compress::format::ForkTable::default();
        let mut ws = apfuse_compress::format::Workspace::default();
        let mut hash = Sha256::new();
        let (mut raw, mut out) = (Vec::new(), vec![0; CHUNK]);
        for i in 0..self.size.div_ceil(CHUNK as u64) {
            let bad = |what: &str| Error::Verify(format!("{}: {what}", self.path.display()));
            let (at, len) = table
                .piece(&c, self.stored, i, |at, buf| file.read_exact_at(buf, at))
                .map_err(|_| bad("unreadable table"))?;
            raw.resize(len, 0);
            file.read_exact_at(&mut raw, at)?;
            let n = c.piece_size(i).ok_or_else(|| bad("too short"))?;
            c.expand(&raw, &mut out[..n], &mut ws).map_err(|_| bad("damaged piece"))?;
            hash.update(&out[..n]);
        }
        if hash.finish() != self.sha256 {
            return Err(Error::Verify(format!("{}: contents differ", self.path.display())));
        }
        Ok(())
    }
}

fn piece(encoder: &mut lzfse_rust::LzfseEncoder, src: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(src.len() + 1);
    encoder
        .encode_bytes(src, &mut out)
        .map_err(|e| Error::Refused(format!("cannot compress: {e}")))?;
    if out.len() > src.len() {
        out.clear();
        out.push(STORED);
        out.extend_from_slice(src);
    }
    Ok(out)
}

fn compress(data: &[u8]) -> Result<Vec<Vec<u8>>> {
    let jobs = thread::available_parallelism().map_or(1, |n| n.get()).min(8);
    let share = data.len().div_ceil(CHUNK).div_ceil(jobs).max(1) * CHUNK;
    thread::scope(|scope| {
        let parts: Vec<_> = data
            .chunks(share)
            .map(|part| {
                scope.spawn(move || {
                    let mut encoder = lzfse_rust::LzfseEncoder::default();
                    part.chunks(CHUNK).map(|c| piece(&mut encoder, c)).collect::<Result<Vec<_>>>()
                })
            })
            .collect();
        let mut out = Vec::new();
        for part in parts {
            out.extend(part.join().map_err(|_| Error::Refused("cannot compress".into()))??);
        }
        Ok(out)
    })
}

/// Pack the `size` bytes `fill` hands over into the new file `path`, and check
/// that they unpack again.
pub fn pack(
    path: &Path,
    size: u64,
    fill: impl FnOnce(&mut dyn FnMut(&[u8]) -> Result<()>) -> Result<()>,
) -> Result<Packed> {
    let pieces = size.div_ceil(CHUNK as u64);
    let table = (pieces + 1) * 4;
    if size == 0 || size + pieces + table > u64::from(u32::MAX) {
        refuse!("cannot pack a file of {size} bytes");
    }
    let file = OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path)?;
    let mut out = BufWriter::with_capacity(4 << 20, file);
    out.seek(SeekFrom::Start(table))?;
    let mut offsets = Vec::with_capacity(pieces as usize + 1);
    offsets.push(table as u32);
    let (mut at, mut taken) = (table, 0u64);
    let mut hash = Sha256::new();
    let mut pending: Vec<u8> = Vec::with_capacity(BATCH);
    let mut write = |data: &[u8]| -> Result<()> {
        for p in compress(data)? {
            out.write_all(&p)?;
            at += p.len() as u64;
            offsets.push(at as u32);
        }
        Ok(())
    };
    fill(&mut |mut chunk| {
        hash.update(chunk);
        taken += chunk.len() as u64;
        while !chunk.is_empty() {
            let n = chunk.len().min(BATCH - pending.len());
            pending.extend_from_slice(&chunk[..n]);
            chunk = &chunk[n..];
            if pending.len() == BATCH {
                write(&pending)?;
                pending.clear();
            }
        }
        Ok(())
    })?;
    if !pending.is_empty() {
        write(&pending)?;
    }
    if taken != size {
        refuse!("got {taken} bytes to pack, expected {size}");
    }
    let file = out.into_inner().map_err(|e| e.into_error())?;
    let bytes: Vec<u8> = offsets.iter().flat_map(|o| o.to_le_bytes()).collect();
    file.write_all_at(&bytes, 0)?;
    file.sync_all()?;
    let packed = Packed { path: path.to_path_buf(), size, sha256: hash.finish(), stored: at };
    packed.verify()?;
    Ok(packed)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn sample(len: usize) -> Vec<u8> {
        // Half text, half noise, so both kinds of piece occur.
        let mut x = 0x1234_5678_9abc_def0u64;
        (0..len)
            .map(|i| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if (i / (3 * CHUNK)) % 2 == 0 { b"recovery image "[i % 15] } else { x as u8 }
            })
            .collect()
    }

    #[test]
    fn packs_every_size_and_notices_damage() {
        let dir = std::env::temp_dir().join(format!("aurora-pack-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (i, len) in [1, CHUNK - 1, CHUNK, CHUNK + 1, 9 * CHUNK + 7, BATCH + 5].into_iter().enumerate() {
            let data = sample(len);
            let path = dir.join(format!("{i}"));
            // Odd piece sizes, as a network source would hand over.
            let packed = pack(&path, len as u64, |sink| data.chunks(70_001).try_for_each(sink)).unwrap();
            assert_eq!(packed.stored, std::fs::metadata(&path).unwrap().len());
            assert_eq!(packed.sha256, crate::hash::sha256(&data));
            if len > 3 * CHUNK {
                let mut bytes = std::fs::read(&path).unwrap();
                assert!(bytes.len() < len);
                let last = bytes.len() - 1;
                bytes[last] ^= 1;
                std::fs::write(&path, &bytes).unwrap();
                assert!(packed.verify().is_err());
                std::fs::write(&path, &bytes[..last]).unwrap();
                assert!(packed.verify().unwrap_err().to_string().contains("has changed"));
            }
            assert!(pack(&path, 1, |sink| sink(b"x")).is_err(), "never overwrites");
        }
        for (len, data) in [(5, &b"four"[..]), (3, b"four"), (0, b"")] {
            assert!(pack(&dir.join(format!("bad{len}")), len, |sink| sink(data)).is_err());
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
