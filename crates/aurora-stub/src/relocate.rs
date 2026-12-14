// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Offline, rightward movement of a contiguous ESP, boot and closed root.
//!
//! Deliberately test-only until the boot environment, backup, power monitor,
//! dual-GPT transaction and nonmoving journal are qualified together.
//! No device discovery, partition table writes, mounting or key handling here.
//! The caller supplies exclusive handles and a durable, independently pinned
//! manifest digest. Journal loss is a hard stop, never a request to start over.
use crate::hash::sha256;
use std::fs::File;
use std::io::{self, Error, Result};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::time::{Duration, Instant};

const PAGE: usize = 4096;
const BODY: u64 = (2 * PAGE) as u64;
const MAX_CHUNKS: u64 = 1 << 20;
type Digest = [u8; 32];

fn require(ok: bool, why: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(Error::new(io::ErrorKind::InvalidData, why))
    }
}

#[derive(Clone, Copy)]
pub struct Plan {
    // Digest of the independently validated layout, including disk and partition IDs.
    pub layout: Digest,
    pub sector: u64,
    pub first: u64,
    pub boot: u64,
    pub root: u64,
    pub end: u64,
    pub shift: u64,
    pub limit: u64, // first byte of the next protected region
    pub chunk: u64,
}

impl Plan {
    pub fn count(self) -> Result<usize> {
        require(
            self.layout != [0; 32] && matches!(self.sector, 512 | 4096),
            "invalid disk identity or sector",
        )?;
        require(
            self.first > 0
                && self.first < self.boot
                && self.boot < self.root
                && self.root < self.end,
            "expected ordered ESP, boot and root extents",
        )?;
        require(
            self.chunk > 0 && self.chunk <= 32 << 20 && self.chunk <= self.shift,
            "chunk must fit within the right shift",
        )?;
        require(
            self.end
                .checked_add(self.shift)
                .is_some_and(|v| v <= self.limit),
            "insufficient free tail before protected region",
        )?;
        for n in [
            self.first, self.boot, self.root, self.end, self.shift, self.limit, self.chunk,
        ] {
            require(n.is_multiple_of(self.sector), "unaligned extent")?;
        }
        let n = (self.end - self.first).div_ceil(self.chunk);
        require(n <= MAX_CHUNKS, "too many relocation chunks")?;
        Ok(n as usize)
    }
    fn descriptor(self) -> Vec<u8> {
        let mut out = b"AuroraShift01".to_vec();
        out.extend(self.layout);
        for n in [
            self.sector,
            self.first,
            self.boot,
            self.root,
            self.end,
            self.shift,
            self.limit,
            self.chunk,
        ] {
            out.extend(n.to_le_bytes());
        }
        out
    }
    pub fn journal_bytes(self) -> Result<u64> {
        Ok(BODY + (self.descriptor().len() + 32 * self.count()?) as u64)
    }
    fn range(self, i: usize) -> (u64, usize) {
        let end = self.end - i as u64 * self.chunk;
        let start = end.saturating_sub(self.chunk).max(self.first);
        (start, (end - start) as usize)
    }
}

#[derive(Clone, Copy)]
pub struct Conditions {
    pub ac: bool,
    pub battery: Option<u8>,
    pub offline: bool,
    pub locked: bool,
}

impl Conditions {
    fn check(self) -> Result<()> {
        require(
            self.ac && matches!(self.battery, Some(51..=100)),
            "need AC and battery above 50%",
        )?;
        require(
            self.offline && self.locked,
            "moving volumes must be unmounted and root locked",
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    ManifestWritten,
    ManifestSynced,
    CheckpointWritten(usize),
    CheckpointSynced(usize),
    SourceChecked(usize),
    DataWritten(usize),
    DataSynced(usize),
    DataChecked(usize),
    Progress {
        done: u64,
        total: u64,
        eta: Duration,
    },
    Verified,
}

pub struct Move<'a> {
    pub plan: Plan,
    pub disk: &'a File,
    pub journal: &'a File,
    pub conditions: &'a dyn Fn() -> Conditions,
    pub event: &'a dyn Fn(Event) -> Result<()>,
}

impl Move<'_> {
    fn check_files(&self) -> Result<usize> {
        (self.conditions)().check()?;
        let p = self.plan;
        let n = p.count()?;
        let d = self.disk.metadata()?;
        let j = self.journal.metadata()?;
        // Until a guarded offline adapter exists, accept only disposable images.
        require(
            d.is_file() && d.len() >= p.limit,
            "need a complete disk image",
        )?;
        require(
            j.is_file()
                && (d.dev(), d.ino()) != (j.dev(), j.ino())
                && j.len() == p.journal_bytes()?,
            "journal must be a separate, correctly sized file",
        )?;
        Ok(n)
    }
    fn record(&self, seal: Digest, index: usize) -> [u8; PAGE] {
        let mut slot = [0; PAGE];
        slot[..32].copy_from_slice(&seal);
        slot[32..40].copy_from_slice(&(index as u64).to_le_bytes());
        let sum = sha256(&slot[..PAGE - 32]);
        slot[PAGE - 32..].copy_from_slice(&sum);
        slot
    }
    fn checkpoint(&self, seal: Digest, index: usize) -> Result<()> {
        let offset = (index % 2 * PAGE) as u64;
        let slot = self.record(seal, index);
        self.journal.write_all_at(&slot, offset)?;
        (self.event)(Event::CheckpointWritten(index))?;
        self.journal.sync_all()?;
        let mut readback = [0; PAGE];
        self.journal.read_exact_at(&mut readback, offset)?;
        require(readback == slot, "checkpoint readback mismatch")?;
        (self.event)(Event::CheckpointSynced(index))
    }
    fn cursor(&self, seal: Digest, n: usize) -> Result<usize> {
        let mut valid = None;
        for i in 0..2 {
            let mut slot = [0; PAGE];
            self.journal.read_exact_at(&mut slot, (i * PAGE) as u64)?;
            let done = u64::from_le_bytes(slot[32..40].try_into().unwrap());
            if done > n as u64 || done % 2 != i as u64 || slot != self.record(seal, done as usize) {
                continue;
            }
            let done = done as usize;
            if let Some(prev) = valid {
                require(done.abs_diff(prev) == 1, "inconsistent checkpoints")?;
                valid = Some(done.max(prev));
            } else {
                valid = Some(done);
            }
        }
        valid.ok_or_else(|| Error::other("no valid checkpoint"))
    }

    // Prepare on a fresh preallocated journal. The independent boot record
    // must durably pin the returned seal before calling resume, even once.
    pub fn prepare(&self) -> Result<Digest> {
        let n = self.check_files()?;
        let p = self.plan;
        let mut blank = vec![0; p.journal_bytes()? as usize];
        self.journal.read_exact_at(&mut blank, 0)?;
        require(blank.iter().all(|b| *b == 0), "journal already in use")?;
        let mut manifest = p.descriptor();
        let mut buf = vec![0; p.chunk as usize];
        for i in 0..n {
            (self.conditions)().check()?;
            let (off, len) = p.range(i);
            self.disk.read_exact_at(&mut buf[..len], off)?;
            manifest.extend(sha256(&buf[..len]));
        }
        let seal = sha256(&manifest);
        self.journal.write_all_at(&manifest, BODY)?;
        (self.event)(Event::ManifestWritten)?;
        self.journal.sync_all()?;
        (self.event)(Event::ManifestSynced)?;
        self.journal
            .read_exact_at(&mut blank[BODY as usize..], BODY)?;
        require(
            blank[BODY as usize..] == manifest,
            "manifest readback mismatch",
        )?;
        self.checkpoint(seal, 0)?;
        Ok(seal)
    }

    pub fn resume(&self, seal: Digest) -> Result<()> {
        let n = self.check_files()?;
        let p = self.plan;
        let prefix = p.descriptor();
        let mut body = vec![0; prefix.len() + 32 * n];
        self.journal.read_exact_at(&mut body, BODY)?;
        require(
            sha256(&body) == seal && body.starts_with(&prefix),
            "wrong disk, plan or manifest",
        )?;
        let expected = |i: usize| &body[prefix.len() + 32 * i..][..32];
        let start = self.cursor(seal, n)?;
        let mut buf = vec![0; p.chunk as usize];

        // A stale checkpoint must never overwrite a good copy. Validate the
        // entire mixed source/destination image before resuming any writes.
        let verify = |cursor: usize, buf: &mut [u8]| -> Result<()> {
            for i in 0..n {
                let (off, len) = p.range(i);
                self.disk
                    .read_exact_at(&mut buf[..len], off + if i < cursor { p.shift } else { 0 })?;
                require(
                    sha256(&buf[..len]) == expected(i),
                    "relocation extent differs from manifest",
                )?;
            }
            Ok(())
        };
        verify(start, &mut buf)?;
        let clock = Instant::now();
        let total = p.end - p.first;
        for i in start..n {
            let (off, len) = p.range(i);
            let data = &mut buf[..len];
            self.disk.read_exact_at(data, off)?;
            require(sha256(data) == expected(i), "source changed")?;
            (self.event)(Event::SourceChecked(i))?;
            (self.conditions)().check()?;
            // Copy high to low. Since len <= shift, even a torn write leaves
            // this chunk's complete source available to replay.
            self.disk.write_all_at(data, off + p.shift)?;
            (self.event)(Event::DataWritten(i))?;
            self.disk.sync_all()?;
            (self.event)(Event::DataSynced(i))?;
            self.disk.read_exact_at(data, off + p.shift)?;
            require(sha256(data) == expected(i), "destination readback mismatch")?;
            (self.event)(Event::DataChecked(i))?;
            self.checkpoint(seal, i + 1)?;
            let done = p.end - off;
            let copied = done - start as u64 * p.chunk;
            let eta = clock
                .elapsed()
                .mul_f64((total - done) as f64 / copied as f64);
            (self.event)(Event::Progress { done, total, eta })?;
        }
        verify(n, &mut buf)?;
        (self.conditions)().check()?;
        (self.event)(Event::Verified)
    }
}

#[cfg(test)]
mod tests;
