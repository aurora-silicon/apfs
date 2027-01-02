// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Sealed volume integrity metadata.

use crate::btree;
use crate::le::{U32, U64};
use crate::object::{ObjPhys, ObjType};
use crate::on_disk;

pub const INTEGRITY_META_VERSION_INVALID: u32 = 0;
pub const INTEGRITY_META_VERSION_1: u32 = 1;
pub const INTEGRITY_META_VERSION_2: u32 = 2;

/// The volume's seal no longer matches its contents.
pub const APFS_SEAL_BROKEN: u32 = 1 << 0;

/// Verified state of a sealed volume's integrity metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealStatus {
    /// The seal is intact and carries the expected SHA-256 root digest.
    Intact([u8; 32]),
    /// APFS marked the seal broken (`APFS_SEAL_BROKEN`). The volume keeps
    /// its sealed B-tree and `fext_tree` layout, but neither catalog node
    /// hashes nor file data hashes are verified.
    Broken { broken_xid: u64 },
}

/// Hash algorithm a sealed volume uses for node and file hashes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HashType(pub u32);

impl HashType {
    pub const INVALID: Self = Self(0);
    pub const SHA256: Self = Self(1);
    pub const SHA512_256: Self = Self(2);
    pub const SHA384: Self = Self(3);
    pub const SHA512: Self = Self(4);

    /// Digest length in bytes, or `None` for an algorithm this driver does not
    /// implement.
    pub const fn digest_len(self) -> Option<usize> {
        match self.0 {
            1 | 2 => Some(32),
            3 => Some(48),
            4 => Some(64),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct IntegrityMetaPhys {
    pub o: ObjPhys,
    pub version: U32,
    pub flags: U32,
    pub hash_type: U32,
    /// Byte offset of the filesystem tree's root hash within this block.
    pub root_hash_offset: U32,
    /// Transaction in which the seal was broken, if it was.
    pub broken_xid: U64,
    pub reserved: [U64; 9],
}
on_disk!(IntegrityMetaPhys, 128, 8);
crate::assert_no_padding!(
    IntegrityMetaPhys,
    [
        o,
        version,
        flags,
        hash_type,
        root_hash_offset,
        broken_xid,
        reserved
    ]
);

impl IntegrityMetaPhys {
    #[inline]
    pub fn hash(&self) -> HashType {
        HashType(self.hash_type.get())
    }

    #[inline]
    pub fn is_broken(&self) -> bool {
        self.flags.get() & APFS_SEAL_BROKEN != 0
    }

    /// Hash of the filesystem tree's root node, taken from the same block.
    pub fn root_hash<'a>(&self, block: &'a [u8]) -> Option<&'a [u8]> {
        let off = self.root_hash_offset.get() as usize;
        let minimum = match self.version.get() {
            INTEGRITY_META_VERSION_1 => 56,
            INTEGRITY_META_VERSION_2 => size_of::<Self>(),
            _ => return None,
        };
        if self.flags.get() != 0 || self.broken_xid.get() != 0 || off < minimum {
            return None;
        }
        block.get(off..off.checked_add(self.hash().digest_len()?)?)
    }

    /// Classify a SHA-256 integrity metadata block as intact or broken.
    ///
    /// Returns `None` when the header is malformed (unsupported version,
    /// unknown flag bits, non-zero `broken_xid` without `APFS_SEAL_BROKEN`,
    /// or an out-of-range `root_hash_offset`).
    pub fn sha256_seal_status(&self, block: &[u8]) -> Option<SealStatus> {
        if self.hash() != HashType::SHA256 {
            return None;
        }
        let off = self.root_hash_offset.get() as usize;
        let minimum = match self.version.get() {
            INTEGRITY_META_VERSION_1 => 56,
            INTEGRITY_META_VERSION_2 => size_of::<Self>(),
            _ => return None,
        };
        if off < minimum {
            return None;
        }
        let digest = block.get(off..off.checked_add(32)?)?;
        let flags = self.flags.get();
        if flags & !APFS_SEAL_BROKEN != 0 {
            return None;
        }
        if flags & APFS_SEAL_BROKEN != 0 {
            return Some(SealStatus::Broken {
                broken_xid: self.broken_xid.get(),
            });
        }
        if self.broken_xid.get() != 0 {
            return None;
        }
        Some(SealStatus::Intact(digest.try_into().ok()?))
    }
}

/// Parse an independently supplied SHA-256 root, with no truncation or padding.
pub fn parse_sha256_hex(text: &[u8]) -> Option<[u8; 32]> {
    let text: &[u8; 64] = text.try_into().ok()?;
    let mut digest = [0; 32];
    for (out, pair) in digest.iter_mut().zip(text.as_chunks::<2>().0) {
        let digit = |c: u8| match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            b'A'..=b'F' => Some(c - b'A' + 10),
            _ => None,
        };
        *out = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(digest)
}

/// A data hash authenticates consecutive filesystem blocks at a logical byte offset.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct HashRun {
    pub start: u64,
    pub blocks: u16,
    pub digest: [u8; 32],
}

impl HashRun {
    pub fn parse(stream: u64, key: &[u8], val: &[u8]) -> Option<Self> {
        let head = u64::from_le_bytes(key.get(..8)?.try_into().ok()?);
        let word = u64::from_le_bytes(key.get(8..)?.try_into().ok()?);
        if key.len() != 16
            || head >> 60 != 13
            || head & ((1 << 60) - 1) != stream
            || word >> 56 != 1
            || val.len() != 35
            || val[2] != 32
        {
            return None;
        }
        let blocks = u16::from_le_bytes([val[0], val[1]]);
        if blocks == 0 {
            return None;
        }
        Some(Self {
            start: word & ((1 << 56) - 1),
            blocks,
            digest: val[3..].try_into().ok()?,
        })
    }
}

/// Both backends look up authenticated hash records and supply logical bytes
/// in the representation they cover (expanded bytes for compressed files).
pub trait SealedSource {
    type Error;
    fn invalid(&self) -> Self::Error;
    fn digest(&self, bytes: &[u8]) -> [u8; 32] {
        crate::sha256::digest(bytes)
    }
    fn hash_for(&mut self, offset: u64) -> Result<HashRun, Self::Error>;
    fn read_at(&mut self, offset: u64, out: &mut [u8]) -> Result<(), Self::Error>;
}

/// Hash complete runs, including zero padding at EOF. Copy the requested
/// bytes from the same input that is hashed. Discard all output on failure.
pub fn read_verified<S: SealedSource>(
    src: &mut S,
    size: u64,
    offset: u64,
    out: &mut [u8],
    scratch: &mut [u8],
    bs: usize,
) -> Result<usize, S::Error> {
    let want = size.saturating_sub(offset).min(out.len() as u64) as usize;
    if want == 0 {
        return Ok(0);
    }
    let result = (|| {
        if !bs.is_power_of_two() || !(4096..=65536).contains(&bs) || scratch.len() < bs {
            return Err(src.invalid());
        }
        let padded = size
            .checked_next_multiple_of(bs as u64)
            .ok_or_else(|| src.invalid())?;
        let end = offset + want as u64;
        let mut pos = offset;
        while pos < end {
            let run = src.hash_for(pos)?;
            let stop = run
                .start
                .checked_add(u64::from(run.blocks) * bs as u64)
                .ok_or_else(|| src.invalid())?;
            if !run.start.is_multiple_of(bs as u64)
                || run.start > pos
                || (pos != offset && run.start != pos)
                || stop <= pos
                || stop > padded
            {
                return Err(src.invalid());
            }
            let mut hash = crate::sha256::Sha256::new();
            let single = stop - run.start <= scratch.len() as u64;
            let mut at = run.start;
            while at < stop {
                let n = (stop - at).min(scratch.len() as u64) as usize;
                let chunk = &mut scratch[..n];
                let actual = size.saturating_sub(at).min(n as u64) as usize;
                src.read_at(at, &mut chunk[..actual])?;
                chunk[actual..].fill(0);
                if single {
                    if src.digest(chunk) != run.digest {
                        return Err(src.invalid());
                    }
                } else {
                    hash.update(chunk);
                }
                let lo = pos.max(at);
                let hi = end.min(at + n as u64);
                if lo < hi {
                    out[(lo - offset) as usize..(hi - offset) as usize]
                        .copy_from_slice(&chunk[(lo - at) as usize..(hi - at) as usize]);
                }
                at += n as u64;
            }
            if !single && hash.finish() != run.digest {
                return Err(src.invalid());
            }
            pos = stop;
        }
        Ok(want)
    })();
    if result.is_err() {
        out[..want].fill(0);
    }
    result
}

pub fn valid_tree_node(block: &[u8], sealed: bool, root: bool) -> bool {
    let Some(n) = btree::Node::with_hash_size(block, 16, 16, 32) else {
        return false;
    };
    if n.is_root() != root || n.is_leaf() != (n.level() == 0) {
        return false;
    }
    if sealed {
        if !n.is_hashed()
            || n.is_fixed()
            || n.flags() & btree::btnode::NOHEADER == 0
            || block[..32] != [0; 32]
        {
            return false;
        }
    } else if n.is_hashed()
        || n.flags() & btree::btnode::NOHEADER != 0
        || !n.is_fixed()
        || !n.header().o.storage().is_physical()
        || n.header().o.subkind() != ObjType::FEXT_TREE
        || n.header().o.kind()
            != if root {
                ObjType::BTREE
            } else {
                ObjType::BTREE_NODE
            }
    {
        return false;
    }
    !root
        || n.info().is_some_and(|i| {
            i.fixed.node_size.get() as usize == block.len()
                && if sealed {
                    i.is_hashed() && i.child_noheader()
                } else {
                    i.is_physical() && i.fixed.key_size.get() == 16 && i.fixed.val_size.get() == 16
                }
        })
}

/// Physical sealed-file extent. Logical offsets and lengths use bytes.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct SealedExtent {
    pub stream: u64,
    pub logical: u64,
    pub len: u64,
    pub phys: u64,
}

impl SealedExtent {
    pub fn parse(k: &[u8], v: &[u8], bs: u32, blocks: u64) -> Option<Self> {
        Self::parse_with_bounds(
            k,
            v,
            crate::fusion::AddressBounds::single(u64::from(bs), blocks),
        )
    }

    pub fn parse_with_bounds(
        k: &[u8],
        v: &[u8],
        bounds: crate::fusion::AddressBounds,
    ) -> Option<Self> {
        let key: &[u8; 16] = k.try_into().ok()?;
        let val: &[u8; 16] = v.try_into().ok()?;
        let stream = u64::from_le_bytes(key[..8].try_into().ok()?);
        let logical = u64::from_le_bytes(key[8..].try_into().ok()?);
        let len = u64::from_le_bytes(val[..8].try_into().ok()?);
        let phys = u64::from_le_bytes(val[8..].try_into().ok()?);
        let bs = bounds.block_size;
        if !bs.is_power_of_two()
            || len == 0
            || len >> 56 != 0
            || (logical | len) & (bs - 1) != 0
            || logical.checked_add(len).is_none()
            || (phys != 0 && !bounds.contains_blocks(phys, len / bs))
        {
            return None;
        }
        Some(Self {
            stream,
            logical,
            len,
            phys,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const BS: usize = 4096;
    struct Source {
        data: [u8; BS * 3],
        records: [HashRun; 2],
    }
    impl SealedSource for Source {
        type Error = ();
        fn invalid(&self) {}
        fn hash_for(&mut self, off: u64) -> Result<HashRun, ()> {
            Ok(self.records[usize::from(off >= 2 * BS as u64)])
        }
        fn read_at(&mut self, off: u64, out: &mut [u8]) -> Result<(), ()> {
            out.copy_from_slice(&self.data[off as usize..off as usize + out.len()]);
            Ok(())
        }
    }
    #[test]
    fn seal_pins_require_all_64_hex_digits() {
        assert_eq!(parse_sha256_hex(&[b'F'; 64]), Some([255; 32]));
        assert!(parse_sha256_hex(&[b'0'; 63]).is_none());
        assert!(parse_sha256_hex(&[b'g'; 64]).is_none());
    }
    #[test]
    fn integrity_meta_distinguishes_intact_broken_and_malformed_seals() {
        let mut block = [0u8; 256];
        let digest = [0x5au8; 32];
        block[128..160].copy_from_slice(&digest);
        let mut meta = IntegrityMetaPhys {
            o: ObjPhys::default(),
            version: U32::new(INTEGRITY_META_VERSION_2),
            flags: U32::new(0),
            hash_type: U32::new(HashType::SHA256.0),
            root_hash_offset: U32::new(128),
            broken_xid: U64::new(0),
            reserved: [U64::new(0); 9],
        };
        assert_eq!(
            meta.sha256_seal_status(&block),
            Some(SealStatus::Intact(digest))
        );
        assert_eq!(meta.root_hash(&block), Some(digest.as_slice()));

        // Broken seal carries APFS_SEAL_BROKEN and records broken_xid; root_hash stays None.
        meta.flags = U32::new(APFS_SEAL_BROKEN);
        meta.broken_xid = U64::new(5755);
        assert_eq!(
            meta.sha256_seal_status(&block),
            Some(SealStatus::Broken { broken_xid: 5755 })
        );
        assert!(meta.root_hash(&block).is_none());

        // Broken seal with broken_xid == 0 is still classified as broken.
        meta.broken_xid = U64::new(0);
        assert_eq!(
            meta.sha256_seal_status(&block),
            Some(SealStatus::Broken { broken_xid: 0 })
        );

        // broken_xid without APFS_SEAL_BROKEN is inconsistent and rejected.
        meta.flags = U32::new(0);
        meta.broken_xid = U64::new(5755);
        assert_eq!(meta.sha256_seal_status(&block), None);

        // Unknown flags, bad version, and short offset are rejected.
        meta.flags = U32::new(APFS_SEAL_BROKEN | (1 << 1));
        assert_eq!(meta.sha256_seal_status(&block), None);
        meta.flags = U32::new(APFS_SEAL_BROKEN);
        meta.version = U32::new(3);
        assert_eq!(meta.sha256_seal_status(&block), None);
        meta.version = U32::new(INTEGRITY_META_VERSION_2);
        meta.root_hash_offset = U32::new(64);
        assert_eq!(meta.sha256_seal_status(&block), None);
    }
    #[test]
    fn extent_bounds_include_the_entire_physical_run() {
        let mut k = [0; 16];
        k[..8].copy_from_slice(&17u64.to_le_bytes());
        let mut v = [0; 16];
        v[..8].copy_from_slice(&8192u64.to_le_bytes());
        v[8..].copy_from_slice(&31u64.to_le_bytes());
        assert!(SealedExtent::parse(&k, &v, 4096, 32).is_none());
        assert_eq!(SealedExtent::parse(&k, &v, 4096, 33).unwrap().len, 8192);
        v[7] = 1;
        assert!(SealedExtent::parse(&k, &v, 4096, 33).is_none());
    }
    fn sample() -> Source {
        let mut data = [0; BS * 3];
        for (i, b) in data[..BS * 2 + 17].iter_mut().enumerate() {
            *b = (i % 227) as u8;
        }
        Source {
            records: [
                HashRun {
                    start: 0,
                    blocks: 2,
                    digest: crate::sha256::digest(&data[..BS * 2]),
                },
                HashRun {
                    start: BS as u64 * 2,
                    blocks: 1,
                    digest: crate::sha256::digest(&data[BS * 2..]),
                },
            ],
            data,
        }
    }
    #[test]
    fn unaligned_reads_verify_whole_runs_and_pad_the_final_block() {
        let mut s = sample();
        let size = 2 * BS + 17;
        let mut out = [0; 123];
        let n = read_verified(
            &mut s,
            size as u64,
            (size - 64) as u64,
            &mut out,
            &mut [0; BS],
            BS,
        )
        .unwrap();
        assert_eq!(n, 64);
        assert_eq!(&out[..n], &s.data[size - 64..size]);
        s.data[0] ^= 1; // outside the requested bytes, inside the first authenticated range.
        assert!(
            read_verified(
                &mut s,
                size as u64,
                (size - 64) as u64,
                &mut out,
                &mut [0; BS],
                BS
            )
            .is_err()
        );
        assert_eq!(&out[..64], &[0; 64]);
    }
    #[test]
    fn later_digest_failure_discards_earlier_output() {
        let mut s = sample();
        s.records[1].digest[0] ^= 1;
        let mut out = [0xaa; 32];
        assert!(
            read_verified(
                &mut s,
                (2 * BS + 17) as u64,
                (2 * BS - 16) as u64,
                &mut out,
                &mut [0; 2 * BS],
                BS
            )
            .is_err()
        );
        assert_eq!(out, [0; 32]);
    }
}
