// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Fusion two-tier container layout: addressing, UUID pairing, middle-tree
//! records, and write-back cache structures.

use crate::btree::{self, Node};
use crate::le::{I64, U32, U64};
use crate::nx::{NX_MAXIMUM_BLOCK_SIZE, NX_MINIMUM_BLOCK_SIZE, NxSuperblock, PRange};
use crate::object::{ObjPhys, ObjType};
use crate::on_disk;
use crate::pod;

/// Byte-address marker selecting the secondary (tier-2 / HDD) physical store
/// in a Fusion container's unified 64-bit address space (4 EiB, bit 62).
pub const FUSION_TIER2_DEVICE_BYTE_ADDR: u64 = 0x4000_0000_0000_0000;

/// MSB of byte 0 of `nx_fusion_uuid`: clear on the main (tier-1 / SSD) store,
/// set on the secondary (tier-2 / HDD) store.
pub const FUSION_UUID_TIER2_BIT: u8 = 0x80;

/// `FusionMtVal::flags`: cached tier-1 copy is dirty and newer than tier 2.
pub const FUSION_MT_DIRTY: u32 = 1 << 0;
/// `FusionMtVal::flags`: cached tier-1 copy is resident (tenant) on tier 1.
pub const FUSION_MT_TENANT: u32 = 1 << 1;

/// On-disk version of `FusionWbcPhys`.
pub const FUSION_WBC_VERSION: u64 = 1;
/// On-disk version of `FusionWbcListPhysHeader`.
pub const FUSION_WBC_LIST_VERSION: u64 = 1;

/// Block-address bit selecting the tier-2 device for `block_size`.
#[inline]
pub const fn tier2_block_base(block_size: u64) -> Option<u64> {
    if !block_size.is_power_of_two()
        || block_size < NX_MINIMUM_BLOCK_SIZE as u64
        || block_size > NX_MAXIMUM_BLOCK_SIZE as u64
    {
        return None;
    }
    Some(FUSION_TIER2_DEVICE_BYTE_ADDR >> block_size.trailing_zeros())
}

/// Encode a tier-2 local block number into the unified Fusion `paddr` space.
#[inline]
pub const fn make_tier2_block(local: u64, block_size: u64) -> Option<u64> {
    let Some(base) = tier2_block_base(block_size) else {
        return None;
    };
    if local >= base {
        return None;
    }
    Some(base | local)
}

/// Decode a unified Fusion `paddr` into a tier-2 local block number if the
/// tier-2 block bit is set. Any unexpected bits above the tier-2 bit remain
/// set in the returned value so callers' bounds checks reject them.
#[inline]
pub const fn tier2_local_block(paddr: u64, block_size: u64) -> Option<u64> {
    let Some(base) = tier2_block_base(block_size) else {
        return None;
    };
    if paddr & base != 0 {
        Some(paddr ^ base)
    } else {
        None
    }
}

/// Whether a unified physical block address targets the tier-2 store.
#[inline]
pub const fn is_tier2_block(paddr: u64, block_size: u64) -> bool {
    tier2_local_block(paddr, block_size).is_some()
}

/// Decode a unified Fusion byte offset into a tier-2 local byte offset if
/// `FUSION_TIER2_DEVICE_BYTE_ADDR` is set.
#[inline]
pub const fn tier2_local_byte_addr(byte_off: u64) -> Option<u64> {
    if byte_off & FUSION_TIER2_DEVICE_BYTE_ADDR != 0 {
        Some(byte_off ^ FUSION_TIER2_DEVICE_BYTE_ADDR)
    } else {
        None
    }
}

/// Whether a `nx_fusion_uuid` identifies the secondary (tier-2) store.
#[inline]
pub const fn is_tier2_uuid(uuid: &[u8; 16]) -> bool {
    uuid[0] & FUSION_UUID_TIER2_BIT != 0
}

/// Whether `main` (tier-1) and `tier2` form a matching Fusion UUID pair:
/// non-zero, identical low 127 bits, MSB clear on `main` and set on `tier2`.
pub fn uuids_pair(main: &[u8; 16], tier2: &[u8; 16]) -> bool {
    if *main == [0; 16] || is_tier2_uuid(main) || !is_tier2_uuid(tier2) {
        return false;
    }
    main[0] == (tier2[0] & !FUSION_UUID_TIER2_BIT) && main[1..] == tier2[1..]
}

/// Addressable physical block bounds for a single-device or two-tier Fusion
/// container.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressBounds {
    pub block_size: u64,
    pub main_blocks: u64,
    pub tier2_blocks: u64,
}

impl AddressBounds {
    #[inline]
    pub const fn single(block_size: u64, main_blocks: u64) -> Self {
        Self {
            block_size,
            main_blocks,
            tier2_blocks: 0,
        }
    }

    #[inline]
    pub const fn fusion(block_size: u64, main_blocks: u64, tier2_blocks: u64) -> Self {
        Self {
            block_size,
            main_blocks,
            tier2_blocks,
        }
    }

    #[inline]
    pub const fn is_fusion(&self) -> bool {
        self.tier2_blocks > 0
    }

    /// Whether a single physical block address lies within either tier.
    #[inline]
    pub const fn contains_block(&self, paddr: u64) -> bool {
        self.contains_blocks(paddr, 1)
    }

    /// Whether a contiguous run of `count` blocks starting at `start` lies
    /// entirely within one tier of the container.
    #[inline]
    pub const fn contains_blocks(&self, start: u64, count: u64) -> bool {
        if count == 0 {
            return false;
        }
        if self.tier2_blocks > 0 {
            let Some(base) = tier2_block_base(self.block_size) else {
                return false;
            };
            if let Some(local) = tier2_local_block(start, self.block_size) {
                return match local.checked_add(count) {
                    Some(end) => end <= self.tier2_blocks && end <= base,
                    None => false,
                };
            }
            let main_limit = if self.main_blocks < base {
                self.main_blocks
            } else {
                base
            };
            return match start.checked_add(count) {
                Some(end) => end <= main_limit,
                None => false,
            };
        }
        match start.checked_add(count) {
            Some(end) => end <= self.main_blocks,
            None => false,
        }
    }

    /// Whether a byte run `[at, at + len)` lies entirely within one tier.
    #[inline]
    pub const fn contains_bytes(&self, at: u64, len: u64) -> bool {
        if self.tier2_blocks > 0 {
            if let Some(local) = tier2_local_byte_addr(at) {
                let Some(limit) = self.tier2_blocks.checked_mul(self.block_size) else {
                    return false;
                };
                let limit = if limit < FUSION_TIER2_DEVICE_BYTE_ADDR {
                    limit
                } else {
                    FUSION_TIER2_DEVICE_BYTE_ADDR
                };
                return match limit.checked_sub(local) {
                    Some(room) => len <= room,
                    None => false,
                };
            }
            let Some(raw_limit) = self.main_blocks.checked_mul(self.block_size) else {
                return false;
            };
            let limit = if raw_limit < FUSION_TIER2_DEVICE_BYTE_ADDR {
                raw_limit
            } else {
                FUSION_TIER2_DEVICE_BYTE_ADDR
            };
            return match limit.checked_sub(at) {
                Some(room) => len <= room,
                None => false,
            };
        }
        let Some(limit) = self.main_blocks.checked_mul(self.block_size) else {
            return false;
        };
        match limit.checked_sub(at) {
            Some(room) => len <= room,
            None => false,
        }
    }
}

/// Validate a secondary (tier-2) physical store's block-0 superblock against
/// the main (tier-1) superblock. The tier-2 store does not carry a checkpoint
/// ring of its own, so only identity, geometry, and Fusion pairing are checked.
pub fn valid_tier2_superblock(
    tier2: &NxSuperblock,
    main: &NxSuperblock,
    tier2_device_bytes: Option<u64>,
) -> bool {
    let bs = u64::from(tier2.block_size.get());
    let count = tier2.block_count.get();
    let main_count = main.block_count.get();
    let Some(base) = tier2_block_base(bs) else {
        return false;
    };
    let Some(bytes) = count.checked_mul(bs) else {
        return false;
    };
    tier2.is_valid_magic()
        && tier2.o.kind() == ObjType::NX_SUPERBLOCK
        && main.is_fusion()
        && tier2.is_fusion()
        && tier2.unsupported_incompat() == 0
        && tier2.uuid == main.uuid
        && tier2.block_size == main.block_size
        && uuids_pair(&main.fusion_uuid, &tier2.fusion_uuid)
        && main_count > 0
        && main_count < base
        && count > 0
        && count < base
        && tier2_device_bytes.is_none_or(|limit| bytes <= limit)
}

/// Ephemeral write-back cache state (`ObjType::NX_FUSION_WBC`).
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct FusionWbcPhys {
    pub o: ObjPhys,
    pub version: U64,
    pub list_head_oid: U64,
    pub list_tail_oid: U64,
    pub stable_head_offset: U64,
    pub stable_tail_offset: U64,
    pub list_blocks_count: U32,
    pub reserved: U32,
    pub used_by_rc: U64,
    pub rc_stash: PRange,
}
on_disk!(FusionWbcPhys, 104, 8);
crate::assert_no_padding!(
    FusionWbcPhys,
    [
        o,
        version,
        list_head_oid,
        list_tail_oid,
        stable_head_offset,
        stable_tail_offset,
        list_blocks_count,
        reserved,
        used_by_rc,
        rc_stash,
    ]
);

/// Header of a write-back cache list block (`ObjType::NX_FUSION_WBC_LIST`).
/// Immediately followed by `index_max` `FusionWbcListEntry` slots forming a
/// ring buffer whose live entries span `index_begin..index_end`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct FusionWbcListPhysHeader {
    pub o: ObjPhys,
    pub version: U64,
    pub tail_offset: U64,
    pub index_begin: U32,
    pub index_end: U32,
    pub index_max: U32,
    pub reserved: U32,
}
on_disk!(FusionWbcListPhysHeader, 64, 8);
crate::assert_no_padding!(
    FusionWbcListPhysHeader,
    [
        o,
        version,
        tail_offset,
        index_begin,
        index_end,
        index_max,
        reserved,
    ]
);

/// One entry in a write-back cache list block: `length` blocks staged at
/// `wbc_lba` (tier 1) destined for `target_lba` (tier 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct FusionWbcListEntry {
    pub wbc_lba: I64,
    pub target_lba: I64,
    pub length: U64,
}
on_disk!(FusionWbcListEntry, 24, 8);
crate::assert_no_padding!(FusionWbcListEntry, [wbc_lba, target_lba, length]);

/// Key of the Fusion middle tree: a tier-2 physical block address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct FusionMtKey {
    pub paddr: I64,
}
on_disk!(FusionMtKey, 8, 8);
crate::assert_no_padding!(FusionMtKey, [paddr]);

/// Value of the Fusion middle tree: `length` blocks cached on tier 1 at `lba`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct FusionMtVal {
    pub lba: I64,
    pub length: U32,
    pub flags: U32,
}
on_disk!(FusionMtVal, 16, 8);
crate::assert_no_padding!(FusionMtVal, [lba, length, flags]);

impl FusionMtVal {
    #[inline]
    pub fn is_dirty(&self) -> bool {
        self.flags.get() & FUSION_MT_DIRTY != 0
    }

    #[inline]
    pub fn is_tenant(&self) -> bool {
        self.flags.get() & FUSION_MT_TENANT != 0
    }
}

/// Validate a Fusion middle-tree B-tree node (physical, fixed 8-byte key and
/// 16-byte value, subtype `FUSION_MIDDLE_TREE`).
pub fn valid_mt_node(block: &[u8], is_root: bool) -> bool {
    let Some(node) = Node::new(block, 8, 16) else {
        return false;
    };
    let hdr = &node.header().o;
    let kind = if is_root {
        ObjType::BTREE
    } else {
        ObjType::BTREE_NODE
    };
    if !hdr.storage().is_physical()
        || hdr.kind() != kind
        || hdr.subkind() != ObjType::FUSION_MIDDLE_TREE
        || !node.is_fixed()
        || node.is_hashed()
        || node.flags() & btree::btnode::NOHEADER != 0
        || node.is_root() != is_root
        || node.is_leaf() != (node.level() == 0)
    {
        return false;
    }
    !is_root
        || node.info().is_some_and(|info| {
            info.is_physical()
                && info.fixed.node_size.get() as usize == block.len()
                && info.fixed.key_size.get() == 8
                && info.fixed.val_size.get() == 16
        })
}

/// Parse one Fusion middle-tree leaf record into
/// `(tier2_local_start, block_count, tier0_start, flags)`.
pub fn parse_mt_record(
    key: &[u8],
    val: &[u8],
    bounds: AddressBounds,
) -> Option<(u64, u64, u64, u32)> {
    if !bounds.is_fusion() || key.len() != 8 || val.len() != 16 {
        return None;
    }
    let k = pod::get::<FusionMtKey>(key)?;
    let v = pod::get::<FusionMtVal>(val)?;
    let k_paddr = u64::try_from(k.paddr.get()).ok()?;
    let tier2_local = tier2_local_block(k_paddr, bounds.block_size)?;
    let len = u64::from(v.length.get());
    let lba = u64::try_from(v.lba.get()).ok()?;
    if len == 0 || lba == 0 {
        return None;
    }
    if tier2_local.checked_add(len)? > bounds.tier2_blocks {
        return None;
    }
    if lba.checked_add(len)? > bounds.main_blocks {
        return None;
    }
    Some((tier2_local, len, lba, v.flags.get()))
}

/// Validate a `FusionWbcListPhysHeader` block and return the two contiguous
/// slices of live entries in ring-buffer order (`first` then `second`).
pub fn wbc_list_slices(
    block: &[u8],
) -> Result<(&[FusionWbcListEntry], &[FusionWbcListEntry]), &'static str> {
    let hdr = pod::read::<FusionWbcListPhysHeader>(block).ok_or("short fusion wbc list block")?;
    if hdr.o.kind() != ObjType::NX_FUSION_WBC_LIST {
        return Err("unexpected fusion wbc list object type");
    }
    if hdr.version.get() != FUSION_WBC_LIST_VERSION {
        return Err("unsupported fusion wbc list version");
    }
    let max_fit = (block.len().saturating_sub(size_of::<FusionWbcListPhysHeader>()))
        / size_of::<FusionWbcListEntry>();
    let index_max = hdr.index_max.get() as usize;
    let index_begin = hdr.index_begin.get() as usize;
    let index_end = hdr.index_end.get() as usize;
    if index_max > max_fit || index_begin > index_max || index_end > index_max {
        return Err("fusion wbc list indices out of bounds");
    }
    if index_begin == index_end {
        return Ok((&[], &[]));
    }
    let entries: &[FusionWbcListEntry] =
        pod::slice_at(block, size_of::<FusionWbcListPhysHeader>(), index_max)
            .ok_or("fusion wbc list entries overrun block")?;
    if index_begin < index_end {
        Ok((&entries[index_begin..index_end], &[]))
    } else {
        Ok((&entries[index_begin..index_max], &entries[..index_end]))
    }
}

/// Parse one `FusionWbcListEntry` into `(tier2_local_start, block_count, tier0_start)`.
pub fn parse_wbc_entry(
    entry: &FusionWbcListEntry,
    bounds: AddressBounds,
) -> Option<(u64, u64, u64)> {
    if !bounds.is_fusion() {
        return None;
    }
    let wbc_lba = u64::try_from(entry.wbc_lba.get()).ok()?;
    let target = u64::try_from(entry.target_lba.get()).ok()?;
    let len = entry.length.get();
    if len == 0 || wbc_lba == 0 {
        return None;
    }
    let tier2_local = tier2_local_block(target, bounds.block_size)?;
    if tier2_local.checked_add(len)? > bounds.tier2_blocks {
        return None;
    }
    if wbc_lba.checked_add(len)? > bounds.main_blocks {
        return None;
    }
    Some((tier2_local, len, wbc_lba))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier2_address_round_trip_and_bounds() {
        for bs in [4096u64, 16384, 65536] {
            let base = tier2_block_base(bs).unwrap();
            assert_eq!(base * bs, FUSION_TIER2_DEVICE_BYTE_ADDR);
            let paddr = make_tier2_block(42, bs).unwrap();
            assert!(is_tier2_block(paddr, bs));
            assert_eq!(tier2_local_block(paddr, bs), Some(42));
            assert_eq!(paddr * bs, FUSION_TIER2_DEVICE_BYTE_ADDR + 42 * bs);
            assert_eq!(tier2_local_byte_addr(paddr * bs), Some(42 * bs));

            let bounds = AddressBounds::fusion(bs, 100, 200);
            assert!(bounds.contains_blocks(99, 1));
            assert!(!bounds.contains_blocks(99, 2));
            assert!(bounds.contains_blocks(paddr, 158));
            assert!(!bounds.contains_blocks(paddr, 159));
            // Stray high bit must fail bounds check.
            assert!(!bounds.contains_blocks(paddr | (1u64 << 63), 1));
            assert!(bounds.contains_bytes(paddr * bs, 158 * bs));
            assert!(!bounds.contains_bytes(paddr * bs, 158 * bs + 1));

            let single = AddressBounds::single(bs, 100);
            assert!(!single.contains_block(paddr));
            assert!(!single.contains_bytes(paddr * bs, bs));

            // Even if constructed with an oversized main_blocks, tier-1 runs
            // must never cross FUSION_TIER2_DEVICE_BYTE_ADDR / base.
            let oversized = AddressBounds::fusion(bs, base + 10, 200);
            assert!(!oversized.contains_blocks(base - 1, 2));
            assert!(!oversized.contains_bytes(FUSION_TIER2_DEVICE_BYTE_ADDR - bs, 2 * bs));
        }
    }

    #[test]
    fn fusion_uuid_pairing() {
        let mut main = [0x11u8; 16];
        main[0] = 0x3a;
        let mut tier2 = main;
        tier2[0] |= FUSION_UUID_TIER2_BIT;
        assert!(!is_tier2_uuid(&main));
        assert!(is_tier2_uuid(&tier2));
        assert!(uuids_pair(&main, &tier2));
        assert!(!uuids_pair(&tier2, &main));
        assert!(!uuids_pair(&[0; 16], &[0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        let mut bad = tier2;
        bad[15] ^= 1;
        assert!(!uuids_pair(&main, &bad));
    }

    #[test]
    fn wbc_list_linear_and_wrapped_ring() {
        let mut block = [0u8; 4096];
        let hdr = FusionWbcListPhysHeader {
            o: ObjPhys {
                cksum: 0.into(),
                oid: 10.into(),
                xid: 1.into(),
                ty: U32::new(ObjType::NX_FUSION_WBC_LIST.0),
                subtype: 0.into(),
            },
            version: FUSION_WBC_LIST_VERSION.into(),
            tail_offset: 0.into(),
            index_begin: 3.into(),
            index_end: 1.into(),
            index_max: 4.into(),
            reserved: 0.into(),
        };
        block[..64].copy_from_slice(pod::as_bytes(&hdr));
        for i in 0..4u64 {
            let e = FusionWbcListEntry {
                wbc_lba: I64::new((10 + i) as i64),
                target_lba: I64::new(make_tier2_block(100 + i, 4096).unwrap() as i64),
                length: 1.into(),
            };
            let off = 64 + i as usize * 24;
            block[off..off + 24].copy_from_slice(pod::as_bytes(&e));
        }
        let (a, b) = wbc_list_slices(&block).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(b.len(), 1);
        assert_eq!(a[0].wbc_lba.get(), 13);
        assert_eq!(b[0].wbc_lba.get(), 10);
    }
}
