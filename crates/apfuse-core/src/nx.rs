// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Container layer: superblock, checkpoint ring, EFI jumpstart.

use crate::le::{I64, U32, U64};
use crate::object::{ObjPhys, Oid, Paddr};
use crate::on_disk;

/// `NXSB` as stored on disk.
pub const NX_MAGIC: u32 = 0x4253_584E;
/// Upper bound on `nx_fs_oid`; the in-use count is `nx_max_file_systems`.
pub const NX_MAX_FILE_SYSTEMS: usize = 100;
pub const NX_NUM_COUNTERS: usize = 32;
pub const NX_EPH_INFO_COUNT: usize = 4;
/// A container always keeps at least this many checkpoints live.
pub const NX_TX_MIN_CHECKPOINT_COUNT: u32 = 4;
pub const NX_MINIMUM_BLOCK_SIZE: u32 = 4096;
pub const NX_DEFAULT_BLOCK_SIZE: u32 = 4096;
pub const NX_MAXIMUM_BLOCK_SIZE: u32 = 65536;
/// Smallest container APFS will format, in bytes.
pub const NX_MINIMUM_CONTAINER_SIZE: u64 = 1_048_576;

/// A contiguous run of physical blocks.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct PRange {
    pub start_paddr: I64,
    pub block_count: U64,
}
on_disk!(PRange, 16, 8);
crate::assert_no_padding!(PRange, [start_paddr, block_count]);

impl PRange {
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.block_count.get() == 0
    }
    #[inline]
    pub fn start(&self) -> Paddr {
        self.start_paddr.get()
    }
    #[inline]
    pub fn len(&self) -> u64 {
        self.block_count.get()
    }
}

/// Optional container features. Unknown bits are safe to ignore.
pub mod feature {
    /// Defragmentation has been enabled on this container.
    pub const DEFRAG: u64 = 0x1;
    /// Low-capacity Fusion drive layout.
    pub const LCFD: u64 = 0x2;
    pub const SUPPORTED: u64 = DEFRAG | LCFD;
}

/// Features that must be understood before writing.
pub mod rocompat {
    pub const SUPPORTED: u64 = 0;
}

/// Features that must be understood before mounting at all.
pub mod incompat {
    /// Pre-release layout; never seen in the wild but rejected explicitly.
    pub const VERSION1: u64 = 0x1;
    /// The shipping layout, set by every macOS release since 10.13.
    pub const VERSION2: u64 = 0x2;
    /// Container spans an SSD and an HDD.
    pub const FUSION: u64 = 0x100;
    pub const SUPPORTED: u64 = VERSION2 | FUSION;
}

/// `nx_flags`.
pub mod nx_flag {
    pub const RESERVED_1: u64 = 0x1;
    pub const RESERVED_2: u64 = 0x2;
    /// Container was formatted with software (rather than hardware) crypto.
    pub const CRYPTO_SW: u64 = 0x4;
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct NxSuperblock {
    pub o: ObjPhys,
    pub magic: U32,
    pub block_size: U32,
    pub block_count: U64,
    pub features: U64,
    pub readonly_compatible_features: U64,
    pub incompatible_features: U64,
    pub uuid: [u8; 16],
    pub next_oid: U64,
    pub next_xid: U64,
    pub xp_desc_blocks: U32,
    pub xp_data_blocks: U32,
    pub xp_desc_base: I64,
    pub xp_data_base: I64,
    pub xp_desc_next: U32,
    pub xp_data_next: U32,
    pub xp_desc_index: U32,
    pub xp_desc_len: U32,
    pub xp_data_index: U32,
    pub xp_data_len: U32,
    pub spaceman_oid: U64,
    pub omap_oid: U64,
    pub reaper_oid: U64,
    pub test_type: U32,
    pub max_file_systems: U32,
    pub fs_oid: [U64; NX_MAX_FILE_SYSTEMS],
    pub counters: [U64; NX_NUM_COUNTERS],
    pub blocked_out_prange: PRange,
    pub evict_mapping_tree_oid: U64,
    pub flags: U64,
    pub efi_jumpstart: I64,
    pub fusion_uuid: [u8; 16],
    pub keylocker: PRange,
    pub ephemeral_info: [U64; NX_EPH_INFO_COUNT],
    pub test_oid: U64,
    pub fusion_mt_oid: U64,
    pub fusion_wbc_oid: U64,
    pub fusion_wbc: PRange,
    pub newest_mounted_version: U64,
    pub mkb_locker: PRange,
}
on_disk!(NxSuperblock, 1408, 8);
crate::assert_no_padding!(
    NxSuperblock,
    [
        o,
        magic,
        block_size,
        block_count,
        features,
        readonly_compatible_features,
        incompatible_features,
        uuid,
        next_oid,
        next_xid,
        xp_desc_blocks,
        xp_data_blocks,
        xp_desc_base,
        xp_data_base,
        xp_desc_next,
        xp_data_next,
        xp_desc_index,
        xp_desc_len,
        xp_data_index,
        xp_data_len,
        spaceman_oid,
        omap_oid,
        reaper_oid,
        test_type,
        max_file_systems,
        fs_oid,
        counters,
        blocked_out_prange,
        evict_mapping_tree_oid,
        flags,
        efi_jumpstart,
        fusion_uuid,
        keylocker,
        ephemeral_info,
        test_oid,
        fusion_mt_oid,
        fusion_wbc_oid,
        fusion_wbc,
        newest_mounted_version,
        mkb_locker,
    ]
);

impl NxSuperblock {
    #[inline]
    pub fn is_valid_magic(&self) -> bool {
        self.magic.get() == NX_MAGIC
    }

    /// Validate the contiguous checkpoint layout against this device before
    /// following addresses from either block zero or a checkpoint.
    pub fn valid_geometry(&self, block_size: usize, device_bytes: Option<u64>) -> bool {
        let size = self.block_size.get();
        let count = self.block_count.get();
        let Some(bytes) = count.checked_mul(size as u64) else {
            return false;
        };
        if !self.is_valid_magic()
            || self.o.kind() != crate::object::ObjType::NX_SUPERBLOCK
            || size as usize != block_size
            || !size.is_power_of_two()
            || !(NX_MINIMUM_BLOCK_SIZE..=NX_MAXIMUM_BLOCK_SIZE).contains(&size)
            || count == 0
            || device_bytes.is_some_and(|limit| bytes > limit)
        {
            return false;
        }
        let desc = self.xp_desc_base.get();
        let data = self.xp_data_base.get();
        let desc_blocks = self.xp_desc_blocks.get();
        let data_blocks = self.xp_data_blocks.get();
        // Tree-backed rings use the high bit and need a different traversal.
        let in_bounds = |base: i64, blocks: u32| {
            base > 0 && (1..=65536).contains(&blocks) && (base as u64 + blocks as u64) <= count
        };
        in_bounds(desc, desc_blocks)
            && in_bounds(data, data_blocks)
            && (desc as u64 + desc_blocks as u64 <= data as u64
                || data as u64 + data_blocks as u64 <= desc as u64)
    }

    /// Does this checkpoint describe the container being scanned, and is its
    /// commit block in the slot following its checkpoint maps?
    pub fn at_checkpoint_slot(&self, anchor: &Self, slot: u32) -> bool {
        let ring = self.xp_desc_blocks.get();
        let index = self.xp_desc_index.get();
        let len = self.xp_desc_len.get();
        let data_ring = self.xp_data_blocks.get();
        let data_index = self.xp_data_index.get();
        let data_len = self.xp_data_len.get();
        self.uuid == anchor.uuid
            && self.block_size == anchor.block_size
            && self.xp_desc_blocks == anchor.xp_desc_blocks
            && self.xp_desc_base == anchor.xp_desc_base
            && index < ring
            && (2..=ring).contains(&len)
            && (u64::from(index) + u64::from(len) - 1) % u64::from(ring) == u64::from(slot)
            && (u64::from(index) + u64::from(len)) % u64::from(ring)
                == u64::from(self.xp_desc_next.get())
            && data_index < data_ring
            && (1..=data_ring).contains(&data_len)
            && (u64::from(data_index) + u64::from(data_len)) % u64::from(data_ring)
                == u64::from(self.xp_data_next.get())
    }

    /// Does a file extent fit entirely inside this container? Lengths are
    /// in bytes; a final partial block still occupies a whole physical block.
    pub fn contains_extent(&self, start: u64, bytes: u64) -> bool {
        let bs = u64::from(self.block_size.get());
        bs != 0
            && bytes != 0
            && self
                .block_count
                .get()
                .checked_sub(start)
                .is_some_and(|remaining| bytes.div_ceil(bs) <= remaining)
    }

    /// Resolve a block of a mapped object within this checkpoint's live data window.
    pub fn mapped_data_block(&self, start: u64, blocks: u32, offset: u32) -> Option<u64> {
        let base = u64::try_from(self.xp_data_base.get()).ok()?;
        let ring = u64::from(self.xp_data_blocks.get());
        let index = u64::from(self.xp_data_index.get());
        let len = u64::from(self.xp_data_len.get());
        let slot = start.checked_sub(base)?;
        if slot >= ring || index >= ring || len > ring || offset >= blocks {
            return None;
        }
        let distance = (slot + ring - index) % ring;
        if distance + u64::from(blocks) > len {
            return None;
        }
        base.checked_add((slot + u64::from(offset)) % ring)
    }

    /// Number of `fs_oid` entries that may hold a volume.
    #[inline]
    pub fn volume_slots(&self) -> usize {
        (self.max_file_systems.get() as usize).min(NX_MAX_FILE_SYSTEMS)
    }

    /// Volume superblock oids actually in use, in slot order.
    pub fn volumes(&self) -> impl Iterator<Item = (usize, Oid)> + '_ {
        self.fs_oid[..self.volume_slots()]
            .iter()
            .enumerate()
            .filter_map(|(i, o)| {
                let oid = o.get();
                (oid != 0).then_some((i, oid))
            })
    }

    #[inline]
    pub fn is_fusion(&self) -> bool {
        self.incompatible_features.get() & incompat::FUSION != 0
    }

    /// Bits set in the incompatible-feature word that this driver does not know.
    #[inline]
    pub fn unsupported_incompat(&self) -> u64 {
        self.incompatible_features.get() & !incompat::SUPPORTED
    }

    #[inline]
    pub fn unsupported_rocompat(&self) -> u64 {
        self.readonly_compatible_features.get() & !rocompat::SUPPORTED
    }
}

pub const CHECKPOINT_MAP_LAST: u32 = 0x1;

/// One entry of a checkpoint map: where an ephemeral object lives in the
/// checkpoint data area for this transaction.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct CheckpointMapping {
    pub ty: U32,
    pub subtype: U32,
    /// Size of the object in bytes; may span several blocks.
    pub size: U32,
    pub pad: U32,
    /// Volume oid for per-volume ephemeral state, else zero.
    pub fs_oid: U64,
    pub oid: U64,
    pub paddr: U64,
}
on_disk!(CheckpointMapping, 40, 8);
crate::assert_no_padding!(
    CheckpointMapping,
    [ty, subtype, size, pad, fs_oid, oid, paddr]
);

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct CheckpointMapPhysHeader {
    pub o: ObjPhys,
    pub flags: U32,
    pub count: U32,
}
on_disk!(CheckpointMapPhysHeader, 40, 8);
crate::assert_no_padding!(CheckpointMapPhysHeader, [o, flags, count]);

impl CheckpointMapPhysHeader {
    #[inline]
    pub fn is_last(&self) -> bool {
        self.flags.get() & CHECKPOINT_MAP_LAST != 0
    }
}

/// Whether a readable descriptor is the expected map of this checkpoint.
pub fn checkpoint_map_matches(block: &[u8], xid: u64, last: bool) -> bool {
    let Some(map) = crate::pod::get::<CheckpointMapPhysHeader>(block) else {
        return false;
    };
    map.o.kind() == crate::object::ObjType::CHECKPOINT_MAP
        && map.o.xid.get() == xid
        && map.is_last() == last
        && map.count.get() as usize
            <= (block.len() - core::mem::size_of::<CheckpointMapPhysHeader>())
                / core::mem::size_of::<CheckpointMapping>()
        && crate::checksum::verify(block)
}

/// `RDSJ`: the jumpstart record pointing at the EFI driver embedded in the
/// container so that firmware can boot from APFS without understanding it.
pub const NX_EFI_JUMPSTART_MAGIC: u32 = 0x5244_534A;
pub const NX_EFI_JUMPSTART_VERSION: u32 = 1;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct NxEfiJumpstartHeader {
    pub o: ObjPhys,
    pub magic: U32,
    pub version: U32,
    pub efi_file_len: U32,
    pub num_extents: U32,
    pub reserved: [U64; 16],
}
on_disk!(NxEfiJumpstartHeader, 176, 8);

/// Value half of the container's eviction-mapping tree, used while a Fusion
/// container drains the write-back cache.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct EvictMappingVal {
    pub dst_paddr: I64,
    pub len: U64,
}
on_disk!(EvictMappingVal, 16, 8);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{object::ObjType, pod};

    fn checkpoint() -> NxSuperblock {
        let mut nx: NxSuperblock = pod::get(&[0; 1408]).unwrap();
        nx.o.ty = U32::new(ObjType::NX_SUPERBLOCK.0);
        nx.magic = U32::new(NX_MAGIC);
        nx.block_size = U32::new(4096);
        nx.block_count = U64::new(1024);
        nx.xp_desc_base = I64::new(1);
        nx.xp_desc_blocks = U32::new(8);
        nx.xp_desc_index = U32::new(7);
        nx.xp_desc_len = U32::new(2);
        nx.xp_desc_next = U32::new(1);
        nx.xp_data_base = I64::new(9);
        nx.xp_data_blocks = U32::new(16);
        nx.xp_data_index = U32::new(14);
        nx.xp_data_len = U32::new(4);
        nx.xp_data_next = U32::new(2);
        nx
    }

    #[test]
    fn checks_device_and_ring_geometry() {
        let mut nx = checkpoint();
        assert!(nx.valid_geometry(4096, Some(4096 * 1024)));
        assert!(!nx.valid_geometry(4096, Some(4096 * 1024 - 1)));
        assert!(nx.contains_extent(1023, 4096));
        assert!(!nx.contains_extent(1023, 4097));
        assert!(!nx.contains_extent(u64::MAX, 1));
        nx.xp_data_base = I64::new(8);
        assert!(!nx.valid_geometry(4096, None));
        nx.xp_data_base = I64::new(i64::MAX);
        assert!(!nx.valid_geometry(4096, None));
    }

    #[test]
    fn checkpoint_map_checks_xid_position_count_and_checksum() {
        let mut block = [0; 4096];
        block[16..24].copy_from_slice(&42u64.to_le_bytes());
        block[24..28].copy_from_slice(&crate::object::ObjType::CHECKPOINT_MAP.0.to_le_bytes());
        block[32..36].copy_from_slice(&CHECKPOINT_MAP_LAST.to_le_bytes());
        crate::checksum::seal(&mut block);
        assert!(checkpoint_map_matches(&block, 42, true));
        assert!(!checkpoint_map_matches(&block, 43, true));
        assert!(!checkpoint_map_matches(&block, 42, false));
        block[36..40].copy_from_slice(&1u32.to_le_bytes());
        assert!(!checkpoint_map_matches(&block, 42, true));
        block[36..40].copy_from_slice(&102u32.to_le_bytes());
        crate::checksum::seal(&mut block);
        assert!(!checkpoint_map_matches(&block, 42, true));
    }

    #[test]
    fn checkpoint_belongs_to_its_slot_and_container() {
        let anchor = checkpoint();
        let mut nx = anchor;
        assert!(nx.at_checkpoint_slot(&anchor, 0));
        assert!(!nx.at_checkpoint_slot(&anchor, 7));
        nx.xp_data_next = U32::new(3);
        assert!(!nx.at_checkpoint_slot(&anchor, 0));
        nx = anchor;
        nx.uuid[0] = 1;
        assert!(!nx.at_checkpoint_slot(&anchor, 0));
    }

    #[test]
    fn multiblock_mapping_wraps_within_the_live_window() {
        let nx = checkpoint();
        assert_eq!(nx.mapped_data_block(24, 3, 0), Some(24));
        assert_eq!(nx.mapped_data_block(24, 3, 1), Some(9));
        assert_eq!(nx.mapped_data_block(24, 3, 2), Some(10));
        assert_eq!(nx.mapped_data_block(24, 4, 0), None);
        assert_eq!(nx.mapped_data_block(22, 1, 0), None);
        assert_eq!(nx.mapped_data_block(9, 1, 1), None);
    }
}
