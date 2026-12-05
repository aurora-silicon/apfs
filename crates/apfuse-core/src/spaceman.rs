// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Space manager: which blocks are free, and the queues of blocks awaiting
//! release once no snapshot needs them.

use crate::le::{I64, U16, U32, U64};
use crate::object::ObjPhys;
use crate::on_disk;

/// Storage devices a container spans. A Fusion container uses both.
pub const SD_MAIN: usize = 0;
pub const SD_TIER2: usize = 1;
pub const SD_COUNT: usize = 2;

/// Free queues: internal pool, main device, second-tier device.
pub const SFQ_IP: usize = 0;
pub const SFQ_MAIN: usize = 1;
pub const SFQ_TIER2: usize = 2;
pub const SFQ_COUNT: usize = 3;

pub mod sm_flag {
    /// The container has been marked as needing a space-manager rebuild.
    pub const VERSIONED: u32 = 0x1;
}

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct SpacemanDevice {
    pub block_count: U64,
    pub chunk_count: U64,
    pub cib_count: U32,
    pub cab_count: U32,
    pub free_count: U64,
    /// Offset from the start of the space manager to this device's address
    /// table.
    pub addr_offset: U32,
    pub reserved: U32,
    pub reserved2: U64,
}
on_disk!(SpacemanDevice, 48, 8);
crate::assert_no_padding!(
    SpacemanDevice,
    [
        block_count,
        chunk_count,
        cib_count,
        cab_count,
        free_count,
        addr_offset,
        reserved,
        reserved2
    ]
);

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct SpacemanFreeQueue {
    pub count: U64,
    pub tree_oid: U64,
    pub oldest_xid: U64,
    pub tree_node_limit: U16,
    pub pad16: U16,
    pub pad32: U32,
    pub reserved: U64,
}
on_disk!(SpacemanFreeQueue, 40, 8);
crate::assert_no_padding!(
    SpacemanFreeQueue,
    [
        count,
        tree_oid,
        oldest_xid,
        tree_node_limit,
        pad16,
        pad32,
        reserved
    ]
);

/// Bounds of an allocation zone: a region the space manager prefers to keep a
/// particular kind of allocation within, to limit fragmentation.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct AllocZoneBoundaries {
    pub zone_start: U64,
    pub zone_end: U64,
}
on_disk!(AllocZoneBoundaries, 16, 8);
crate::assert_no_padding!(AllocZoneBoundaries, [zone_start, zone_end]);

pub const ALLOCZONE_NUM_PREVIOUS_BOUNDARIES: usize = 7;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct AllocZoneInfo {
    pub current_boundaries: AllocZoneBoundaries,
    pub previous_boundaries: [AllocZoneBoundaries; ALLOCZONE_NUM_PREVIOUS_BOUNDARIES],
    pub zone_id: U16,
    pub previous_boundary_index: U16,
    pub reserved: U32,
}
on_disk!(AllocZoneInfo, 136, 8);
crate::assert_no_padding!(
    AllocZoneInfo,
    [
        current_boundaries,
        previous_boundaries,
        zone_id,
        previous_boundary_index,
        reserved
    ]
);

pub const DATAZONE_ALLOCZONE_COUNT: usize = 8;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct DatazoneInfo {
    pub allocation_zones: [[AllocZoneInfo; DATAZONE_ALLOCZONE_COUNT]; SD_COUNT],
}
on_disk!(DatazoneInfo, 2176, 8);
crate::assert_no_padding!(DatazoneInfo, [allocation_zones]);

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct SpacemanPhys {
    pub o: ObjPhys,
    pub block_size: U32,
    pub blocks_per_chunk: U32,
    pub chunks_per_cib: U32,
    pub cibs_per_cab: U32,
    pub dev: [SpacemanDevice; SD_COUNT],
    pub flags: U32,
    pub ip_bm_tx_multiplier: U32,
    pub ip_block_count: U64,
    pub ip_bm_size_in_blocks: U32,
    pub ip_bm_block_count: U32,
    pub ip_bm_base: I64,
    pub ip_base: I64,
    pub fs_reserve_block_count: U64,
    pub fs_reserve_alloc_count: U64,
    pub fq: [SpacemanFreeQueue; SFQ_COUNT],
    pub ip_bm_free_head: U16,
    pub ip_bm_free_tail: U16,
    pub ip_bm_xid_offset: U32,
    pub ip_bitmap_offset: U32,
    pub ip_bm_free_next_offset: U32,
    pub version: U32,
    /// Bytes of fixed structure before the variable-length tables, which the
    /// offset fields index from the start of the object.
    pub struct_size: U32,
    pub datazone: DatazoneInfo,
}
on_disk!(SpacemanPhys, 2520, 8);
crate::assert_no_padding!(
    SpacemanPhys,
    [
        o,
        block_size,
        blocks_per_chunk,
        chunks_per_cib,
        cibs_per_cab,
        dev,
        flags,
        ip_bm_tx_multiplier,
        ip_block_count,
        ip_bm_size_in_blocks,
        ip_bm_block_count,
        ip_bm_base,
        ip_base,
        fs_reserve_block_count,
        fs_reserve_alloc_count,
        fq,
        ip_bm_free_head,
        ip_bm_free_tail,
        ip_bm_xid_offset,
        ip_bitmap_offset,
        ip_bm_free_next_offset,
        version,
        struct_size,
        datazone
    ]
);

impl SpacemanPhys {
    /// Number of bitmap slots the internal pool keeps versions in.
    #[inline]
    pub fn ip_bitmap_slots(&self) -> usize {
        self.ip_bm_block_count.get() as usize
    }

    /// Number of blocks one internal-pool bitmap occupies, and so the number
    /// of entries in the xid and slot-index tables.
    #[inline]
    pub fn ip_bitmap_blocks(&self) -> usize {
        self.ip_bm_size_in_blocks.get() as usize
    }

    /// Blocks still free on the main device.
    #[inline]
    pub fn free_blocks(&self) -> u64 {
        self.dev[SD_MAIN].free_count.get()
    }

    /// Blocks free across every device the container spans.
    pub fn total_free_blocks(&self) -> u64 {
        self.dev
            .iter()
            .fold(0u64, |acc, d| acc.saturating_add(d.free_count.get()))
    }

    #[inline]
    pub fn total_blocks(&self) -> u64 {
        self.dev
            .iter()
            .fold(0u64, |acc, d| acc.saturating_add(d.block_count.get()))
    }
}

/// One entry of a chunk-info block: the allocation state of a run of blocks.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct ChunkInfo {
    pub xid: U64,
    /// First physical block described by this chunk.
    pub addr: U64,
    pub block_count: U32,
    pub free_count: U32,
    pub bitmap_addr: I64,
}
on_disk!(ChunkInfo, 32, 8);
crate::assert_no_padding!(ChunkInfo, [xid, addr, block_count, free_count, bitmap_addr]);

impl ChunkInfo {
    /// Bind bitmap bit zero to this entry's position in the device's CIBs.
    /// Only the final chunk can end early.
    pub fn valid_for(&self, index: u64, per_chunk: u32, device_blocks: u64) -> bool {
        let span = u64::from(per_chunk);
        let Some(base) = index.checked_mul(span) else {
            return false;
        };
        base < device_blocks
            && span != 0
            && self.addr.get() == base
            && u64::from(self.block_count.get()) == span.min(device_blocks - base)
            && self.free_count.get() <= self.block_count.get()
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct ChunkInfoBlockHeader {
    pub o: ObjPhys,
    pub index: U32,
    pub chunk_info_count: U32,
}
on_disk!(ChunkInfoBlockHeader, 40, 8);
crate::assert_no_padding!(ChunkInfoBlockHeader, [o, index, chunk_info_count]);

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct CibAddrBlockHeader {
    pub o: ObjPhys,
    pub index: U32,
    pub cib_count: U32,
}
on_disk!(CibAddrBlockHeader, 40, 8);
crate::assert_no_padding!(CibAddrBlockHeader, [o, index, cib_count]);

/// Key of a free queue: the transaction that released the run, and its start.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct SpacemanFreeQueueKey {
    pub xid: U64,
    pub paddr: I64,
}
on_disk!(SpacemanFreeQueueKey, 16, 8);
crate::assert_no_padding!(SpacemanFreeQueueKey, [xid, paddr]);

#[cfg(test)]
mod geometry_tests {
    use super::*;

    #[test]
    fn binds_a_partial_final_chunk_to_the_device() {
        let mut chunk = ChunkInfo {
            addr: 128.into(),
            block_count: 7.into(),
            free_count: 4.into(),
            ..Default::default()
        };
        assert!(chunk.valid_for(1, 128, 135));
        assert!(!chunk.valid_for(0, 128, 135));
        assert!(!chunk.valid_for(1, 128, 134));
        assert!(!chunk.valid_for(u64::MAX, 128, 135));
        chunk.free_count = 8.into();
        assert!(!chunk.valid_for(1, 128, 135));
    }

    #[test]
    fn total_block_counts_saturate_on_overflow() {
        let mut raw = [0u8; size_of::<SpacemanPhys>()];
        let sm = crate::pod::read_mut::<SpacemanPhys>(&mut raw).unwrap();
        sm.dev[SD_MAIN].block_count = (u64::MAX - 5).into();
        sm.dev[SD_TIER2].block_count = 10.into();
        sm.dev[SD_MAIN].free_count = (u64::MAX - 3).into();
        sm.dev[SD_TIER2].free_count = 10.into();
        assert_eq!(sm.total_blocks(), u64::MAX);
        assert_eq!(sm.total_free_blocks(), u64::MAX);
    }
}
