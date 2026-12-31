// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Block allocation.
//!
//! Free space is tracked by a bitmap per chunk of the device, and those
//! bitmaps — along with the blocks that index them — live in a small reserved
//! region called the internal pool. Nothing is overwritten in place: a chunk
//! whose bitmap changes gets a fresh bitmap block, and the pool keeps a ring of
//! bitmap generations so earlier checkpoints keep seeing the space they
//! referenced.
//!
//! Freeing is deferred. A block released now may still belong to a checkpoint
//! a reader could roll back to, so it goes on a queue keyed by the transaction
//! that released it and is only cleared once enough transactions have passed.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::collections::BTreeMap;

use apfuse_core::allocation::{Reservations, rotate_bitmap_ring, valid_bitmap_ring};
use apfuse_core::bitmap::{self, free_bit};
use apfuse_core::free_queue::{FreeRun, index_by_address};
use apfuse_core::le::{I64, U16, U64};
use apfuse_core::object::{ObjType, Oid, Paddr, Xid};
use apfuse_core::pod;
use apfuse_core::spaceman::{
    ChunkInfo, ChunkInfoBlockHeader, SD_MAIN, SD_TIER2, SFQ_IP, SFQ_MAIN, SpacemanPhys,
};
use apfuse_core::{Error, Result};

use crate::block::Block;
use crate::container::Container;
use crate::runs::RunSet;

/// Checkpoints of history kept before a released block is reused.
///
/// The main device keeps the four APFS guarantees. The internal pool cannot:
/// it is a handful of blocks holding the allocation bitmaps themselves, and
/// macOS recycles it after a single transaction — on a freshly formatted
/// volume the pool's queue holds exactly the last two transactions' worth, and
/// the blocks a transaction allocates are ones released two transactions
/// earlier.
const RETAINED_CHECKPOINTS: u64 = apfuse_core::nx::NX_TX_MIN_CHECKPOINT_COUNT as u64;
const RETAINED_CHECKPOINTS_INTERNAL: u64 = 1;

/// Bounds on what the space manager may claim about its internal pool. The
/// pool runs to a few blocks on any real container; these leave room for an
/// enormous one without letting a number on disk size an allocation.
const MAX_IP_BITMAP_BLOCKS: usize = 1024;
const MAX_IP_BITMAP_SLOTS: usize = 4096;

/// Compute the space manager's `sfq_tree_node_limit` for the main-device free
/// queue (`SFQ_MAIN`) matching APFS's container geometry rules.
pub(crate) fn fq_main_node_limit(block_size: u32, total_blocks: u64) -> u16 {
    let cap = ((2 * 1024 * 1024) / u64::from(block_size)).max(1);
    if total_blocks >= 1_048_576 {
        return cap.min(u64::from(u16::MAX)) as u16;
    }
    let entries_per_node = u64::from(block_size.saturating_sub(96) / 28).max(1);
    let divisor = if total_blocks >= 262_144 { 16 } else { 32 };
    let nodes = total_blocks.div_ceil(entries_per_node * divisor);
    let limit = if nodes <= 1 { 1 } else { nodes.max(3) };
    limit.min(cap).min(u64::from(u16::MAX)) as u16
}

/// Compute the space manager's `sfq_tree_node_limit` for the internal-pool
/// free queue (`SFQ_IP`).
pub(crate) fn fq_ip_node_limit(block_size: u32, ip_blocks: u64) -> u16 {
    let cap = ((2 * 1024 * 1024) / u64::from(block_size)).max(1);
    let entries_per_node = u64::from(block_size.saturating_sub(96) / 28).max(1);
    let nodes = ip_blocks.div_ceil(entries_per_node * 8);
    let limit = if nodes <= 1 { 1 } else { nodes.max(3) };
    limit.min(cap).min(u64::from(u16::MAX)) as u16
}

/// Records an internal-pool queue of `limit` nodes holds whatever their size.
fn ip_queue_records(block_size: usize, limit: u16) -> usize {
    let per = apfuse_core::free_queue::node_capacity(block_size, true)
        .unwrap_or(1)
        .max(1);
    let below = usize::from(limit).saturating_sub(1);
    let leaves = match below {
        0 | 1 => 1,
        n if n <= per => n,
        n => n - n.div_ceil(per),
    };
    per * leaves
}

/// A chunk's allocation state, as this transaction sees it.
#[derive(Clone)]
struct Chunk {
    info: ChunkInfo,
    /// Working copy of the bitmap, present once the chunk has been touched.
    bitmap: Option<Block>,
    dirty: bool,
}

/// A chunk-info block and the chunks it describes.
#[derive(Clone)]
struct Cib {
    addr: Paddr,
    header: ChunkInfoBlockHeader,
    chunks: Vec<Chunk>,
    dirty: bool,
}

/// The reserved region holding bitmaps and the blocks that index them.
#[derive(Clone)]
struct InternalPool {
    base: Paddr,
    blocks: u64,
    /// Working copy of the pool's own allocation bitmap.
    bitmap: Block,
    /// Ring slot each bitmap block currently occupies.
    slots: Vec<u16>,
    /// Where the last allocation left off. The pool is small and mostly full,
    /// so starting from the beginning each time walks the same taken blocks
    /// once per dirty chunk of every checkpoint.
    cursor: usize,
    dirty: bool,
}

#[derive(Clone)]
pub struct Allocator {
    reservations: Reservations,
    pending: Vec<FreeRun>,
    /// Boxed: at 2.5 KiB it would dominate every frame an allocator passes
    /// through.
    sm: Box<SpacemanPhys>,
    block_size: usize,
    xid: Xid,
    cibs: Vec<Cib>,
    cabs: Vec<(Paddr, crate::sync::Arc<Block>)>,
    ip: InternalPool,
    /// Blocks released by this or an earlier transaction, keyed by the one
    /// that released them.
    queued: BTreeMap<(Xid, Paddr), u64>,
    main_queue_threshold: usize,
    /// Which volume each queued run belonged to, so that the blocks it counts
    /// as its own can be given back when the run is finally reclaimed. Entries
    /// read back from disk carry no owner and are attributed to the container.
    /// Where the last allocation landed: which chunk, and how far into it.
    cursor: usize,
    within: usize,
    /// Chunks in the device, flattened, since the shape never changes.
    chunk_count: usize,
    /// Queue the internal pool's own blocks go on, which is a separate one.
    queued_ip: BTreeMap<(Xid, Paddr), u64>,
    free_delta: i64,
    protected: u64,
    ip_free_head: u16,
    ip_free_tail: u16,
    ip_free_next: Vec<u16>,
    /// Blocks held for file data on its way to the device. They are free in
    /// every bitmap a checkpoint has published, and stay that way until the
    /// write lands and its transaction claims them; until then nothing else
    /// may take them. The set outlives a transaction: the session moves it
    /// from one allocator to the next.
    held: RunSet,
    /// Internal-pool blocks released by structural changes (such as container
    /// shrink dropping trailing bitmaps, CIBs, or CABs) to be queued in finish.
    dropped_ip: Vec<Paddr>,
    /// True when a cross-chunk resize relocated the internal pool and its
    /// bitmap ring to a new contiguous run in main space.
    ip_relocated: bool,
    /// True when `resize` changed the container block count or IP geometry so
    /// free-queue node limits and device address offsets must be updated.
    geometry_changed: bool,
}

/// Somewhere for the allocator to put the blocks it rewrites.
pub trait Staging {
    fn stage(&mut self, paddr: Paddr, block: Block) -> Result<()>;

    /// Stage a raw non-object block (such as an allocation bitmap) that must
    /// never be inspected as an APFS object header or encrypted at commit.
    fn stage_raw(&mut self, paddr: Paddr, block: Block) -> Result<()> {
        self.stage(paddr, block)
    }
}

/// What a finished allocation pass leaves for the checkpoint to record.
pub struct Committed {
    pub root_addrs: Vec<Paddr>,
    pub ip_slots: Vec<u16>,
    pub block_count: u64,
    pub chunk_count: u64,
    pub cib_count: u32,
    pub cab_count: u32,
    pub free_count: u64,
    pub fs_reserve_block_count: u64,
    pub queued: BTreeMap<(Xid, Paddr), u64>,
    pub queued_ip: BTreeMap<(Xid, Paddr), u64>,
    pub ip_free_head: u16,
    pub ip_free_tail: u16,
    pub ip_free_next: Vec<u16>,
    pub ip_relocated: bool,
    pub ip_block_count: u64,
    pub ip_bm_size_in_blocks: u32,
    pub ip_bm_tx_multiplier: u32,
    pub ip_bm_block_count: u32,
    pub ip_bm_base: Paddr,
    pub ip_base: Paddr,
    pub ip_bm_xid_offset: u32,
    pub ip_bitmap_offset: u32,
    pub ip_bm_free_next_offset: u32,
    pub main_addr_offset: u32,
    pub fq_ip_node_limit: u16,
    pub fq_main_node_limit: u16,
    pub geometry_changed: bool,
}

impl Allocator {
    /// Load the allocation state for a transaction at `xid`.
    #[inline(never)]
    pub fn load(cx: &Container, xid: Xid) -> Result<Self> {
        let mut alloc = Self::read_state(cx, xid)?;
        // Account for older releases before this transaction edits a volume.
        alloc.reclaim(cx)?;
        Ok(alloc)
    }

    /// Verify the selected checkpoint without opening a transaction or
    /// reclaiming any blocks. Release scratch bitmaps as each chunk passes.
    pub fn check_allocation(cx: &Container) -> Result<usize> {
        let mut alloc = Self::read_state(cx, cx.xid())?;
        for ci in 0..alloc.cibs.len() {
            for ki in 0..alloc.cibs[ci].chunks.len() {
                alloc.materialise(cx, ci, ki)?;
                alloc.cibs[ci].chunks[ki].bitmap = None;
            }
        }
        Ok(alloc.chunk_count)
    }

    pub fn verified_reserves(cx: &Container) -> Result<apfuse_core::space_budget::VolumeReserves> {
        Self::check_volume_reserves(cx, &*crate::space::spaceman(cx)?)
    }

    fn check_volume_reserves(
        cx: &Container,
        sm: &SpacemanPhys,
    ) -> Result<apfuse_core::space_budget::VolumeReserves> {
        let mut reserves = apfuse_core::space_budget::VolumeReserves::default();
        for (slot, _) in cx.volume_slots() {
            let volume = crate::Volume::superblock_in_slot(cx, slot)?;
            reserves
                .include(volume.space_policy(), cx.block_count())
                .map_err(Error::Malformed)?;
        }
        if reserves.reserved != sm.fs_reserve_block_count.get()
            || reserves.charged != sm.fs_reserve_alloc_count.get()
        {
            return Err(Error::Malformed("spaceman and volume reserves disagree"));
        }
        Ok(reserves)
    }

    pub fn reserves(&self) -> apfuse_core::space_budget::VolumeReserves {
        apfuse_core::space_budget::VolumeReserves {
            reserved: self.sm.fs_reserve_block_count.get(),
            charged: self.sm.fs_reserve_alloc_count.get(),
        }
    }

    pub(crate) fn select_volume(&mut self, policy: apfuse_core::space_budget::VolumeSpace) -> Result<()> {
        self.protected = self
            .reserves()
            .reserved_for_others(policy)
            .ok_or(Error::Malformed(
                "invalid space reserved for sibling volumes",
            ))?;
        Ok(())
    }

    pub(crate) fn set_reserve_charge(&mut self, charged: u64) {
        self.sm.fs_reserve_alloc_count = charged.into();
    }

    pub(crate) fn set_reserves(&mut self, reserved: u64, charged: u64) {
        self.sm.fs_reserve_block_count = reserved.into();
        self.sm.fs_reserve_alloc_count = charged.into();
        self.protected = reserved.saturating_sub(charged);
    }

    /// Grow or shrink the main device's block count in place.
    ///
    /// Every invariant (container reservations, pending free queues, active
    /// bitmaps, volume reserves, internal-pool geometry, and address table
    /// capacity) is validated on a candidate copy before replacing `self`, so a
    /// refused resize leaves the transaction untouched.
    pub(crate) fn resize(
        &mut self,
        cx: &Container,
        new_nxsb: &apfuse_core::nx::NxSuperblock,
        new_blocks: u64,
        sm_len: usize,
    ) -> Result<()> {
        let old_blocks = self.sm.dev[SD_MAIN].block_count.get();
        if new_blocks == old_blocks {
            return Ok(());
        }
        let bs = self.block_size as u64;
        if new_blocks
            .checked_mul(bs)
            .is_none_or(|bytes| bytes < apfuse_core::nx::NX_MINIMUM_CONTAINER_SIZE)
        {
            return Err(Error::Invalid("container size below minimum"));
        }

        let per_chunk = u64::from(self.sm.blocks_per_chunk.get());
        let per_cib = u64::from(self.sm.chunks_per_cib.get());
        let per_cab = u64::from(self.sm.cibs_per_cab.get());
        if per_chunk == 0 || per_cib == 0 {
            return Err(Error::Malformed("space manager device geometry"));
        }
        let old_chunks = self.sm.dev[SD_MAIN].chunk_count.get();
        let new_chunks = new_blocks.div_ceil(per_chunk);
        let new_cibs = u32::try_from(new_chunks.div_ceil(per_cib))
            .map_err(|_| Error::Invalid("container size"))?;

        let old_ip_bm_base = u64::try_from(self.sm.ip_bm_base.get())
            .map_err(|_| Error::Malformed("negative ip bitmap base"))?;
        let old_ip_bm_blocks = u64::from(self.sm.ip_bm_block_count.get());
        let old_ip_bm_end = old_ip_bm_base
            .checked_add(old_ip_bm_blocks)
            .ok_or(Error::Malformed("ip bitmap range overflow"))?;
        let old_ip_base = u64::try_from(self.sm.ip_base.get())
            .map_err(|_| Error::Malformed("negative ip base"))?;
        let old_ip_blocks = self.sm.ip_block_count.get();
        let old_ip_end = old_ip_base
            .checked_add(old_ip_blocks)
            .ok_or(Error::Malformed("ip range overflow"))?;

        let table_limit = sm_len.min(self.block_size) as u32;
        let fixed_end = if self.sm.flags.get() & apfuse_core::spaceman::sm_flag::VERSIONED != 0 {
            self.sm.struct_size.get()
        } else {
            core::mem::offset_of!(SpacemanPhys, version) as u32
        };

        // Compute target CAB count and internal-pool geometry. Apple's spaceman
        // invariant requires ip_block_count == (chunks + cibs + cabs) * 3.
        let mut new_cabs = 0u32;
        let (
            new_ip_blocks,
            new_ip_bm_size,
            new_ip_bm_blocks,
            xid_off,
            bm_off,
            next_off,
            addr_off,
        ) = loop {
            let ip_blocks = (new_chunks + u64::from(new_cibs) + u64::from(new_cabs)) * 3;
            let ip_bm_size = u32::try_from(ip_blocks.div_ceil(bs * 8))
                .map_err(|_| Error::Invalid("internal pool too large"))?;
            let ip_bm_blocks = 16u32
                .checked_mul(ip_bm_size)
                .ok_or(Error::Invalid("internal pool ring overflow"))?;
            if (ip_bm_size as usize) > MAX_IP_BITMAP_BLOCKS
                || (ip_bm_blocks as usize) > MAX_IP_BITMAP_SLOTS
            {
                return Err(Error::NoSpace);
            }

            let keep_offsets = ip_bm_size == self.sm.ip_bm_size_in_blocks.get()
                && ip_bm_blocks == self.sm.ip_bm_block_count.get();
            let (xid_off, bm_off, next_off, addr_off, max_root_addrs) = if keep_offsets {
                let ao = self.sm.dev[SD_MAIN].addr_offset.get();
                let mut end = table_limit;
                for other in [
                    self.sm.ip_bm_xid_offset.get(),
                    self.sm.ip_bitmap_offset.get(),
                    self.sm.ip_bm_free_next_offset.get(),
                ] {
                    if other > ao && other < end {
                        end = other;
                    }
                }
                (
                    self.sm.ip_bm_xid_offset.get(),
                    self.sm.ip_bitmap_offset.get(),
                    self.sm.ip_bm_free_next_offset.get(),
                    ao,
                    end.saturating_sub(ao) / 8,
                )
            } else {
                let xo = fixed_end.next_multiple_of(8);
                let bo = xo
                    .checked_add(8u32.checked_mul(ip_bm_size).ok_or(Error::NoSpace)?)
                    .ok_or(Error::NoSpace)?;
                let no = bo
                    .checked_add(2u32.checked_mul(ip_bm_size).ok_or(Error::NoSpace)?)
                    .ok_or(Error::NoSpace)?
                    .next_multiple_of(8);
                let ao = no
                    .checked_add(2u32.checked_mul(ip_bm_blocks).ok_or(Error::NoSpace)?)
                    .ok_or(Error::NoSpace)?
                    .next_multiple_of(8);
                let max_roots = table_limit.checked_sub(ao).ok_or(Error::NoSpace)? / 8;
                (xo, bo, no, ao, max_roots)
            };

            let needed_cabs = if new_cibs <= max_root_addrs {
                0u32
            } else {
                if per_cab == 0 {
                    return Err(Error::Malformed("space manager CAB geometry"));
                }
                let cabs = u32::try_from(u64::from(new_cibs).div_ceil(per_cab))
                    .map_err(|_| Error::Invalid("container size"))?;
                if cabs > max_root_addrs {
                    return Err(Error::NoSpace);
                }
                cabs
            };
            if needed_cabs == new_cabs {
                break (ip_blocks, ip_bm_size, ip_bm_blocks, xid_off, bm_off, next_off, addr_off);
            }
            new_cabs = needed_cabs;
        };

        let relocate_ip = new_ip_blocks != old_ip_blocks
            || new_ip_bm_size != self.sm.ip_bm_size_in_blocks.get()
            || new_ip_bm_blocks != self.sm.ip_bm_block_count.get()
            || old_ip_end > new_blocks
            || old_ip_bm_end > new_blocks;

        let kept_reservations = if !relocate_ip {
            Some(
                Reservations::new(
                    new_nxsb,
                    old_ip_base,
                    old_ip_blocks,
                    old_ip_bm_base,
                    self.sm.ip_bm_block_count.get(),
                )
                .ok_or(Error::NoSpace)?,
            )
        } else {
            None
        };

        // Perform all mutations on a cloned candidate so any failure leaves
        // `self` completely untouched.
        let mut next = self.clone();

        if new_blocks > old_blocks {
            let grow_by = new_blocks - old_blocks;
            let last_ci = next.cibs.len().checked_sub(1).ok_or(Error::Malformed("no CIB"))?;
            let last_ki = next.cibs[last_ci]
                .chunks
                .len()
                .checked_sub(1)
                .ok_or(Error::Malformed("empty CIB"))?;
            let old_last_blocks = next.cibs[last_ci].chunks[last_ki].info.block_count.get();
            let last_addr = next.cibs[last_ci].chunks[last_ki].info.addr.get();
            let new_last_blocks = per_chunk.min(new_blocks - last_addr) as u32;
            let added_in_last = new_last_blocks - old_last_blocks;
            if added_in_last > 0
                && next.cibs[last_ci].chunks[last_ki].info.bitmap_addr.get() != 0
            {
                next.materialise(cx, last_ci, last_ki)?;
            }

            if added_in_last > 0 {
                let chunk = &mut next.cibs[last_ci].chunks[last_ki];
                if let Some(bm) = chunk.bitmap.as_mut() {
                    bitmap::set_run(bm, old_last_blocks as usize, added_in_last as usize, false);
                    chunk.dirty = true;
                }
                chunk.info.block_count = apfuse_core::le::U32::new(new_last_blocks);
                chunk.info.free_count =
                    apfuse_core::le::U32::new(chunk.info.free_count.get() + added_in_last);
                chunk.info.xid = U64::new(next.xid);
                next.cibs[last_ci].dirty = true;
            }

            let per_cib_usize = per_cib as usize;
            for chunk_idx in old_chunks..new_chunks {
                let addr = chunk_idx * per_chunk;
                let blocks = per_chunk.min(new_blocks - addr) as u32;
                let chunk = Chunk {
                    info: ChunkInfo {
                        xid: U64::new(next.xid),
                        addr: U64::new(addr),
                        block_count: apfuse_core::le::U32::new(blocks),
                        free_count: apfuse_core::le::U32::new(blocks),
                        bitmap_addr: I64::new(0),
                    },
                    bitmap: None,
                    dirty: false,
                };
                if next.cibs.last().is_some_and(|c| c.chunks.len() < per_cib_usize) {
                    let cib = next.cibs.last_mut().expect("non-empty cibs");
                    cib.chunks.push(chunk);
                    cib.header.chunk_info_count =
                        apfuse_core::le::U32::new(cib.chunks.len() as u32);
                    cib.dirty = true;
                } else {
                    let index = next.cibs.len() as u32;
                    next.cibs.push(Cib {
                        addr: 0,
                        header: ChunkInfoBlockHeader {
                            o: apfuse_core::object::ObjPhys::default(),
                            index: apfuse_core::le::U32::new(index),
                            chunk_info_count: apfuse_core::le::U32::new(1),
                        },
                        chunks: vec![chunk],
                        dirty: true,
                    });
                }
            }

            next.sm.dev[SD_MAIN].block_count = U64::new(new_blocks);
            next.sm.dev[SD_MAIN].chunk_count = U64::new(new_chunks);
            next.sm.dev[SD_MAIN].cib_count = apfuse_core::le::U32::new(new_cibs);
            next.sm.dev[SD_MAIN].cab_count = apfuse_core::le::U32::new(new_cabs);
            next.chunk_count = new_chunks as usize;
            next.free_delta += grow_by as i64;
        } else {
            // Shrink: verify every block in [new_blocks, old_blocks) is free
            // (except old IP ranges when relocating the IP) and unreferenced by
            // pending queues, held writes, or volume reserves.
            if next.held.overlap(new_blocks, old_blocks).is_some() {
                return Err(Error::NoSpace);
            }
            for (&(_, start), &blocks) in &next.queued {
                let end = (start as u64)
                    .checked_add(blocks)
                    .ok_or(Error::Malformed("free queue overflow"))?;
                if end > new_blocks {
                    return Err(Error::NoSpace);
                }
            }

            let in_old_ip = |p: u64| -> bool {
                relocate_ip
                    && ((old_ip_bm_base..old_ip_bm_end).contains(&p)
                        || (old_ip_base..old_ip_end).contains(&p))
            };

            let last_chunk_idx = new_chunks - 1;
            let last_ci = (last_chunk_idx / per_cib) as usize;
            let last_ki = (last_chunk_idx % per_cib) as usize;
            let mut dropped_free = 0u64;

            for ci in last_ci..next.cibs.len() {
                let start_ki = if ci == last_ci { last_ki + 1 } else { 0 };
                for ki in start_ki..next.cibs[ci].chunks.len() {
                    let info = next.cibs[ci].chunks[ki].info;
                    let c_blocks = info.block_count.get();
                    let c_free = info.free_count.get();
                    if c_free != c_blocks {
                        if !relocate_ip {
                            return Err(Error::NoSpace);
                        }
                        next.materialise(cx, ci, ki)?;
                        let base = info.addr.get();
                        let bm = next.cibs[ci].chunks[ki]
                            .bitmap
                            .as_ref()
                            .expect("materialised chunk has bitmap");
                        for bit in 0..c_blocks as usize {
                            if (bm[bit / 8] >> (bit % 8)) & 1 != 0 && !in_old_ip(base + bit as u64) {
                                return Err(Error::NoSpace);
                            }
                        }
                    } else if info.bitmap_addr.get() != 0 {
                        next.materialise(cx, ci, ki)?;
                    }
                    dropped_free += u64::from(c_free);
                }
            }

            let last_addr = next.cibs[last_ci].chunks[last_ki].info.addr.get();
            let old_last_bits = next.cibs[last_ci].chunks[last_ki].info.block_count.get() as usize;
            let keep_bits = (new_blocks - last_addr) as usize;
            let dropped_bits = old_last_bits - keep_bits;
            let mut dropped_free_in_last = 0u32;
            if dropped_bits > 0 {
                if next.cibs[last_ci].chunks[last_ki].info.bitmap_addr.get() != 0 {
                    next.materialise(cx, last_ci, last_ki)?;
                    let bm = next.cibs[last_ci].chunks[last_ki]
                        .bitmap
                        .as_ref()
                        .expect("materialised chunk has bitmap");
                    for bit in keep_bits..old_last_bits {
                        if (bm[bit / 8] >> (bit % 8)) & 1 != 0 {
                            if !in_old_ip(last_addr + bit as u64) {
                                return Err(Error::NoSpace);
                            }
                        } else {
                            dropped_free_in_last += 1;
                        }
                    }
                } else {
                    dropped_free_in_last = dropped_bits as u32;
                }
                dropped_free += u64::from(dropped_free_in_last);
            }

            let new_free = next
                .free_blocks()
                .checked_sub(dropped_free)
                .ok_or(Error::NoSpace)?;
            if new_free < next.protected {
                return Err(Error::NoSpace);
            }

            if !relocate_ip {
                for ci in last_ci..next.cibs.len() {
                    let start_ki = if ci == last_ci { last_ki + 1 } else { 0 };
                    for ki in start_ki..next.cibs[ci].chunks.len() {
                        let bm_addr = next.cibs[ci].chunks[ki].info.bitmap_addr.get();
                        if bm_addr != 0 {
                            next.dropped_ip.push(bm_addr);
                        }
                    }
                    if ci > last_ci && next.cibs[ci].addr != 0 {
                        next.dropped_ip.push(next.cibs[ci].addr);
                    }
                }
            }
            next.cibs.truncate(new_cibs as usize);
            let cib = &mut next.cibs[last_ci];
            cib.chunks.truncate(last_ki + 1);
            cib.header.chunk_info_count = apfuse_core::le::U32::new(cib.chunks.len() as u32);
            cib.dirty = true;

            if dropped_bits > 0 {
                let chunk = &mut cib.chunks[last_ki];
                if let Some(bm) = chunk.bitmap.as_mut() {
                    bitmap::set_run(bm, keep_bits, dropped_bits, false);
                    chunk.dirty = true;
                }
                chunk.info.block_count = apfuse_core::le::U32::new(keep_bits as u32);
                chunk.info.free_count =
                    apfuse_core::le::U32::new(chunk.info.free_count.get() - dropped_free_in_last);
                chunk.info.xid = U64::new(next.xid);
                if !relocate_ip
                    && chunk.info.bitmap_addr.get() != 0
                    && chunk.info.free_count.get() == chunk.info.block_count.get()
                {
                    next.dropped_ip.push(chunk.info.bitmap_addr.get());
                    chunk.info.bitmap_addr = I64::new(0);
                    chunk.bitmap = None;
                    chunk.dirty = false;
                }
            }

            if (new_cabs as usize) < next.cabs.len() {
                for (old_cab, _) in next.cabs.drain(new_cabs as usize..) {
                    if !relocate_ip && old_cab != 0 {
                        next.dropped_ip.push(old_cab);
                    }
                }
            }

            next.cursor = 0;
            next.within = 0;
            next.sm.dev[SD_MAIN].block_count = U64::new(new_blocks);
            next.sm.dev[SD_MAIN].chunk_count = U64::new(new_chunks);
            next.sm.dev[SD_MAIN].cib_count = apfuse_core::le::U32::new(new_cibs);
            next.sm.dev[SD_MAIN].cab_count = apfuse_core::le::U32::new(new_cabs);
            next.chunk_count = new_chunks as usize;
            next.free_delta -= dropped_free as i64;
        }

        if relocate_ip {
            // Materialise every surviving chunk that has an on-disk bitmap in
            // the old internal pool before detaching it.
            for ci in 0..next.cibs.len() {
                for ki in 0..next.cibs[ci].chunks.len() {
                    if next.cibs[ci].chunks[ki].info.bitmap_addr.get() != 0 {
                        next.materialise(cx, ci, ki)?;
                    }
                }
            }

            // On grow, refresh reservations' device_blocks to new_blocks while
            // keeping the old IP reserved so materialising newly added or
            // extended chunks during IP allocation succeeds.
            if new_blocks > old_blocks {
                next.reservations = Reservations::new(
                    new_nxsb,
                    old_ip_base,
                    old_ip_blocks,
                    old_ip_bm_base,
                    self.sm.ip_bm_block_count.get(),
                )
                .ok_or(Error::NoSpace)?;
            }

            // Allocate a fresh region in main space for the new internal pool
            // bitmap ring and the new internal pool. Try one combined
            // contiguous run first (which may span chunk boundaries), and fall
            // back to two separate contiguous runs on fragmented containers.
            let need = u64::from(new_ip_bm_blocks)
                .checked_add(new_ip_blocks)
                .ok_or(Error::NoSpace)?;
            next.cursor = 0;
            next.within = 0;
            let (new_ip_bm_base, new_ip_base) = match next.alloc_contiguous(cx, need) {
                Ok(base) => (base, base + i64::from(new_ip_bm_blocks)),
                Err(Error::NoSpace) => {
                    let bm_base = next.alloc_contiguous(cx, u64::from(new_ip_bm_blocks))?;
                    let ip_base = next.alloc_contiguous(cx, new_ip_blocks)?;
                    (bm_base, ip_base)
                }
                Err(e) => return Err(e),
            };
            if new_ip_bm_base < 0
                || new_ip_base < 0
                || (new_ip_bm_base as u64) + u64::from(new_ip_bm_blocks) > new_blocks
                || (new_ip_base as u64) + new_ip_blocks > new_blocks
            {
                return Err(Error::NoSpace);
            }

            let new_reservations = Reservations::new(
                new_nxsb,
                new_ip_base as u64,
                new_ip_blocks,
                new_ip_bm_base as u64,
                new_ip_bm_blocks,
            )
            .ok_or(Error::NoSpace)?;

            // Release the portion of the old internal pool and its bitmap ring
            // that remains within the resized container onto the main free queue.
            for (old_start, old_len) in [
                (old_ip_bm_base, old_ip_bm_blocks),
                (old_ip_base, old_ip_blocks),
            ] {
                if old_start < new_blocks {
                    let keep_len = old_len.min(new_blocks - old_start);
                    if keep_len > 0 {
                        let entry = next
                            .queued
                            .entry((next.xid, old_start as Paddr))
                            .or_insert(0);
                        *entry = (*entry).max(keep_len);
                    }
                }
            }

            // Force every live chunk bitmap, CIB, and CAB to be rewritten into
            // the new internal pool on finish.
            for cib in &mut next.cibs {
                cib.addr = 0;
                cib.dirty = true;
                for chunk in &mut cib.chunks {
                    if chunk.info.bitmap_addr.get() != 0 {
                        chunk.info.bitmap_addr = I64::new(0);
                        chunk.dirty = true;
                    }
                }
            }
            next.cabs.clear();
            next.dropped_ip.clear();
            next.queued_ip.clear();

            let slots: Vec<u16> = (0..new_ip_bm_size as u16).collect();
            let mut free_next = vec![u16::MAX; new_ip_bm_blocks as usize];
            for i in new_ip_bm_size..(new_ip_bm_blocks - 1) {
                free_next[i as usize] = (i + 1) as u16;
            }
            next.ip = InternalPool {
                base: new_ip_base,
                blocks: new_ip_blocks,
                bitmap: Block::zeroed(new_ip_bm_size as usize * next.block_size),
                slots,
                cursor: 0,
                dirty: true,
            };
            next.ip_free_head = new_ip_bm_size as u16;
            next.ip_free_tail = (new_ip_bm_blocks - 1) as u16;
            next.ip_free_next = free_next;
            next.ip_relocated = true;

            next.sm.ip_block_count = U64::new(new_ip_blocks);
            next.sm.ip_bm_size_in_blocks = apfuse_core::le::U32::new(new_ip_bm_size);
            next.sm.ip_bm_tx_multiplier = apfuse_core::le::U32::new(16);
            next.sm.ip_bm_block_count = apfuse_core::le::U32::new(new_ip_bm_blocks);
            next.sm.ip_bm_base = I64::new(new_ip_bm_base);
            next.sm.ip_base = I64::new(new_ip_base);
            next.sm.ip_bm_xid_offset = apfuse_core::le::U32::new(xid_off);
            next.sm.ip_bitmap_offset = apfuse_core::le::U32::new(bm_off);
            next.sm.ip_bm_free_next_offset = apfuse_core::le::U32::new(next_off);
            next.sm.dev[SD_MAIN].addr_offset = apfuse_core::le::U32::new(addr_off);
            next.reservations = new_reservations;
        } else {
            next.reservations = kept_reservations.expect("checked reservations");
        }

        let new_fq_ip_lim = fq_ip_node_limit(next.block_size as u32, next.sm.ip_block_count.get());
        let new_fq_main_lim = fq_main_node_limit(next.block_size as u32, new_blocks);
        next.sm.fq[SFQ_IP].tree_node_limit = apfuse_core::le::U16::new(new_fq_ip_lim);
        next.sm.fq[SFQ_MAIN].tree_node_limit = apfuse_core::le::U16::new(new_fq_main_lim);
        next.main_queue_threshold = apfuse_core::free_queue::checkpoint_threshold(
            next.block_size,
            new_fq_main_lim,
        );
        next.geometry_changed = true;

        *self = next;
        Ok(())
    }

    /// Blocks this volume can still be given: what is free, less what other
    /// volumes have reserved and what is held for writes in flight.
    /// Blocks released and waiting in the free queue for the checkpoints
    /// that may still need them to go.
    pub fn queued_blocks(&self) -> u64 {
        self.queued.values().sum()
    }

    pub fn usable_free(&self) -> u64 {
        self.free_blocks()
            .saturating_sub(self.protected)
            .saturating_sub(self.held.blocks())
    }

    fn read_state(cx: &Container, xid: Xid) -> Result<Self> {
        let block_size = cx.block_size();
        // Read where it lies, and copied once, into the allocator's box.
        let sm_block = cx
            .ephemeral(cx.superblock().spaceman_oid.get())
            .ok_or(Error::Malformed("space manager not resident"))?;
        let sm =
            pod::read::<SpacemanPhys>(&sm_block).ok_or(Error::Malformed("short space manager"))?;

        if sm.dev[SD_TIER2].block_count.get() != 0 {
            return Err(Error::Unsupported {
                feature: "Fusion containers",
                bits: sm.dev[SD_TIER2].block_count.get(),
            });
        }
        if sm.dev[SD_TIER2].free_count.get() != 0 {
            return Err(Error::Malformed(
                "non-zero tier2 free count on single-device container",
            ));
        }
        let dev = &sm.dev[SD_MAIN];
        let reservations = Reservations::new(
            cx.superblock(),
            sm.ip_base.get() as u64,
            sm.ip_block_count.get(),
            sm.ip_bm_base.get() as u64,
            sm.ip_bm_block_count.get(),
        )
        .ok_or(Error::Malformed(
            "overlapping or out-of-bounds space manager reservations",
        ))?;
        if !apfuse_core::allocation::valid_spaceman_tables(&sm_block, block_size as u32, cx.xid()) {
            return Err(Error::Malformed("invalid space manager tables"));
        }
        let cib_count = dev.cib_count.get() as usize;
        // A chunk's bitmap is one block, so a chunk that claims more blocks
        // than that has bits for would be indexed past its end.
        let max_chunk_blocks = (block_size * 8) as u32;
        let per_chunk = sm.blocks_per_chunk.get();
        let device_blocks = dev.block_count.get();
        if per_chunk == 0
            || per_chunk > max_chunk_blocks
            || sm.chunks_per_cib.get() == 0
            || device_blocks != cx.superblock().block_count.get()
            || device_blocks == 0
            || dev.free_count.get() > device_blocks
            || dev.chunk_count.get() != device_blocks.div_ceil(u64::from(per_chunk))
            || cib_count as u64
                != dev
                    .chunk_count
                    .get()
                    .div_ceil(u64::from(sm.chunks_per_cib.get()))
        {
            return Err(Error::Malformed("space manager device geometry"));
        }
        // The pool's bitmap may span several blocks; each has its own ring slot.
        // Everything sized from the object on disk is checked here, once, so
        // that the rest of the allocator can index without asking again.
        let bm_blocks = sm.ip_bitmap_blocks();
        if bm_blocks == 0 || bm_blocks > MAX_IP_BITMAP_BLOCKS {
            return Err(Error::Malformed("internal pool bitmap size out of range"));
        }
        if sm.ip_bitmap_slots() == 0 || sm.ip_bitmap_slots() > MAX_IP_BITMAP_SLOTS {
            return Err(Error::Malformed("internal pool slot count out of range"));
        }
        if sm.ip_block_count.get() > (bm_blocks * block_size * 8) as u64 {
            return Err(Error::Malformed("internal pool larger than its bitmap"));
        }
        let slot_table: &[U16] =
            pod::slice_at(&sm_block, sm.ip_bitmap_offset.get() as usize, bm_blocks).ok_or(
                Error::Malformed("internal pool slot table overruns the object"),
            )?;
        let slots: Vec<u16> = slot_table.iter().map(|s| s.get()).collect();
        if slots.iter().any(|&s| s as usize >= sm.ip_bitmap_slots()) {
            return Err(Error::Malformed("internal pool slot outside the ring"));
        }

        let mut bitmap = Block::zeroed(bm_blocks * block_size);
        for (i, &slot) in slots.iter().enumerate() {
            let src = cx.read(sm.ip_bm_base.get() + slot as Paddr)?;
            bitmap[i * block_size..(i + 1) * block_size].copy_from_slice(&src);
        }

        let free_next: &[U16] = pod::slice_at(
            &sm_block,
            sm.ip_bm_free_next_offset.get() as usize,
            sm.ip_bitmap_slots(),
        )
        .ok_or(Error::Malformed(
            "internal pool free list overruns the object",
        ))?;

        let free_next: Vec<u16> = free_next.iter().map(|s| s.get()).collect();
        if !valid_bitmap_ring(
            &slots,
            &free_next,
            sm.ip_bm_free_head.get(),
            sm.ip_bm_free_tail.get(),
        ) {
            return Err(Error::Malformed("invalid internal pool bitmap free list"));
        }
        let mut remaining = bitmap.to_vec();
        let mut cabs = Vec::new();
        let mut cibs = Vec::new();
        crate::space::walk_address_table(
            cx,
            sm,
            SD_MAIN,
            &sm_block,
            |cab_addr, template, parent_xid, entries| {
                if let Some(block) = template {
                    if !reservations.claim_pool(&mut remaining, cab_addr as u64, 1) {
                        return Err(Error::Malformed("invalid chunk address block ownership"));
                    }
                    cabs.push((cab_addr, block));
                }
                for entry in entries {
                    let ci = cibs.len();
                    let addr = entry.get();
                    if !reservations.pool_block(addr as u64) {
                        return Err(Error::Malformed("chunk info block outside internal pool"));
                    }
                    let b = cx.read_checked(addr, ObjType::SPACEMAN_CIB)?;
                    let (header, infos) = reservations
                        .claim_cib(
                            &mut remaining,
                            &b,
                            addr as u64,
                            parent_xid,
                            ci as u32,
                            sm.chunks_per_cib.get(),
                            per_chunk,
                        )
                        .ok_or(Error::Malformed(
                            "invalid internal pool ownership or CIB geometry",
                        ))?;
                    cibs.push(Cib {
                        addr,
                        header: *header,
                        chunks: infos
                            .iter()
                            .map(|&info| Chunk {
                                info,
                                bitmap: None,
                                dirty: false,
                            })
                            .collect(),
                        dirty: false,
                    });
                }
                Ok(())
            },
        )?;

        let budgets = Self::check_volume_reserves(cx, sm)?;
        let mut alloc = Self {
            reservations,
            pending: Vec::new(),
            block_size,
            xid,
            ip_free_head: sm.ip_bm_free_head.get(),
            ip_free_tail: sm.ip_bm_free_tail.get(),
            ip_free_next: free_next,
            chunk_count: cibs.iter().map(|c| c.chunks.len()).sum(),
            cibs,
            cabs,
            ip: InternalPool {
                cursor: 0,
                base: sm.ip_base.get(),
                blocks: sm.ip_block_count.get(),
                bitmap,
                slots,
                dirty: false,
            },
            queued: BTreeMap::new(),
            main_queue_threshold: apfuse_core::free_queue::checkpoint_threshold(
                block_size,
                sm.fq[SFQ_MAIN].tree_node_limit.get(),
            ),
            cursor: 0,
            within: 0,
            queued_ip: BTreeMap::new(),
            free_delta: 0,
            protected: budgets.reserved - budgets.charged,
            sm: pod::boxed(sm),
            held: RunSet::new(),
            dropped_ip: Vec::new(),
            ip_relocated: false,
            geometry_changed: false,
        };
        alloc.load_queues(cx)?;
        alloc
            .pending
            .extend(alloc.queued.iter().map(|(&(xid, start), &blocks)| FreeRun {
                xid,
                start: start as u64,
                blocks,
            }));
        let n = index_by_address(&mut alloc.pending)
            .ok_or(Error::Malformed("overlapping release generations"))?;
        alloc.pending.truncate(n);
        for (&(_, start), &blocks) in &alloc.queued_ip {
            if !alloc
                .reservations
                .claim_pool(&mut remaining, start as u64, blocks)
            {
                return Err(Error::Malformed(
                    "invalid internal pool free queue ownership",
                ));
            }
        }
        if remaining.iter().any(|&byte| byte != 0) {
            return Err(Error::Malformed(
                "unowned allocation in internal pool bitmap",
            ));
        }
        let free: u64 = alloc
            .cibs
            .iter()
            .flat_map(|c| &c.chunks)
            .map(|c| u64::from(c.free_count()))
            .sum();
        if free != alloc.sm.dev[SD_MAIN].free_count.get() {
            return Err(Error::Malformed(
                "main device free count disagrees with chunks",
            ));
        }
        Ok(alloc)
    }

    /// Read the pending free queues into memory.
    fn load_queues(&mut self, cx: &Container) -> Result<()> {
        for (which, target) in [(SFQ_IP, 0usize), (SFQ_MAIN, 1usize)] {
            let header = &self.sm.fq[which];
            let oid = header.tree_oid.get();
            let map = if target == 0 {
                &mut self.queued_ip
            } else {
                &mut self.queued
            };
            let (base, blocks) = if which == SFQ_IP {
                (self.ip.base as u64, self.ip.blocks)
            } else {
                (0, self.sm.dev[SD_MAIN].block_count.get())
            };
            if oid != 0 {
                let mut remaining_nodes = header.tree_node_limit.get();
                read_queue(cx, oid, map, 0, base, blocks, &mut remaining_nodes)?;
            }
            if !apfuse_core::free_queue::matches_summary(
                map.iter().map(|(&(xid, _), &n)| (xid, n)),
                header.count.get(),
                header.oldest_xid.get(),
            ) {
                return Err(Error::Malformed("free queue disagrees with space manager"));
            }
            if which == SFQ_MAIN
                && map
                    .iter()
                    .any(|(&(_, at), &n)| !self.reservations.main_run(at as u64, n))
            {
                return Err(Error::Malformed(
                    "main free queue intersects a reserved range",
                ));
            }
        }
        Ok(())
    }

    #[inline]
    pub fn spaceman(&self) -> &SpacemanPhys {
        &self.sm
    }

    /// This upper bound includes runs which can coalesce at checkpoint time.
    pub fn queue_pressure(&self) -> bool {
        self.queued.len() >= self.main_queue_threshold
    }

    /// First transaction allowed to reclaim the newest queued main-device run.
    pub fn reclaim_until(&self) -> Xid {
        self.queued.last_key_value().map_or(0, |(&(xid, _), _)| {
            xid.saturating_add(RETAINED_CHECKPOINTS + 1)
        })
    }

    /// Whether releases old enough to come back are still queued, because
    /// [`Self::reclaim`] stopped at its budget.
    pub fn reclaim_behind(&self) -> bool {
        self.queued
            .first_key_value()
            .is_some_and(|(&(xid, _), _)| xid < self.xid.saturating_sub(RETAINED_CHECKPOINTS))
    }

    /// Blocks currently free on the main device.
    pub fn free_blocks(&self) -> u64 {
        self.sm.dev[SD_MAIN]
            .free_count
            .get()
            .saturating_add_signed(self.free_delta)
    }

    /// Allocate a run of `count` contiguous blocks from the main device.
    pub fn alloc(&mut self, cx: &Container, count: u64) -> Result<Paddr> {
        let (ci, ki, start) = self.find(cx, count)?;
        self.take(ci, ki, start, count as usize)?;
        Ok(self.cibs[ci].chunks[ki].info.addr.get() as Paddr + start as Paddr)
    }

    /// Hold a run of `count` contiguous blocks for file data, without
    /// allocating it: see [`Allocator::claim`].
    pub fn hold(&mut self, cx: &Container, count: u64) -> Result<Paddr> {
        let (ci, ki, start) = self.find(cx, count)?;
        let paddr = self.cibs[ci].chunks[ki].info.addr.get() as Paddr + start as Paddr;
        self.held.insert(paddr as u64, paddr as u64 + count);
        Ok(paddr)
    }

    /// Allocate held blocks, once the data written to them has landed.
    ///
    /// Each run was held within one chunk, but runs held apart can lie end
    /// to end across a chunk boundary, and a page cache that writes them in
    /// one go reports them as one: the claim is made a chunk at a time.
    pub fn claim(&mut self, cx: &Container, paddr: Paddr, count: u64) -> Result<()> {
        let start = paddr as u64;
        if self.held.count(start, start + count) != count {
            return Err(Error::Malformed("claiming blocks that were not held"));
        }
        let end = paddr + count as Paddr;
        let mut at = paddr;
        while at < end {
            let (ci, ki) = self.chunk_of(at).ok_or(Error::OutOfBounds { paddr: at })?;
            self.materialise(cx, ci, ki)?;
            let info = &self.cibs[ci].chunks[ki].info;
            let base = info.addr.get() as Paddr;
            let n = end.min(base + info.block_count.get() as Paddr) - at;
            self.take(ci, ki, (at - base) as usize, n as usize)?;
            at += n;
        }
        self.held.remove(start, start + count);
        Ok(())
    }

    /// Let go of held blocks whose write never landed.
    pub fn release_held(&mut self, paddr: Paddr, count: u64) {
        self.held.remove(paddr as u64, paddr as u64 + count);
    }

    /// The runs held for writes in flight.
    #[inline]
    pub fn held(&self) -> &RunSet {
        &self.held
    }

    /// The held runs, for the next transaction's allocator.
    pub fn take_held(&mut self) -> RunSet {
        core::mem::take(&mut self.held)
    }

    /// Hold the runs an earlier transaction's allocator held.
    pub fn adopt_held(&mut self, held: RunSet) {
        debug_assert!(self.held.is_empty(), "a fresh allocator holds nothing");
        self.held = held;
    }

    /// Where `count` free blocks lie together: a chunk, and the first of them
    /// within it.
    fn find(&mut self, cx: &Container, count: u64) -> Result<(usize, usize, usize)> {
        if count == 0 {
            return Err(Error::Malformed("zero-length allocation"));
        }
        if count > self.usable_free() {
            return Err(Error::NoSpace);
        }
        // Carry on from where the last allocation landed rather than starting
        // over: a transaction allocates thousands of blocks, and restarting
        // means rescanning every chunk it has already filled.
        let total = self.chunk_count;
        if total == 0 {
            return Err(Error::NoSpace);
        }
        let per_cib = self.cibs.first().map_or(0, |c| c.chunks.len()).max(1);
        let start_at = self.cursor.min(total - 1);
        for step in 0..total {
            let at = (start_at + step) % total;
            let (ci, ki) = (at / per_cib, at % per_cib);
            if self.cibs.get(ci).is_none_or(|c| ki >= c.chunks.len()) {
                continue;
            }
            if (self.cibs[ci].chunks[ki].free_count() as u64) < count {
                continue;
            }
            self.materialise(cx, ci, ki)?;
            let from = if at == self.cursor { self.within } else { 0 };
            let found = self
                .free_run(ci, ki, count as usize, from)
                .or_else(|| (from > 0).then(|| self.free_run(ci, ki, count as usize, 0)).flatten());
            let Some(start) = found else {
                continue;
            };
            self.cursor = at;
            self.within = start + count as usize;
            return Ok((ci, ki, start));
        }
        Err(Error::NoSpace)
    }

    /// Find the first contiguous run of `count` free, unheld blocks across the
    /// container, allowing the run to span adjacent chunks.
    fn find_contiguous(&mut self, cx: &Container, count: u64) -> Result<u64> {
        if count == 0 {
            return Err(Error::Malformed("zero-length allocation"));
        }
        if count > self.usable_free() {
            return Err(Error::NoSpace);
        }
        let mut run_start = 0u64;
        let mut run_len = 0u64;
        for ci in 0..self.cibs.len() {
            for ki in 0..self.cibs[ci].chunks.len() {
                let base = self.cibs[ci].chunks[ki].info.addr.get();
                let len = u64::from(self.cibs[ci].chunks[ki].info.block_count.get());
                let free = u64::from(self.cibs[ci].chunks[ki].free_count());
                if run_len > 0 && run_start + run_len != base {
                    run_len = 0;
                }
                if free == 0 {
                    run_len = 0;
                    continue;
                }
                if free == len && self.held.overlap(base, base + len).is_none() {
                    if run_len == 0 {
                        run_start = base;
                    }
                    run_len += len;
                    if run_len >= count {
                        return Ok(run_start);
                    }
                    continue;
                }
                self.materialise(cx, ci, ki)?;
                let bits = len as usize;
                let mut pos = 0usize;
                while pos < bits {
                    let Some((s, e)) = self.cibs[ci].chunks[ki].next_free_span(pos) else {
                        break;
                    };
                    let mut sub_s = base + s as u64;
                    let span_e = base + e as u64;
                    while sub_s < span_e {
                        let (seg_e, next_s) = match self.held.overlap(sub_s, span_e) {
                            None => (span_e, span_e),
                            Some((hs, he)) => (hs.max(sub_s), he.min(span_e)),
                        };
                        if seg_e > sub_s {
                            if run_len > 0 && run_start + run_len == sub_s {
                                run_len += seg_e - sub_s;
                            } else {
                                run_start = sub_s;
                                run_len = seg_e - sub_s;
                            }
                            if run_len >= count {
                                return Ok(run_start);
                            }
                        } else {
                            run_len = 0;
                        }
                        sub_s = next_s;
                    }
                    pos = e;
                }
                if run_len > 0 && run_start + run_len != base + len {
                    run_len = 0;
                }
            }
        }
        Err(Error::NoSpace)
    }

    /// Allocate a contiguous run of `count` blocks, potentially spanning
    /// adjacent chunks.
    fn alloc_contiguous(&mut self, cx: &Container, count: u64) -> Result<Paddr> {
        let start = self.find_contiguous(cx, count)?;
        let mut remaining = count;
        let mut cur = start;
        while remaining > 0 {
            let (ci, ki) = self
                .chunk_of(cur as Paddr)
                .ok_or(Error::Malformed("contiguous run outside chunks"))?;
            self.materialise(cx, ci, ki)?;
            let chunk_base = self.cibs[ci].chunks[ki].info.addr.get();
            let chunk_len = u64::from(self.cibs[ci].chunks[ki].info.block_count.get());
            let offset = (cur - chunk_base) as usize;
            let take_n = remaining.min(chunk_len - (cur - chunk_base)) as usize;
            self.take(ci, ki, offset, take_n)?;
            cur += take_n as u64;
            remaining -= take_n as u64;
        }
        Ok(start as Paddr)
    }

    /// The first run of `count` blocks from `from` in a chunk that its bitmap
    /// has free and that nothing holds.
    fn free_run(&self, ci: usize, ki: usize, count: usize, mut from: usize) -> Option<usize> {
        let chunk = &self.cibs[ci].chunks[ki];
        let base = chunk.info.addr.get();
        loop {
            let start = chunk.find_run(count, from)?;
            let first = base + start as u64;
            match self.held.overlap(first, first + count as u64) {
                None => return Some(start),
                Some((_, end)) => from = (end - base) as usize,
            }
        }
    }

    /// Mark `count` blocks of a chunk, which the caller found free, as taken.
    fn take(&mut self, ci: usize, ki: usize, start: usize, count: usize) -> Result<()> {
        let xid = self.xid;
        let chunk = &mut self.cibs[ci].chunks[ki];
        if chunk.set_run(start, count, true) != count {
            return Err(Error::Malformed("allocated a block twice"));
        }
        chunk.info.free_count = apfuse_core::le::U32::new(chunk.info.free_count.get() - count as u32);
        chunk.info.xid = U64::new(xid);
        chunk.dirty = true;
        self.cibs[ci].dirty = true;
        self.free_delta -= count as i64;
        Ok(())
    }

    /// Release a run of blocks, to be reused once enough checkpoints have
    /// passed that no reader can still reference them.
    pub fn free(&mut self, paddr: Paddr, count: u64) -> Result<()> {
        self.free_owned(paddr, count, 0)
    }

    /// As `free`, recording which volume the blocks belonged to.
    pub fn free_owned(&mut self, paddr: Paddr, count: u64, owner: Oid) -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        // A run the reclaim could not find again would sit in the queue and
        // fail every mount from then on, so it is refused here instead. The
        // caller passes addresses read off the device; a damaged extent
        // record is enough to produce one.
        let end = i64::try_from(count - 1)
            .ok()
            .and_then(|n| paddr.checked_add(n))
            .ok_or(Error::OutOfBounds { paddr })?;
        if !self.reservations.main_run(paddr as u64, count)
            || self.chunk_of(paddr).is_none()
            || self.chunk_of(end).is_none()
        {
            return Err(Error::OutOfBounds { paddr });
        }
        // Which volume owned the run is the caller's business: a block leaves
        // the volume's books when it is released, not when it is reclaimed.
        let _ = owner;
        // An entry describes a run starting at `paddr`. Releasing the same
        // run twice must not lengthen it, or the reclaim would clear blocks
        // beyond it that are still in use.
        let entry = self.queued.entry((self.xid, paddr)).or_insert(0);
        *entry = (*entry).max(count);
        Ok(())
    }

    /// Allocate one block of the internal pool, which is where the allocation
    /// bitmaps and the blocks indexing them live.
    pub fn alloc_internal(&mut self) -> Result<Paddr> {
        let bits = self.ip.blocks as usize;
        let from = self.ip.cursor.min(bits);
        let found = free_bit(&self.ip.bitmap, from, bits)
            .or_else(|| free_bit(&self.ip.bitmap, 0, from))
            .ok_or(Error::Malformed("internal pool is full"))?;
        self.ip.bitmap[found / 8] |= 1 << (found % 8);
        self.ip.cursor = found + 1;
        self.ip.dirty = true;
        Ok(self.ip.base + found as Paddr)
    }

    /// Release an internal pool block, on the pool's own queue.
    pub fn free_internal(&mut self, paddr: Paddr) {
        self.queued_ip.insert((self.xid, paddr), 1);
    }

    /// Clear the bits of blocks released long enough ago to be safe to reuse.
    fn reclaim(&mut self, cx: &Container) -> Result<()> {
        for (key, count) in
            reclaimable_with(&self.queued_ip, self.xid, RETAINED_CHECKPOINTS_INTERNAL)
        {
            // The count comes off the disk; the pool bounds what it can mean.
            for i in 0..count.min(self.ip.blocks) {
                let rel = (key.1 + i as Paddr - self.ip.base) as usize;
                if rel < self.ip.blocks as usize {
                    self.ip.bitmap[rel / 8] &= !(1 << (rel % 8));
                    self.ip.dirty = true;
                }
            }
            self.queued_ip.remove(&key);
        }

        // Every chunk changed here puts its old bitmap block on the pool's
        // queue, which holds two generations within a fixed node limit. Each
        // takes at most three eighths, which leaves a quarter for the chunks
        // the two transactions allocate from. The rest waits its turn.
        let records = ip_queue_records(self.block_size, self.sm.fq[SFQ_IP].tree_node_limit.get());
        let room = records.saturating_sub(self.queued_ip.len());
        let mut budget = room.min(records / 2) * 3 / 4;
        for ((xid, start), count) in reclaimable(&self.queued, self.xid) {
            let end = start + count as Paddr;
            let mut at = start;
            while at < end {
                let (ci, ki) = self.chunk_of(at).ok_or(Error::OutOfBounds { paddr: at })?;
                let cib = &self.cibs[ci];
                let info = &cib.chunks[ki].info;
                let cost = usize::from(!cib.chunks[ki].dirty) + usize::from(!cib.dirty);
                if cost > budget {
                    break;
                }
                budget -= cost;
                let next = end.min((info.addr.get() + u64::from(info.block_count.get())) as Paddr);
                self.clear_run(cx, at, (next - at) as u64)?;
                at = next;
            }
            if at > start {
                self.queued.remove(&(xid, start));
                if at < end {
                    self.queued.insert((xid, at), (end - at) as u64);
                }
            }
            if at < end {
                break;
            }
        }
        Ok(())
    }

    /// Mark a run free in whichever chunk covers it.
    fn clear_run(&mut self, cx: &Container, paddr: Paddr, count: u64) -> Result<()> {
        let mut left = count;
        let mut at = paddr;
        while left > 0 {
            let Some((ci, ki)) = self.chunk_of(at) else {
                return Err(Error::OutOfBounds { paddr: at });
            };
            self.materialise(cx, ci, ki)?;
            let chunk = &mut self.cibs[ci].chunks[ki];
            let base = chunk.info.addr.get() as Paddr;
            let start = (at - base) as usize;
            let n = left.min(chunk.info.block_count.get() as u64 - start as u64) as usize;
            // Only blocks that were actually taken come back: a run released
            // twice, or one overlapping another, must not be counted twice.
            let gave = chunk.set_run(start, n, false);
            chunk.info.free_count =
                apfuse_core::le::U32::new(chunk.info.free_count.get() + gave as u32);
            chunk.info.xid = U64::new(self.xid);
            chunk.dirty = true;
            self.cibs[ci].dirty = true;
            self.free_delta += gave as i64;
            left -= n as u64;
            at += n as Paddr;
        }
        Ok(())
    }

    /// Write out everything the allocator changed, and hand back the updated
    /// space manager and free queues for the checkpoint to publish.
    ///
    /// The order matters: the chunk bitmaps and the blocks indexing them are
    /// themselves allocated from the internal pool, so the pool's own bitmap
    /// is written last, once nothing more will disturb it.
    pub fn finish(&mut self, _cx: &Container, staged: &mut dyn Staging) -> Result<Committed> {
        let bs = self.block_size;
        let mut freed_ip: Vec<Paddr> = core::mem::take(&mut self.dropped_ip);

        // A chunk whose bitmap changed gets a fresh block for it.
        for ci in 0..self.cibs.len() {
            for ki in 0..self.cibs[ci].chunks.len() {
                if !self.cibs[ci].chunks[ki].dirty {
                    continue;
                }
                let addr = self.alloc_internal()?;
                let old = self.cibs[ci].chunks[ki].info.bitmap_addr.get();
                let bitmap = self.cibs[ci].chunks[ki]
                    .bitmap
                    .as_ref()
                    .expect("a dirty chunk has a bitmap")
                    .clone();
                staged.stage_raw(addr, bitmap)?;
                self.cibs[ci].chunks[ki].info.bitmap_addr = I64::new(addr);
                if old != 0 {
                    freed_ip.push(old);
                }
            }
        }

        // Then the blocks that index those chunks.
        let mut cib_addrs = Vec::with_capacity(self.cibs.len());
        for ci in 0..self.cibs.len() {
            if !self.cibs[ci].dirty {
                cib_addrs.push(self.cibs[ci].addr);
                continue;
            }
            let addr = self.alloc_internal()?;
            let old = self.cibs[ci].addr;
            let mut block = Block::zeroed(bs);
            {
                let hdr = pod::read_mut::<ChunkInfoBlockHeader>(&mut block)
                    .ok_or(Error::Malformed("block too small for a chunk info block"))?;
                *hdr = self.cibs[ci].header;
                hdr.o.oid = U64::new(addr as u64);
                hdr.o.xid = U64::new(self.xid);
                hdr.o.ty = apfuse_core::le::U32::new(
                    apfuse_core::object::Storage::PHYSICAL | ObjType::SPACEMAN_CIB.0,
                );
                hdr.o.subtype = apfuse_core::le::U32::new(0);
            }
            for (i, chunk) in self.cibs[ci].chunks.iter().enumerate() {
                let at = 40 + i * size_of::<ChunkInfo>();
                block[at..at + size_of::<ChunkInfo>()].copy_from_slice(pod::as_bytes(&chunk.info));
            }
            apfuse_core::checksum::seal(&mut block);
            staged.stage(addr, block)?;
            self.cibs[ci].addr = addr;
            cib_addrs.push(addr);
            if old != 0 {
                freed_ip.push(old);
            }
        }

        let new_cabs = self.sm.dev[SD_MAIN].cab_count.get() as usize;
        let root_addrs = if new_cabs == 0 {
            cib_addrs
        } else {
            let mut roots = Vec::with_capacity(new_cabs);
            let per = self.sm.cibs_per_cab.get() as usize;
            for (index, children) in cib_addrs.chunks(per).enumerate() {
                let old_addr = self.cabs.get(index).map(|(a, _)| *a);
                let count_changed = self.cabs.get(index).is_none_or(|(_, tpl)| {
                    pod::read::<apfuse_core::spaceman::CibAddrBlockHeader>(tpl)
                        .is_none_or(|h| h.cib_count.get() as usize != children.len())
                });
                let any_dirty = self.cibs[index * per..index * per + children.len()]
                    .iter()
                    .any(|c| c.dirty);
                if count_changed || any_dirty {
                    let addr = self.alloc_internal()?;
                    let mut block = Block::zeroed(bs);
                    {
                        let hdr = pod::read_mut::<apfuse_core::spaceman::CibAddrBlockHeader>(
                            &mut block,
                        )
                        .ok_or(Error::Malformed("chunk address block size"))?;
                        hdr.o.oid = U64::new(addr as u64);
                        hdr.o.xid = U64::new(self.xid);
                        hdr.o.ty = apfuse_core::le::U32::new(
                            apfuse_core::object::Storage::PHYSICAL | ObjType::SPACEMAN_CAB.0,
                        );
                        hdr.o.subtype = apfuse_core::le::U32::new(0);
                        hdr.index = apfuse_core::le::U32::new(index as u32);
                        hdr.cib_count = apfuse_core::le::U32::new(children.len() as u32);
                    }
                    let tail = block
                        .get_mut(size_of::<apfuse_core::spaceman::CibAddrBlockHeader>()..)
                        .and_then(|s| s.get_mut(..children.len().checked_mul(8)?))
                        .ok_or(Error::Malformed("chunk address block size"))?;
                    for (slot, child) in tail.chunks_exact_mut(8).zip(children) {
                        slot.copy_from_slice(&child.to_le_bytes());
                    }
                    apfuse_core::checksum::seal(&mut block);
                    staged.stage(addr, block)?;
                    if let Some(old) = old_addr
                        && old != 0
                    {
                        freed_ip.push(old);
                    }
                    roots.push(addr);
                } else if let Some(old) = old_addr {
                    roots.push(old);
                }
            }
            roots
        };

        // Finally the pool's own bitmap, into fresh slots of its ring (or
        // straight into slot 0.. when the pool was just relocated).
        let mut slots = self.ip.slots.clone();
        if self.ip.dirty {
            if !self.ip_relocated
                && !rotate_bitmap_ring(
                    &mut slots,
                    &mut self.ip_free_next,
                    &mut self.ip_free_head,
                    &mut self.ip_free_tail,
                )
            {
                return Err(Error::Malformed("internal pool bitmap ring cannot rotate"));
            }
            for (i, &slot) in slots.iter().enumerate() {
                let mut block = Block::zeroed(bs);
                block.copy_from_slice(&self.ip.bitmap[i * bs..(i + 1) * bs]);
                staged.stage_raw(self.sm.ip_bm_base.get() + slot as Paddr, block)?;
            }
        }

        for addr in freed_ip {
            self.free_internal(addr);
        }

        Ok(Committed {
            root_addrs,
            ip_slots: slots,
            block_count: self.sm.dev[SD_MAIN].block_count.get(),
            chunk_count: self.sm.dev[SD_MAIN].chunk_count.get(),
            cib_count: self.sm.dev[SD_MAIN].cib_count.get(),
            cab_count: self.sm.dev[SD_MAIN].cab_count.get(),
            free_count: self.free_blocks(),
            fs_reserve_block_count: self.sm.fs_reserve_block_count.get(),
            queued: core::mem::take(&mut self.queued),
            queued_ip: core::mem::take(&mut self.queued_ip),
            ip_free_head: self.ip_free_head,
            ip_free_tail: self.ip_free_tail,
            ip_free_next: self.ip_free_next.clone(),
            ip_relocated: self.ip_relocated,
            ip_block_count: self.sm.ip_block_count.get(),
            ip_bm_size_in_blocks: self.sm.ip_bm_size_in_blocks.get(),
            ip_bm_tx_multiplier: self.sm.ip_bm_tx_multiplier.get(),
            ip_bm_block_count: self.sm.ip_bm_block_count.get(),
            ip_bm_base: self.sm.ip_bm_base.get(),
            ip_base: self.sm.ip_base.get(),
            ip_bm_xid_offset: self.sm.ip_bm_xid_offset.get(),
            ip_bitmap_offset: self.sm.ip_bitmap_offset.get(),
            ip_bm_free_next_offset: self.sm.ip_bm_free_next_offset.get(),
            main_addr_offset: self.sm.dev[SD_MAIN].addr_offset.get(),
            fq_ip_node_limit: self.sm.fq[SFQ_IP].tree_node_limit.get(),
            fq_main_node_limit: self.sm.fq[SFQ_MAIN].tree_node_limit.get(),
            geometry_changed: self.geometry_changed,
        })
    }

    /// Which chunk covers a block address.
    ///
    /// Chunks tile the device in order, so the answer is arithmetic; the scan
    /// is the fallback for a container whose chunks are not what they claim.
    fn chunk_of(&self, paddr: Paddr) -> Option<(usize, usize)> {
        let per_chunk = self.sm.blocks_per_chunk.get() as i64;
        let first = self.cibs.first()?.chunks.first()?.info.addr.get() as Paddr;
        if per_chunk > 0 && paddr >= first {
            let nth = ((paddr - first) / per_chunk) as usize;
            let per_cib = self.cibs.first()?.chunks.len();
            if per_cib > 0
                && let Some(cib) = self.cibs.get(nth / per_cib)
                && let Some(chunk) = cib.chunks.get(nth % per_cib)
            {
                let start = chunk.info.addr.get() as Paddr;
                if paddr >= start && paddr < start + chunk.info.block_count.get() as Paddr {
                    return Some((nth / per_cib, nth % per_cib));
                }
            }
        }
        for (ci, cib) in self.cibs.iter().enumerate() {
            for (ki, chunk) in cib.chunks.iter().enumerate() {
                let base = chunk.info.addr.get() as Paddr;
                if paddr >= base && paddr < base + chunk.info.block_count.get() as Paddr {
                    return Some((ci, ki));
                }
            }
        }
        None
    }

    /// Load a chunk's bitmap so it can be modified.
    fn materialise(&mut self, cx: &Container, ci: usize, ki: usize) -> Result<()> {
        let chunk = &self.cibs[ci].chunks[ki];
        if chunk.bitmap.is_some() {
            return Ok(());
        }
        let mut bm = Block::zeroed(self.block_size);
        if chunk.info.bitmap_addr.get() != 0 {
            let src = cx.read(chunk.info.bitmap_addr.get())?;
            bm.copy_from_slice(&src);
        }
        if !self.reservations.check_bitmap(
            chunk.info.addr.get(),
            chunk.info.block_count.get(),
            chunk.free_count(),
            &bm,
        ) {
            return Err(Error::Malformed(
                "chunk bitmap disagrees with reservations or free count",
            ));
        }
        if !apfuse_core::allocation::check_queue_bitmap(
            &bm,
            chunk.info.addr.get(),
            chunk.info.block_count.get(),
            &self.pending,
        ) {
            return Err(Error::Malformed(
                "pending free already clear in chunk bitmap",
            ));
        }
        self.cibs[ci].chunks[ki].bitmap = Some(bm);
        Ok(())
    }
}

impl Chunk {
    #[inline]
    fn free_count(&self) -> u32 {
        self.info.free_count.get()
    }

    fn find_run(&self, count: usize, from: usize) -> Option<usize> {
        bitmap::find_run(
            self.bitmap.as_ref()?,
            self.info.block_count.get() as usize,
            from,
            count,
        )
    }

    fn set_run(&mut self, start: usize, count: usize, allocated: bool) -> usize {
        self.bitmap
            .as_mut()
            .and_then(|bm| bitmap::set_run(bm, start, count, allocated))
            .unwrap_or(0)
    }

    /// Next maximal contiguous run `[start, end)` of clear bits at or after `from`.
    fn next_free_span(&self, from: usize) -> Option<(usize, usize)> {
        let bm = self.bitmap.as_ref()?;
        let bits = self.info.block_count.get() as usize;
        let start = bitmap::free_bit(bm, from, bits)?;
        let mut cur = start + 1;
        while cur < bits && (cur & 63) != 0 {
            if (bm[cur / 8] >> (cur % 8)) & 1 != 0 {
                return Some((start, cur));
            }
            cur += 1;
        }
        while cur + 64 <= bits {
            let word = u64::from_le_bytes(
                bm[cur / 8..cur / 8 + 8]
                    .try_into()
                    .expect("eight bytes"),
            );
            if word != 0 {
                return Some((start, cur + word.trailing_zeros() as usize));
            }
            cur += 64;
        }
        while cur < bits {
            if (bm[cur / 8] >> (cur % 8)) & 1 != 0 {
                return Some((start, cur));
            }
            cur += 1;
        }
        Some((start, bits))
    }
}

/// Read one free queue tree into memory.
///
/// The tree's nodes are ephemeral objects, so a child is found by identifier
/// in the checkpoint's own reconstruction rather than by address.
fn read_queue(
    cx: &Container,
    oid: Oid,
    out: &mut BTreeMap<(Xid, Paddr), u64>,
    depth: u32,
    base: u64,
    blocks: u64,
    remaining_nodes: &mut u16,
) -> Result<()> {
    if depth > 8 {
        return Err(Error::Malformed("free queue deeper than eight levels"));
    }
    *remaining_nodes = remaining_nodes
        .checked_sub(1)
        .ok_or(Error::Malformed("free queue exceeds node limit"))?;
    let Some(block) = cx.ephemeral(oid) else {
        return Err(Error::NoMapping { oid, xid: 0 });
    };
    let node = apfuse_core::btree::Node::new(&block, 16, 8)
        .ok_or(Error::Malformed("malformed free queue node"))?;
    if !node.is_leaf() {
        for i in 0..node.len() {
            let child = node
                .child(i)
                .ok_or(Error::Malformed("free queue index entry missing"))?;
            read_queue(cx, child, out, depth + 1, base, blocks, remaining_nodes)?;
        }
        return Ok(());
    }
    for i in 0..node.len() {
        let (k, v) = node
            .entry(i)
            .ok_or(Error::Malformed("free queue entry missing"))?;
        let run = apfuse_core::free_queue::FreeRun::decode(
            k,
            v,
            node.is_ghost(i) == Some(true),
            cx.xid(),
            base,
            blocks,
        )
        .ok_or(Error::Malformed("invalid spaceman free queue record"))?;
        if out
            .insert((run.xid, run.start as Paddr), run.blocks)
            .is_some()
        {
            return Err(Error::Malformed("duplicate spaceman free queue key"));
        }
    }
    Ok(())
}

/// Entries old enough that no reachable checkpoint still references them.
pub fn reclaimable(queued: &BTreeMap<(Xid, Paddr), u64>, xid: Xid) -> Vec<((Xid, Paddr), u64)> {
    reclaimable_with(queued, xid, RETAINED_CHECKPOINTS)
}

fn reclaimable_with(
    queued: &BTreeMap<(Xid, Paddr), u64>,
    xid: Xid,
    retained: u64,
) -> Vec<((Xid, Paddr), u64)> {
    let cutoff = xid.saturating_sub(retained);
    queued
        .iter()
        .take_while(|((x, _), _)| *x < cutoff)
        .map(|(&k, &v)| (k, v))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chunk whose bitmap is exactly the bits given, in order.
    fn chunk(bits: &[bool]) -> Chunk {
        let mut bitmap = Block::zeroed(4096);
        for (i, &set) in bits.iter().enumerate() {
            if set {
                bitmap[i / 8] |= 1 << (i % 8);
            }
        }
        Chunk {
            info: ChunkInfo {
                xid: U64::new(1),
                addr: U64::new(0),
                block_count: apfuse_core::le::U32::new(bits.len() as u32),
                free_count: apfuse_core::le::U32::new(bits.iter().filter(|b| !**b).count() as u32),
                bitmap_addr: apfuse_core::le::I64::new(1),
            },
            bitmap: Some(bitmap),
            dirty: false,
        }
    }

    /// What the search should find, worked out one bit at a time.
    fn naive_run(bits: &[bool], count: usize, from: usize) -> Option<usize> {
        if count == 0 {
            return None;
        }
        (from..bits.len().saturating_sub(count - 1))
            .find(|&i| bits[i..i + count].iter().all(|b| !*b))
    }

    fn seeded(seed: u64, len: usize, density: u32) -> Vec<bool> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x % 100) < density as u64
            })
            .collect()
    }

    #[test]
    fn find_run_matches_a_bit_at_a_time_search() {
        for seed in 1..40u64 {
            for &density in &[0, 5, 50, 95, 100] {
                for &len in &[1usize, 7, 63, 64, 65, 200, 1000] {
                    let bits = seeded(seed, len, density);
                    let c = chunk(&bits);
                    for count in [1usize, 2, 3, 8, 64, 65, 100] {
                        for from in [0usize, 1, 7, 63, 64, len / 2] {
                            if from > len {
                                continue;
                            }
                            assert_eq!(
                                c.find_run(count, from),
                                naive_run(&bits, count, from),
                                "seed={seed} density={density} len={len} count={count} from={from}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn free_bit_finds_the_first_free_block_in_range() {
        for seed in 1..40u64 {
            for &density in &[0, 20, 80, 100] {
                for &len in &[1usize, 8, 63, 64, 65, 300] {
                    let bits = seeded(seed, len, density);
                    let mut bm = vec![0u8; len.div_ceil(8) + 8];
                    for (i, &set) in bits.iter().enumerate() {
                        if set {
                            bm[i / 8] |= 1 << (i % 8);
                        }
                    }
                    for from in [0usize, 1, 7, 63, 64, len / 2, len] {
                        if from > len {
                            continue;
                        }
                        let want = (from..len).find(|&i| !bits[i]);
                        assert_eq!(
                            free_bit(&bm, from, len),
                            want,
                            "seed={seed} density={density} len={len} from={from}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn set_run_marks_exactly_its_range_and_counts_the_change() {
        for seed in 1..30u64 {
            for &len in &[1usize, 8, 9, 63, 64, 65, 300] {
                let bits = seeded(seed, len, 50);
                for start in 0..len.min(70) {
                    for count in 1..=(len - start).min(70) {
                        for allocated in [true, false] {
                            let mut c = chunk(&bits);
                            let changed = c.set_run(start, count, allocated);
                            let expected = bits[start..start + count]
                                .iter()
                                .filter(|&&b| b != allocated)
                                .count();
                            assert_eq!(changed, expected, "len={len} start={start} count={count}");
                            let bm = c.bitmap.as_ref().expect("bitmap");
                            for i in 0..len {
                                let got = bm[i / 8] >> (i % 8) & 1 == 1;
                                let want = if (start..start + count).contains(&i) {
                                    allocated
                                } else {
                                    bits[i]
                                };
                                assert_eq!(
                                    got, want,
                                    "bit {i} of len={len} start={start} count={count}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn next_free_span_matches_naive_scan() {
        for seed in 1..40u64 {
            for &density in &[0, 5, 50, 95, 100] {
                for &len in &[1usize, 7, 63, 64, 65, 200, 1000] {
                    let bits = seeded(seed, len, density);
                    let c = chunk(&bits);
                    let mut got = Vec::new();
                    let mut pos = 0;
                    while let Some((s, e)) = c.next_free_span(pos) {
                        got.push((s, e));
                        pos = e;
                    }
                    let mut want = Vec::new();
                    let mut i = 0;
                    while i < len {
                        if !bits[i] {
                            let s = i;
                            while i < len && !bits[i] {
                                i += 1;
                            }
                            want.push((s, i));
                        } else {
                            i += 1;
                        }
                    }
                    assert_eq!(got, want, "seed={seed} density={density} len={len}");
                }
            }
        }
    }

    #[test]
    fn alloc_contiguous_spans_chunks_and_respects_held() {
        use crate::device::Device;
        use crate::manage::{FormatOptions, format_container};
        use alloc::sync::Arc;

        struct Mem(std::sync::Mutex<Vec<u8>>);
        impl Device for Mem {
            fn size(&self) -> Option<u64> {
                Some(self.0.lock().unwrap().len() as u64)
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
                let g = self.0.lock().unwrap();
                buf.copy_from_slice(&g[offset as usize..offset as usize + buf.len()]);
                Ok(())
            }
            fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
                let mut g = self.0.lock().unwrap();
                g[offset as usize..offset as usize + buf.len()].copy_from_slice(buf);
                Ok(())
            }
            fn flush(&self) -> std::io::Result<()> {
                Ok(())
            }
        }

        // Format a tiny dummy container just to satisfy `&Container` (never read because
        // all synthetic chunks below are already materialised in memory).
        let dev = Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 8 * 1024 * 1024])));
        let cx = format_container(dev as Arc<dyn Device>, FormatOptions::default()).expect("format");
        let mut alloc = Allocator::load(&cx, cx.xid() + 1).expect("load allocator");
        let header = alloc.cibs[0].header;

        // Replace chunk table with 3 adjacent 64-block chunks:
        // chunk 0: [0..64) with [0..40) allocated, [40..64) free (24 trailing free)
        // chunk 1: [64..128) wholly free (64 free)
        // chunk 2: [128..192) with [128..160) free, [160..192) allocated (32 leading free)
        // Total contiguous free run across chunks 0..=2 is [40..160) = 120 blocks (> 64!).
        let make_chunk = |addr: u64, used_ranges: &[(usize, usize)]| {
            let mut bm = Block::zeroed(4096);
            let mut used = 0u32;
            for &(s, e) in used_ranges {
                used += bitmap::set_run(&mut bm, s, e - s, true).unwrap() as u32;
            }
            Chunk {
                info: ChunkInfo {
                    xid: U64::new(1),
                    addr: U64::new(addr),
                    block_count: apfuse_core::le::U32::new(64),
                    free_count: apfuse_core::le::U32::new(64 - used),
                    bitmap_addr: I64::new(0),
                },
                bitmap: Some(bm),
                dirty: false,
            }
        };
        alloc.cibs = vec![Cib {
            addr: 0,
            header,
            chunks: vec![
                make_chunk(0, &[(0, 40)]),
                make_chunk(64, &[]),
                make_chunk(128, &[(32, 64)]),
            ],
            dirty: false,
        }];
        alloc.chunk_count = 3;
        alloc.sm.blocks_per_chunk = apfuse_core::le::U32::new(64);
        alloc.sm.dev[SD_MAIN].block_count = U64::new(192);
        alloc.sm.dev[SD_MAIN].chunk_count = U64::new(3);
        alloc.sm.dev[SD_MAIN].free_count = U64::new(120);
        alloc.free_delta = 0;
        alloc.protected = 0;

        // Hold [50..60) inside chunk 0's trailing free region:
        // largest unheld contiguous run is now [60..160) = 100 blocks (spans all 3 chunks!).
        alloc.held.insert(50, 60);
        assert!(matches!(alloc.alloc_contiguous(&cx, 101), Err(Error::NoSpace)));

        let start = alloc.alloc_contiguous(&cx, 100).expect("cross-chunk alloc");
        assert_eq!(start, 60);
        assert_eq!(alloc.cibs[0].chunks[0].free_count(), 20); // [40..60) left free
        assert_eq!(alloc.cibs[0].chunks[1].free_count(), 0);  // [64..128) all taken
        assert_eq!(alloc.cibs[0].chunks[2].free_count(), 0);  // [128..160) all taken
        assert_eq!(alloc.free_blocks(), 20);
    }
}
