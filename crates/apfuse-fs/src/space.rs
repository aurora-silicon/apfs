// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Space manager: reading the allocation state of the container.
//!
//! Free space is described by a two- or three-level table. The space manager
//! holds an array of addresses, one per chunk-info block, or — on a container
//! large enough to need them — one per chunk-info *address* block, each of
//! which in turn lists chunk-info blocks. A chunk-info entry covers a run of
//! blocks and names the bitmap that records which of them are in use.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::sync::Arc;

use apfuse_core::le::I64;
use apfuse_core::object::{ObjType, Paddr};
use apfuse_core::pod;
use apfuse_core::spaceman::{ChunkInfo, ChunkInfoBlockHeader, SD_TIER2, SpacemanPhys};
use apfuse_core::{Error, Result};

use crate::block::Block;
use crate::container::Container;

/// One chunk of the allocation map: a run of blocks and its bitmap.
#[derive(Clone, Copy, Debug)]
pub struct Chunk {
    /// First block this chunk covers.
    pub addr: u64,
    pub block_count: u32,
    pub free_count: u32,
    /// Bitmap block, or zero when every block in the chunk is free.
    pub bitmap: Paddr,
    /// Transaction that last changed the chunk.
    pub xid: u64,
}

impl Chunk {
    #[inline]
    pub fn is_wholly_free(&self) -> bool {
        self.bitmap == 0
    }
}

/// The allocation state of one device of a container.
pub struct SpaceMap<'c> {
    cx: &'c Container,
    sm: Box<SpacemanPhys>,
    device: usize,
}

/// The space manager, copied out of the checkpoint to the heap. At 2.5 KiB
/// it is too large to pass around on a kernel stack, which is where
/// [`Container::spaceman`] puts it.
pub(crate) fn spaceman(cx: &Container) -> Result<Box<SpacemanPhys>> {
    let oid = cx.superblock().spaceman_oid.get();
    let block = cx
        .ephemeral(oid)
        .ok_or(Error::NoMapping { oid, xid: cx.xid() })?;
    let sm = pod::read::<SpacemanPhys>(&block).ok_or(Error::Malformed("short space manager"))?;
    Ok(pod::boxed(sm))
}

/// Visit successive groups of CIB addresses. Indirect groups retain the CAB
/// template so a writer can preserve the original checkpoint on relocation.
pub(crate) fn walk_address_table(
    cx: &Container,
    sm: &SpacemanPhys,
    device: usize,
    block: &[u8],
    mut visit: impl FnMut(Paddr, Option<Arc<Block>>, u64, &[I64]) -> Result<()>,
) -> Result<()> {
    let d = &sm.dev[device];
    let cibs = d.cib_count.get();
    let cabs = d.cab_count.get();
    let per = sm.cibs_per_cab.get();
    let count =
        apfuse_core::allocation::root_address_count(cibs, cabs, per, cx.block_size() as u32)
            .ok_or(Error::Malformed("chunk address block geometry"))?;
    let root: &[I64] = pod::slice_at(block, d.addr_offset.get() as usize, count as usize)
        .ok_or(Error::Malformed("space manager address table overrun"))?;
    if cabs == 0 {
        return visit(0, None, cx.xid(), root);
    }
    for (index, entry) in root.iter().enumerate() {
        let addr = entry.get();
        let b = cx.read_checked(addr, ObjType::SPACEMAN_CAB)?;
        let (header, children) = apfuse_core::allocation::cab_addresses(
            &b,
            addr as u64,
            cx.xid(),
            index as u32,
            cibs,
            per,
        )
        .ok_or(Error::Malformed("invalid chunk address block"))?;
        visit(addr, Some(b.clone()), header.o.xid.get(), children)?;
    }
    Ok(())
}

impl<'c> SpaceMap<'c> {
    pub fn open(cx: &'c Container, device: usize) -> Result<Self> {
        if device > SD_TIER2 {
            return Err(Error::Malformed("no such device"));
        }
        Ok(Self {
            cx,
            sm: spaceman(cx)?,
            device,
        })
    }

    #[inline]
    pub fn spaceman(&self) -> &SpacemanPhys {
        &self.sm
    }

    /// Blocks the device holds and how many of them are free.
    pub fn totals(&self) -> (u64, u64) {
        let d = &self.sm.dev[self.device];
        (d.block_count.get(), d.free_count.get())
    }

    /// Addresses of this device's chunk-info blocks, in chunk order.
    fn chunk_info_blocks(&self) -> Result<Vec<Paddr>> {
        let block = self
            .cx
            .ephemeral(self.sm.o.oid.get())
            .ok_or(Error::Malformed("space manager not resident"))?;
        let mut out = Vec::new();
        walk_address_table(
            self.cx,
            &self.sm,
            self.device,
            &block,
            |_, _, _, entries| {
                out.extend(entries.iter().map(|a| a.get()));
                Ok(())
            },
        )?;
        Ok(out)
    }

    /// Walk every chunk of the device in address order.
    pub fn chunks(&self, mut f: impl FnMut(Chunk) -> bool) -> Result<()> {
        for cib_addr in self.chunk_info_blocks()? {
            let b = self.cx.read_checked(cib_addr, ObjType::SPACEMAN_CIB)?;
            let hdr = pod::read::<ChunkInfoBlockHeader>(&b)
                .ok_or(Error::Malformed("short chunk info block"))?;
            let n = hdr.chunk_info_count.get() as usize;
            let infos: &[ChunkInfo] = pod::slice_at(&b, 40, n)
                .ok_or(Error::Malformed("chunk info overruns its block"))?;
            for ci in infos {
                let chunk = Chunk {
                    addr: ci.addr.get(),
                    block_count: ci.block_count.get(),
                    free_count: ci.free_count.get(),
                    bitmap: ci.bitmap_addr.get(),
                    xid: ci.xid.get(),
                };
                if !f(chunk) {
                    return Ok(());
                }
            }
        }
        Ok(())
    }

    /// The allocation bitmap of a chunk, or `None` when it is wholly free.
    pub fn bitmap(&self, chunk: &Chunk) -> Result<Option<Arc<Block>>> {
        if chunk.is_wholly_free() {
            return Ok(None);
        }
        // Bitmap blocks live in the internal pool and carry no object header.
        Ok(Some(self.cx.read(chunk.bitmap)?))
    }

    /// Total free blocks, counted from the chunks rather than taken from the
    /// summary field. Disagreement means the map is inconsistent.
    pub fn counted_free(&self) -> Result<u64> {
        let mut free = 0u64;
        self.chunks(|c| {
            free += c.free_count as u64;
            true
        })?;
        Ok(free)
    }

    /// Free blocks counted from the bitmaps themselves, which is the deepest
    /// check available without rebuilding the map.
    pub fn counted_free_from_bitmaps(&self) -> Result<u64> {
        let mut free = 0u64;
        let mut err = None;
        self.chunks(|c| {
            match self.bitmap(&c) {
                Ok(None) => free += c.block_count as u64,
                Ok(Some(bm)) => {
                    // A chunk claiming more blocks than its bitmap has bits is
                    // a damaged one, and counting it would read past the block.
                    let bits = c.block_count as usize;
                    if bits > bm.len() * 8 {
                        err = Some(Error::Malformed("chunk larger than its bitmap"));
                        return false;
                    }
                    let used: u32 = bm[..bits / 8].iter().map(|b| b.count_ones()).sum();
                    let tail = (0..bits % 8).filter(|i| bm[bits / 8] >> i & 1 != 0).count() as u32;
                    free += c.block_count as u64 - (used + tail) as u64;
                }
                Err(e) => {
                    err = Some(e);
                    return false;
                }
            }
            true
        })?;
        match err {
            Some(e) => Err(e),
            None => Ok(free),
        }
    }
}

/// Convenience: free blocks across every device the container spans.
pub fn free_blocks(cx: &Container) -> Result<u64> {
    let sm = spaceman(cx)?;
    let mut free = 0;
    for dev in [apfuse_core::spaceman::SD_MAIN, SD_TIER2] {
        if sm.dev[dev].block_count.get() == 0 {
            continue;
        }
        free = sm.dev[dev]
            .free_count
            .get()
            .checked_add(free)
            .ok_or(Error::Malformed("free block count overflow"))?;
    }
    Ok(free)
}
