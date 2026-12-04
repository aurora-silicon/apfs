// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Invariants for the main-device and internal-pool allocation maps.
use crate::{
    bitmap,
    free_queue::FreeRun,
    le::I64,
    nx::NxSuperblock,
    object::{ObjType, Storage},
    pod,
    spaceman::{
        ChunkInfo, ChunkInfoBlockHeader, CibAddrBlockHeader, SpacemanDevice, SpacemanPhys, sm_flag,
    },
};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct Span {
    start: u64,
    end: u64,
}

impl Span {
    fn new(start: u64, blocks: u64, device_blocks: u64) -> Option<Self> {
        let end = start.checked_add(blocks)?;
        (blocks != 0 && end <= device_blocks).then_some(Self { start, end })
    }

    fn intersects(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }
}

/// Number of physical pointers stored in the space manager's device table.
pub fn root_address_count(cibs: u32, cabs: u32, per_cab: u32, bs: u32) -> Option<u32> {
    if cabs == 0 {
        return Some(cibs);
    }
    let capacity = bs.checked_sub(size_of::<CibAddrBlockHeader>() as u32)? / 8;
    (per_cab != 0 && per_cab <= capacity && cabs == cibs.div_ceil(per_cab)).then_some(cabs)
}

/// Decode an address block at its expected position in this checkpoint.
/// The caller verifies the object checksum while reading it from storage.
pub fn cab_addresses(
    bytes: &[u8],
    addr: u64,
    xid: u64,
    index: u32,
    cibs: u32,
    per_cab: u32,
) -> Option<(&CibAddrBlockHeader, &[I64])> {
    let h = pod::read::<CibAddrBlockHeader>(bytes)?;
    let count = cibs.checked_sub(index.checked_mul(per_cab)?)?.min(per_cab);
    if count == 0
        || h.cib_count.get() != count
        || h.index.get() != index
        || h.o.ty.get() != (Storage::PHYSICAL | ObjType::SPACEMAN_CAB.0)
        || h.o.subtype.get() != 0
        || h.o.oid.get() != addr
        || h.o.xid.get() == 0
        || h.o.xid.get() > xid
    {
        return None;
    }
    Some((
        h,
        pod::slice_at(bytes, size_of::<CibAddrBlockHeader>(), count as usize)?,
    ))
}

/// Publish the replacement CAB into a private copy of its validated template.
pub fn rewrite_cab(bytes: &mut [u8], address: u64, xid: u64, children: &[i64]) -> Option<()> {
    let h = pod::read_mut::<CibAddrBlockHeader>(bytes)?;
    if children.len() != h.cib_count.get() as usize {
        return None;
    }
    h.o.oid = address.into();
    h.o.xid = xid.into();
    let tail = bytes
        .get_mut(size_of::<CibAddrBlockHeader>()..)?
        .get_mut(..children.len().checked_mul(8)?)?;
    for (slot, child) in tail.chunks_exact_mut(8).zip(children) {
        slot.copy_from_slice(&child.to_le_bytes());
    }
    crate::checksum::seal(bytes);
    Some(())
}

/// The nine ranges are recorded once per write transaction. The C adapter
/// holds this value by copy and uses Rust for all queries.
#[derive(Debug, Clone)]
#[repr(C)]
pub struct Reservations {
    device_blocks: u64,
    ranges: [Span; 9],
}

impl Reservations {
    pub fn new(
        nx: &NxSuperblock,
        pool: u64,
        pool_blocks: u64,
        bitmap_base: u64,
        slots: u32,
    ) -> Option<Self> {
        let device_blocks = nx.block_count.get();
        let required = |start, len| Span::new(start, len, device_blocks);
        let optional = |start: i64, len| {
            if len == 0 {
                Some(Span::default())
            } else {
                required(u64::try_from(start).ok()?, len)
            }
        };
        let ranges = [
            required(0, 1)?,
            required(pool, pool_blocks)?,
            required(bitmap_base, u64::from(slots))?,
            required(
                nx.xp_desc_base.get().try_into().ok()?,
                nx.xp_desc_blocks.get().into(),
            )?,
            required(
                nx.xp_data_base.get().try_into().ok()?,
                nx.xp_data_blocks.get().into(),
            )?,
            optional(nx.blocked_out_prange.start(), nx.blocked_out_prange.len())?,
            optional(nx.keylocker.start(), nx.keylocker.len())?,
            optional(nx.mkb_locker.start(), nx.mkb_locker.len())?,
            optional(
                nx.efi_jumpstart.get(),
                u64::from(nx.efi_jumpstart.get() != 0),
            )?,
        ];
        // The pool and its bitmap ring are themselves write destinations.
        // They must also be separate from every other reservation.
        for i in [1, 2] {
            if ranges
                .iter()
                .enumerate()
                .any(|(j, r)| j != i && ranges[i].intersects(*r))
            {
                return None;
            }
        }
        Some(Self {
            device_blocks,
            ranges,
        })
    }

    pub fn main_run(&self, start: u64, blocks: u64) -> bool {
        Span::new(start, blocks, self.device_blocks)
            .is_some_and(|run| self.ranges.iter().all(|r| !r.intersects(run)))
    }

    pub fn pool_block(&self, address: u64) -> bool {
        let pool = self.ranges[1];
        (pool.start..pool.end).contains(&address)
    }

    /// Consume an ownership claim in a scratch copy of the active IP bitmap.
    /// A clear bit indicates either a missing allocation or a second owner.
    pub fn claim_pool(&self, remaining: &mut [u8], start: u64, blocks: u64) -> bool {
        let pool = self.ranges[1];
        if blocks == 0 || start < pool.start || start >= pool.end || blocks > pool.end - start {
            return false;
        }
        let (Ok(offset), Ok(count)) =
            (usize::try_from(start - pool.start), usize::try_from(blocks))
        else {
            return false;
        };
        bitmap::set_run(remaining, offset, count, false) == Some(count)
    }

    /// Consume both the CIB and each live chunk bitmap reachable from it.
    /// The two frontends use the same index, geometry, and ownership checks.
    pub fn claim_cib<'a>(
        &self,
        remaining: &mut [u8],
        bytes: &'a [u8],
        address: u64,
        parent_xid: u64,
        index: u32,
        per_cib: u32,
        per_chunk: u32,
    ) -> Option<(&'a ChunkInfoBlockHeader, &'a [ChunkInfo])> {
        let header = pod::read::<ChunkInfoBlockHeader>(bytes)?;
        if header.o.ty.get() != (Storage::PHYSICAL | ObjType::SPACEMAN_CIB.0)
            || header.o.subtype.get() != 0
            || header.o.xid.get() == 0
            || header.o.xid.get() > parent_xid
            || header.o.oid.get() != address
            || header.index.get() != index
            || per_cib == 0
            || per_chunk == 0
            || !self.claim_pool(remaining, address, 1)
        {
            return None;
        }
        let first = u64::from(index) * u64::from(per_cib);
        let count = self
            .device_blocks
            .div_ceil(u64::from(per_chunk))
            .checked_sub(first)?
            .min(u64::from(per_cib));
        if count == 0 || count != u64::from(header.chunk_info_count.get()) {
            return None;
        }
        let infos =
            pod::slice_at::<ChunkInfo>(bytes, size_of::<ChunkInfoBlockHeader>(), count as usize)?;
        for (i, info) in infos.iter().enumerate() {
            let bitmap = info.bitmap_addr.get();
            if !info.valid_for(first + i as u64, per_chunk, self.device_blocks)
                || (bitmap == 0 && info.free_count.get() != info.block_count.get())
                || (bitmap != 0 && !self.claim_pool(remaining, bitmap as u64, 1))
            {
                return None;
            }
        }
        Some((header, infos))
    }

    /// Check the on-disk map once on first access to this chunk. Tail bits
    /// outside a partial final chunk do not contribute to its free count.
    pub fn check_bitmap(&self, start: u64, blocks: u32, free: u32, map: &[u8]) -> bool {
        let Some(chunk) = Span::new(start, blocks.into(), self.device_blocks) else {
            return false;
        };
        let bits = blocks as usize;
        if bits.div_ceil(8) > map.len() || free > blocks {
            return false;
        }
        let bytes = bits / 8;
        let mut used: u32 = {
            let (words, tail) = map[..bytes].as_chunks::<8>();
            words
                .iter()
                .map(|w| u64::from_le_bytes(*w).count_ones())
                .sum::<u32>()
                + tail.iter().map(|b| b.count_ones()).sum::<u32>()
        };
        if !bits.is_multiple_of(8) {
            used += (map[bytes] & ((1 << (bits % 8)) - 1)).count_ones();
        }
        used == blocks - free
            && self.ranges.iter().all(|r| {
                !r.intersects(chunk)
                    || bitmap::free_bit(
                        map,
                        (r.start.max(start) - start) as usize,
                        (r.end.min(chunk.end) - start) as usize,
                    )
                    .is_none()
            })
    }
}

/// Pending frees still belong to an older checkpoint. Check the portion of
/// each run covered by this chunk before permitting reuse from its bitmap.
pub fn queued_bits_set(
    map: &[u8],
    chunk_start: u64,
    chunk_blocks: u32,
    start: u64,
    blocks: u64,
) -> bool {
    let (Some(chunk), Some(run)) = (
        Span::new(chunk_start, chunk_blocks.into(), u64::MAX),
        Span::new(start, blocks, u64::MAX),
    ) else {
        return false;
    };
    (chunk_blocks as usize).div_ceil(8) <= map.len()
        && (!chunk.intersects(run)
            || bitmap::free_bit(
                map,
                (chunk.start.max(run.start) - chunk.start) as usize,
                (chunk.end.min(run.end) - chunk.start) as usize,
            )
            .is_none())
}

/// The CIB addresses, slot numbers, slot transaction IDs, and free list
/// are rewritten separately. They must not alias each other or fixed fields,
/// including the allocation zones carried by versioned space managers.
pub fn valid_spaceman_tables(raw: &[u8], block_size: u32, checkpoint: u64) -> bool {
    use core::mem::offset_of;
    let word = |offset: usize| -> Option<u32> {
        Some(u32::from_le_bytes(
            raw.get(offset..offset + 4)?.try_into().ok()?,
        ))
    };
    let validate = || -> Option<()> {
        let flags = word(offset_of!(SpacemanPhys, flags))?;
        if flags & !sm_flag::VERSIONED != 0
            || word(offset_of!(SpacemanPhys, block_size))? != block_size
        {
            return None;
        }
        let fixed = if flags & sm_flag::VERSIONED != 0 {
            let size = word(offset_of!(SpacemanPhys, struct_size))? as usize;
            if size < size_of::<SpacemanPhys>() {
                return None;
            }
            size
        } else {
            offset_of!(SpacemanPhys, version)
        };
        let dev = offset_of!(SpacemanPhys, dev);
        let active = word(offset_of!(SpacemanPhys, ip_bm_size_in_blocks))?;
        let off = offset_of!(SpacemanPhys, ip_block_count);
        let pool_blocks = u64::from_le_bytes(raw.get(off..off + 8)?.try_into().ok()?);
        if block_size == 0 || u64::from(active) != pool_blocks.div_ceil(u64::from(block_size) * 8) {
            return None;
        }
        let table = |field, count, width: u64| -> Option<Span> {
            let start = u64::from(word(field)?);
            if start < fixed as u64 || start % width != 0 {
                return None;
            }
            Span::new(start, u64::from(count) * width, raw.len() as u64)
        };
        let ranges = [
            table(
                dev + offset_of!(SpacemanDevice, addr_offset),
                root_address_count(
                    word(dev + offset_of!(SpacemanDevice, cib_count))?,
                    word(dev + offset_of!(SpacemanDevice, cab_count))?,
                    word(offset_of!(SpacemanPhys, cibs_per_cab))?,
                    block_size,
                )?,
                8,
            )?,
            table(offset_of!(SpacemanPhys, ip_bm_xid_offset), active, 8)?,
            table(offset_of!(SpacemanPhys, ip_bitmap_offset), active, 2)?,
            table(
                offset_of!(SpacemanPhys, ip_bm_free_next_offset),
                word(offset_of!(SpacemanPhys, ip_bm_block_count))?,
                2,
            )?,
        ];
        let xids = ranges[1];
        if raw[xids.start as usize..xids.end as usize]
            .as_chunks::<8>()
            .0
            .iter()
            .any(|x| u64::from_le_bytes(*x) > checkpoint)
        {
            return None;
        }
        ranges
            .iter()
            .enumerate()
            .all(|(i, r)| ranges[..i].iter().all(|other| !r.intersects(*other)))
            .then_some(())
    };
    validate().is_some()
}

/// Check only pending frees that intersect this chunk. The index is a
/// transaction-start snapshot, even while reclaim edits the working queue.
pub fn check_queue_bitmap(map: &[u8], start: u64, blocks: u32, indexed: &[FreeRun]) -> bool {
    let Some(end) = start.checked_add(blocks.into()) else {
        return false;
    };
    let first = indexed.partition_point(|r| r.start.saturating_add(r.blocks) <= start);
    indexed[first..]
        .iter()
        .take_while(|r| r.start < end)
        .all(|r| queued_bits_set(map, start, blocks, r.start, r.blocks))
}

/// Active bitmap slots and the free list must partition the ring. The free
/// tail and each active slot have the same sentinel in the next-slot table.
pub fn valid_bitmap_ring(active: &[u16], next: &[u16], head: u16, tail: u16) -> bool {
    const END: u16 = u16::MAX;
    if active.is_empty() || next.is_empty() || next.len() > 4096 || active.len() >= next.len() {
        return false;
    }
    let mut seen = [0u64; 64];
    let mut visit = |slot: u16| {
        let i = usize::from(slot);
        if i >= next.len() {
            return false;
        }
        let bit = 1u64 << (i % 64);
        let previous = seen[i / 64];
        seen[i / 64] |= bit;
        previous & bit == 0
    };
    for &slot in active {
        if !visit(slot) || next[usize::from(slot)] != END {
            return false;
        }
    }
    let mut slot = head;
    let mut count = active.len();
    loop {
        if !visit(slot) {
            return false;
        }
        count += 1;
        let following = next[usize::from(slot)];
        if slot == tail {
            return following == END && count == next.len();
        }
        slot = following;
    }
}

/// Select a disjoint new set of bitmap slots. The slots just retired are
/// appended in order for later generations. Validate before changing any link.
pub fn rotate_bitmap_ring(
    active: &mut [u16],
    next: &mut [u16],
    head: &mut u16,
    tail: &mut u16,
) -> bool {
    if active.len() > next.len() / 2 || !valid_bitmap_ring(active, next, *head, *tail) {
        return false;
    }
    for current in active {
        let take = *head;
        *head = next[usize::from(take)];
        next[usize::from(take)] = u16::MAX;
        if take == *tail {
            *head = *current;
        } else {
            next[usize::from(*tail)] = *current;
        }
        *tail = *current;
        *current = take;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nx::PRange;

    fn container() -> NxSuperblock {
        let mut nx: NxSuperblock = pod::get(&[0; 1408]).unwrap();
        nx.block_count = 1024.into();
        nx.xp_desc_base = 1.into();
        nx.xp_desc_blocks = 8.into();
        nx.xp_data_base = 9.into();
        nx.xp_data_blocks = 16.into();
        nx.keylocker = PRange {
            start_paddr: 80.into(),
            block_count: 2.into(),
        };
        nx
    }

    #[test]
    fn main_allocator_checks_intersections_and_exact_endpoints() {
        let nx = container();
        let r = Reservations::new(&nx, 160, 10, 144, 16).unwrap();
        for (start, count) in [
            (0, 1),
            (24, 2),
            (79, 4),
            (81, 1),
            (141, 4),
            (159, 3),
            (169, 2),
            (1023, 2),
            (u64::MAX, 3),
        ] {
            assert!(!r.main_run(start, count));
        }
        assert!(r.main_run(25, 55));
        assert!(r.main_run(82, 62));
        assert!(r.main_run(170, 854));
        assert!(Reservations::new(&nx, 78, 5, 144, 16).is_none());
        assert!(Reservations::new(&nx, 160, 10, 150, 12).is_none());
    }

    #[test]
    fn counts_reserved_bits_in_a_partial_chunk() {
        let r = Reservations::new(&container(), 160, 10, 144, 16).unwrap();
        // Blocks 78..85, with the two keylocker bits set. Bit 7 is outside the chunk.
        assert!(r.check_bitmap(78, 7, 5, &[0b1000_1100]));
        assert!(!r.check_bitmap(78, 7, 5, &[0b1000_0110]));
        assert!(!r.check_bitmap(78, 7, 4, &[0b1000_1100]));
        assert!(!r.check_bitmap(78, 7, 5, &[]));
        let mut owners = [0b0000_0111, 0];
        assert!(r.claim_pool(&mut owners, 160, 2));
        assert!(!r.claim_pool(&mut owners, 161, 2));
        assert!(!r.claim_pool(&mut owners, 169, 2));
        assert!(queued_bits_set(&[0b0000_0011], 10, 8, 8, 4));
        assert!(!queued_bits_set(&[0b0000_0011], 10, 8, 9, 4));
    }

    #[test]
    fn rotates_all_slots_before_reusing_a_previous_generation() {
        let end = u16::MAX;
        let mut current = [0, 2];
        let mut next = [end, 3, end, end];
        let (mut head, mut tail) = (1, 3);
        for expected in [[1, 3], [0, 2], [1, 3]] {
            assert!(rotate_bitmap_ring(
                &mut current,
                &mut next,
                &mut head,
                &mut tail
            ));
            assert_eq!(current, expected);
            assert!(valid_bitmap_ring(&current, &next, head, tail));
        }
        let mut next = [end; 3];
        let mut current = [0, 2];
        let (mut head, mut tail) = (1, 1);
        assert!(!rotate_bitmap_ring(
            &mut current,
            &mut next,
            &mut head,
            &mut tail
        ));
        assert_eq!((current, next, head, tail), ([0, 2], [end; 3], 1, 1));
    }

    #[test]
    fn free_ring_excludes_active_slots_and_covers_every_other_slot() {
        let end = u16::MAX;
        let next = [end, 3, end, end, 1];
        assert!(valid_bitmap_ring(&[0, 2], &next, 4, 3));
        assert!(!valid_bitmap_ring(&[0, 0], &next, 4, 3));
        assert!(!valid_bitmap_ring(&[0, 3], &next, 4, 3));
        assert!(!valid_bitmap_ring(&[0, 2], &next, 1, 3));
        assert!(!valid_bitmap_ring(&[0, 2], &[end, 4, end, end, 1], 4, 3));
    }
}
