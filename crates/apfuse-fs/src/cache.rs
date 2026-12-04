// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Sharded block cache.
//!
//! Metadata reads dominate APFS traversal and are overwhelmingly repeat hits on
//! a small working set of B-tree nodes. Shards keep contention low; each shard
//! evicts with CLOCK, which costs one bit per slot instead of the list surgery
//! an LRU needs on every hit.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::collections::HashMap;
use crate::sync::{Arc, Mutex};
use core::hash::{BuildHasherDefault, Hasher};
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::block::Block;

/// Block addresses are already well distributed and mutually distinct, so the
/// cache hashes them with a single multiply rather than SipHash.
#[derive(Default)]
pub struct AddrHasher(u64);

impl Hasher for AddrHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
        }
    }
    #[inline]
    fn write_u64(&mut self, v: u64) {
        // Fibonacci hashing concentrates entropy in the high bits, but the
        // table indexes by the low ones, so fold the halves together.
        let h = v.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        self.0 = h ^ (h >> 32);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

type AddrMap<V> = HashMap<u64, V, BuildHasherDefault<AddrHasher>>;

struct Slot {
    paddr: u64,
    block: Arc<Block>,
    referenced: bool,
    /// Whether the block's checksum has been confirmed. Verifying on the miss
    /// path only is what keeps a cache hit down to a hash lookup; a block that
    /// entered the cache unverified is verified on the first hit that asks.
    verified: bool,
    digest: Option<[u8; 32]>,
}

struct Shard {
    index: AddrMap<usize>,
    slots: Vec<Slot>,
    hand: usize,
    capacity: usize,
}

impl Shard {
    fn new(capacity: usize) -> Self {
        Self {
            index: AddrMap::with_capacity_and_hasher(capacity * 2, Default::default()),
            slots: Vec::with_capacity(capacity),
            hand: 0,
            capacity,
        }
    }

    fn get(&mut self, paddr: u64) -> Option<(Arc<Block>, bool)> {
        let &i = self.index.get(&paddr)?;
        let slot = &mut self.slots[i];
        slot.referenced = true;
        Some((Arc::clone(&slot.block), slot.verified))
    }

    fn proof_slot(&mut self, paddr: u64, block: &Arc<Block>) -> Option<&mut Slot> {
        let i = *self.index.get(&paddr)?;
        let slot = &mut self.slots[i];
        Arc::ptr_eq(&slot.block, block).then_some(slot)
    }

    /// Insert or replace `paddr`; returns `true` if a new slot was added.
    fn insert(&mut self, paddr: u64, block: Arc<Block>, verified: bool) -> bool {
        if let Some(&i) = self.index.get(&paddr) {
            self.slots[i].block = block;
            self.slots[i].referenced = true;
            self.slots[i].verified = verified;
            self.slots[i].digest = None;
            return false;
        }
        if self.slots.len() < self.capacity {
            self.index.insert(paddr, self.slots.len());
            self.slots.push(Slot {
                paddr,
                block,
                referenced: true,
                verified,
                digest: None,
            });
            return true;
        }
        // CLOCK: sweep for the first unreferenced slot, downgrading the ones
        // passed over. Bounded by two full turns.
        for _ in 0..self.capacity * 2 {
            let i = self.hand;
            self.hand = (self.hand + 1) % self.capacity;
            if self.slots[i].referenced {
                self.slots[i].referenced = false;
                continue;
            }
            self.index.remove(&self.slots[i].paddr);
            self.index.insert(paddr, i);
            self.slots[i] = Slot {
                paddr,
                block,
                referenced: false,
                verified,
                digest: None,
            };
            return false;
        }
        let i = self.hand;
        self.index.remove(&self.slots[i].paddr);
        self.index.insert(paddr, i);
        self.slots[i] = Slot {
            paddr,
            block,
            referenced: false,
            verified,
            digest: None,
        };
        false
    }

    fn invalidate(&mut self, paddr: u64) -> bool {
        if let Some(&i) = self.index.get(&paddr) {
            self.remove(i);
            return true;
        }
        false
    }

    /// Drop slot `i`, moving the last slot into its place. A shard below
    /// capacity appends rather than sweeping, so the CLOCK hand needs no
    /// adjusting.
    fn remove(&mut self, i: usize) {
        let gone = self.slots.swap_remove(i);
        self.index.remove(&gone.paddr);
        if let Some(moved) = self.slots.get(i)
            && let Some(slot_idx) = self.index.get_mut(&moved.paddr)
        {
            *slot_idx = i;
        }
    }

    /// Drop up to `max` blocks nothing outside the cache holds, those not
    /// referenced since the CLOCK hand last passed first.
    fn shrink(&mut self, max: usize) -> usize {
        let mut freed = 0;
        for take_referenced in [false, true] {
            // Walking down, a slot moved into a hole has already been seen.
            for i in (0..self.slots.len()).rev() {
                if freed == max {
                    return freed;
                }
                let slot = &self.slots[i];
                let cold = take_referenced || !slot.referenced;
                if cold && Arc::strong_count(&slot.block) == 1 {
                    self.remove(i);
                    freed += 1;
                }
            }
        }
        freed
    }
}

pub struct BlockCache {
    shards: Box<[Mutex<Shard>]>,
    mask: usize,
    resident: AtomicUsize,
}

impl BlockCache {
    /// Build a cache holding roughly `blocks` entries across `2^k` shards.
    pub fn new(blocks: usize) -> Self {
        #[cfg(any(feature = "std", feature = "host-locks"))]
        let shard_count = crate::sync::parallelism()
            .saturating_mul(4)
            .clamp(4, 256)
            .next_power_of_two();
        // Otherwise this is the bootloader: one thread, no contention, and
        // nothing to gain from sharding.
        #[cfg(not(any(feature = "std", feature = "host-locks")))]
        let shard_count = 1usize;
        let per_shard = (blocks / shard_count).max(16);
        let shards = (0..shard_count)
            .map(|_| crate::sync::mutex(Shard::new(per_shard), crate::sync::lock_class::CACHE_SHARD))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            shards,
            mask: shard_count - 1,
            resident: AtomicUsize::new(0),
        }
    }

    #[inline]
    fn shard(&self, paddr: u64) -> &Mutex<Shard> {
        // The low bits of a block address vary fastest, so mix before masking.
        let h = paddr.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32;
        &self.shards[(h as usize) & self.mask]
    }

    /// Fetch a cached block along with whether it has been verified.
    pub fn get(&self, paddr: u64) -> Option<(Arc<Block>, bool)> {
        self.shard(paddr).lock().ok()?.get(paddr)
    }

    pub fn insert(&self, paddr: u64, block: Arc<Block>, verified: bool) {
        if let Ok(mut s) = self.shard(paddr).lock()
            && s.insert(paddr, block, verified)
        {
            self.resident.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn mark_verified(&self, paddr: u64, block: &Arc<Block>) {
        if let Ok(mut s) = self.shard(paddr).lock()
            && let Some(slot) = s.proof_slot(paddr, block)
        {
            slot.verified = true;
        }
    }

    pub(crate) fn get_hashed(&self, paddr: u64, expected: &[u8; 32]) -> Option<(Arc<Block>, bool)> {
        let mut shard = self.shard(paddr).lock().ok()?;
        let i = *shard.index.get(&paddr)?;
        let slot = &mut shard.slots[i];
        slot.referenced = true;
        Some((
            Arc::clone(&slot.block),
            slot.digest.as_ref() == Some(expected),
        ))
    }

    pub(crate) fn mark_digest(&self, paddr: u64, block: &Arc<Block>, digest: [u8; 32]) {
        if let Ok(mut s) = self.shard(paddr).lock()
            && let Some(slot) = s.proof_slot(paddr, block)
        {
            slot.digest = Some(digest);
        }
    }

    pub fn invalidate(&self, paddr: u64) {
        if let Ok(mut s) = self.shard(paddr).lock()
            && s.invalidate(paddr)
        {
            self.resident.fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// Drop up to `max` cached blocks that nothing else holds, and return how
    /// many were dropped: a kernel shrinker's scan. Every cached block is a
    /// clean copy of the disk, so dropping one only costs a later re-read.
    ///
    /// The cache allocates while it holds a shard's lock, so a shrinker has to
    /// refuse to scan when reclaim may not enter the filesystem (no
    /// `__GFP_FS`): that is the reclaim the engine's own allocations, made
    /// under `memalloc_nofs_save()`, can run, and scanning there would take
    /// a lock the allocating task already holds.
    pub fn shrink(&self, max: usize) -> usize {
        let mut freed = 0;
        // Rounds of an even share from each shard, so that no shard is
        // emptied while the others keep blocks just as cold.
        while freed < max {
            let before = freed;
            let share = (max - freed).div_ceil(self.shards.len());
            for s in &self.shards {
                let want = share.min(max - freed);
                if want == 0 {
                    break;
                }
                if let Ok(mut s) = s.lock() {
                    let dropped = s.shrink(want);
                    if dropped != 0 {
                        self.resident.fetch_sub(dropped, Ordering::Relaxed);
                        freed += dropped;
                    }
                }
            }
            if freed == before {
                break;
            }
        }
        freed
    }

    /// How many blocks the cache holds: a kernel shrinker's count.
    ///
    /// Lock-free so a shrinker's `count_objects` can run even under `GFP_NOFS`
    /// without taking a shard lock that the allocating task may already hold.
    pub fn resident(&self) -> usize {
        self.resident.load(Ordering::Relaxed)
    }

    pub fn clear(&self) {
        for s in &self.shards {
            if let Ok(mut s) = s.lock() {
                let n = s.slots.len();
                s.index.clear();
                s.slots.clear();
                s.hand = 0;
                if n != 0 {
                    self.resident.fetch_sub(n, Ordering::Relaxed);
                }
            }
        }
    }
}

impl core::fmt::Debug for BlockCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "BlockCache({} shards)", self.shards.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evicts_without_losing_live_entries() {
        let cache = BlockCache::new(64);
        for i in 0..1000u64 {
            cache.insert(i, Arc::new(Block::zeroed(4096)), true);
        }
        // Whatever survived must still be readable and correctly keyed.
        let mut hits = 0;
        for i in 0..1000u64 {
            if cache.get(i).is_some() {
                hits += 1;
            }
        }
        assert!(hits > 0);
    }

    #[test]
    fn proofs_are_bound_to_bytes_and_digest() {
        let cache = BlockCache::new(64);
        let first = Arc::new(Block::zeroed(4096));
        let second = Arc::new(Block::zeroed(4096));
        cache.insert(7, Arc::clone(&first), true);
        assert!(!cache.get_hashed(7, &[1; 32]).unwrap().1);
        cache.mark_digest(7, &first, [1; 32]);
        assert!(!cache.get_hashed(7, &[2; 32]).unwrap().1);
        cache.insert(7, Arc::clone(&second), false);
        cache.mark_verified(7, &first);
        cache.mark_digest(7, &first, [1; 32]);
        assert!(!cache.get_hashed(7, &[1; 32]).unwrap().1);
        assert!(!cache.get(7).unwrap().1);
    }

    #[test]
    fn round_trips_contents() {
        let cache = BlockCache::new(1024);
        let mut b = Block::zeroed(4096);
        b[0] = 0xAB;
        cache.insert(42, Arc::new(b), false);
        let (block, verified) = cache.get(42).unwrap();
        assert_eq!(block[0], 0xAB);
        assert!(!verified);
        cache.mark_verified(42, &block);
        assert!(cache.get(42).unwrap().1);
        cache.invalidate(42);
        assert!(cache.get(42).is_none());
    }

    #[test]
    fn invalidating_keeps_the_rest_addressable() {
        let cache = BlockCache::new(1024);
        let mut blocks = Vec::new();
        for i in 0..32u64 {
            let mut b = Block::zeroed(4096);
            b[0] = i as u8;
            blocks.push(Arc::new(b));
            cache.insert(i, Arc::clone(&blocks[i as usize]), false);
        }
        for i in (0..32u64).step_by(3) {
            cache.invalidate(i);
        }
        for i in 0..32u64 {
            match cache.get(i) {
                Some((b, _)) => {
                    assert_ne!(i % 3, 0);
                    assert!(Arc::ptr_eq(&b, &blocks[i as usize]));
                }
                None => assert_eq!(i % 3, 0),
            }
        }
        // An invalidated block is let go of at once.
        assert_eq!(Arc::strong_count(&blocks[0]), 1);
    }

    #[test]
    fn shrinking_frees_only_unpinned_blocks() {
        let cache = BlockCache::new(1024);
        let pinned: Vec<_> = (0..8u64)
            .map(|i| {
                let b = Arc::new(Block::zeroed(4096));
                cache.insert(i, Arc::clone(&b), true);
                b
            })
            .collect();
        for i in 8..40u64 {
            cache.insert(i, Arc::new(Block::zeroed(4096)), true);
        }
        assert_eq!(cache.resident(), 40);
        assert_eq!(cache.shrink(10), 10);
        assert_eq!(cache.resident(), 30);
        assert_eq!(cache.shrink(usize::MAX), 22);
        assert_eq!(cache.resident(), 8);
        assert_eq!(cache.shrink(usize::MAX), 0);
        for (i, b) in pinned.iter().enumerate() {
            assert!(Arc::ptr_eq(&cache.get(i as u64).unwrap().0, b));
        }
    }

    #[test]
    fn resident_tracks_replace_evict_invalidate_and_clear() {
        let cache = BlockCache::new(64);
        assert_eq!(cache.resident(), 0);
        for i in 0..200u64 {
            cache.insert(i, Arc::new(Block::zeroed(4096)), true);
        }
        let filled = cache.resident();
        assert!(filled > 0 && filled <= 200);
        // Replacing an existing entry does not inflate resident().
        for i in 0..200u64 {
            if cache.get(i).is_some() {
                cache.insert(i, Arc::new(Block::zeroed(4096)), true);
                break;
            }
        }
        assert_eq!(cache.resident(), filled);
        // Invalidating an absent key does not underflow; an existing key decrements by 1.
        cache.invalidate(u64::MAX);
        assert_eq!(cache.resident(), filled);
        for i in 0..200u64 {
            if cache.get(i).is_some() {
                cache.invalidate(i);
                assert_eq!(cache.resident(), filled - 1);
                break;
            }
        }
        cache.clear();
        assert_eq!(cache.resident(), 0);
    }
}
