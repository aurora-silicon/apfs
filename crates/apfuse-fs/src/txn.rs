// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Transactions and checkpoint commit.
//!
//! APFS never overwrites live metadata. A transaction gathers new blocks, then
//! publishes them by writing a fresh checkpoint into the descriptor ring: the
//! ephemeral objects the container needs at mount, a map naming where they
//! went, and finally a superblock carrying the new transaction id. Until that
//! last block lands the previous checkpoint is still the one a reader finds, so
//! an interrupted commit costs nothing.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::collections::BTreeMap;
use crate::sync::Arc;

use apfuse_core::checksum;
use apfuse_core::le::{U32, U64};
use apfuse_core::nx::{CHECKPOINT_MAP_LAST, CheckpointMapping, NxSuperblock};
use apfuse_core::object::{ObjPhys, ObjType, Oid, Paddr, Storage, Xid};
use apfuse_core::pod;
use apfuse_core::spaceman::{SD_MAIN, SFQ_IP, SFQ_MAIN, SpacemanPhys};
use apfuse_core::{Error, Result};

use crate::allocator::{Allocator, Staging};
use crate::block::Block;
use crate::container::{Container, Staged, StagedBlock};
use crate::runs::RunSet;

/// Largest run of adjacent blocks gathered into one device write.
const GATHER_LIMIT: usize = 1 << 20;

/// Smallest run of file data written to the device as it arrives rather than
/// held with the checkpoint's own blocks.
const DIRECT_WRITE_MIN: usize = 64 << 10;

/// Buffers kept back for reuse. A transaction's working set of nodes is small;
/// past that, holding them would only be holding memory.
const POOL_LIMIT: usize = 64;

/// A checkpoint's writes, collected so the device can have all of them in
/// flight at once: runs of consecutive blocks, each block's bytes left where
/// they already lie. A run stops at `GATHER_LIMIT` bytes, which is as much as
/// a device that joins a run into one write copies for it.
struct Writes<'a> {
    runs: Vec<(u64, Vec<&'a [u8]>)>,
    block_size: usize,
}

impl<'a> Writes<'a> {
    fn new(block_size: usize) -> Self {
        Self {
            runs: Vec::new(),
            block_size,
        }
    }

    fn push(&mut self, paddr: Paddr, block: &'a [u8]) {
        let offset = paddr as u64 * self.block_size as u64;
        if let Some((at, parts)) = self.runs.last_mut() {
            let len: usize = parts.iter().map(|p| p.len()).sum();
            if offset == *at + len as u64 && len + block.len() <= GATHER_LIMIT {
                parts.push(block);
                return;
            }
        }
        self.runs.push((offset, vec![block]));
    }

    fn write(&self, dev: &dyn crate::Device) -> Result<()> {
        let runs: Vec<(u64, &[&[u8]])> = self.runs.iter().map(|(at, p)| (*at, &p[..])).collect();
        dev.write_gathered(&runs).map_err(|_| Error::Io)
    }
}

/// An object that must be reconstructed at mount, and where it came from.
#[derive(Clone)]
struct Ephemeral {
    oid: Oid,
    ty: u32,
    subtype: u32,
    /// Volume this belongs to, for per-volume state; zero otherwise.
    fs_oid: Oid,
    data: Arc<Block>,
}

/// A batch of changes that become visible together.
pub struct Transaction {
    cx: Arc<Container>,
    xid: Xid,
    /// Boxed, so that a transaction is small enough to build, fork and
    /// consume by value on a kernel stack.
    nxsb: Box<NxSuperblock>,
    /// Root of the container's object map as this transaction has it.
    nx_omap_root: Paddr,
    /// Blocks to write before the checkpoint is published.
    ///
    /// Shared with the read view a mount builds over an open transaction, so
    /// what an operation writes is visible to the next request without a
    /// checkpoint in between.
    staged: Arc<Staged>,
    /// Blocks this transaction allocated. Nothing on disk points at them yet,
    /// so rewriting one costs nothing and needs no second block.
    fresh: crate::collections::HashSet<Paddr>,
    /// Staged blocks holding file data rather than an object. A block of file
    /// data can carry anything, including a sealed and flagged object header,
    /// so what it holds must never be what decides how it is written.
    opaque: crate::collections::HashSet<Paddr>,
    /// Blocks this transaction claimed for file data the page cache wrote.
    /// No published checkpoint names them, so the page cache may write them
    /// again where they lie.
    claimed: RunSet,
    /// How many times this transaction has been changed. An operation that
    /// fails without moving it can be reported to its caller and forgotten,
    /// where one that fails part-way has left a batch that cannot be unpicked.
    ///
    /// Every method that changes anything a checkpoint would carry bumps it —
    /// staging a block, writing data straight to the device, taking or giving
    /// back space, handing out an object id, the container's own map. Missing
    /// one would let a half-finished operation look untouched.
    edits: u64,
    /// The count as of the last complete piece of work inside an operation.
    /// Everything up to it is a state the volume could be left in.
    settled: u64,
    ephemeral: Vec<Ephemeral>,
    alloc: Arc<Allocator>,
    space_owner: Option<Oid>,
    /// Buffers a rewrite displaced, kept to be built into again. A transaction
    /// rewrites the same handful of nodes over and over, and a page-aligned
    /// allocation is dearer than clearing one that is already warm.
    pool: Vec<Block>,
}

impl Container {
    /// Open a transaction that will publish as the next checkpoint.
    #[inline(never)]
    pub fn begin(self: &Arc<Self>) -> Result<Transaction> {
        if self.device().is_read_only() || self.superblock().unsupported_rocompat() != 0 {
            return Err(Error::ReadOnly);
        }
        if self.superblock().is_fusion() {
            return Err(Error::Unsupported {
                feature: "writing a Fusion container",
                bits: self.superblock().incompatible_features.get(),
            });
        }
        if self.has_external_key() && self.keyed_writer().is_none() {
            return Err(Error::Unsupported {
                feature: "writing through a key that can only read",
                bits: 0,
            });
        }
        let xid = self
            .xid()
            .checked_add(1)
            .ok_or(Error::Malformed("transaction id space exhausted"))?;
        let nxsb = pod::boxed(self.superblock());

        // Carry the current ephemeral state forward; a transaction that does
        // not touch it still has to republish it.
        let mut ephemeral = Vec::new();
        for (oid, ty, subtype, fs_oid) in self.ephemeral_index() {
            let data = self.ephemeral(oid).ok_or(Error::NoMapping { oid, xid })?;
            ephemeral.push(Ephemeral {
                oid,
                ty,
                subtype,
                fs_oid,
                data,
            });
        }

        let alloc = Allocator::load(self, xid)?;
        Ok(Transaction {
            cx: Arc::clone(self),
            xid,
            nxsb,
            nx_omap_root: self.omap().root_addr(),
            staged: Arc::new(Staged::default()),
            fresh: crate::collections::HashSet::new(),
            opaque: crate::collections::HashSet::new(),
            claimed: RunSet::new(),
            edits: 0,
            settled: 0,
            ephemeral,
            alloc: Arc::new(alloc),
            space_owner: None,
            pool: Vec::new(),
        })
    }
}

impl Transaction {
    /// Run a volume edit against a private candidate. File-data writes in
    /// VolumeWriter allocate fresh physical blocks; metadata updates replace
    /// immutable staged blocks. A refused edit therefore leaves every block
    /// referenced by the prior accepted state intact.
    pub fn attempt_volume_edit<T>(
        &mut self,
        writer: &mut crate::write::VolumeWriter,
        edit: impl FnOnce(&mut crate::write::VolumeWriter, &mut Transaction) -> Result<T>,
    ) -> Result<T> {
        let mut candidate = Self {
            cx: Arc::clone(&self.cx),
            xid: self.xid,
            nxsb: self.nxsb.clone(),
            nx_omap_root: self.nx_omap_root,
            staged: Arc::new(self.staged.fork()),
            fresh: self.fresh.clone(),
            opaque: self.opaque.clone(),
            claimed: self.claimed.clone(),
            edits: self.edits,
            settled: self.settled,
            ephemeral: self.ephemeral.clone(),
            alloc: Arc::clone(&self.alloc),
            space_owner: self.space_owner,
            pool: core::mem::take(&mut self.pool),
        };
        let mut proposed = writer.clone();
        match edit(&mut proposed, &mut candidate) {
            Ok(out) => {
                *writer = proposed;
                *self = candidate;
                Ok(out)
            }
            Err(err) => {
                self.pool = candidate.pool;
                Err(err)
            }
        }
    }

    #[inline]
    pub fn xid(&self) -> Xid {
        self.xid
    }

    #[inline]
    pub fn container(&self) -> &Container {
        &self.cx
    }

    /// Stage a block to be written when the transaction commits.
    pub fn stage(&mut self, paddr: Paddr, block: Block) -> Result<()> {
        self.put_staged(paddr, block, false)
    }

    /// Stage a tree node whose checksum is still to be computed, which the
    /// commit computes once for whatever the node ends up holding.
    pub fn stage_unsealed(&mut self, paddr: Paddr, block: Block) -> Result<()> {
        self.put_staged(paddr, block, true)
    }

    fn put_staged(&mut self, paddr: Paddr, block: Block, unsealed: bool) -> Result<()> {
        if paddr < 0 || paddr as u64 >= self.nxsb.block_count.get() {
            return Err(Error::OutOfBounds { paddr });
        }
        self.edits += 1;
        self.opaque.remove(&paddr);
        let block = Arc::new(block);
        let displaced = if unsealed {
            self.staged.put_unsealed(paddr, block)
        } else {
            self.staged.put(paddr, block)
        };
        if let Some(displaced) = displaced
            && let Some(buffer) = Arc::into_inner(displaced)
            && self.pool.len() < POOL_LIMIT
        {
            self.pool.push(buffer);
        }
        Ok(())
    }

    /// Change a node this transaction wrote, where it lies, when nothing
    /// else holds it; `None` when it cannot be, and the caller stages a copy.
    /// `f` returns `Ok(true)` only when it actually modified the block; a
    /// declined (`Ok(false)`) or failed (`Err`) patch leaves the block sealed,
    /// `edits` untouched, and any opaque-block marker intact.
    pub fn patch_staged(
        &mut self,
        paddr: Paddr,
        f: impl FnOnce(&mut Block) -> Result<bool>,
    ) -> Option<Result<bool>> {
        if !self.is_fresh(paddr) {
            return None;
        }
        let out = self.staged.patch(paddr, f)?;
        if matches!(out, Ok(true)) {
            self.edits += 1;
            self.opaque.remove(&paddr);
        }
        Some(out)
    }

    /// A cleared block to build a node into.
    pub fn take_block(&mut self) -> Block {
        match self.pool.pop() {
            Some(mut block) => {
                block.fill(0);
                block
            }
            None => Block::zeroed(self.cx.block_size()),
        }
    }

    /// Read an object, seeing this transaction's own writes.
    ///
    /// Everything read this way is a sealed object — a tree node, a map
    /// header — so it is checked, and decrypted where the volume keeps it
    /// encrypted. File data has neither seal nor guarantee and goes through
    /// [`read_data`].
    pub fn read(&self, paddr: Paddr) -> Result<Arc<Block>> {
        match self.staged.get(paddr) {
            Some(b) => Ok(b),
            None => self.cx.read_checked(paddr, ObjType::INVALID),
        }
    }

    /// Read a block of file data as plain bytes.
    ///
    /// Unlike a tree node, file data is encrypted before it is staged, so what
    /// is held and what is on the device look the same and both need the
    /// cipher.
    pub fn read_data(&self, paddr: Paddr, encrypted: bool) -> Result<Block> {
        if paddr < 0 {
            return Err(Error::OutOfBounds { paddr });
        }
        if encrypted && self.cx.volume_key().is_none() && self.cx.keyed_writer().is_none() {
            return Err(Error::NeedsKey);
        }
        // Never through the object path: a block of file data may happen to
        // look like a sealed object — a disk image on the volume is full of
        // them — and would then be decrypted a second time.
        let mut block = match self.staged.get(paddr) {
            Some(b) => (*b).clone(),
            None if encrypted && self.cx.keyed_writer().is_some() => {
                // Written through the key, never staged: read the same way.
                let bs = self.cx.block_size();
                let mut block = Block::zeroed(bs);
                let offset = (paddr as u64)
                    .checked_mul(bs as u64)
                    .ok_or(Error::OutOfBounds { paddr })?;
                self.cx.read_data(None, offset, &mut block, true)?;
                return Ok(block);
            }
            None => self.cx.fetch(paddr)?,
        };
        if let Some(key) = self.cx.volume_key().filter(|_| encrypted) {
            key.decrypt(&mut block, self.cx.block_tweak(paddr));
        }
        Ok(block)
    }

    /// Write file data straight to the device.
    ///
    /// A block holding file data was allocated by this transaction and is
    /// named by nothing on disk, so putting it where it belongs now costs
    /// nothing and risks nothing: the checkpoint that will point at it is
    /// published afterwards, behind a flush. Keeping megabytes of it in memory
    /// until then would be the expensive way to do the same writes.
    pub fn write_data(&mut self, paddr: Paddr, bytes: &[u8], encrypted: bool) -> Result<()> {
        let bs = self.cx.block_size() as u64;
        let blocks = (bytes.len() as u64).div_ceil(bs);
        if paddr < 0 || (paddr as u64).saturating_add(blocks) > self.nxsb.block_count.get() {
            return Err(Error::OutOfBounds { paddr });
        }
        // On an encrypted volume the bytes go through the cipher before they
        // go anywhere, so that what is staged and what is on the device are
        // the same thing, and reading either decrypts.
        if encrypted {
            if let Some(key) = self.cx.volume_key() {
                let mut sealed = bytes.to_vec();
                key.encrypt(&mut sealed, self.cx.block_tweak(paddr));
                return self.write_data_plain(paddr, &sealed);
            }
            // A key held elsewhere writes the data straight to the device; what is
            // there is only ever read back through the key.
            if self.cx.keyed_writer().is_some() {
                if (paddr as u64).saturating_add(blocks) > self.cx.block_count() {
                    return Err(Error::OutOfBounds { paddr });
                }
                self.edits += 1;
                let res = self.cx.write_keyed(paddr, bytes);
                self.clear_staged_data(paddr, blocks);
                return res;
            }
            return Err(Error::NeedsKey);
        }
        self.write_data_plain(paddr, bytes)
    }

    /// Write file data through the file's own key, on a volume with a key
    /// for each file: straight to the device, as what holds the key does,
    /// the first block under the tweak of the file's block `tweak`.
    #[cfg(feature = "encryption")]
    pub fn write_file_data(
        &mut self,
        paddr: Paddr,
        bytes: &[u8],
        crypto: crate::device::FileCrypto<'_>,
        tweak: u64,
    ) -> Result<()> {
        let bs = self.cx.block_size() as u64;
        let blocks = (bytes.len() as u64).div_ceil(bs);
        if paddr < 0
            || (paddr as u64).saturating_add(blocks) > self.nxsb.block_count.get()
            || (paddr as u64).saturating_add(blocks) > self.cx.block_count()
        {
            return Err(Error::OutOfBounds { paddr });
        }
        if !self.cx.makes_file_keys() {
            return Err(Error::NeedsKey);
        }
        self.edits += 1;
        let res = self.cx.write_file_keyed(crypto, paddr, tweak, bytes);
        self.clear_staged_data(paddr, blocks);
        res
    }

    /// Read one block of file data through the file's own key.
    #[cfg(feature = "encryption")]
    pub fn read_file_data(
        &self,
        paddr: Paddr,
        crypto: crate::device::FileCrypto<'_>,
        tweak: u64,
    ) -> Result<Block> {
        if paddr < 0 {
            return Err(Error::OutOfBounds { paddr });
        }
        let bs = self.cx.block_size() as u64;
        let mut block = Block::zeroed(bs as usize);
        self.cx.read_file_data(
            (paddr as u64)
                .checked_mul(bs)
                .ok_or(Error::OutOfBounds { paddr })?,
            tweak
                .checked_mul(bs)
                .ok_or(Error::Malformed("file crypto offset"))?,
            crypto,
            &mut block,
        )?;
        Ok(block)
    }

    /// Read one block of file data through the volume key under `tweak`.
    #[cfg(feature = "encryption")]
    pub fn read_volume_data(&self, paddr: Paddr, tweak: u64) -> Result<Block> {
        if paddr < 0 {
            return Err(Error::OutOfBounds { paddr });
        }
        if tweak == paddr as u64 {
            return self.read_data(paddr, true);
        }
        let bs = self.cx.block_size() as u64;
        let mut block = Block::zeroed(bs as usize);
        self.cx.read_volume_data(
            Some(self.staged()),
            (paddr as u64)
                .checked_mul(bs)
                .ok_or(Error::OutOfBounds { paddr })?,
            tweak
                .checked_mul(bs)
                .ok_or(Error::Malformed("volume crypto offset"))?,
            &mut block,
        )?;
        Ok(block)
    }

    fn write_data_plain(&mut self, paddr: Paddr, bytes: &[u8]) -> Result<()> {
        let bs = self.cx.block_size() as u64;
        let blocks = (bytes.len() as u64).div_ceil(bs);
        // A small file is a block or two, and a whole checkpoint of them goes
        // out in far fewer writes when they are gathered with the metadata
        // that names them. Only a run large enough to be a write of its own
        // goes straight to the device, and so does everything when the host
        // reads file data from the device itself.
        if bytes.len() < DIRECT_WRITE_MIN && !self.cx.device().reads_file_data_directly() {
            for (i, chunk) in bytes.chunks(bs as usize).enumerate() {
                let mut block = self.take_block();
                block[..chunk.len()].copy_from_slice(chunk);
                self.stage(paddr + i as Paddr, block)?;
                self.opaque.insert(paddr + i as Paddr);
            }
            return Ok(());
        }
        let offset = (paddr as u64)
            .checked_mul(bs)
            .ok_or(Error::OutOfBounds { paddr })?;
        // Mark the transaction edited before handing off the direct device
        // write: `Device::write_at` may write a prefix before returning an I/O
        // error, so `Session::change` must not treat the failure as a clean
        // zero-mutation refusal.
        self.edits += 1;
        let res = self
            .cx
            .device()
            .write_at(offset, bytes)
            .map_err(|_| Error::Io);
        self.clear_staged_data(paddr, blocks);
        for i in 0..blocks {
            self.cx.invalidate(paddr + i as Paddr);
        }
        res
    }

    fn clear_staged_data(&mut self, paddr: Paddr, blocks: u64) {
        if self.opaque.is_empty() {
            return;
        }
        for i in 0..blocks {
            let addr = paddr + i as Paddr;
            if self.opaque.remove(&addr)
                && let Some(displaced) = self.staged.remove(addr)
                && let Some(buffer) = Arc::into_inner(displaced)
                && self.pool.len() < POOL_LIMIT
            {
                self.pool.push(buffer);
            }
        }
    }

    /// The blocks this transaction has written but not yet published.
    #[inline]
    pub fn staged(&self) -> &Arc<Staged> {
        &self.staged
    }

    /// The container superblock as this transaction has it.
    #[inline]
    pub fn superblock(&self) -> &NxSuperblock {
        &self.nxsb
    }

    /// Allocate a run of blocks.
    pub fn alloc(&mut self, count: u64) -> Result<Paddr> {
        let cx: &Container = &self.cx;
        // The allocator reads through the container, which this transaction
        // only borrows immutably for the duration of the call.
        let alloc = Arc::make_mut(&mut self.alloc);
        let paddr = alloc.alloc(cx, count)?;
        self.fresh.extend(paddr..paddr + count as Paddr);
        self.edits += 1;
        Ok(paddr)
    }

    /// Allocate a run for file data.
    ///
    /// Unlike a tree node, a data block is never rewritten within the
    /// transaction that allocated it — an overwrite allocates again — so it
    /// costs nothing to leave it out of what the transaction remembers, and a
    /// mebibyte write would otherwise add two hundred and fifty six entries
    /// nothing ever asks about.
    pub fn alloc_data(&mut self, count: u64) -> Result<Paddr> {
        let cx: &Container = &self.cx;
        let paddr = Arc::make_mut(&mut self.alloc).alloc(cx, count)?;
        self.edits += 1;
        Ok(paddr)
    }

    /// Whether this transaction allocated the block itself.
    ///
    /// Such a block is reachable only from what this transaction is building,
    /// so it can be rewritten where it lies. The alternative — a fresh block
    /// and the old one onto the free queue — would leave the volume churning
    /// through blocks it is about to publish anyway, and would hold each of
    /// them out of use until the queue drains.
    #[inline]
    pub fn is_fresh(&self, paddr: Paddr) -> bool {
        self.fresh.contains(&paddr)
    }

    /// Hold a run for file data on its way to the device.
    ///
    /// Nothing is allocated, and nothing a checkpoint publishes changes: the
    /// run is only kept from being given to anything else, by this
    /// transaction or any after it, until [`claim`](Self::claim) allocates it
    /// once the data has landed or [`release_held`](Self::release_held) gives
    /// it up. A crash in between leaves the blocks free, as they always were
    /// on disk.
    pub fn hold(&mut self, count: u64) -> Result<Paddr> {
        let cx: &Container = &self.cx;
        Arc::make_mut(&mut self.alloc).hold(cx, count)
    }

    /// Allocate held blocks whose data has landed, for this transaction to
    /// name.
    pub fn claim(&mut self, paddr: Paddr, count: u64) -> Result<()> {
        let cx: &Container = &self.cx;
        Arc::make_mut(&mut self.alloc).claim(cx, paddr, count)?;
        self.claimed.insert(paddr as u64, paddr as u64 + count);
        self.edits += 1;
        Ok(())
    }

    /// Give up held blocks whose write failed or was never made.
    pub fn release_held(&mut self, paddr: Paddr, count: u64) {
        Arc::make_mut(&mut self.alloc).release_held(paddr, count);
    }

    /// The blocks held for writes in flight.
    #[inline]
    pub fn held(&self) -> &RunSet {
        self.alloc.held()
    }

    /// Whether the block at `paddr` is held, and for how many of the `count`
    /// blocks from it that stays so.
    pub fn held_span(&self, paddr: Paddr, count: u64) -> (bool, u64) {
        self.alloc.held().span(paddr as u64, paddr as u64 + count)
    }

    /// The held runs, which the session carries to the next transaction.
    pub fn take_held(&mut self) -> RunSet {
        Arc::make_mut(&mut self.alloc).take_held()
    }

    /// Hold what an earlier transaction held.
    pub fn adopt_held(&mut self, held: RunSet) {
        Arc::make_mut(&mut self.alloc).adopt_held(held);
    }

    /// Whether this transaction claimed the block at `paddr` for file data,
    /// and for how many of the `count` blocks from it that stays so.
    pub fn claimed_span(&self, paddr: Paddr, count: u64) -> (bool, u64) {
        self.claimed.span(paddr as u64, paddr as u64 + count)
    }

    /// Release a run of blocks once no reachable checkpoint still needs them.
    pub fn free(&mut self, paddr: Paddr, count: u64) -> Result<()> {
        Arc::make_mut(&mut self.alloc).free(paddr, count)?;
        self.edits += 1;
        Ok(())
    }

    /// As `free`, for blocks a volume counts as its own.
    pub fn free_owned(&mut self, paddr: Paddr, count: u64, volume: Oid) -> Result<()> {
        Arc::make_mut(&mut self.alloc).free_owned(paddr, count, volume)?;
        self.edits += 1;
        Ok(())
    }

    pub fn reclaim_until(&self) -> Xid {
        self.alloc.reclaim_until()
    }

    /// Whether another checkpoint can still bring back blocks released before
    /// `until` was taken from [`reclaim_until`](Self::reclaim_until).
    pub fn may_reclaim(&self, until: Xid) -> bool {
        self.xid < until || self.alloc.reclaim_behind()
    }

    pub fn queue_pressure(&self) -> bool {
        self.alloc.queue_pressure()
    }

    /// Blocks still free on the main device.
    #[inline]
    pub fn free_blocks(&self) -> u64 {
        self.alloc.free_blocks()
    }

    /// Blocks released and not yet reclaimed: free once a few more
    /// checkpoints have gone by, which a writer short of room waits for.
    pub fn queued_blocks(&self) -> u64 {
        self.alloc.queued_blocks()
    }

    pub fn volume_reserves(&self) -> apfuse_core::space_budget::VolumeReserves {
        self.alloc.reserves()
    }

    pub(crate) fn select_volume_space(
        &mut self,
        volume: &apfuse_core::volume::ApfsSuperblock,
    ) -> Result<()> {
        let owner = volume.o.oid.get();
        if self.space_owner != Some(owner) {
            Arc::make_mut(&mut self.alloc).select_volume(volume.space_policy())?;
            self.space_owner = Some(owner);
        }
        Ok(())
    }

    pub(crate) fn apply_volume_delta(
        &mut self,
        policy: apfuse_core::space_budget::VolumeSpace,
        delta: i64,
    ) -> Result<u64> {
        use apfuse_core::space_budget::ChargeError;
        let before = self.alloc.reserves();
        let (used, after) = before
            .apply_delta(policy, delta)
            .map_err(|error| match error {
                ChargeError::InvalidAccounting => Error::Malformed("invalid volume reserve charge"),
                ChargeError::QuotaExceeded => Error::QuotaExceeded,
            })?;
        if after.charged != before.charged {
            Arc::make_mut(&mut self.alloc).set_reserve_charge(after.charged);
        }
        Ok(used)
    }

    pub fn available_data(&self) -> u64 {
        apfuse_core::space_budget::available_data(
            self.cx.superblock().block_count.get(),
            self.alloc.usable_free(),
        )
    }

    /// How many times this transaction has been changed.
    ///
    /// Taken before an operation and compared after: an operation that failed
    /// without moving the count changed nothing, so its caller can be told and
    /// the batch carried on with.
    #[inline]
    pub fn edits(&self) -> u64 {
        self.edits
    }

    /// Mark everything done so far as a state the volume could be left in.
    ///
    /// An operation that is several complete pieces — expanding a compressed
    /// file, then reserving space in it — can say so between them, so that a
    /// refusal afterwards is still a refusal and not a half-finished batch.
    #[inline]
    pub fn settle(&mut self) {
        self.settled = self.edits;
    }

    /// The count as of the last such mark.
    #[inline]
    pub fn settled(&self) -> u64 {
        self.settled
    }

    /// Whether `count` more blocks can be taken and still leave room to write
    /// the checkpoint that would free them again.
    ///
    /// A request that cannot be met has to be refused before it starts. One
    /// that discovers it half way through has already staged blocks that
    /// cannot be unpicked, and the whole batch — other files' writes included
    /// — goes with it.
    pub fn can_afford(&self, count: u64) -> bool {
        count <= self.available_data()
    }

    #[inline]
    pub fn block_size(&self) -> usize {
        self.cx.block_size()
    }

    /// Take the next object id the container has to give.
    ///
    /// Virtual and ephemeral objects share one counter, held in the container
    /// superblock, so a new tree node draws from the same sequence as a new
    /// volume would.
    pub fn next_oid(&mut self) -> Result<Oid> {
        let oid = take_container_id(&mut self.nxsb.next_oid)?;
        self.edits += 1;
        Ok(oid)
    }

    /// Replace an ephemeral object's contents for this checkpoint.
    pub fn stage_ephemeral(&mut self, oid: Oid, data: Block) -> Result<()> {
        let slot = self
            .ephemeral
            .iter_mut()
            .find(|e| e.oid == oid)
            .ok_or(Error::NoMapping { oid, xid: self.xid })?;
        if data.len() != slot.data.len() {
            return Err(Error::Malformed("ephemeral object changed size"));
        }
        slot.data = Arc::new(data);
        self.edits += 1;
        Ok(())
    }

    /// Add an ephemeral object this checkpoint carries, or replace it.
    fn put_ephemeral(&mut self, oid: Oid, ty: u32, subtype: u32, data: Block) {
        match self.ephemeral.iter_mut().find(|e| e.oid == oid) {
            Some(slot) => {
                slot.ty = ty;
                slot.subtype = subtype;
                slot.data = Arc::new(data);
            }
            None => self.ephemeral.push(Ephemeral {
                oid,
                ty,
                subtype,
                fs_oid: 0,
                data: Arc::new(data),
            }),
        }
    }

    /// Point the container's object map at a new address for an object, and
    /// follow the change up to the superblock.
    pub fn container_omap_put(&mut self, oid: Oid, paddr: Paddr) -> Result<()> {
        use apfuse_core::omap::{OmapKey, OmapPhys, OmapVal};

        let stale = self.omap_predecessor(self.nx_omap_root, oid, self.cx.xid())?
            .map(|(_, r)| r.xid);
        let xid = self.xid;
        let key = OmapKey::new(oid, xid);
        let value = OmapVal {
            flags: U32::new(0),
            size: U32::new(self.cx.block_size() as u32),
            paddr: apfuse_core::le::I64::new(paddr),
        };
        let root = self.nx_omap_root as u64;

        // The container's own objects are not counted against a volume.
        let (new_root, _owned) = crate::write::edit_physical_tree(
            self,
            0,
            root,
            ObjType::OMAP,
            apfuse_core::pod::as_bytes(&key),
            crate::btree_write::Edit::Put(apfuse_core::pod::as_bytes(&value)),
            crate::keys::omap(oid, xid),
        )?;

        // The map is keyed by object and transaction, so without removing the
        // entry this one replaces the object would be reachable at two
        // addresses at once.
        let mut new_root = new_root;
        if let Some(stale) = stale
            && stale != xid
        {
            let key = OmapKey::new(oid, stale);
            let (root, _) = crate::write::edit_physical_tree(
                self,
                0,
                new_root,
                ObjType::OMAP,
                apfuse_core::pod::as_bytes(&key),
                crate::btree_write::Edit::RemoveRequired,
                crate::keys::omap(oid, stale),
            )?;
            new_root = root;
        }

        self.nx_omap_root = new_root as Paddr;

        // The map header moves with its tree, and the container superblock
        // names the header.
        let header = self.nxsb.omap_oid.get() as Paddr;
        let mut block = (*self.read(header)?).clone();
        let reuse = self.is_fresh(header);
        let new_header = if reuse { header } else { self.alloc(1)? };
        {
            let phys = pod::read_mut::<OmapPhys>(&mut block)
                .ok_or(Error::Malformed("short object map header"))?;
            phys.tree_oid = U64::new(new_root);
            phys.o.oid = U64::new(new_header as u64);
            phys.o.xid = U64::new(xid);
        }
        checksum::seal(&mut block);
        self.stage(new_header, block)?;
        if !reuse {
            self.free(header, 1)?;
        }
        self.nxsb.omap_oid = U64::new(new_header as u64);
        Ok(())
    }

    /// Remove an object's entry from the container's object map and follow the
    /// change up to the superblock.
    pub(crate) fn container_omap_remove(&mut self, oid: Oid) -> Result<()> {
        use apfuse_core::omap::{OmapKey, OmapPhys};

        let stale = self
            .omap_predecessor(self.nx_omap_root, oid, self.xid)?
            .map(|(_, r)| r.xid)
            .ok_or(Error::NoMapping {
                oid,
                xid: self.xid,
            })?;
        let xid = self.xid;
        let key = OmapKey::new(oid, stale);
        let root = self.nx_omap_root as u64;
        let (new_root, _owned) = crate::write::edit_physical_tree(
            self,
            0,
            root,
            ObjType::OMAP,
            apfuse_core::pod::as_bytes(&key),
            crate::btree_write::Edit::RemoveRequired,
            crate::keys::omap(oid, stale),
        )?;
        self.nx_omap_root = new_root as Paddr;

        let header = self.nxsb.omap_oid.get() as Paddr;
        let mut block = (*self.read(header)?).clone();
        let reuse = self.is_fresh(header);
        let new_header = if reuse { header } else { self.alloc(1)? };
        {
            let phys = pod::read_mut::<OmapPhys>(&mut block)
                .ok_or(Error::Malformed("short object map header"))?;
            phys.tree_oid = U64::new(new_root);
            phys.o.oid = U64::new(new_header as u64);
            phys.o.xid = U64::new(xid);
        }
        checksum::seal(&mut block);
        self.stage(new_header, block)?;
        if !reuse {
            self.free(header, 1)?;
        }
        self.nxsb.omap_oid = U64::new(new_header as u64);
        Ok(())
    }

    pub(crate) fn nxsb(&self) -> &NxSuperblock {
        &self.nxsb
    }

    pub(crate) fn nxsb_mut(&mut self) -> &mut NxSuperblock {
        self.edits += 1;
        &mut self.nxsb
    }

    pub(crate) fn set_reserves(&mut self, reserved: u64, charged: u64) {
        self.edits += 1;
        Arc::make_mut(&mut self.alloc).set_reserves(reserved, charged);
    }

    pub(crate) fn resize_space(&mut self, new_blocks: u64) -> Result<()> {
        let sm_oid = self.alloc.spaceman().o.oid.get();
        let sm_len = self
            .ephemeral
            .iter()
            .find(|e| e.oid == sm_oid)
            .ok_or(Error::Malformed("space manager not in this checkpoint"))?
            .data
            .len();

        let bs = u64::from(self.nxsb.block_size.get());
        let old_bytes = self
            .nxsb
            .block_count
            .get()
            .checked_mul(bs)
            .ok_or(Error::Invalid("container size overflow"))?;
        let new_bytes = new_blocks
            .checked_mul(bs)
            .ok_or(Error::Invalid("container size overflow"))?;
        let old_max_fs = self.nxsb.max_file_systems.get();
        let new_max_fs = if old_max_fs == crate::manage::default_max_file_systems(old_bytes) {
            let min_slots = self
                .nxsb
                .volumes()
                .last()
                .map_or(0, |(slot, _)| (slot + 1) as u32);
            crate::manage::default_max_file_systems(new_bytes).max(min_slots)
        } else {
            old_max_fs
        };

        let mut candidate_nxsb = *self.nxsb;
        candidate_nxsb.block_count = U64::new(new_blocks);
        candidate_nxsb.max_file_systems = U32::new(new_max_fs);
        Arc::make_mut(&mut self.alloc).resize(
            &self.cx,
            &candidate_nxsb,
            new_blocks,
            sm_len,
        )?;
        self.nxsb.block_count = U64::new(new_blocks);
        self.nxsb.max_file_systems = U32::new(new_max_fs);
        self.edits += 1;
        Ok(())
    }

    /// Search the current root, including this transaction's staged nodes.
    pub(crate) fn omap_predecessor(
        &self,
        root: Paddr,
        oid: Oid,
        upto: Xid,
    ) -> Result<Option<(Paddr, apfuse_core::omap::OmapRecord)>> {
        crate::container::walk_omap_versions(
            root,
            self.read(root)?,
            oid,
            upto,
            self.nxsb.block_count.get(),
            |addr| self.read(addr),
        )
    }

    pub(crate) fn replace_omap_version(
        &mut self,
        leaf: Paddr,
        oid: Oid,
        old: Xid,
        value: apfuse_core::omap::OmapVal,
    ) -> Result<bool> {
        if !self.is_fresh(leaf) {
            return Ok(false);
        }
        let original = self.read(leaf)?;
        let mut block = self.take_block();
        block.copy_from_slice(&original);
        if !apfuse_core::omap::replace_leaf_version(
            &mut block,
            oid,
            old,
            self.xid(),
            value,
            self.nxsb.block_count.get(),
        )
        .map_err(Error::Malformed)?
        {
            return Ok(false);
        }
        checksum::seal(&mut block);
        self.stage(leaf, block)?;
        Ok(true)
    }

    /// Write everything staged, then publish the checkpoint.
    ///
    /// Ordering is what makes an interrupted commit harmless: data first, then
    /// the maps that name it, then the superblock that makes the whole set
    /// live, written durably behind all of it.
    pub fn commit(mut self) -> Result<(Xid, Arc<Container>)> {
        self.settle_space()?;
        let bs = self.cx.block_size();
        let desc_base = self.nxsb.xp_desc_base.get();
        let desc_ring = self.nxsb.xp_desc_blocks.get();
        let data_base = self.nxsb.xp_data_base.get();
        let data_ring = self.nxsb.xp_data_blocks.get();

        // Lay the ephemeral objects out in the data ring, starting where the
        // previous checkpoint left off.
        let data_index = self.nxsb.xp_data_next.get();
        let mut mappings = Vec::with_capacity(self.ephemeral.len());
        let mut data_len = 0u32;
        for e in &mut self.ephemeral {
            let nblocks = (e.data.len() / bs) as u32;
            let slot = (data_index + data_len) % data_ring;
            let paddr = data_base + slot as Paddr;

            let bytes = Arc::make_mut(&mut e.data);
            let hdr = pod::read_mut::<ObjPhys>(bytes)
                .ok_or(Error::Malformed("ephemeral object too short"))?;
            hdr.oid = U64::new(e.oid);
            hdr.xid = U64::new(self.xid);
            hdr.ty = U32::new(e.ty);
            hdr.subtype = U32::new(e.subtype);
            checksum::seal(bytes);

            mappings.push(CheckpointMapping {
                ty: U32::new(e.ty),
                subtype: U32::new(e.subtype),
                size: U32::new(e.data.len() as u32),
                pad: U32::new(0),
                fs_oid: U64::new(e.fs_oid),
                oid: U64::new(e.oid),
                paddr: U64::new(paddr as u64),
            });
            data_len += nblocks;
            // The checkpoint still on disk owns its own slots until this one
            // replaces it, so the two together have to fit.
            if data_len.saturating_add(self.nxsb.xp_data_len.get()) > data_ring {
                return Err(Error::NoSpace);
            }
        }

        // One map block holds as many mappings as fit after its header.
        let per_block = (bs - 40) / size_of::<CheckpointMapping>();
        let map_blocks = mappings.len().div_ceil(per_block).max(1);
        let desc_index = self.nxsb.xp_desc_next.get();
        let desc_len = map_blocks as u32 + 1;
        if desc_len.saturating_add(self.nxsb.xp_desc_len.get()) > desc_ring {
            return Err(Error::NoSpace);
        }

        let mut maps = Vec::with_capacity(map_blocks);
        for (i, chunk) in mappings.chunks(per_block).enumerate() {
            let mut b = Block::zeroed(bs);
            {
                let hdr = pod::read_mut::<apfuse_core::nx::CheckpointMapPhysHeader>(&mut b)
                    .ok_or(Error::Malformed("block too small for a checkpoint map"))?;
                hdr.o.oid =
                    U64::new((desc_base + ((desc_index + i as u32) % desc_ring) as Paddr) as u64);
                hdr.o.xid = U64::new(self.xid);
                hdr.o.ty = U32::new(Storage::PHYSICAL | ObjType::CHECKPOINT_MAP.0);
                hdr.o.subtype = U32::new(0);
                hdr.flags = U32::new(if i + 1 == map_blocks {
                    CHECKPOINT_MAP_LAST
                } else {
                    0
                });
                hdr.count = U32::new(chunk.len() as u32);
            }
            for (j, m) in chunk.iter().enumerate() {
                let off = 40 + j * size_of::<CheckpointMapping>();
                b[off..off + size_of::<CheckpointMapping>()].copy_from_slice(pod::as_bytes(m));
            }
            checksum::seal(&mut b);
            maps.push(b);
        }

        // The superblock is the last block of the checkpoint.
        let sb_slot = (desc_index + map_blocks as u32) % desc_ring;
        let sb = &mut *self.nxsb;
        sb.o = ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(apfuse_core::object::OID_NX_SUPERBLOCK),
            xid: U64::new(self.xid),
            ty: U32::new(Storage::EPHEMERAL | ObjType::NX_SUPERBLOCK.0),
            subtype: U32::new(0),
        };
        sb.next_xid = U64::new(
            self.xid
                .checked_add(1)
                .ok_or(Error::Malformed("transaction id space exhausted"))?,
        );
        sb.xp_desc_index = U32::new(desc_index);
        sb.xp_desc_len = U32::new(desc_len);
        sb.xp_desc_next = U32::new((desc_index + desc_len) % desc_ring);
        sb.xp_data_index = U32::new(data_index);
        sb.xp_data_len = U32::new(data_len);
        sb.xp_data_next = U32::new((data_index + data_len) % data_ring);

        // Carry forward fields added after the known NX layout. Block zero
        // can be older than the selected checkpoint.
        let old = self.cx.superblock();
        let slot = (old.xp_desc_index.get() + old.xp_desc_len.get() - 1) % old.xp_desc_blocks.get();
        let template = self.cx.read_checked(
            old.xp_desc_base.get() + i64::from(slot),
            ObjType::NX_SUPERBLOCK,
        )?;
        let mut sb_block = (*template).clone();
        sb_block[..size_of::<NxSuperblock>()].copy_from_slice(pod::as_bytes(sb));
        checksum::seal(&mut sb_block);

        // Everything the checkpoint will point at, before the checkpoint, and
        // all of it in flight at once. Staged blocks are in address order, so
        // neighbours go out together.
        let dev = self.cx.device().clone();
        let mut staged = self.staged.drain();
        // A node the volume keeps encrypted says so in its own header. Only
        // objects carry headers at all: raw metadata blocks (allocation
        // bitmaps) and opaque file data can hold arbitrary bit patterns
        // (including an all-ones prefix whose Fletcher-64 matches
        // 0xFFFF_FFFF_FFFF_FFFF and whose bytes at offset 24 have
        // Storage::ENCRYPTED set), so they must never be checked as objects.
        let key = self.cx.volume_key().cloned();
        let opaque = core::mem::take(&mut self.opaque);
        // What the next checkpoint's readers will find at each address: the
        // block as staged, or before it was encrypted for the device.
        let mut plain = Vec::new();
        // Encrypted nodes whose key is held elsewhere, which write them.
        let keyed = self.cx.keyed_writer().is_some();
        let mut through_key = crate::collections::HashSet::new();
        let mut sealed_here = crate::collections::HashSet::new();
        // Whether a block is an encrypted node only matters to a volume with a
        // key, and a node sealed just now is a node without checking again.
        let ciphered = key.is_some() || keyed;
        for (paddr, StagedBlock { block, unsealed, raw }) in staged.iter_mut() {
            let paddr = *paddr;
            let sealed_now = *unsealed;
            if sealed_now {
                let node: &mut Block = Arc::make_mut(block);
                checksum::seal(node);
                sealed_here.insert(paddr);
            }
            let encrypted = ciphered
                && !*raw
                && !opaque.contains(&paddr)
                && (sealed_now || checksum::verify(block))
                && pod::read::<ObjPhys>(block)
                    .is_some_and(|o| o.ty.get() & Storage::ENCRYPTED != 0);
            if !opaque.contains(&paddr) {
                plain.push((paddr, Arc::clone(block)));
            }
            if encrypted && let Some(key) = &key {
                let node: &mut Block = Arc::make_mut(block);
                key.encrypt(node, self.cx.block_tweak(paddr));
            } else if encrypted && keyed {
                through_key.insert(paddr);
            }
        }
        let mut writes = Writes::new(bs);
        for &(paddr, StagedBlock { ref block, .. }) in &staged {
            if through_key.contains(&paddr) {
                self.cx.write_keyed(paddr, block)?;
            } else {
                writes.push(paddr, block);
            }
            self.cx.invalidate(paddr);
        }

        // The rings go with them. Their blocks are consecutive except where
        // the ring wraps, so they make one or two runs.
        let mut slot = data_index;
        for e in &self.ephemeral {
            for chunk in e.data.chunks(bs) {
                let paddr = data_base + (slot % data_ring) as Paddr;
                writes.push(paddr, chunk);
                self.cx.invalidate(paddr);
                slot += 1;
            }
        }
        for (i, b) in maps.iter().enumerate() {
            let paddr = desc_base + ((desc_index + i as u32) % desc_ring) as Paddr;
            writes.push(paddr, b);
            self.cx.invalidate(paddr);
        }
        // All of it lands before the superblock that names it is written.
        writes.write(&*dev)?;

        let sb_paddr = desc_base + sb_slot as Paddr;
        dev.write_durable(sb_paddr as u64 * bs as u64, &sb_block)
            .map_err(|_| Error::Io)?;
        self.cx.invalidate(sb_paddr);

        // The checkpoint is published. Its readers start from what was just
        // written, which is all still here: the objects go into the cache,
        // those sealed here as known good, and the ephemeral objects to the
        // container that adopts the checkpoint, rather than being read back.
        for (paddr, block) in plain {
            self.cx.cache_written(paddr, block, sealed_here.contains(&paddr));
        }
        let ephemeral = self
            .ephemeral
            .iter()
            .map(|e| (e.oid, (e.ty, e.subtype, e.fs_oid, Arc::clone(&e.data))));
        Ok((
            self.xid,
            Arc::new(self.cx.adopted(self.nxsb, ephemeral)?),
        ))
    }
}

impl Transaction {
    /// Fold the allocator's work into the space manager and its free queues,
    /// so the checkpoint publishes an accounting that matches the bitmaps.
    fn settle_space(&mut self) -> Result<()> {
        let bs = self.cx.block_size();
        let xid = self.xid;
        // Borrow the pieces separately: the allocator reads through the
        // container while writing into the transaction's staged blocks.
        let Self {
            cx,
            nxsb,
            staged,
            alloc,
            ..
        } = self;
        let done = {
            let mut staging = StagingInto {
                staged,
                limit: nxsb.block_count.get(),
            };
            Arc::make_mut(alloc).finish(cx, &mut staging)?
        };
        // What is needed of the space manager, rather than a copy of it.
        let sm = alloc.spaceman();
        let roots: [Oid; 3] = core::array::from_fn(|i| sm.fq[i].tree_oid.get());
        let node_limits: [u16; 3] = core::array::from_fn(|i| sm.fq[i].tree_node_limit.get());
        let sm_oid = sm.o.oid.get();
        let reserve_charged = sm.fs_reserve_alloc_count;

        // Rebuild the free queues. Whatever the last checkpoint needed below
        // their roots is replaced wholesale.
        self.ephemeral
            .retain(|e| e.subtype != ObjType::SPACEMAN_FREE_QUEUE.0 || roots.contains(&e.oid));
        let mut fq_counts = [0u64; 3];
        for (which, entries) in [(SFQ_IP, &done.queued_ip), (SFQ_MAIN, &done.queued)] {
            let oid = roots[which];
            if oid == 0 {
                // Without a queue the blocks this transaction released have
                // nowhere to go and would stay marked allocated for good.
                if entries.is_empty() {
                    continue;
                }
                return Err(Error::Malformed("space manager has no free queue"));
            }
            let template = self
                .ephemeral
                .iter()
                .find(|e| e.oid == oid)
                .ok_or(Error::NoMapping { oid, xid })?
                .data
                .clone();
            let mut next = self.nxsb.next_oid;
            let (nodes, blocks) =
                build_free_queue(&template, entries, xid, bs, oid, node_limits[which], || {
                    take_container_id(&mut next)
                })?;
            self.nxsb.next_oid = next;
            fq_counts[which] = blocks;
            for (node_oid, is_root, block) in nodes {
                let ty = Storage::EPHEMERAL
                    | if is_root {
                        ObjType::BTREE.0
                    } else {
                        ObjType::BTREE_NODE.0
                    };
                self.put_ephemeral(node_oid, ty, ObjType::SPACEMAN_FREE_QUEUE.0, block);
            }
        }

        // Write the space manager's own tables back.
        let template = self
            .ephemeral
            .iter()
            .find(|e| e.oid == sm_oid)
            .ok_or(Error::Malformed("space manager not in this checkpoint"))?
            .data
            .clone();
        let mut block = (*template).clone();
        let (addrs_at, old_root_count, slots_at, xids_at, next_at, fixed_end) = {
            let phys = pod::read_mut::<SpacemanPhys>(&mut block)
                .ok_or(Error::Malformed("short space manager"))?;
            let fixed_end = if phys.flags.get() & apfuse_core::spaceman::sm_flag::VERSIONED != 0 {
                phys.struct_size.get() as usize
            } else {
                core::mem::offset_of!(SpacemanPhys, version)
            };
            let old_root_count = apfuse_core::allocation::root_address_count(
                phys.dev[SD_MAIN].cib_count.get(),
                phys.dev[SD_MAIN].cab_count.get(),
                phys.cibs_per_cab.get(),
                bs as u32,
            )
            .unwrap_or(0) as usize;
            phys.dev[SD_MAIN].block_count = U64::new(done.block_count);
            phys.dev[SD_MAIN].chunk_count = U64::new(done.chunk_count);
            phys.dev[SD_MAIN].cib_count = U32::new(done.cib_count);
            phys.dev[SD_MAIN].cab_count = U32::new(done.cab_count);
            phys.dev[SD_MAIN].free_count = U64::new(done.free_count);
            phys.fs_reserve_block_count = U64::new(done.fs_reserve_block_count);
            phys.fs_reserve_alloc_count = reserve_charged;
            if done.ip_relocated {
                phys.ip_block_count = U64::new(done.ip_block_count);
                phys.ip_bm_size_in_blocks = U32::new(done.ip_bm_size_in_blocks);
                phys.ip_bm_tx_multiplier = U32::new(done.ip_bm_tx_multiplier);
                phys.ip_bm_block_count = U32::new(done.ip_bm_block_count);
                phys.ip_bm_base = apfuse_core::le::I64::new(done.ip_bm_base);
                phys.ip_base = apfuse_core::le::I64::new(done.ip_base);
                phys.ip_bm_xid_offset = U32::new(done.ip_bm_xid_offset);
                phys.ip_bitmap_offset = U32::new(done.ip_bitmap_offset);
                phys.ip_bm_free_next_offset = U32::new(done.ip_bm_free_next_offset);
                phys.dev[SD_MAIN].addr_offset = U32::new(done.main_addr_offset);
            }
            if done.geometry_changed {
                phys.fq[SFQ_IP].tree_node_limit = apfuse_core::le::U16::new(done.fq_ip_node_limit);
                phys.fq[SFQ_MAIN].tree_node_limit =
                    apfuse_core::le::U16::new(done.fq_main_node_limit);
                if phys.dev[apfuse_core::spaceman::SD_TIER2].block_count.get() == 0 {
                    phys.dev[apfuse_core::spaceman::SD_TIER2].addr_offset =
                        U32::new(done.main_addr_offset + (done.root_addrs.len() as u32) * 8);
                }
            }
            phys.ip_bm_free_head = apfuse_core::le::U16::new(done.ip_free_head);
            phys.ip_bm_free_tail = apfuse_core::le::U16::new(done.ip_free_tail);
            for (i, count) in fq_counts.iter().enumerate() {
                phys.fq[i].count = U64::new(*count);
                let oldest = match i {
                    SFQ_IP => done.queued_ip.keys().next().map(|(x, _)| *x),
                    SFQ_MAIN => done.queued.keys().next().map(|(x, _)| *x),
                    _ => None,
                };
                phys.fq[i].oldest_xid = U64::new(oldest.unwrap_or(0));
            }
            (
                phys.dev[SD_MAIN].addr_offset.get() as usize,
                old_root_count,
                phys.ip_bitmap_offset.get() as usize,
                phys.ip_bm_xid_offset.get() as usize,
                phys.ip_bm_free_next_offset.get() as usize,
                fixed_end,
            )
        };
        if done.ip_relocated {
            if fixed_end < block.len() {
                block[fixed_end..].fill(0);
            }
        } else if done.root_addrs.len() < old_root_count {
            let zero_from = addrs_at + done.root_addrs.len() * 8;
            let zero_to = addrs_at + old_root_count * 8;
            if zero_to <= block.len() {
                block[zero_from..zero_to].fill(0);
            }
        }
        write_table(&mut block, addrs_at, &done.root_addrs)?;
        write_u16_table(&mut block, slots_at, &done.ip_slots)?;
        write_table(&mut block, xids_at, &vec![xid as i64; done.ip_slots.len()])?;
        write_u16_table(&mut block, next_at, &done.ip_free_next)?;
        self.stage_ephemeral(sm_oid, block)
    }
}

/// Somewhere for the allocator to leave the blocks it rewrites.
struct StagingInto<'a> {
    staged: &'a Arc<Staged>,
    limit: u64,
}

impl Staging for StagingInto<'_> {
    fn stage(&mut self, paddr: Paddr, block: Block) -> Result<()> {
        if paddr < 0 || paddr as u64 >= self.limit {
            return Err(Error::OutOfBounds { paddr });
        }
        self.staged.put(paddr, Arc::new(block));
        Ok(())
    }

    fn stage_raw(&mut self, paddr: Paddr, block: Block) -> Result<()> {
        if paddr < 0 || paddr as u64 >= self.limit {
            return Err(Error::OutOfBounds { paddr });
        }
        self.staged.put_raw(paddr, Arc::new(block));
        Ok(())
    }
}

fn take_container_id(next: &mut U64) -> Result<Oid> {
    use apfuse_core::object::{IdRangeError, take_container_ids};
    take_container_ids(next, 1).map_err(|err| match err {
        IdRangeError::InvalidCounter => Error::Malformed("invalid container object id counter"),
        IdRangeError::Exhausted => Error::NoSpace,
    })
}

/// One node of a rebuilt free queue: its identifier, whether it is the root,
/// and its contents.
type QueueNode = (Oid, bool, Block);

/// Serialise a free queue into the nodes it needs.
///
/// The tree's nodes are ephemeral objects: the root keeps the identifier the
/// space manager records, and any node below it takes a fresh one. A queue
/// that outgrows a single node is ordinary — a transaction that touches a
/// large tree releases hundreds of runs, and they are all held until the
/// checkpoints that could still name them have passed.
fn build_free_queue(
    template: &Block,
    entries: &BTreeMap<(Xid, Paddr), u64>,
    xid: Xid,
    bs: usize,
    root_oid: Oid,
    node_limit: u16,
    mut fresh_oid: impl FnMut() -> Result<Oid>,
) -> Result<(Vec<QueueNode>, u64)> {
    use apfuse_core::btree::{BTREE_INFO_LEN, BtreeInfo};
    use apfuse_core::free_queue::{FreeRun, compact, pack_node, packed_prefix};

    let mut info = *pod::read_at::<BtreeInfo>(template, bs - BTREE_INFO_LEN)
        .ok_or(Error::Malformed("free queue has no info block"))?;
    let mut runs: Vec<_> = entries
        .iter()
        .map(|(&(xid, at), &blocks)| {
            Ok(FreeRun {
                xid,
                start: u64::try_from(at)
                    .map_err(|_| Error::Malformed("negative free queue address"))?,
                blocks,
            })
        })
        .collect::<Result<_>>()?;
    let count = compact(&mut runs).ok_or(Error::Malformed("invalid free queue run"))?;
    let blocks = apfuse_core::free_queue::describe(&mut info, &runs[..count])
        .ok_or(Error::Malformed("invalid free queue description"))?;
    runs.truncate(count);
    let mut out = Vec::new();
    let mut children: Option<Vec<Oid>> = None;
    for level in 0..=8 {
        let prefix = |root, slice: &[FreeRun]| {
            packed_prefix(bs, root, level == 0, slice)
                .ok_or(Error::Malformed("invalid free queue geometry"))
        };
        if out.len() >= usize::from(node_limit) {
            return Err(Error::NoSpace);
        }
        if prefix(true, &runs)? == runs.len() {
            info.node_count = U64::new(out.len() as u64 + 1);
            let mut block = Block::zeroed(bs);
            pack_node(
                &mut block, root_oid, xid, level, &runs, children.as_deref(), Some(&info),
            )
            .ok_or(Error::Malformed("free queue root does not fit"))?;
            out.push((root_oid, true, block));
            return Ok((out, blocks));
        }
        let mut groups = Vec::new();
        let mut first = 0;
        while first < runs.len() {
            let n = prefix(false, &runs[first..])?;
            if n == 0 {
                return Err(Error::Malformed("free queue record does not fit"));
            }
            groups.push(first..first + n);
            if out.len() + groups.len() >= usize::from(node_limit) {
                return Err(Error::NoSpace);
            }
            first += n;
        }
        let mut separators = Vec::with_capacity(groups.len());
        let mut child_oids = Vec::with_capacity(groups.len());
        for group in groups {
            let oid = fresh_oid()?;
            let mut block = Block::zeroed(bs);
            let pointers = children.as_ref().map(|c| &c[group.clone()]);
            pack_node(&mut block, oid, xid, level, &runs[group.clone()], pointers, None)
                .ok_or(Error::Malformed("free queue node does not fit"))?;
            out.push((oid, false, block));
            separators.push(runs[group.start]);
            child_oids.push(oid);
        }
        runs = separators;
        children = Some(child_oids);
    }
    Err(Error::Malformed("free queue deeper than eight levels"))
}

fn write_table(block: &mut Block, offset: usize, values: &[i64]) -> Result<()> {
    let end = offset + values.len() * 8;
    if end > block.len() {
        return Err(Error::Malformed("space manager table overruns its object"));
    }
    for (i, &v) in values.iter().enumerate() {
        let at = offset + i * 8;
        block[at..at + 8].copy_from_slice(pod::as_bytes(&apfuse_core::le::I64::new(v)));
    }
    Ok(())
}

fn write_u16_table(block: &mut Block, offset: usize, values: &[u16]) -> Result<()> {
    let end = offset + values.len() * 2;
    if end > block.len() {
        return Err(Error::Malformed("space manager table overruns its object"));
    }
    for (i, &v) in values.iter().enumerate() {
        let at = offset + i * 2;
        block[at..at + 2].copy_from_slice(pod::as_bytes(&apfuse_core::le::U16::new(v)));
    }
    Ok(())
}

#[cfg(test)]
mod queue_tests {
    use super::*;
    use apfuse_core::btree::{BTREE_INFO_LEN, BtreeInfo, Node};

    #[test]
    fn one_node_queue_admits_ghosts_beyond_full_value_capacity() {
        let mut template = Block::zeroed(4096);
        let mut info = BtreeInfo::default();
        info.fixed.node_size = 4096.into();
        info.fixed.key_size = 16.into();
        info.fixed.val_size = 8.into();
        template[4096 - BTREE_INFO_LEN..].copy_from_slice(pod::as_bytes(&info));
        let mut entries: BTreeMap<_, _> = (1..=170).map(|i| ((5, 3 * i), 1)).collect();
        let (nodes, blocks) = build_free_queue(&template, &entries, 5, 4096, 10, 1, || {
            panic!("all ghost entries fit in the root")
        })
        .unwrap();
        assert_eq!((nodes.len(), blocks), (1, 170));
        let root = Node::new(&nodes[0].2, 16, 8).unwrap();
        assert_eq!(root.len(), 170);
        assert_eq!(root.info().unwrap().node_count.get(), 1);
        assert!((0..170).all(|i| root.is_ghost(i) == Some(true)));

        entries.values_mut().for_each(|blocks| *blocks = 2);
        let result = build_free_queue(&template, &entries, 5, 4096, 10, 1, || {
            panic!("refuse an over-limit queue before allocating a child")
        });
        assert!(matches!(result, Err(Error::NoSpace)));
    }

    #[test]
    fn patch_staged_declined_or_failed_preserves_edits_and_opaque() {
        use crate::manage::{FormatOptions, VolumeOptions, format_container};

        struct Mem(std::sync::Mutex<Vec<u8>>);
        impl crate::device::Device for Mem {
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

        let dev = Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 8 * 1024 * 1024])));
        let cx = format_container(
            dev as Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("PatchTest")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let mut txn = cx.begin().expect("begin");
        let paddr = txn.alloc(1).expect("alloc");
        let block = txn.take_block();
        txn.stage(paddr, block).expect("stage");
        let before = txn.edits();

        assert_eq!(txn.patch_staged(paddr, |_| Ok(false)), Some(Ok(false)));
        assert_eq!(
            txn.edits(),
            before,
            "declined patch must not bump txn.edits"
        );
        assert_eq!(
            txn.patch_staged(paddr, |_| Err(Error::NoSpace)),
            Some(Err(Error::NoSpace))
        );
        assert_eq!(txn.edits(), before, "failed patch must not bump txn.edits");

        assert_eq!(txn.patch_staged(paddr, |_| Ok(true)), Some(Ok(true)));
        assert_eq!(
            txn.edits(),
            before + 1,
            "applied patch must bump txn.edits once"
        );
    }

    #[test]
    fn failed_mutations_preserve_edits_enforce_keys_and_resize_bounds() {
        use crate::manage::{FormatOptions, VolumeOptions, format_container};
        use crate::session::{Edit as SessionEdit, Session};
        use apfuse_core::jrec::ino::ROOT_DIR;

        struct Mem(std::sync::Mutex<Vec<u8>>);
        impl crate::device::Device for Mem {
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

        let dev = Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 8 * 1024 * 1024])));
        let cx = format_container(
            Arc::clone(&dev) as Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("TxnGuard")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let mut txn = cx.begin().expect("begin");
        let before = txn.edits();
        let page = vec![0xABu8; txn.block_size()];

        // Failed allocations, bounds checks, missing keys, invalid frees/claims must not bump edits.
        assert!(matches!(txn.alloc(100_000), Err(Error::NoSpace)));
        assert!(matches!(txn.alloc_data(100_000), Err(Error::NoSpace)));
        assert!(matches!(
            txn.write_data(-1, &page, false),
            Err(Error::OutOfBounds { paddr: -1 })
        ));
        assert!(matches!(
            txn.write_data(10, &page, true),
            Err(Error::NeedsKey)
        ));
        assert!(matches!(
            txn.read_data(-1, false),
            Err(Error::OutOfBounds { paddr: -1 })
        ));
        assert!(matches!(txn.read_data(10, true), Err(Error::NeedsKey)));
        assert!(txn.claim(500, 1).is_err());
        assert!(txn.free(-1, 1).is_err());
        assert!(txn.free_owned(-1, 1, 1).is_err());
        assert_eq!(
            txn.edits(),
            before,
            "zero-mutation refusals must leave txn.edits unchanged"
        );

        #[cfg(feature = "encryption")]
        {
            let crypto = crate::device::FileCrypto {
                crypto_id: 1,
                protection_class: 0,
                wrapped_ekwk: &[],
                wrapped_ek: &[],
            };
            assert!(matches!(
                txn.read_file_data(-1, crypto, 0),
                Err(Error::OutOfBounds { paddr: -1 })
            ));
            assert!(matches!(
                txn.read_file_data(0, crypto, u64::MAX),
                Err(Error::Malformed("file crypto offset"))
            ));
            assert!(matches!(
                txn.write_file_data(-1, &page, crypto, 0),
                Err(Error::OutOfBounds { paddr: -1 })
            ));
            assert_eq!(txn.edits(), before);
        }

        // After shrinking via resize_space, write_data must enforce the shrunk block_count.
        let orig_blocks = txn.superblock().block_count.get();
        let shrunk = orig_blocks - 64;
        txn.resize_space(shrunk).expect("shrink");
        let after_resize = txn.edits();
        assert!(matches!(
            txn.write_data(shrunk as Paddr, &page, false),
            Err(Error::OutOfBounds { .. })
        ));
        assert_eq!(txn.edits(), after_resize);
        drop(txn);

        // In a batched Session, a clean NoSpace refusal on a second edit must not break the session.
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let session = Session::open(cx, oid, None, false).expect("session");
        let file = crate::ops::NewFile {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        let created = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, b"keep", file)
            })
            .expect("create keep");
        let err = session.change(SessionEdit::Namespace, |_w, txn| txn.alloc(100_000));
        assert!(matches!(err, Err(Error::NoSpace)));
        assert!(
            !session.is_broken(),
            "clean zero-mutation NoSpace must not poison Session"
        );
        session.sync().expect("sync preserves earlier edit");
        let held = session.read();
        assert!(held.volume().inode(created).expect("inode").is_some());
    }

    #[cfg(feature = "std")]
    #[test]
    fn partial_direct_write_eio_marks_txn_edited_and_poisons_session() {
        use std::sync::atomic::{AtomicBool, Ordering};

        use crate::manage::{FormatOptions, VolumeOptions, format_container};
        use crate::session::{Edit as SessionEdit, Session};

        struct PartialFailDev {
            buf: std::sync::Mutex<Vec<u8>>,
            fail_partial: AtomicBool,
        }
        impl crate::device::Device for PartialFailDev {
            fn size(&self) -> Option<u64> {
                Some(self.buf.lock().unwrap().len() as u64)
            }
            fn read_at(&self, offset: u64, dst: &mut [u8]) -> std::io::Result<()> {
                let s = self.buf.lock().unwrap();
                let o = offset as usize;
                dst.copy_from_slice(&s[o..o + dst.len()]);
                Ok(())
            }
            fn write_at(&self, offset: u64, src: &[u8]) -> std::io::Result<()> {
                let mut s = self.buf.lock().unwrap();
                let o = offset as usize;
                if self.fail_partial.load(Ordering::Acquire) {
                    let prefix = src.len().min(4096);
                    s[o..o + prefix].copy_from_slice(&src[..prefix]);
                    return Err(std::io::Error::other("injected partial write EIO"));
                }
                s[o..o + src.len()].copy_from_slice(src);
                Ok(())
            }
            fn flush(&self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let dev = Arc::new(PartialFailDev {
            buf: std::sync::Mutex::new(vec![0u8; 8 * 1024 * 1024]),
            fail_partial: AtomicBool::new(false),
        });
        let cx = format_container(
            Arc::clone(&dev) as Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("PartialEio")),
                ..FormatOptions::default()
            },
        )
        .expect("format");

        // Direct Transaction check: a partial write_data that fails with EIO
        // must still bump txn.edits() because device bytes were modified.
        let mut txn = cx.begin().expect("begin");
        let target_paddr = txn.alloc_data(16).expect("alloc 64 KiB");
        let direct_payload = vec![0x5Au8; DIRECT_WRITE_MIN];
        let before = txn.edits();
        dev.fail_partial.store(true, Ordering::Release);
        let err = txn.write_data(target_paddr, &direct_payload, false);
        assert!(matches!(err, Err(Error::Io)));
        assert!(
            txn.edits() > before,
            "partial direct write failure must advance txn.edits()"
        );
        let target_off = target_paddr as usize * txn.block_size();
        assert_eq!(
            &dev.buf.lock().unwrap()[target_off..target_off + 4096],
            &direct_payload[..4096],
            "injected fault wrote prefix to device"
        );
        dev.fail_partial.store(false, Ordering::Release);
        drop(txn);

        // Session::change check: when a direct write_data is the FIRST
        // operation in a change and fails mid-write with EIO, Session must
        // treat it as a dirty failure rather than a clean no-op.
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let session = Session::open(cx, oid, None, false).expect("session");
        dev.fail_partial.store(true, Ordering::Release);
        let err = session.change(
            SessionEdit::Write {
                offset: 0,
                len: direct_payload.len(),
            },
            |_w, txn| txn.write_data(target_paddr, &direct_payload, false),
        );
        assert!(matches!(err, Err(Error::Io)));
        assert!(
            session.is_broken(),
            "Session must be poisoned after a direct in-place write fails with EIO"
        );
    }
}
