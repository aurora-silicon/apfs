// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Container mount: checkpoint recovery and object resolution.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::collections::HashMap;
use crate::sync::Arc;

use apfuse_core::checksum;
use apfuse_core::le::U64;
use apfuse_core::nx::{CheckpointMapPhysHeader, CheckpointMapping, NxSuperblock};
use apfuse_core::object::{ObjPhys, ObjType, Oid, Paddr, Xid};
use apfuse_core::omap::{OmapPhys, OmapRecord, OmapVal};
use apfuse_core::pod;
use apfuse_core::{Error, Result};

use crate::block::Block;
use crate::cache::BlockCache;
use crate::device::Device;
#[cfg(feature = "encryption")]
use crate::device::{FileCrypto, KeyedIo};
use crate::tree::{ChildKind, NodeSource};

/// Blocks of metadata to keep resident by default (64 MiB at 4 KiB blocks).
const DEFAULT_CACHE_BLOCKS: usize = 16384;

/// Upper bound on a single ephemeral object. The space manager and reaper run
/// to a few blocks; this leaves generous headroom without letting an on-disk
/// length size an allocation.
const MAX_EPHEMERAL_BYTES: usize = 16 << 20;

/// Upper bound on everything one checkpoint's maps may name, so that a ring
/// full of hostile maps cannot add up to an unbounded reconstruction.
const MAX_EPHEMERAL_TOTAL_BYTES: usize = 64 << 20;

/// Blocks a transaction has written but has not yet published.
///
/// A read through the open transaction finds its work here before going to
/// the device, which is what lets a mount answer from an open transaction
/// instead of publishing a checkpoint for every operation. The lock is
/// uncontended: the session already keeps readers and the writer apart.
///
/// A tree node is staged unsealed: an edit rebuilds one many times in a
/// transaction, and its checksum is computed once, when it is published, for
/// what it then holds. Whatever else is staged at an address afterwards (a
/// bitmap, file data) clears that, so the mark always describes the block
/// staged there now.
///
/// The map is hashed: every node a transaction edits is found in it several
/// times per edit, and the order the commit writes in is only needed once,
/// when it drains the map.
pub struct Staged(crate::sync::RwLock<crate::collections::HashMap<Paddr, StagedBlock>>);

impl Default for Staged {
    fn default() -> Self {
        Self(crate::sync::rwlock(
            crate::collections::HashMap::default(),
            crate::sync::lock_class::STAGED_BLOCKS,
        ))
    }
}

/// A staged block, whether its checksum is still to be computed, and whether
/// it carries raw non-object bytes (such as an allocation bitmap) that must
/// never be inspected as an object header or encrypted at commit.
#[derive(Clone)]
pub struct StagedBlock {
    pub block: Arc<Block>,
    pub unsealed: bool,
    pub raw: bool,
}

/// How a mapped virtual object's integrity is verified when read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeCheck<'a> {
    /// Normal object carrying an `ObjPhys` header and Fletcher-64 checksum.
    Checksum,
    /// Intact sealed volume: `OMAP_VAL_NOHEADER` block verified against SHA-256.
    Sha256(&'a [u8]),
    /// Broken-seal volume: `OMAP_VAL_NOHEADER` block read without hash
    /// verification; the caller still checks B-tree node structure.
    UnverifiedNoHeader,
}

impl Staged {
    #[cfg(feature = "rw")]
    pub(crate) fn fork(&self) -> Self {
        Self(crate::sync::rwlock(
            self.read().clone(),
            crate::sync::lock_class::STAGED_BLOCKS,
        ))
    }

    #[inline]
    fn read(
        &self,
    ) -> crate::sync::RwLockReadGuard<'_, crate::collections::HashMap<Paddr, StagedBlock>> {
        self.0.read().unwrap_or_else(|e| e.into_inner())
    }

    #[inline]
    pub fn get(&self, paddr: Paddr) -> Option<Arc<Block>> {
        self.read().get(&paddr).map(|s| Arc::clone(&s.block))
    }

    /// Stage a block as it is to be written, handing back whatever it
    /// displaced.
    #[inline]
    pub fn put(&self, paddr: Paddr, block: Arc<Block>) -> Option<Arc<Block>> {
        self.insert(paddr, block, false, false)
    }

    /// Stage a tree node whose checksum is computed when it is published.
    #[inline]
    pub fn put_unsealed(&self, paddr: Paddr, block: Arc<Block>) -> Option<Arc<Block>> {
        self.insert(paddr, block, true, false)
    }

    /// Stage a raw metadata block (such as an allocation bitmap) that carries
    /// no APFS object header and must be written in the clear even on an
    /// encrypted container.
    #[inline]
    pub fn put_raw(&self, paddr: Paddr, block: Arc<Block>) -> Option<Arc<Block>> {
        self.insert(paddr, block, false, true)
    }

    /// Remove a staged block, returning it if it was present.
    #[cfg(feature = "rw")]
    #[inline]
    pub fn remove(&self, paddr: Paddr) -> Option<Arc<Block>> {
        self.0
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&paddr)
            .map(|s| s.block)
    }

    /// Change a staged block where it lies, when nothing else holds it: when
    /// `f` reports a write (`Ok(true)`), the node is marked to be sealed again
    /// at the commit. A block someone still reads — a reader mid-lookup, a
    /// branch of the transaction — is left alone, and `None` says to stage a
    /// changed copy instead.
    #[cfg(feature = "rw")]
    pub(crate) fn patch(
        &self,
        paddr: Paddr,
        f: impl FnOnce(&mut Block) -> Result<bool>,
    ) -> Option<Result<bool>> {
        let mut map = self.0.write().unwrap_or_else(|e| e.into_inner());
        let staged = map.get_mut(&paddr)?;
        let block = Arc::get_mut(&mut staged.block)?;
        let out = f(block);
        if matches!(out, Ok(true)) {
            staged.unsealed = true;
        }
        Some(out)
    }

    fn insert(
        &self,
        paddr: Paddr,
        block: Arc<Block>,
        unsealed: bool,
        raw: bool,
    ) -> Option<Arc<Block>> {
        self.0
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                paddr,
                StagedBlock {
                    block,
                    unsealed,
                    raw,
                },
            )
            .map(|s| s.block)
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.read().len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Everything staged, in address order, which is the order it is written.
    pub fn drain(&self) -> Vec<(Paddr, StagedBlock)> {
        let mut entries: Vec<(Paddr, StagedBlock)> =
            core::mem::take(&mut *self.0.write().unwrap_or_else(|e| e.into_inner()))
                .into_iter()
                .collect();
        apfuse_core::sort::heapsort_by_key(&mut entries, |(paddr, _)| *paddr);
        entries
    }
}

/// Confirm a block holds the kind of object the caller asked for.
fn check_type(paddr: Paddr, block: &Block, expect: ObjType) -> Result<()> {
    let hdr = pod::read::<ObjPhys>(block).ok_or(Error::Io)?;
    if expect != ObjType::INVALID && hdr.kind() != expect {
        return Err(Error::WrongType {
            paddr,
            expected: expect,
            found: hdr.kind(),
        });
    }
    Ok(())
}

/// An object reconstructed from the checkpoint data area, with the identity
/// its checkpoint map recorded so it can be republished unchanged.
struct EphemeralObject {
    ty: u32,
    subtype: u32,
    fs_oid: Oid,
    data: Arc<Block>,
}

/// A mounted object map.
///
/// The root node and its tree description are pinned, and resolutions are
/// memoised: every virtual object fetch goes through here, so re-reading and
/// re-parsing the root each time would dominate the walk.
#[derive(Clone)]
pub struct Omap(Arc<OmapInner>);

struct OmapInner {
    phys: OmapPhys,
    root_paddr: Paddr,
    root: Arc<Block>,
    cache: OmapCache,
}

impl Omap {
    #[inline]
    pub fn phys(&self) -> &OmapPhys {
        &self.0.phys
    }
    #[inline]
    pub fn root_addr(&self) -> Paddr {
        self.0.root_paddr
    }
    #[inline]
    pub fn root_block(&self) -> &Arc<Block> {
        &self.0.root
    }
}

impl core::fmt::Debug for Omap {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Omap")
            .field("root", &self.0.root_paddr)
            .finish()
    }
}

/// Direct-mapped memo of `(oid, xid) -> OmapRecord`, live mappings only.
///
/// A mounted transaction never changes, so entries need no invalidation. The
/// table is sized to cover the interior of a large volume's map; a miss just
/// walks the tree as before.
struct OmapCache {
    /// Each shard's table is made when the first entry goes into it: a map
    /// is loaded for every checkpoint and every transaction, and most of its
    /// shards are never touched by the few lookups one fsync makes.
    shards: Box<[OmapShard]>,
    mask: usize,
    per_shard_mask: usize,
}

/// One shard's table, made when its first entry goes in.
type OmapShard = crate::sync::Mutex<Option<Box<[OmapEntry]>>>;

/// One remembered mapping. All zeros is an empty slot (`valid` false), so a
/// table starts as zeroed memory.
#[derive(Clone, Copy)]
#[repr(C)]
struct OmapEntry {
    oid: Oid,
    xid: Xid,
    record: OmapRecord,
    valid: bool,
}

impl OmapCache {
    const SHARDS: usize = 16;
    const PER_SHARD: usize = 512;

    fn new() -> Self {
        let shards = (0..Self::SHARDS)
            .map(|_| crate::sync::mutex(None, crate::sync::lock_class::OMAP_SHARD))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            mask: shards.len() - 1,
            per_shard_mask: Self::PER_SHARD - 1,
            shards,
        }
    }

    fn table() -> Box<[OmapEntry]> {
        let mut table = Vec::<OmapEntry>::with_capacity(Self::PER_SHARD);
        // SAFETY: the vector has room for PER_SHARD entries, and every field
        // of an entry is an integer, a little-endian integer wrapper or a
        // bool, for all of which zero is a valid value; an all-zero entry is
        // an empty slot. Zeroing is one memset rather than an entry at a time.
        unsafe {
            core::ptr::write_bytes(table.as_mut_ptr(), 0, Self::PER_SHARD);
            table.set_len(Self::PER_SHARD);
        }
        table.into_boxed_slice()
    }

    #[inline]
    fn slot(&self, oid: Oid) -> (usize, usize) {
        let h = oid.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        (
            ((h >> 48) as usize) & self.mask,
            (h >> 20) as usize & self.per_shard_mask,
        )
    }

    fn get(&self, oid: Oid, xid: Xid) -> Option<OmapRecord> {
        let (s, i) = self.slot(oid);
        let guard = self.shards[s].lock().ok()?;
        let e = guard.as_ref()?[i];
        (e.valid && e.oid == oid && e.xid == xid).then_some(e.record)
    }

    fn put(&self, oid: Oid, xid: Xid, record: OmapRecord) {
        let (s, i) = self.slot(oid);
        if let Ok(mut guard) = self.shards[s].lock() {
            guard.get_or_insert_with(Self::table)[i] = OmapEntry {
                oid,
                xid,
                record,
                valid: true,
            };
        }
    }
}

pub struct Container {
    dev: Arc<dyn Device>,
    cache: Arc<BlockCache>,
    block_size: usize,
    /// Cached from the superblock; every block address is bounded by it.
    block_count: u64,
    /// Boxed: at ~1.4 KiB it would dominate every mount and commit frame if
    /// moved by value on a kernel stack.
    nxsb: Box<NxSuperblock>,
    xid: Xid,
    /// Ephemeral objects reconstructed from the checkpoint data area.
    ephemeral: Arc<HashMap<Oid, EphemeralObject>>,
    /// The key a volume's own blocks are encrypted with, once a password has
    /// been given. The container's own objects are never encrypted, so this
    /// is only consulted for a block that does not read as it stands.
    #[cfg(feature = "encryption")]
    key: Option<Arc<apfuse_crypto::Xts>>,
    /// What holds the key instead, when the engine is not to: the Secure
    /// Enclave and the controller, or a kernel's crypto layer.
    #[cfg(feature = "encryption")]
    keyed: Option<Arc<dyn KeyedIo>>,
    /// Loaded once the checkpoint has been recovered.
    omap: Option<Omap>,
    /// Secondary (tier-2) device and redirect overlays for a Fusion container.
    fusion: Option<Arc<crate::fusion::FusionState>>,
}

/// Read the copy of the container superblock in block zero, and say whether
/// its checksum is right. Without that, it is no more than a hint.
fn probe_block0(dev: &dyn Device) -> Result<(Box<NxSuperblock>, usize, bool)> {
    let mut probe = Block::zeroed(4096);
    dev.read_at(0, &mut probe).map_err(|_| Error::Io)?;
    let head = pod::read::<NxSuperblock>(&probe).ok_or(Error::Io)?;
    if !head.is_valid_magic() {
        return Err(Error::BadMagic {
            expected: apfuse_core::nx::NX_MAGIC,
            found: head.magic.get(),
        });
    }
    let block_size = head.block_size.get() as usize;
    if !(4096..=65536).contains(&block_size) || !block_size.is_power_of_two() {
        return Err(Error::Malformed("container block size out of range"));
    }
    if block_size != probe.len() {
        probe = Block::zeroed(block_size);
        dev.read_at(0, &mut probe).map_err(|_| Error::Io)?;
    }
    let head = pod::read::<NxSuperblock>(&probe).ok_or(Error::Io)?;
    Ok((pod::boxed(head), block_size, checksum::verify(&probe)))
}

impl Container {
    /// Mount the newest complete checkpoint in the container.
    pub fn open(dev: Arc<dyn Device>) -> Result<Self> {
        let (head, block_size, whole) = probe_block0(&*dev)?;
        // Block zero only says where the checkpoints are. A power cut can leave
        // half of it written, or it can go bad, while they are intact. It is
        // then used to find them, and nothing else: the superblock chosen has
        // a checksum of its own, and repeats the identifier and the position
        // that led to it. When that finds nothing, block zero is the reason.
        let blame = |e| match e {
            Error::Malformed(_) if !whole => Error::Checksum { paddr: 0 },
            e => e,
        };
        // Trust the device over the superblock: every block address is bounded
        // by this, and a claim larger than the device is a corrupt image.
        if !head.valid_geometry(block_size, dev.size()) {
            return Err(blame(Error::Malformed("invalid container geometry")));
        }

        let block_count = head.block_count.get();
        let xid = head.o.xid.get();
        let mut cx = Self {
            dev,
            cache: Arc::new(BlockCache::new(DEFAULT_CACHE_BLOCKS)),
            block_size,
            block_count,
            nxsb: head,
            xid,
            ephemeral: Arc::new(HashMap::new()),
            #[cfg(feature = "encryption")]
            key: None,
            #[cfg(feature = "encryption")]
            keyed: None,
            omap: None,
            fusion: None,
        };

        let (nxsb, desc_index, desc_len) = cx.latest_checkpoint().map_err(blame)?;
        cx.block_count = nxsb.block_count.get();
        cx.xid = nxsb.o.xid.get();
        cx.nxsb = nxsb;

        let unsupported = cx.nxsb.unsupported_incompat();
        if unsupported != 0 {
            return Err(Error::Unsupported {
                feature: "container incompatible",
                bits: unsupported,
            });
        }

        cx.load_ephemeral(desc_index, desc_len)?;
        cx.omap = Some(cx.load_omap(cx.nxsb.omap_oid.get() as Paddr)?);
        Ok(cx)
    }

    /// Mount a two-tier Fusion container from its main (tier-1 / SSD) and
    /// secondary (tier-2 / HDD) physical stores, in either order.
    ///
    /// The two stores are paired via `nx_uuid` and `nx_fusion_uuid` (the MSB
    /// of byte 0 distinguishes tier 1 from tier 2). Once the checkpoint and
    /// ephemeral state are recovered from tier 1, the Fusion middle tree and
    /// write-back cache list are loaded so every subsequent metadata or data
    /// read resolves tier-2 addresses through WBC -> middle tree -> tier 2.
    pub fn open_fusion(dev_a: Arc<dyn Device>, dev_b: Arc<dyn Device>) -> Result<Self> {
        let (sb_a, bs_a, whole_a) = probe_block0(&*dev_a)?;
        let (sb_b, bs_b, whole_b) = probe_block0(&*dev_b)?;
        // The second device has no checkpoints to compare its copy with.
        if !whole_a || !whole_b {
            return Err(Error::Checksum { paddr: 0 });
        }
        if !sb_a.is_fusion() || !sb_b.is_fusion() {
            return Err(Error::Malformed("container is not a Fusion container"));
        }
        if bs_a != bs_b || sb_a.uuid != sb_b.uuid {
            return Err(Error::Malformed(
                "Fusion devices do not belong to the same container",
            ));
        }
        let (main_dev, main_sb, tier2_dev, tier2_sb) =
            if apfuse_core::fusion::uuids_pair(&sb_a.fusion_uuid, &sb_b.fusion_uuid) {
                (dev_a, sb_a, dev_b, sb_b)
            } else if apfuse_core::fusion::uuids_pair(&sb_b.fusion_uuid, &sb_a.fusion_uuid) {
                (dev_b, sb_b, dev_a, sb_a)
            } else {
                return Err(Error::Malformed("devices do not form a Fusion UUID pair"));
            };
        let block_size = bs_a;
        if !main_sb.valid_geometry(block_size, main_dev.size()) {
            return Err(Error::Malformed("invalid Fusion main container geometry"));
        }
        if !apfuse_core::fusion::valid_tier2_superblock(&tier2_sb, &main_sb, tier2_dev.size()) {
            return Err(Error::Malformed("invalid Fusion tier-2 container geometry"));
        }
        let tier2_blocks = tier2_sb.block_count.get();
        let tier2_size = tier2_dev.size();

        let block_count = main_sb.block_count.get();
        let xid = main_sb.o.xid.get();
        let mut cx = Self {
            dev: main_dev,
            cache: Arc::new(BlockCache::new(DEFAULT_CACHE_BLOCKS)),
            block_size,
            block_count,
            nxsb: main_sb,
            xid,
            ephemeral: Arc::new(HashMap::new()),
            #[cfg(feature = "encryption")]
            key: None,
            #[cfg(feature = "encryption")]
            keyed: None,
            omap: None,
            // Keep `fusion` unset until checkpoint, ephemeral, middle-tree, and
            // WBC metadata are loaded from tier 1 so no pre-redirect tier-2
            // block can ever enter `cx.cache`.
            fusion: None,
        };

        let (nxsb, desc_index, desc_len) = cx.latest_checkpoint()?;
        cx.block_count = nxsb.block_count.get();
        cx.xid = nxsb.o.xid.get();
        cx.nxsb = nxsb;

        let unsupported = cx.nxsb.unsupported_incompat();
        if unsupported != 0 {
            return Err(Error::Unsupported {
                feature: "container incompatible",
                bits: unsupported,
            });
        }
        if !apfuse_core::fusion::valid_tier2_superblock(&tier2_sb, &cx.nxsb, tier2_size) {
            return Err(Error::Malformed(
                "Fusion checkpoint disagrees with tier-2 store",
            ));
        }

        cx.load_ephemeral(desc_index, desc_len)?;
        let redirects = crate::fusion::load_redirects(&cx, tier2_blocks)?;
        cx.fusion = Some(Arc::new(crate::fusion::FusionState::with_redirects(
            tier2_dev,
            tier2_blocks,
            block_size as u64,
            redirects,
        )));
        cx.omap = Some(cx.load_omap(cx.nxsb.omap_oid.get() as Paddr)?);
        Ok(cx)
    }

    #[inline]
    pub fn block_size(&self) -> usize {
        self.block_size
    }
    /// The container's shared metadata block cache.
    #[inline]
    pub fn cache(&self) -> &Arc<BlockCache> {
        &self.cache
    }
    #[inline]
    pub fn superblock(&self) -> &NxSuperblock {
        &self.nxsb
    }
    /// Total blocks in the container's main store; every main-tier address is
    /// bounded by this before it is used.
    #[inline]
    pub fn block_count(&self) -> u64 {
        self.block_count
    }
    /// Total blocks on the secondary (tier-2) Fusion store, or zero if none.
    #[inline]
    pub fn tier2_block_count(&self) -> u64 {
        self.fusion.as_ref().map_or(0, |f| f.tier2_blocks())
    }
    /// Whether this container is a Fusion container (either declared in its
    /// superblock or mounted with a secondary tier-2 store).
    #[inline]
    pub fn is_fusion(&self) -> bool {
        self.fusion.is_some() || self.nxsb.is_fusion()
    }
    /// Number of active tier-2 -> tier-1 Fusion redirect intervals loaded.
    #[inline]
    pub fn fusion_redirect_count(&self) -> usize {
        self.fusion.as_ref().map_or(0, |f| f.redirect_count())
    }
    /// Address bounds covering tier 1 and, when mounted as a two-tier Fusion
    /// container, tier 2.
    #[inline]
    pub fn address_bounds(&self) -> apfuse_core::fusion::AddressBounds {
        apfuse_core::fusion::AddressBounds::fusion(
            self.block_size as u64,
            self.block_count,
            self.tier2_block_count(),
        )
    }
    #[inline]
    pub fn xid(&self) -> Xid {
        self.xid
    }
    #[inline]
    pub fn omap(&self) -> &Omap {
        self.omap.as_ref().expect("container map loaded at mount")
    }
    #[inline]
    pub fn device(&self) -> &Arc<dyn Device> {
        &self.dev
    }

    /// Take the key a volume's blocks are encrypted with.
    ///
    /// Encrypted or not, a block is read the same way; the difference is that
    /// one that does not check out is tried again through the cipher before
    /// being called corrupt. Nothing else in the driver has to know.
    #[cfg(feature = "encryption")]
    pub fn unlock(&mut self, key: apfuse_crypto::Xts) {
        self.key = Some(Arc::new(key));
        self.keyed = None;
        self.cache.clear();
    }

    #[cfg(feature = "encryption")]
    pub fn unlock_external(&mut self, reader: Arc<dyn KeyedIo>) {
        self.key = None;
        self.keyed = Some(reader);
        self.cache.clear();
    }

    /// Whether a key has been given for this container's volumes.
    #[inline]
    pub fn is_unlocked(&self) -> bool {
        #[cfg(feature = "encryption")]
        {
            self.key.is_some() || self.keyed.is_some()
        }
        // A build without the cipher never holds a key; an encrypted volume is
        // refused at mount rather than read wrongly.
        #[cfg(not(feature = "encryption"))]
        {
            false
        }
    }

    /// Blocks are numbered for the cipher in 512-byte units from the start of
    /// the device, which is how the keybags are numbered too.
    #[cfg(feature = "encryption")]
    #[inline]
    fn tweak_of(&self, paddr: Paddr) -> u64 {
        paddr as u64 * (self.block_size / apfuse_crypto::xts::UNIT) as u64
    }

    /// Decrypt a block that did not read as it stands, if a key was given.
    #[cfg(not(feature = "encryption"))]
    fn decrypted(&self, _paddr: Paddr, _block: &Block) -> Option<Block> {
        // No cipher linked in: a block that does not checksum is corrupt, not
        // encrypted, and saying so is the whole of this function.
        None
    }

    #[cfg(feature = "encryption")]
    fn decrypted(&self, paddr: Paddr, block: &Block) -> Option<Block> {
        let plain = match &self.key {
            // The software cipher has the ciphertext already.
            Some(key) => {
                let mut plain = block.clone();
                key.decrypt(&mut plain, self.tweak_of(paddr));
                plain
            }
            None => self.deciphered(paddr).ok()?,
        };
        checksum::verify(&plain).then_some(plain)
    }

    /// A block as the volume's cipher reads it.
    #[cfg(feature = "encryption")]
    fn deciphered(&self, paddr: Paddr) -> Result<Block> {
        let Some(reader) = &self.keyed else {
            let key = self.key.as_ref().ok_or(Error::NeedsKey)?;
            let mut plain = self.fetch(paddr)?;
            key.decrypt(&mut plain, self.tweak_of(paddr));
            return Ok(plain);
        };
        if self.fusion.is_some() {
            return Err(Error::Unsupported {
                feature: "external key on a Fusion container",
                bits: 0,
            });
        }
        if paddr < 0 || paddr as u64 >= self.block_count {
            return Err(Error::OutOfBounds { paddr });
        }
        let mut plain = Block::zeroed(self.block_size);
        reader
            .read_block(paddr as u64, self.block_size, &mut plain)
            .map_err(|_| Error::Io)?;
        Ok(plain)
    }

    /// Read a block straight from the device, bypassing the cache.
    pub(crate) fn fetch(&self, paddr: Paddr) -> Result<Block> {
        if paddr < 0 {
            return Err(Error::OutOfBounds { paddr });
        }
        let uaddr = paddr as u64;
        if let Some(fusion) = &self.fusion
            && let Some(local) = apfuse_core::fusion::tier2_local_block(uaddr, self.block_size as u64)
        {
            if local >= fusion.tier2_blocks() {
                return Err(Error::OutOfBounds { paddr });
            }
            let off = local
                .checked_mul(self.block_size as u64)
                .ok_or(Error::OutOfBounds { paddr })?;
            let mut block = Block::zeroed(self.block_size);
            fusion.read_tier2_bytes(&*self.dev, off, &mut block)?;
            return Ok(block);
        }
        if uaddr >= self.block_count {
            return Err(Error::OutOfBounds { paddr });
        }
        let off = uaddr
            .checked_mul(self.block_size as u64)
            .ok_or(Error::OutOfBounds { paddr })?;
        let mut block = Block::zeroed(self.block_size);
        self.dev.read_at(off, &mut block).map_err(|_| Error::Io)?;
        Ok(block)
    }

    fn check_data_range(&self, at: u64, len: usize) -> Result<()> {
        if self.address_bounds().contains_bytes(at, len as u64) {
            return Ok(());
        }
        Err(Error::OutOfBounds {
            paddr: (at / self.block_size as u64) as Paddr,
        })
    }

    /// Read a run of file data at byte offset `at`, with an open transaction's
    /// `staged` blocks in place of the device's.
    #[cfg(not(feature = "encryption"))]
    pub fn read_data(
        &self,
        staged: Option<&Staged>,
        at: u64,
        buf: &mut [u8],
        _encrypted: bool,
    ) -> Result<()> {
        self.check_data_range(at, buf.len())?;
        // No cipher linked in, so there is nothing this could decrypt: an
        // encrypted volume is refused at mount and never reaches here.
        self.read_data_plain(staged, at, buf)
    }

    /// Read a run of file data at byte offset `at`, with an open transaction's
    /// `staged` blocks in place of the device's, through the volume's cipher
    /// when `encrypted`. A volume read through a hardware key never has any
    /// staged: nothing writes to one.
    #[cfg(feature = "encryption")]
    pub fn read_data(
        &self,
        staged: Option<&Staged>,
        at: u64,
        buf: &mut [u8],
        encrypted: bool,
    ) -> Result<()> {
        self.check_data_range(at, buf.len())?;
        if encrypted && let Some(reader) = &self.keyed {
            if self.fusion.is_some() {
                return Err(Error::Unsupported {
                    feature: "external key on a Fusion container",
                    bits: 0,
                });
            }
            let bs = self.block_size as u64;
            let from = at / bs * bs;
            let to = at
                .checked_add(buf.len() as u64)
                .ok_or(Error::OutOfBounds { paddr: i64::MAX })?
                .next_multiple_of(bs);
            let mut block = Block::zeroed(self.block_size);
            let mut pos = 0usize;
            for i in 0..((to - from) / bs) {
                reader
                    .read_block(from / bs + i, self.block_size, &mut block)
                    .map_err(|_| Error::Io)?;
                let blk_start = from + i * bs;
                let copy_from = at.max(blk_start) - blk_start;
                let copy_to = (at + buf.len() as u64).min(blk_start + bs) - blk_start;
                let n = (copy_to - copy_from) as usize;
                buf[pos..pos + n]
                    .copy_from_slice(&block[copy_from as usize..copy_to as usize]);
                pos += n;
            }
            return Ok(());
        }
        let key = match self.key.as_ref().filter(|_| encrypted) {
            Some(key) => key,
            // The cipher belongs to the volume, not to the container: an
            // unencrypted volume alongside an encrypted one is read as it lies.
            None => return self.read_data_plain(staged, at, buf),
        };
        // File data has no checksum to tell plain from encrypted, so on an
        // unlocked volume it always goes through the cipher — and the cipher
        // works in whole units of 512 bytes, numbered from the start of the
        // device, so a read that does not line up with one is widened to the
        // units around it.
        let unit = apfuse_crypto::xts::UNIT as u64;
        let from = at / unit * unit;
        let to = (at + buf.len() as u64).next_multiple_of(unit);
        let mut whole = vec![0u8; (to - from) as usize];
        self.read_data_plain(staged, from, &mut whole)?;
        key.decrypt(&mut whole, from / unit);
        let skip = (at - from) as usize;
        buf.copy_from_slice(&whole[skip..skip + buf.len()]);
        Ok(())
    }

    #[cfg(feature = "encryption")]
    pub(crate) fn read_file_data(
        &self,
        at: u64,
        logical: u64,
        crypto: FileCrypto<'_>,
        buf: &mut [u8],
    ) -> Result<()> {
        self.check_data_range(at, buf.len())?;
        if self.fusion.is_some() {
            return Err(Error::Unsupported {
                feature: "external key on a Fusion container",
                bits: 0,
            });
        }
        let reader = self.keyed.as_ref().ok_or(Error::NeedsKey)?;
        let bs = self.block_size as u64;
        let from = at / bs * bs;
        let logical_from = logical
            .checked_sub(at - from)
            .ok_or(Error::Malformed("file crypto offset"))?;
        if !logical_from.is_multiple_of(bs) {
            return Err(Error::Malformed("unaligned file crypto offset"));
        }
        let to = at
            .checked_add(buf.len() as u64)
            .ok_or(Error::OutOfBounds { paddr: i64::MAX })?
            .next_multiple_of(bs);
        let mut block = Block::zeroed(self.block_size);
        let mut pos = 0usize;
        for i in 0..((to - from) / bs) {
            reader
                .read_file_block(
                    crypto,
                    from / bs + i,
                    logical_from / bs + i,
                    self.block_size,
                    &mut block,
                )
                .map_err(|_| Error::Io)?;
            let blk_start = from + i * bs;
            let copy_from = at.max(blk_start) - blk_start;
            let copy_to = (at + buf.len() as u64).min(blk_start + bs) - blk_start;
            let n = (copy_to - copy_from) as usize;
            buf[pos..pos + n]
                .copy_from_slice(&block[copy_from as usize..copy_to as usize]);
            pos += n;
        }
        Ok(())
    }

    #[cfg(feature = "encryption")]
    pub(crate) fn read_volume_data(
        &self,
        staged: Option<&Staged>,
        at: u64,
        crypto_at: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        self.check_data_range(at, buf.len())?;
        if let Some(reader) = &self.keyed {
            if self.fusion.is_some() {
                return Err(Error::Unsupported {
                    feature: "external key on a Fusion container",
                    bits: 0,
                });
            }
            let bs = self.block_size as u64;
            let from = at / bs * bs;
            let crypto_from = crypto_at
                .checked_sub(at - from)
                .ok_or(Error::Malformed("volume crypto offset"))?;
            if !crypto_from.is_multiple_of(bs) {
                return Err(Error::Malformed("unaligned volume crypto offset"));
            }
            let to = at
                .checked_add(buf.len() as u64)
                .ok_or(Error::OutOfBounds { paddr: i64::MAX })?
                .next_multiple_of(bs);
            let mut block = Block::zeroed(self.block_size);
            let mut pos = 0usize;
            for i in 0..((to - from) / bs) {
                reader
                    .read_volume_block(
                        from / bs + i,
                        crypto_from / bs + i,
                        self.block_size,
                        &mut block,
                    )
                    .map_err(|_| Error::Io)?;
                let blk_start = from + i * bs;
                let copy_from = at.max(blk_start) - blk_start;
                let copy_to = (at + buf.len() as u64).min(blk_start + bs) - blk_start;
                let n = (copy_to - copy_from) as usize;
                buf[pos..pos + n]
                    .copy_from_slice(&block[copy_from as usize..copy_to as usize]);
                pos += n;
            }
            return Ok(());
        }
        let key = self.key.as_ref().ok_or(Error::NeedsKey)?;
        let unit = apfuse_crypto::xts::UNIT as u64;
        let from = at / unit * unit;
        let crypto_from = crypto_at
            .checked_sub(at - from)
            .ok_or(Error::Malformed("volume crypto offset"))?;
        if !crypto_from.is_multiple_of(unit) {
            return Err(Error::Malformed("unaligned volume crypto offset"));
        }
        let to = at
            .checked_add(buf.len() as u64)
            .ok_or(Error::OutOfBounds { paddr: i64::MAX })?
            .next_multiple_of(unit);
        let mut whole = vec![0u8; (to - from) as usize];
        self.read_data_plain(staged, from, &mut whole)?;
        key.decrypt(&mut whole, crypto_from / unit);
        let skip = (at - from) as usize;
        buf.copy_from_slice(&whole[skip..skip + buf.len()]);
        Ok(())
    }

    /// Read a run of file data as it lies.
    ///
    /// File contents never go through the block cache — a large read would
    /// evict the metadata that finding it depends on — so this is the one
    /// place an open transaction's blocks have to be spliced in by hand.
    /// Without any staged, it is the device read it was always going to be.
    fn read_data_plain(&self, staged: Option<&Staged>, at: u64, buf: &mut [u8]) -> Result<()> {
        if let Some(fusion) = &self.fusion
            && let Some(local) = apfuse_core::fusion::tier2_local_byte_addr(at)
        {
            return fusion.read_tier2_bytes(&*self.dev, local, buf);
        }
        let Some(staged) = staged else {
            return self.dev.read_at(at, buf).map_err(|_| Error::Io);
        };
        let bs = self.block_size as u64;
        let mut done = 0usize;
        while done < buf.len() {
            let off = at + done as u64;
            let paddr = (off / bs) as Paddr;
            let within = (off % bs) as usize;
            let n = (self.block_size - within).min(buf.len() - done);
            match staged.get(paddr) {
                Some(b) => buf[done..done + n].copy_from_slice(&b[within..within + n]),
                None => {
                    // Take the whole run of blocks nothing has staged in one
                    // read rather than one at a time.
                    let mut span = n;
                    while done + span < buf.len()
                        && staged.get(((off + span as u64) / bs) as Paddr).is_none()
                    {
                        span += (self.block_size).min(buf.len() - done - span);
                    }
                    self.dev
                        .read_at(off, &mut buf[done..done + span])
                        .map_err(|_| Error::Io)?;
                    done += span;
                    continue;
                }
            }
            done += n;
        }
        Ok(())
    }

    /// Read a block without checking its integrity.
    ///
    /// Only for objects that carry no checksum of their own: blocks flagged
    /// `OMAP_VAL_NOHEADER`, and the pieces of a multi-block ephemeral object,
    /// whose checksum covers the assembled whole.
    pub fn read(&self, paddr: Paddr) -> Result<Arc<Block>> {
        if let Some((b, _)) = self.cache.get(paddr as u64) {
            return Ok(b);
        }
        let block = Arc::new(self.fetch(paddr)?);
        self.cache.insert(paddr as u64, Arc::clone(&block), false);
        Ok(block)
    }

    /// The key a volume's blocks take, for a caller writing them.
    #[cfg(feature = "encryption")]
    #[inline]
    pub fn volume_key(&self) -> Option<&Arc<apfuse_crypto::Xts>> {
        self.key.as_ref()
    }

    #[cfg(all(feature = "encryption", any(feature = "rw", feature = "std")))]
    #[inline]
    pub(crate) fn has_external_key(&self) -> bool {
        self.keyed.is_some()
    }

    /// A build without the cipher holds no key, here or anywhere else.
    #[cfg(all(not(feature = "encryption"), feature = "rw"))]
    #[inline]
    pub(crate) fn has_external_key(&self) -> bool {
        false
    }

    #[cfg(all(not(feature = "encryption"), feature = "rw"))]
    #[inline]
    pub(crate) fn keyed_writer(&self) -> Option<&Arc<dyn crate::device::KeyedIo>> {
        None
    }

    #[cfg(all(not(feature = "encryption"), feature = "rw"))]
    pub(crate) fn write_keyed(&self, paddr: Paddr, _: &[u8]) -> Result<()> {
        Err(Error::OutOfBounds { paddr })
    }

    /// What writes through a key held elsewhere, when one does and can.
    #[cfg(all(feature = "encryption", feature = "rw"))]
    #[inline]
    pub(crate) fn keyed_writer(&self) -> Option<&Arc<dyn KeyedIo>> {
        self.keyed.as_ref().filter(|k| k.writes())
    }

    /// Write whole blocks from `paddr` through the volume's key held
    /// elsewhere, each under its own block's tweak: an encrypted node, or a
    /// run of file data, which APFS numbers by where it sits.
    #[cfg(all(feature = "encryption", feature = "rw"))]
    pub(crate) fn write_keyed(&self, paddr: Paddr, buf: &[u8]) -> Result<()> {
        let keyed = self.keyed_writer().ok_or(Error::NeedsKey)?;
        let blocks = (buf.len() as u64).div_ceil(self.block_size as u64);
        if paddr < 0 || (paddr as u64).saturating_add(blocks) > self.block_count {
            return Err(Error::OutOfBounds { paddr });
        }
        let res = keyed
            .write_volume_blocks(paddr as u64, paddr as u64, buf)
            .map_err(|_| Error::Io);
        for i in 0..blocks {
            self.invalidate(paddr + i as Paddr);
        }
        res
    }

    /// Whether keys for new files can be made, which writing a volume with a
    /// key for each file needs.
    #[cfg(feature = "rw")]
    pub(crate) fn makes_file_keys(&self) -> bool {
        #[cfg(feature = "encryption")]
        {
            self.file_key_maker().is_some()
        }
        #[cfg(not(feature = "encryption"))]
        {
            false
        }
    }

    /// What makes keys for new files, on a volume with a key for each file,
    /// when what holds the keys can.
    #[cfg(all(feature = "encryption", feature = "rw"))]
    #[inline]
    pub(crate) fn file_key_maker(&self) -> Option<&Arc<dyn KeyedIo>> {
        self.keyed.as_ref().filter(|k| k.makes_file_keys())
    }

    /// A key for a new file, named `crypto_id`, of protection class `class`.
    #[cfg(all(feature = "encryption", feature = "rw"))]
    #[allow(dead_code)]
    pub(crate) fn new_file_key(&self, class: u32, crypto_id: u64) -> Result<crate::device::NewFileKey> {
        let maker = self.file_key_maker().ok_or(Error::NeedsKey)?;
        maker.new_file_key(class, crypto_id).map_err(|_| Error::Io)
    }

    /// Write whole blocks from `paddr` through a file's own key, the first
    /// under the tweak of the file's block `tweak`.
    #[cfg(all(feature = "encryption", feature = "rw"))]
    pub(crate) fn write_file_keyed(
        &self,
        crypto: FileCrypto<'_>,
        paddr: Paddr,
        tweak: u64,
        buf: &[u8],
    ) -> Result<()> {
        let maker = self.file_key_maker().ok_or(Error::NeedsKey)?;
        let blocks = (buf.len() as u64).div_ceil(self.block_size as u64);
        if paddr < 0 || (paddr as u64).saturating_add(blocks) > self.block_count {
            return Err(Error::OutOfBounds { paddr });
        }
        let res = maker
            .write_file_blocks(crypto, paddr as u64, tweak, buf)
            .map_err(|_| Error::Io);
        for i in 0..blocks {
            self.invalidate(paddr + i as Paddr);
        }
        res
    }

    /// Where a block sits, counted the way the cipher numbers things.
    #[cfg(feature = "encryption")]
    #[inline]
    pub fn block_tweak(&self, paddr: Paddr) -> u64 {
        self.tweak_of(paddr)
    }

    /// Read a block, checking its checksum the first time it is seen and its
    /// object type on every use.
    ///
    /// Verifying on the miss path is what makes a cached metadata read cheap:
    /// Fletcher-64 over a 4 KiB block costs about forty times as much as the
    /// cache lookup that avoids it.
    pub fn read_checked(&self, paddr: Paddr, expect: ObjType) -> Result<Arc<Block>> {
        let block = match self.cache.get(paddr as u64) {
            Some((b, true)) => b,
            Some((b, false)) => {
                if !checksum::verify(&b) {
                    let plain = self.decrypted(paddr, &b).ok_or_else(|| {
                        self.cache.invalidate(paddr as u64);
                        Error::Checksum { paddr }
                    })?;
                    let plain = Arc::new(plain);
                    self.cache.insert(paddr as u64, Arc::clone(&plain), true);
                    return check_type(paddr, &plain, expect).map(|()| plain);
                }
                self.cache.mark_verified(paddr as u64, &b);
                b
            }
            None => {
                let mut block = self.fetch(paddr)?;
                if !checksum::verify(&block) {
                    block = self
                        .decrypted(paddr, &block)
                        .ok_or(Error::Checksum { paddr })?;
                }
                let block = Arc::new(block);
                self.cache.insert(paddr as u64, Arc::clone(&block), true);
                block
            }
        };
        check_type(paddr, &block, expect)?;
        Ok(block)
    }

    /// Read an object the object map described.
    ///
    /// Objects flagged `OMAP_VAL_NOHEADER` reserve their thirty-two header
    /// bytes but leave them zeroed, so there is no checksum or type to check.
    /// An intact sealed volume covers those nodes with `NodeCheck::Sha256`; a
    /// volume whose seal APFS marked broken reads them with
    /// `NodeCheck::UnverifiedNoHeader` and validates only their node layout.
    /// An object flagged `OMAP_VAL_ENCRYPTED` is read through the volume's
    /// cipher once a key has been given, and every other object as it lies.
    pub fn read_mapped(
        &self,
        val: &OmapVal,
        expect: ObjType,
        check: NodeCheck<'_>,
    ) -> Result<Arc<Block>> {
        let paddr = val.paddr.get();
        match check {
            NodeCheck::Sha256(expected) => {
                if !val.has_no_header() || val.size.get() as usize != self.block_size {
                    return Err(Error::Malformed("invalid sealed object map entry"));
                }
                return self.read_hashed(paddr, expected);
            }
            NodeCheck::UnverifiedNoHeader => {
                if !val.has_no_header() || val.size.get() as usize != self.block_size {
                    return Err(Error::Malformed("invalid sealed object map entry"));
                }
                return self.read(paddr);
            }
            NodeCheck::Checksum => {}
        }
        if val.has_no_header() {
            return Err(Error::Malformed("missing headerless node hash"));
        }
        #[cfg(feature = "encryption")]
        if val.is_encrypted() && self.is_unlocked() {
            return self.read_encrypted(paddr, expect);
        }
        self.read_checked(paddr, expect)
    }

    /// Read an object the map says is encrypted: once, through the cipher,
    /// rather than as it lies and again when that fails its checksum.
    #[cfg(feature = "encryption")]
    fn read_encrypted(&self, paddr: Paddr, expect: ObjType) -> Result<Arc<Block>> {
        // A verified block was checked as plaintext; an unverified one is
        // what a raw read of the device found there.
        let block = match self.cache.get(paddr as u64) {
            Some((b, true)) => b,
            _ => {
                let plain = self.deciphered(paddr)?;
                if !checksum::verify(&plain) {
                    return Err(Error::Checksum { paddr });
                }
                let plain = Arc::new(plain);
                self.cache.insert(paddr as u64, Arc::clone(&plain), true);
                plain
            }
        };
        check_type(paddr, &block, expect)?;
        Ok(block)
    }

    /// A Fletcher checksum and an expected catalog digest are separate proofs.
    pub fn read_hashed(&self, paddr: Paddr, digest: &[u8]) -> Result<Arc<Block>> {
        let expected: &[u8; 32] = digest
            .try_into()
            .map_err(|_| Error::Malformed("invalid SHA-256 digest length"))?;
        let block = if let Some((block, matched)) = self.cache.get_hashed(paddr as u64, expected) {
            if matched {
                return Ok(block);
            }
            block
        } else {
            let block = Arc::new(self.fetch(paddr)?);
            self.cache.insert(paddr as u64, Arc::clone(&block), false);
            block
        };
        if apfuse_core::sha256::digest(&block) != *expected {
            return Err(Error::Checksum { paddr });
        }
        self.cache.mark_digest(paddr as u64, &block, *expected);
        Ok(block)
    }

    /// Scan the checkpoint descriptor ring for the newest superblock whose
    /// checkpoint is complete.
    fn latest_checkpoint(&self) -> Result<(Box<NxSuperblock>, u32, u32)> {
        let base = self.nxsb.xp_desc_base.get();
        let count = self.nxsb.xp_desc_blocks.get();
        let mut best: Option<(Box<NxSuperblock>, u32, u32)> = None;
        for i in 0..count {
            let paddr = base + i as Paddr;
            // An unreadable slot may contain a newer committed checkpoint.
            let block = self.read(paddr)?;
            let Some(sb) = pod::read::<NxSuperblock>(&block) else {
                continue;
            };
            let xid = sb.o.xid.get();
            if !sb.is_valid_magic()
                || best.as_ref().is_some_and(|(b, ..)| b.o.xid.get() >= xid)
                || !sb.valid_geometry(self.block_size, self.dev.size())
                || !sb.at_checkpoint_slot(&self.nxsb, i)
                || !checksum::verify(&block)
            {
                continue;
            }
            // A superblock is only usable when the maps naming its ephemeral
            // state were written in the same transaction.
            let (index, len) = (sb.xp_desc_index.get(), sb.xp_desc_len.get());
            if !self.checkpoint_is_complete(base, count, index, len, xid)? {
                continue;
            }
            best = Some((pod::boxed(sb), index, len));
        }

        best.ok_or(Error::Malformed("no valid checkpoint superblock"))
    }

    fn checkpoint_is_complete(
        &self,
        base: Paddr,
        ring: u32,
        index: u32,
        len: u32,
        xid: Xid,
    ) -> Result<bool> {
        for i in 0..len.saturating_sub(1) {
            let slot = (index + i) % ring;
            let block = self.read(base + slot as Paddr)?;
            if !apfuse_core::nx::checkpoint_map_matches(&block, xid, i + 2 == len) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Reconstruct ephemeral objects named by the current checkpoint's maps.
    fn load_ephemeral(&mut self, index: u32, len: u32) -> Result<()> {
        let base = self.nxsb.xp_desc_base.get();
        let ring = self.nxsb.xp_desc_blocks.get();
        let mut loaded = HashMap::new();
        let mut total = 0usize;
        for i in 0..len.saturating_sub(1) {
            let slot = (index + i) % ring;
            let block = self.read_checked(base + slot as Paddr, ObjType::CHECKPOINT_MAP)?;
            let hdr = pod::read::<CheckpointMapPhysHeader>(&block)
                .ok_or(Error::Malformed("short checkpoint map"))?;
            let n = hdr.count.get() as usize;
            let entries: &[CheckpointMapping] = pod::slice_at(&block, 40, n)
                .ok_or(Error::Malformed("checkpoint map overruns block"))?;
            for e in entries {
                let size = e.size.get() as usize;
                if size == 0 || !size.is_multiple_of(self.block_size) || size > MAX_EPHEMERAL_BYTES
                {
                    return Err(Error::Malformed("ephemeral object size out of range"));
                }
                let nblocks = (size / self.block_size) as u32;
                total += size;
                if total > MAX_EPHEMERAL_TOTAL_BYTES {
                    return Err(Error::Malformed(
                        "checkpoint names too much ephemeral state",
                    ));
                }
                let start = e.paddr.get();
                let mut buf = Block::zeroed(size);
                for b in 0..nblocks {
                    let paddr =
                        self.nxsb
                            .mapped_data_block(start, nblocks, b)
                            .ok_or(Error::Malformed(
                                "ephemeral object outside checkpoint data window",
                            ))?;
                    let src = self.fetch(paddr as Paddr)?;
                    let off = (b as usize) * self.block_size;
                    buf[off..off + self.block_size].copy_from_slice(&src);
                }
                if !checksum::verify(&buf) {
                    return Err(Error::Checksum {
                        paddr: start as i64,
                    });
                }
                let obj =
                    pod::read::<ObjPhys>(&buf).ok_or(Error::Malformed("short ephemeral object"))?;
                if obj.oid != e.oid
                    || obj.ty != e.ty
                    || obj.subtype != e.subtype
                    || loaded.contains_key(&e.oid.get())
                {
                    return Err(Error::Malformed("inconsistent ephemeral mapping"));
                }
                loaded.insert(
                    e.oid.get(),
                    EphemeralObject {
                        ty: e.ty.get(),
                        subtype: e.subtype.get(),
                        fs_oid: e.fs_oid.get(),
                        data: Arc::new(buf),
                    },
                );
            }
        }
        self.ephemeral = Arc::new(loaded);
        Ok(())
    }

    /// The container's space manager, reconstructed from the checkpoint.
    pub fn spaceman(&self) -> Result<apfuse_core::spaceman::SpacemanPhys> {
        let oid = self.nxsb.spaceman_oid.get();
        let block = self
            .ephemeral(oid)
            .ok_or(Error::NoMapping { oid, xid: self.xid })?;
        pod::read::<apfuse_core::spaceman::SpacemanPhys>(&block)
            .copied()
            .ok_or(Error::Malformed("short space manager"))
    }

    /// An ephemeral object's reconstructed bytes.
    pub fn ephemeral(&self, oid: Oid) -> Option<Arc<Block>> {
        self.ephemeral.get(&oid).map(|e| Arc::clone(&e.data))
    }

    /// The ephemeral objects the current checkpoint carries, as
    /// `(oid, type, subtype, volume oid)`.
    pub fn ephemeral_index(&self) -> Vec<(Oid, u32, u32, Oid)> {
        self.ephemeral
            .iter()
            .map(|(&oid, e)| (oid, e.ty, e.subtype, e.fs_oid))
            .collect()
    }

    /// Drop a block from the cache, for a caller that has just rewritten it.
    pub fn invalidate(&self, paddr: Paddr) {
        self.cache.invalidate(paddr as u64);
    }

    /// Copy the newest checkpoint's superblock to block zero.
    ///
    /// Block zero is where a mount starts looking, and what a checker compares
    /// the newest checkpoint against to see that whoever wrote it finished:
    /// writing it is the last thing an unmount does.
    #[cfg(feature = "rw")]
    pub fn record_clean_unmount(&self) -> Result<()> {
        if self.device().is_read_only() || self.superblock().unsupported_rocompat() != 0 {
            return Err(Error::ReadOnly);
        }
        if self.is_fusion() {
            return Err(Error::Unsupported {
                feature: "writing a Fusion container",
                bits: self.superblock().incompatible_features.get(),
            });
        }
        let sb = &self.nxsb;
        let slot = (sb.xp_desc_index.get() + sb.xp_desc_len.get() - 1) % sb.xp_desc_blocks.get();
        let block = self.read_checked(
            sb.xp_desc_base.get() + i64::from(slot),
            ObjType::NX_SUPERBLOCK,
        )?;
        self.dev.write_durable(0, &block).map_err(|_| Error::Io)?;
        self.invalidate(0);
        Ok(())
    }

    /// The container as it stands after a checkpoint this process just wrote.
    ///
    /// A mounted container never changes, which is what lets readers work from
    /// one without a lock; publishing a checkpoint produces the next one
    /// instead. The block cache carries over, holding what the checkpoint
    /// wrote where it rewrote blocks, and so do the ephemeral objects it
    /// wrote, given here as (object id, (type, subtype, volume, bytes)),
    /// rather than being read back from the checkpoint area.
    #[inline(never)]
    pub fn adopted(
        &self,
        nxsb: Box<NxSuperblock>,
        ephemeral: impl IntoIterator<Item = (Oid, (u32, u32, Oid, Arc<Block>))>,
    ) -> Result<Self> {
        let ephemeral = ephemeral
            .into_iter()
            .map(|(oid, (ty, subtype, fs_oid, data))| {
                (
                    oid,
                    EphemeralObject {
                        ty,
                        subtype,
                        fs_oid,
                        data,
                    },
                )
            })
            .collect();
        let block_count = nxsb.block_count.get();
        let xid = nxsb.o.xid.get();
        let omap_paddr = nxsb.omap_oid.get() as Paddr;
        let mut next = Self {
            dev: Arc::clone(&self.dev),
            cache: Arc::clone(&self.cache),
            block_size: self.block_size,
            block_count,
            nxsb,
            xid,
            ephemeral: Arc::new(ephemeral),
            #[cfg(feature = "encryption")]
            key: self.key.clone(),
            #[cfg(feature = "encryption")]
            keyed: self.keyed.clone(),
            omap: None,
            fusion: self.fusion.clone(),
        };
        next.omap = Some(next.load_omap(omap_paddr)?);
        Ok(next)
    }

    /// Hold a block a checkpoint just wrote as what the device now has at
    /// `paddr`, in the form readers want it, decrypted; `sealed` when its
    /// checksum was computed for it and needs no checking.
    #[cfg(feature = "rw")]
    pub(crate) fn cache_written(&self, paddr: Paddr, block: Arc<Block>, sealed: bool) {
        self.cache.insert(paddr as u64, block, sealed);
    }

    /// Load an object map given the physical address of its header block.
    pub fn load_omap(&self, paddr: Paddr) -> Result<Omap> {
        let block = self.read_checked(paddr, ObjType::OMAP)?;
        let phys = *pod::read::<OmapPhys>(&block).ok_or(Error::Malformed("short omap"))?;
        let root_paddr = phys.tree_oid.get() as Paddr;
        let root = self.read_checked(root_paddr, ObjType::BTREE)?;
        Ok(Omap(Arc::new(OmapInner {
            phys,
            root_paddr,
            root,
            cache: OmapCache::new(),
        })))
    }

    /// Resolve a virtual object id through `omap` as of transaction `xid`.
    ///
    /// Entries are memoised: the map is immutable for a mounted transaction,
    /// and this sits on the path of every node fetch in every virtual tree.
    pub fn omap_lookup(&self, omap: &Omap, oid: Oid, xid: Xid) -> Result<Option<OmapVal>> {
        Ok(self
            .omap_mapping(omap, oid, xid)?
            .map(|record| record.value))
    }

    /// As [`omap_lookup`](Self::omap_lookup), with the transaction the mapping
    /// was made in.
    pub(crate) fn omap_mapping(
        &self,
        omap: &Omap,
        oid: Oid,
        xid: Xid,
    ) -> Result<Option<OmapRecord>> {
        if let Some(record) = omap.0.cache.get(oid, xid) {
            return Ok(Some(record));
        }
        let record = self
            .omap_version(omap, oid, xid)?
            .filter(|record| !record.value.is_deleted());
        if let Some(record) = record {
            omap.0.cache.put(oid, xid, record);
        }
        Ok(record)
    }

    fn omap_version(
        &self,
        omap: &Omap,
        oid: Oid,
        xid: Xid,
    ) -> Result<Option<apfuse_core::omap::OmapRecord>> {
        Ok(walk_omap_versions_with_bounds(
            omap.root_addr(),
            Arc::clone(omap.root_block()),
            oid,
            xid,
            self.address_bounds(),
            |addr| self.read_checked(addr, ObjType::BTREE_NODE),
        )?
        .map(|(_, record)| record))
    }

    /// Transaction of the predecessor record, including a deletion marker.
    pub fn omap_entry_xid(&self, omap: &Omap, oid: Oid, xid: Xid) -> Result<Option<Xid>> {
        Ok(self.omap_version(omap, oid, xid)?.map(|record| record.xid))
    }

    /// Block address of a virtual object at the container's current transaction.
    pub fn resolve(&self, omap: &Omap, oid: Oid) -> Result<Paddr> {
        self.resolve_at(omap, oid, self.xid)
    }

    pub fn resolve_at(&self, omap: &Omap, oid: Oid, xid: Xid) -> Result<Paddr> {
        self.omap_lookup(omap, oid, xid)?
            .map(|v| v.paddr.get())
            .ok_or(Error::NoMapping { oid, xid })
    }

    /// Volume in the on-disk slot. Vacant slots keep their numbers.
    pub fn volume_oid(&self, slot: usize) -> Result<Oid> {
        self.nxsb.fs_oid[..self.nxsb.volume_slots()]
            .get(slot)
            .map(|oid| oid.get())
            .filter(|&oid| oid != 0)
            .ok_or(Error::Malformed("no volume in that slot"))
    }

    pub fn volume_slots(&self) -> Vec<(usize, Oid)> {
        self.nxsb.volumes().collect()
    }

    /// Read the root of a tree stored as a physical object.
    pub fn physical_tree_root(&self, paddr: Paddr) -> Result<Arc<Block>> {
        self.read_checked(paddr, ObjType::BTREE)
    }
}

#[cfg(feature = "rw")]
pub(crate) fn walk_omap_versions(
    root: Paddr,
    block: Arc<Block>,
    oid: Oid,
    xid: Xid,
    blocks: u64,
    read: impl FnMut(Paddr) -> Result<Arc<Block>>,
) -> Result<Option<(Paddr, apfuse_core::omap::OmapRecord)>> {
    let bounds = apfuse_core::fusion::AddressBounds::single(block.len() as u64, blocks);
    walk_omap_versions_with_bounds(root, block, oid, xid, bounds, read)
}

pub(crate) fn walk_omap_versions_with_bounds(
    root: Paddr,
    mut block: Arc<Block>,
    oid: Oid,
    xid: Xid,
    bounds: apfuse_core::fusion::AddressBounds,
    mut read: impl FnMut(Paddr) -> Result<Arc<Block>>,
) -> Result<Option<(Paddr, apfuse_core::omap::OmapRecord)>> {
    use apfuse_core::omap::{LookupStep, version_step_with_bounds};
    let mut address = root as u64;
    let mut level = None;
    for _ in 0..32 {
        match version_step_with_bounds(&block, address, level, oid, xid, bounds)
            .map_err(Error::Malformed)?
        {
            LookupStep::Leaf(record) => return Ok(record.map(|r| (address as Paddr, r))),
            LookupStep::Child {
                address: child,
                level: next,
            } => {
                address = child;
                level = Some(next);
                block = read(child as Paddr)?;
            }
        }
    }
    Err(Error::Malformed("object map tree exceeds maximum depth"))
}

impl core::fmt::Debug for Container {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Container")
            .field("block_size", &self.block_size)
            .field("xid", &self.xid)
            .field("volumes", &self.nxsb.volumes().count())
            .finish()
    }
}

/// Node source binding a tree to the way its children are addressed.
/// How a walk holds the container it reads through.
///
/// A mounted container is immutable, so most walks can simply borrow it. A
/// volume that has to outlive the scope it was mounted in — the one a mount
/// keeps across checkpoints — holds a share of it instead.
#[derive(Clone)]
pub struct CxRef<'a>(CxInner<'a>);

#[derive(Clone)]
enum CxInner<'a> {
    Borrowed(&'a Container),
    Owned(Arc<Container>),
}

impl<'a> CxRef<'a> {
    #[inline]
    pub fn borrowed(cx: &'a Container) -> Self {
        Self(CxInner::Borrowed(cx))
    }
    #[inline]
    pub fn owned(cx: Arc<Container>) -> Self {
        Self(CxInner::Owned(cx))
    }
}

impl core::ops::Deref for CxRef<'_> {
    type Target = Container;
    #[inline]
    fn deref(&self) -> &Container {
        match &self.0 {
            CxInner::Borrowed(cx) => cx,
            CxInner::Owned(cx) => cx,
        }
    }
}

pub struct TreeCtx<'a> {
    cx: CxRef<'a>,
    /// Owned so that a volume can hold its context alongside its own map
    /// without a self-reference; an `Omap` is two machine words plus a header.
    omap: Option<Omap>,
    xid: Xid,
}

impl<'a> TreeCtx<'a> {
    pub fn physical(cx: &'a Container) -> Self {
        Self::physical_via(CxRef::borrowed(cx))
    }
    pub fn physical_via(cx: CxRef<'a>) -> Self {
        let xid = cx.xid;
        Self {
            cx,
            omap: None,
            xid,
        }
    }
    pub fn virtual_via(cx: &'a Container, omap: Omap, xid: Xid) -> Self {
        Self::virtual_owned(CxRef::borrowed(cx), omap, xid)
    }
    pub fn virtual_owned(cx: CxRef<'a>, omap: Omap, xid: Xid) -> Self {
        Self {
            cx,
            omap: Some(omap),
            xid,
        }
    }
    #[inline]
    pub fn container(&self) -> &Container {
        &self.cx
    }
    #[inline]
    pub fn xid(&self) -> Xid {
        self.xid
    }
    #[inline]
    pub fn omap(&self) -> Option<&Omap> {
        self.omap.as_ref()
    }
}

impl NodeSource for TreeCtx<'_> {
    fn node_block(&self, oid: u64, kind: ChildKind, check: NodeCheck<'_>) -> Result<Arc<Block>> {
        match kind {
            ChildKind::Physical => self.cx.read_checked(oid as Paddr, ObjType::BTREE_NODE),
            ChildKind::Virtual => {
                let omap = self
                    .omap
                    .as_ref()
                    .ok_or(Error::Malformed("virtual tree has no omap"))?;
                let val = self
                    .cx
                    .omap_lookup(omap, oid, self.xid)?
                    .ok_or(Error::NoMapping { oid, xid: self.xid })?;
                let block = self.cx.read_mapped(&val, ObjType::BTREE_NODE, check)?;
                if !matches!(check, NodeCheck::Checksum)
                    && !apfuse_core::integrity::valid_tree_node(&block, true, false)
                {
                    return Err(Error::Malformed("invalid sealed filesystem child"));
                }
                Ok(block)
            }
            ChildKind::Ephemeral => self
                .cx
                .ephemeral(oid)
                .ok_or(Error::NoMapping { oid, xid: self.xid }),
        }
    }
}

/// Convenience for reading a `U64` out of a raw value slice.
#[inline]
pub fn val_u64(v: &[u8]) -> Option<u64> {
    pod::read::<U64>(v).map(|x| x.get())
}
