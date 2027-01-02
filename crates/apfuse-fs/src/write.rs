// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Mutating a volume.
//!
//! One record change reaches all the way to the container superblock. The leaf
//! holding the record is rebuilt into a new block, and so is every node above
//! it; a virtual tree's nodes keep their object ids, so the new addresses go
//! into the volume's object map, whose own tree is physical and therefore
//! changes address, which moves the map header, which moves the volume
//! superblock, which is itself a virtual object in the container's map. The
//! chain ends at the superblock the next checkpoint publishes.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use core::cmp::Ordering;

use crate::btree_write::{Edit, NodeStore, edit, update};
use apfuse_core::btree::{BTREE_INFO_LEN, BtreeInfo, Node};
use apfuse_core::le::{U32, U64};
use apfuse_core::object::{ObjPhys, ObjType, Oid, Paddr, Storage, Xid};
use apfuse_core::omap::{OmapKey, OmapPhys, OmapVal};
use apfuse_core::pod;
use apfuse_core::volume::{APFS_MAX_HIST, APFS_MODIFIED_NAMELEN, ApfsSuperblock};
use apfuse_core::{Error, Result};

use crate::block::Block;
use crate::container::{Container, Omap};
use crate::keys;
use crate::txn::Transaction;

/// Apply a change to a tree whose nodes are named by their address.
///
/// Returns the root's new address, which the object naming the tree has to be
/// updated to point at.
pub fn edit_physical_tree(
    txn: &mut Transaction,
    volume: Oid,
    root: u64,
    subtype: ObjType,
    key: &[u8],
    change: Edit<'_>,
    cmp: impl FnMut(&[u8]) -> Ordering,
) -> Result<(u64, i64)> {
    let xid = txn.xid();
    let mut store = PhysicalStore {
        txn,
        volume,
        subtype,
        owned: 0,
    };
    let root = edit(&mut store, root, subtype, xid, key, change, cmp)?;
    Ok((root, store.owned))
}

fn node_header(block: &Block) -> Result<ObjPhys> {
    pod::get::<ObjPhys>(block).ok_or(Error::Malformed("short node"))
}

/// Check that a node of a physical tree is the one its parent names.
///
/// A checksum only says that a block is whole. When the disk confirmed a write
/// and then lost it, the address still holds what was there before, and that
/// is whole too. Rebuilding such a node would seal the wrong records under the
/// right name, so nothing could find the fault any more.
fn check_physical_node(block: &Block, at: u64) -> Result<()> {
    let header = node_header(block)?;
    if header.oid.get() != at || !header.storage().is_physical() {
        return Err(Error::Malformed("physical tree node is not the one named"));
    }
    Ok(())
}

/// Read a node of the filesystem tree, and check that it is the one the object
/// map names: the same object, written in the transaction the mapping is from.
///
/// See [`check_physical_node`] for why the checksum is not enough. A node in
/// `moved` was written by this transaction, so there is no mapping to compare.
fn read_fs_node(
    txn: &Transaction,
    omap: &Omap,
    moved: &crate::collections::HashMap<Oid, Paddr>,
    oid: Oid,
) -> Result<crate::sync::Arc<Block>> {
    let (paddr, written) = match moved.get(&oid) {
        Some(&paddr) => (paddr, None),
        None => {
            let xid = txn.xid();
            let record = txn
                .container()
                .omap_mapping(omap, oid, xid)?
                .ok_or(Error::NoMapping { oid, xid })?;
            (record.value.paddr.get(), Some(record.xid))
        }
    };
    let block = txn.read(paddr)?;
    let header = node_header(&block)?;
    if header.oid.get() != oid
        || !header.storage().is_virtual()
        || header.subkind() != ObjType::FSTREE
    {
        return Err(Error::Malformed(
            "filesystem tree node is not the one mapped",
        ));
    }
    if written.is_some_and(|xid| header.xid.get() != xid) {
        return Err(Error::Malformed(
            "filesystem tree node is from another transaction",
        ));
    }
    Ok(block)
}

/// A physical tree: nodes are named by their address, so rewriting one changes
/// what its parent records.
struct PhysicalStore<'a> {
    txn: &'a mut Transaction,
    /// The volume whose tally these blocks count against, or zero when the
    /// tree belongs to the container.
    volume: Oid,
    /// What kind of tree this is, which every node of it says in its header.
    subtype: ObjType,
    /// Net change to the blocks the volume holds. A block goes off the volume's
    /// books as soon as it is released — the container's free queue owns it
    /// from then on, even though it stays marked allocated until reclaimed.
    owned: i64,
}

impl NodeStore for PhysicalStore<'_> {
    fn fetch(&mut self, id: u64) -> Result<crate::sync::Arc<Block>> {
        let block = self.txn.read(id as Paddr)?;
        check_physical_node(&block, id)?;
        if node_header(&block)?.subkind() != self.subtype {
            return Err(Error::Malformed("node belongs to another kind of tree"));
        }
        Ok(block)
    }

    fn replace(
        &mut self,
        previous: u64,
        build: &mut dyn FnMut(Oid, &mut Block) -> Result<()>,
    ) -> Result<u64> {
        let mut block = self.txn.take_block();
        if self.txn.is_fresh(previous as Paddr) {
            build(previous, &mut block)?;
            self.txn.stage_unsealed(previous as Paddr, block)?;
            return Ok(previous);
        }
        let paddr = self.txn.alloc(1)?;
        build(paddr as u64, &mut block)?;
        self.txn.stage_unsealed(paddr, block)?;
        self.txn.free_owned(previous as Paddr, 1, self.volume)?;
        Ok(paddr as u64)
    }

    fn patch(
        &mut self,
        id: u64,
        change: &mut dyn FnMut(&mut Block) -> Result<bool>,
    ) -> Result<Option<u64>> {
        match self.txn.patch_staged(id as Paddr, change) {
            Some(Ok(true)) => Ok(Some(id)),
            Some(Ok(false)) | None => Ok(None),
            Some(Err(e)) => Err(e),
        }
    }

    fn create(&mut self, build: &mut dyn FnMut(Oid, &mut Block) -> Result<()>) -> Result<u64> {
        let paddr = self.txn.alloc(1)?;
        let mut block = self.txn.take_block();
        build(paddr as u64, &mut block)?;
        self.txn.stage_unsealed(paddr, block)?;
        self.owned += 1;
        Ok(paddr as u64)
    }

    fn destroy(&mut self, id: u64) -> Result<()> {
        self.txn.free_owned(id as Paddr, 1, self.volume)?;
        self.owned -= 1;
        Ok(())
    }

    fn keeps_identity(&self, id: u64) -> bool {
        self.txn.is_fresh(id as Paddr)
    }
}

/// A virtual tree: nodes keep their object ids and are found through a map, so
/// rewriting one leaves its parent alone and produces a mapping instead.
struct VirtualStore<'a> {
    txn: &'a mut Transaction,
    omap: Omap,
    xid: Xid,
    /// Where objects have already moved within this transaction.
    moved: crate::collections::HashMap<Oid, Paddr>,
    /// The volume whose tally these blocks count against.
    volume: Oid,
    /// Blocks allocated for this tree.
    owned: i64,
    /// Mappings the walk produced, to be applied to the map afterwards.
    updates: Vec<(Oid, Paddr)>,
    /// Objects the walk dropped, whose mappings have to go too.
    removed: Vec<Oid>,
    /// Transaction of the newest snapshot, or zero when there is none. An
    /// object last written at or before it has a copy a snapshot still
    /// reaches, which is kept rather than released.
    snap_xid: Xid,
}

impl VirtualStore<'_> {
    fn holds(&self, oid: Oid) -> Result<bool> {
        snapshot_holds(&self.omap, oid, self.xid, self.snap_xid, self.txn)
    }
}

impl VirtualStore<'_> {
    /// Where an object currently lives, taking this walk's own rewrites into
    /// account.
    fn locate(&self, oid: Oid) -> Result<Paddr> {
        if let Some(&paddr) = self.moved.get(&oid) {
            return Ok(paddr);
        }
        self.txn
            .container()
            .omap_lookup(&self.omap, oid, self.xid)?
            .map(|v| v.paddr.get())
            .ok_or(Error::NoMapping { oid, xid: self.xid })
    }
}

impl NodeStore for VirtualStore<'_> {
    fn fetch(&mut self, id: u64) -> Result<crate::sync::Arc<Block>> {
        read_fs_node(self.txn, &self.omap, &self.moved, id)
    }

    fn replace(
        &mut self,
        previous: u64,
        build: &mut dyn FnMut(Oid, &mut Block) -> Result<()>,
    ) -> Result<u64> {
        let old = self.locate(previous)?;
        let mut block = self.txn.take_block();
        build(previous, &mut block)?;
        // A node this transaction has already moved keeps its address, so the
        // object map entry it was given still holds and needs no second write.
        if self.txn.is_fresh(old) {
            self.txn.stage_unsealed(old, block)?;
            return Ok(previous);
        }
        let paddr = self.txn.alloc(1)?;
        self.txn.stage_unsealed(paddr, block)?;
        // A snapshot maps this object to where it was, so the copy it names
        // stays where it is and stays the volume's; the map keeps both
        // entries. Without one, the old block goes back to the pool.
        if self.holds(previous)? {
            self.owned += 1;
        } else {
            self.txn.free_owned(old, 1, self.volume)?;
        }
        self.updates.push((previous, paddr));
        self.moved.insert(previous, paddr);
        Ok(previous)
    }

    fn patch(
        &mut self,
        id: u64,
        change: &mut dyn FnMut(&mut Block) -> Result<bool>,
    ) -> Result<Option<u64>> {
        let paddr = self.locate(id)?;
        match self.txn.patch_staged(paddr, change) {
            Some(Ok(true)) => Ok(Some(id)),
            Some(Ok(false)) | None => Ok(None),
            Some(Err(e)) => Err(e),
        }
    }

    fn create(&mut self, build: &mut dyn FnMut(Oid, &mut Block) -> Result<()>) -> Result<u64> {
        // A node the tree did not have before needs an identifier of its own;
        // virtual objects take theirs from the container's counter.
        let oid = self.txn.next_oid()?;
        let paddr = self.txn.alloc(1)?;
        let mut block = self.txn.take_block();
        build(oid, &mut block)?;
        self.txn.stage_unsealed(paddr, block)?;
        self.owned += 1;
        self.updates.push((oid, paddr));
        self.moved.insert(oid, paddr);
        Ok(oid)
    }

    fn destroy(&mut self, id: u64) -> Result<()> {
        let paddr = self.locate(id)?;
        // A block this transaction allocated is named by nothing yet, whatever
        // the snapshots hold, so it always goes back.
        if self.txn.is_fresh(paddr) || !self.holds(id)? {
            self.txn.free_owned(paddr, 1, self.volume)?;
            self.owned -= 1;
        }
        self.moved.remove(&id);
        self.removed.push(id);
        Ok(())
    }

    fn keeps_identity(&self, _id: u64) -> bool {
        true
    }
}

/// A volume opened for writing, holding the chain of objects a change moves.
///
/// The map loaded here is the one already on disk. It stays as it is for the
/// whole transaction: it says where each object was before this transaction
/// touched it, which is exactly what a rewrite needs to know. Where objects
/// have moved to is threaded through `omap_root` instead, because those blocks
/// are only staged and cannot be read back from the device yet.
#[derive(Clone)]
pub struct VolumeWriter {
    pub volume_oid: Oid,
    /// Boxed: a writer is built, cloned and returned by value on every
    /// operation, and the 1 KiB superblock would go with it each time.
    pub sb: Box<ApfsSuperblock>,
    /// Bytes beyond the known APSB layout also belong to the volume.
    superblock_template: crate::sync::Arc<Block>,
    omap: Omap,
    omap_root: Paddr,
    omap_header: Paddr,
    /// Root of the tree recording who references each run of blocks.
    extentref_root: Paddr,
    /// Where objects have moved to within this transaction. The map on disk
    /// still says where they were, and the new blocks are only staged, so this
    /// is the only way a later edit finds them.
    moved: crate::collections::HashMap<Oid, Paddr>,
    /// Net change to the blocks this volume holds, which its superblock counts
    /// separately from the container's own allocation.
    owned_delta: i64,
    /// Where this transaction has already put the volume superblock, so a
    /// second operation rewrites it rather than moving it again.
    superblock_at: Option<Paddr>,
    /// The map root the header on disk already names.
    header_names: Paddr,
    /// The last run of blocks given an extent reference, so that a file being
    /// written straight through extends it without a lookup.
    pub(crate) last_pext: Option<(u64, u64, u64)>,
    /// What the object map's own header should say about snapshots once this
    /// transaction lands. The map will not hold on to what a snapshot reaches
    /// unless it knows there is one.
    pub(crate) omap_snap: Option<OmapSnapshots>,
    /// Directory entries removed under a spelling the caller did not use.
    ///
    /// The kernel caches a name it has looked up, and removing the entry under
    /// a different spelling of it invalidates only the spelling asked for. A
    /// case-folding volume needs the other one named too, or the kernel goes
    /// on believing a deleted file is there.
    pub(crate) vanished: Vec<(u64, Vec<u8>)>,
    /// Transaction of the newest snapshot, or zero when the volume has none.
    /// Everything the volume replaces is kept or released by comparing against
    /// it: a copy written after it is reachable from nothing once replaced.
    snap_xid: Xid,
    /// When the operation in progress happens, if its caller chose that: a
    /// kernel stamps a change with the time it already gave the inode.
    pub(crate) time: Option<u64>,
    /// Post-EOF logical block ranges per stream that this session explicitly
    /// zero-initialized (via `FALLOC_FL_KEEP_SIZE` allocate or zero_range).
    /// Known-zero ranges can be rewritten in place past EOF and kept intact
    /// when the file grows, without reading disk blocks or risking stale
    /// exposure of foreign `F_PREALLOCATE` extents.
    pub(crate) prealloc: crate::collections::BTreeMap<u64, crate::runs::RunSet>,
    /// Blocks and data streams that lost a sharer in this transaction. The
    /// published checkpoint still shares them, so they must not be rewritten
    /// in place before this one is published. A writer lives for one
    /// transaction, so the next one starts with none.
    pub(crate) unshared_blocks: crate::runs::RunSet,
    pub(crate) unshared_streams: alloc::collections::BTreeSet<u64>,
}

/// Management operations can modify a volume without opening a catalog writer.
pub(crate) fn check_volume_write_features(sb: &ApfsSuperblock) -> Result<()> {
    if sb.unsupported_rocompat() != 0 || sb.unsupported_incompat() != 0 {
        return Err(Error::ReadOnly);
    }
    if !sb.valid_key_upgrade_layout() {
        return Err(Error::Malformed("invalid key-upgrade tree layout"));
    }
    Ok(())
}

/// Refuse to change a volume macOS has yet to put back to a snapshot.
///
/// The next macOS mount finishes the revert, and that discards the volume's
/// current state: everything written here would go with it.
pub fn check_no_revert(cx: &Container, sb: &ApfsSuperblock) -> Result<()> {
    let omap = cx.load_omap(sb.omap_oid.get() as Paddr)?;
    let bits = sb.revert_to_xid.get()
        | sb.revert_to_sblock_oid.get()
        | omap.phys().pending_revert_min.get()
        | omap.phys().pending_revert_max.get();
    if bits != 0 {
        return Err(Error::Unsupported {
            feature: REVERT_PENDING,
            bits,
        });
    }
    Ok(())
}

/// What [`check_no_revert`] refuses with.
pub const REVERT_PENDING: &str = "a pending revert to a snapshot";

impl VolumeWriter {
    /// Open one writer and give its allocator access to the selected volume's
    /// reserve. Unbound container transactions protect every volume's reserve.
    pub fn begin(cx: &crate::sync::Arc<Container>, volume_oid: Oid) -> Result<(Self, Transaction)> {
        let writer = Self::open(cx, volume_oid)?;
        let mut txn = cx.begin()?;
        txn.select_volume_space(&writer.sb)?;
        Ok((writer, txn))
    }

    /// Prepare to modify the volume in container slot `oid`.
    #[inline(never)]
    pub fn open(cx: &Container, volume_oid: Oid) -> Result<Self> {
        let sb = crate::Volume::superblock_of(cx, volume_oid, cx.xid())?;
        check_volume_write_features(&sb)?;
        let address = cx.resolve_at(cx.omap(), volume_oid, cx.xid())?;
        let superblock_template = cx.read_checked(address, ObjType::FS)?;
        // An encrypted volume can be written once its key is in hand. A
        // volume with a key for every file also needs one made for each new
        // file, which only what holds the keys (the Secure Enclave) can make.
        if sb.is_encrypted()
            && (!cx.is_unlocked()
                || (sb.fs_flags.get() & apfuse_core::volume::fs_flag::ONEKEY == 0
                    && !cx.makes_file_keys()))
        {
            return Err(Error::Unsupported {
                feature: "writing this encrypted volume",
                bits: sb.fs_flags.get(),
            });
        }
        // A sealed volume's tree carries a digest of every node in its parent;
        // a node written without one would break the seal.
        if sb.is_sealed() || sb.integrity_meta_oid.get() != 0 {
            return Err(Error::Unsupported {
                feature: "writing a sealed volume",
                bits: sb.integrity_meta_oid.get(),
            });
        }
        if sb.er_state_oid.get() != 0 {
            return Err(Error::Unsupported {
                feature: "encryption rolling in progress",
                bits: sb.er_state_oid.get(),
            });
        }
        check_no_revert(cx, &sb)?;
        if sb.has_key_upgrade_tree() {
            let paddr = sb.key_upgrade_tree_oid.get() as Paddr;
            let block = cx.read_checked(paddr, ObjType::BTREE)?;
            validate_key_upgrade_root(paddr, &block)?;
        }
        let omap_header = sb.omap_oid.get() as Paddr;
        let omap = cx.load_omap(omap_header)?;
        // Catalog keys sort by object ID first. One descent to the rightmost
        // leaf checks the persisted counter before any mutation in this batch.
        let ctx = crate::container::TreeCtx::virtual_via(cx, omap.clone(), cx.xid());
        let root_oid = sb.root_tree_oid.get();
        let mapping = cx
            .omap_lookup(&omap, root_oid, cx.xid())?
            .ok_or(Error::NoMapping { oid: root_oid, xid: cx.xid() })?;
        let root = cx.read_mapped(&mapping, ObjType::BTREE, crate::container::NodeCheck::Checksum)?;
        let tree = crate::tree::Tree::new(&ctx, root, crate::tree::ChildKind::Virtual)?;
        // The cursor is used where it was returned: moving half a kilobyte of
        // path out of the result would only copy it on the stack.
        let highest = match tree.seek(|_| Ordering::Less) {
            Ok(Some(ref cursor)) => cursor
                .entry()?
                .and_then(|(k, _)| apfuse_core::jrec::key_header(k))
                .ok_or(Error::Malformed("missing catalog key"))?
                .obj_id(),
            Ok(None) => return Err(Error::Malformed("empty catalog")),
            Err(err) => return Err(err),
        };
        if !sb.catalog_counter_follows(highest) {
            return Err(Error::Malformed("catalog object ID counter overlaps stored keys"));
        }
        let snap_xid = omap.phys().most_recent_snap.get();
        Ok(Self {
            volume_oid,
            superblock_template,
            extentref_root: sb.extentref_tree_oid.get() as Paddr,
            sb,
            omap_root: omap.root_addr(),
            header_names: omap.root_addr(),
            last_pext: None,
            omap,
            omap_header,
            moved: crate::collections::HashMap::new(),
            owned_delta: 0,
            omap_snap: None,
            vanished: Vec::new(),
            snap_xid,
            superblock_at: None,
            time: None,
            prealloc: crate::collections::BTreeMap::new(),
            unshared_blocks: crate::runs::RunSet::new(),
            unshared_streams: alloc::collections::BTreeSet::new(),
        })
    }

    /// The time the operation in progress happens at.
    pub(crate) fn now(&self) -> u64 {
        self.time.unwrap_or_else(crate::ops::now)
    }

    /// Apply a change to the volume's filesystem tree.
    ///
    /// Returns once every object the change moved has been staged and the
    /// volume superblock updated; the container superblock is settled by
    /// [`finish`].
    pub fn edit_fs_tree(
        &mut self,
        txn: &mut Transaction,
        key: &[u8],
        change: Edit<'_>,
        cmp: impl FnMut(&[u8]) -> Ordering,
    ) -> Result<()> {
        txn.select_volume_space(&self.sb)?;
        let xid = txn.xid();
        let root_oid = self.sb.root_tree_oid.get();

        let omap = self.omap.clone();
        let moved = core::mem::take(&mut self.moved);
        let snap_xid = self.snap_xid;
        let mut store = VirtualStore {
            snap_xid,
            txn,
            omap,
            xid,
            moved,
            volume: self.volume_oid,
            owned: 0,
            updates: Vec::new(),
            removed: Vec::new(),
        };
        // The map of moved nodes was taken out of the writer to be handed to
        // the store, so it has to be put back whatever happens: an edit that
        // fails before it stages anything is only a refusal, and the batch it
        // is part of goes on — with every earlier move still recorded.
        let outcome = edit(&mut store, root_oid, ObjType::FSTREE, xid, key, change, cmp);
        let owned = store.owned;
        self.moved = core::mem::take(&mut store.moved);
        let updates = core::mem::take(&mut store.updates);
        let removed = core::mem::take(&mut store.removed);
        self.note_owned_blocks(owned)?;
        outcome?;

        // Record where each rewritten node went, and forget the ones a split
        // or a merge left behind. A node the walk both created and dropped —
        // a split the level above then merged away — must leave nothing.
        for &oid in &removed {
            self.omap_remove(txn, oid)?;
        }
        for (oid, paddr) in updates {
            if !removed.contains(&oid) {
                self.omap_put(txn, oid, paddr)?;
            }
        }
        Ok(())
    }

    /// Change an existing record of the filesystem tree without changing its
    /// length, in one walk (see [`update`]). `None` when the record is not
    /// there; nothing is changed then.
    pub(crate) fn update_fs_record(
        &mut self,
        txn: &mut Transaction,
        cmp: impl FnMut(&[u8]) -> Ordering,
        change: &mut dyn FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Option<()>> {
        txn.select_volume_space(&self.sb)?;
        let xid = txn.xid();
        let root_oid = self.sb.root_tree_oid.get();
        let omap = self.omap.clone();
        let moved = core::mem::take(&mut self.moved);
        let snap_xid = self.snap_xid;
        let mut store = VirtualStore {
            snap_xid,
            txn,
            omap,
            xid,
            moved,
            volume: self.volume_oid,
            owned: 0,
            updates: Vec::new(),
            removed: Vec::new(),
        };
        let outcome = update(&mut store, root_oid, xid, cmp, change);
        let owned = store.owned;
        self.moved = core::mem::take(&mut store.moved);
        let updates = core::mem::take(&mut store.updates);
        self.note_owned_blocks(owned)?;
        let found = outcome?.map(|_| ());
        for (oid, paddr) in updates {
            self.omap_put(txn, oid, paddr)?;
        }
        Ok(found)
    }

    /// Point the volume's object map at a new address for an object.
    ///
    /// The map is keyed by object *and* transaction, so a rewrite would leave
    /// the previous mapping in place. That is only wanted when a snapshot
    /// still needs the older copy; otherwise the entry is replaced, and the
    /// volume would otherwise be accounted as owning both blocks.
    pub(crate) fn omap_put(&mut self, txn: &mut Transaction, oid: Oid, paddr: Paddr) -> Result<()> {
        let value = OmapVal {
            // Everything this map names is a node of the filesystem tree, and
            // on an encrypted volume those are the objects that are encrypted.
            // The map has to say so, or macOS reads the block as it lies.
            flags: U32::new(if self.sb.is_encrypted() {
                apfuse_core::omap::omap_val_flag::ENCRYPTED
            } else {
                0
            }),
            size: U32::new(txn.block_size() as u32),
            paddr: apfuse_core::le::I64::new(paddr),
        };
        self.omap_store(txn, oid, value)
    }

    fn omap_store(&mut self, txn: &mut Transaction, oid: Oid, value: OmapVal) -> Result<()> {
        let xid = txn.xid();
        // A node the tree did not have before has nothing to replace, and one
        // a snapshot still reaches keeps the entry that reaches it.
        let stale = txn
            .omap_predecessor(self.omap_root, oid, xid)?
            .filter(|(_, r)| r.xid != xid && r.xid > self.snap_xid);

        // Insert before removing, so the tree is never momentarily empty.
        let key = OmapKey::new(oid, xid);
        if let Some((leaf, record)) = stale
            && txn.replace_omap_version(leaf, oid, record.xid, value)?
        {
            return Ok(());
        }
        let (root, owned) = edit_physical_tree(
            txn,
            self.volume_oid,
            self.omap_root as u64,
            ObjType::OMAP,
            pod::as_bytes(&key),
            Edit::Put(pod::as_bytes(&value)),
            keys::omap(oid, xid),
        )?;
        self.omap_root = root as Paddr;
        self.note_owned_blocks(owned)?;

        if let Some((_, record)) = stale {
            let key = OmapKey::new(oid, record.xid);
            let (root, owned) = edit_physical_tree(
                txn,
                self.volume_oid,
                self.omap_root as u64,
                ObjType::OMAP,
                pod::as_bytes(&key),
                Edit::RemoveRequired,
                keys::omap(oid, record.xid),
            )?;
            self.omap_root = root as Paddr;
            self.note_owned_blocks(owned)?;
        }
        Ok(())
    }

    pub(crate) fn mask_omap(
        &mut self,
        txn: &mut Transaction,
        oid: Oid,
        mut value: OmapVal,
    ) -> Result<()> {
        value.flags = U32::new(value.flags.get() | apfuse_core::omap::omap_val_flag::DELETED);
        value.paddr = apfuse_core::le::I64::new(0);
        self.omap_store(txn, oid, value)
    }

    /// Drop an object's mapping entirely.
    ///
    /// Both the entry this transaction may already have written for the object
    /// and the one it had on disk have to go: an earlier edit in the same
    /// transaction can have moved a node that a later one then dropped, and a
    /// mapping left behind names a block that is about to be freed.
    fn omap_remove(&mut self, txn: &mut Transaction, oid: Oid) -> Result<()> {
        let xid = txn.xid();
        if self.snap_xid != 0
            && let Some((_, held)) = txn.omap_predecessor(self.omap_root, oid, self.snap_xid)?
            && let Some(value) = held.live()
        {
            // A snapshot still resolves this OID. Mask its mapping for later
            // XIDs until the last snapshot using the old block is released.
            self.mask_omap(txn, oid, value)?;
            self.moved.remove(&oid);
            return Ok(());
        }
        if let Some((_, latest)) = txn.omap_predecessor(self.omap_root, oid, xid)? {
            let previous = if latest.xid == xid {
                txn.omap_predecessor(self.omap_root, oid, txn.container().xid())?
                    .map(|(_, r)| r.xid)
            } else {
                None
            };
            if latest.xid > self.snap_xid {
                self.omap_remove_at(txn, oid, latest.xid)?;
            }
            if let Some(at) = previous.filter(|&at| at > self.snap_xid) {
                self.omap_remove_at(txn, oid, at)?;
            }
        }
        self.moved.remove(&oid);
        Ok(())
    }

    pub(crate) fn omap_remove_at(
        &mut self,
        txn: &mut Transaction,
        oid: Oid,
        xid: Xid,
    ) -> Result<()> {
        let key = OmapKey::new(oid, xid);
        let (root, owned) = edit_physical_tree(
            txn,
            self.volume_oid,
            self.omap_root as u64,
            ObjType::OMAP,
            pod::as_bytes(&key),
            Edit::RemoveRequired,
            keys::omap(oid, xid),
        )?;
        self.omap_root = root as Paddr;
        self.note_owned_blocks(owned)?;
        Ok(())
    }

    /// Where a virtual object of this volume currently is, taking this
    /// transaction's own rewrites into account.
    pub fn locate(&self, txn: &Transaction, oid: Oid) -> Result<Paddr> {
        if let Some(&paddr) = self.moved.get(&oid) {
            return Ok(paddr);
        }
        let xid = txn.xid();
        txn.container()
            .omap_lookup(&self.omap, oid, xid)?
            .map(|v| v.paddr.get())
            .ok_or(Error::NoMapping { oid, xid })
    }

    /// Find a record in the filesystem tree as it stands mid-transaction.
    ///
    /// The tree on disk is stale once a transaction has rewritten part of it,
    /// and the new nodes are only staged, so the walk goes through the
    /// transaction rather than the container's cache.
    pub fn find_record(
        &self,
        txn: &Transaction,
        cmp: impl FnMut(&[u8]) -> Ordering,
    ) -> Result<Option<Vec<u8>>> {
        self.inspect_record(txn, cmp, |value| Ok(value.to_vec()))
    }

    /// Inspect a record while its leaf is held. Callers that only need the
    /// xattr flags and stream owner can leave the old payload in the leaf.
    pub(crate) fn inspect_record<T>(
        &self,
        txn: &Transaction,
        mut cmp: impl FnMut(&[u8]) -> Ordering,
        inspect: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<Option<T>> {
        let root = self.fs_root_block(txn)?;
        let (leaf, info) = find_leaf(root, &mut cmp, |child| self.fs_node(txn, child))?;
        exact_value(&leaf, &info, &mut cmp)?
            .map(inspect)
            .transpose()
    }

    /// Lay down an empty physical tree and return where its root went.
    ///
    /// A volume newly formatted has no object-map snapshot tree, and the tree
    /// editor rewrites trees rather than starting them.
    pub(crate) fn create_physical_tree(
        &mut self,
        txn: &mut Transaction,
        subtype: ObjType,
        flags: u32,
        key_size: u32,
        val_size: u32,
    ) -> Result<Paddr> {
        use apfuse_core::btree::{BtreeInfo, BtreeInfoFixed};
        use apfuse_core::btree_build::{Layout, NodeSpec, build};

        let paddr = txn.alloc(1)?;
        let node_size = txn.block_size() as u32;
        let info = BtreeInfo {
            fixed: BtreeInfoFixed {
                flags: U32::new(flags),
                node_size: U32::new(node_size),
                key_size: U32::new(key_size),
                val_size: U32::new(val_size),
            },
            longest_key: U32::new(0),
            longest_val: U32::new(0),
            key_count: U64::new(0),
            node_count: U64::new(1),
        };
        let spec = NodeSpec {
            oid: paddr as u64,
            xid: txn.xid(),
            storage: Storage::PHYSICAL,
            subtype,
            level: 0,
            is_root: true,
            is_leaf: true,
            hashed: false,
            noheader: false,
            layout: if key_size > 0 {
                Layout::Fixed {
                    key_size: key_size as usize,
                    val_size: val_size as usize,
                }
            } else {
                Layout::Variable
            },
        };
        let mut block = txn.take_block();
        build(&mut block, &spec, [].into_iter(), Some(&info))
            .ok_or(Error::Malformed("empty tree root does not fit a block"))?;
        apfuse_core::checksum::seal(&mut block);
        txn.stage(paddr, block)?;
        self.note_owned_blocks(1)?;
        Ok(paddr)
    }

    /// Give every block of a physical tree back.
    ///
    /// Used when a tree stops being reachable — a snapshot's own extent
    /// reference tree once the snapshot is gone.
    pub(crate) fn free_physical_tree(&mut self, txn: &mut Transaction, root: Paddr) -> Result<()> {
        if root == 0 {
            return Ok(());
        }
        // The whole tree is checked before any of it is released, so a
        // malformed one is refused without freeing half of it.
        let nodes = physical_tree_nodes(root, |at| txn.read(at))?;
        for &at in nodes.iter().rev() {
            txn.free_owned(at, 1, self.volume_oid)?;
        }
        self.note_owned_blocks(-(nodes.len() as i64))
    }

    /// Number of blocks needed to deep-copy this volume's physical key-upgrade
    /// tree on snapshot creation, or zero when the volume has none.
    pub(crate) fn key_upgrade_tree_node_budget(&self, txn: &Transaction) -> Result<u64> {
        if !self.sb.valid_key_upgrade_layout() {
            return Err(Error::Malformed("invalid key-upgrade tree layout"));
        }
        let root = self.sb.key_upgrade_tree_oid.get() as Paddr;
        if root == 0 {
            return Ok(0);
        }
        let block = txn.read(root)?;
        let info = validate_key_upgrade_root(root, &block)?;
        let count = info.node_count.get();
        if count == 0 || count > txn.container().block_count() {
            return Err(Error::Malformed("key-upgrade tree node count out of range"));
        }
        Ok(count)
    }

    /// Deep-copy the volume's physical key-upgrade rolling B-tree (`incompat
    /// 0x40`, `o_subtype = 0x20`) into newly allocated physical blocks.
    ///
    /// Validates the entire source tree before allocating any blocks, then
    /// copies nodes post-order so every internal child pointer is rewritten to
    /// its newly allocated child block and each node's `o_oid`, `o_xid`, and
    /// Fletcher-64 checksum are updated.
    pub(crate) fn deep_copy_key_upgrade_tree(
        &mut self,
        txn: &mut Transaction,
        old_root: Paddr,
    ) -> Result<Paddr> {
        use alloc::collections::BTreeMap;

        if old_root == 0 {
            return Err(Error::Malformed("missing key-upgrade tree root"));
        }
        let (info, nodes) = key_upgrade_tree_nodes(old_root, |at| txn.read(at))?;
        let xid = txn.xid();
        let mut remapped: BTreeMap<Paddr, Paddr> = BTreeMap::new();

        // `nodes` is pre-order (every parent before its children), so
        // iterating in reverse allocates and maps every child before its parent.
        for &old_paddr in nodes.iter().rev() {
            let src = txn.read(old_paddr)?;
            let node = node_view(&src, &info)?;
            let new_paddr = txn.alloc(1)?;
            let mut dst = txn.take_block();
            dst.copy_from_slice(&src);
            {
                let hdr = pod::read_mut::<ObjPhys>(&mut dst)
                    .ok_or(Error::Malformed("short key-upgrade tree header"))?;
                hdr.oid = U64::new(new_paddr as u64);
                hdr.xid = U64::new(xid);
            }
            if !node.is_leaf() {
                for i in 0..node.len() {
                    let old_child = node
                        .child(i)
                        .ok_or(Error::Malformed("key-upgrade index child missing"))?
                        as Paddr;
                    let &new_child = remapped
                        .get(&old_child)
                        .ok_or(Error::Malformed("key-upgrade child missing from copy map"))?;
                    let range = node
                        .value_range(i)
                        .filter(|r| r.len() == apfuse_core::btree::CHILD_PTR_LEN)
                        .ok_or(Error::Malformed("invalid key-upgrade index child slot"))?;
                    dst[range].copy_from_slice(pod::as_bytes(&U64::new(new_child as u64)));
                }
            }
            apfuse_core::checksum::seal(&mut dst);
            txn.stage(new_paddr, dst)?;
            remapped.insert(old_paddr, new_paddr);
        }

        self.note_owned_blocks(nodes.len() as i64)?;
        remapped
            .get(&old_root)
            .copied()
            .ok_or(Error::Malformed("key-upgrade tree root missing after copy"))
    }

    /// Every mapping in the volume's object map, oldest transaction first.
    ///
    /// Used to work out what a snapshot was holding on to once it is gone.
    pub(crate) fn omap_entries(&self, txn: &Transaction) -> Result<Vec<(Oid, Xid, OmapVal)>> {
        use apfuse_core::omap::{OmapRecord, node_at};
        let mut pending = vec![(self.omap_root, None, None)];
        let mut seen = alloc::collections::BTreeSet::new();
        let mut out = Vec::new();
        let mut counts = None;
        while let Some((address, level, separator)) = pending.pop() {
            if !seen.insert(address) {
                return Err(Error::Malformed("object map node reached twice"));
            }
            let block = txn.read(address)?;
            let node = node_at(&block, address as u64, level).map_err(Error::Malformed)?;
            if node.is_root() {
                counts = node
                    .info()
                    .map(|info| (info.key_count.get(), info.node_count.get()));
            }
            if let Some(expected) = separator {
                let first = node.key(0).and_then(pod::get::<OmapKey>);
                if first != Some(expected) {
                    return Err(Error::Malformed(
                        "object map separator disagrees with child",
                    ));
                }
            }
            if !node.is_leaf() {
                if node.level() as usize >= crate::tree::MAX_DEPTH {
                    return Err(Error::Malformed("object map exceeds maximum depth"));
                }
                for i in (0..node.len()).rev() {
                    let key = node
                        .key(i)
                        .and_then(pod::get::<OmapKey>)
                        .ok_or(Error::Malformed("invalid object map separator"))?;
                    let child = node
                        .child(i)
                        .filter(|&a| a > 0 && a < txn.superblock().block_count.get())
                        .ok_or(Error::Malformed("invalid physical object map child"))?;
                    pending.push((child as Paddr, Some(node.level() - 1), Some(key)));
                }
                continue;
            }
            for i in 0..node.len() {
                let (k, v) = node
                    .entry(i)
                    .ok_or(Error::Malformed("invalid object map entry"))?;
                let oid = pod::get::<OmapKey>(k)
                    .ok_or(Error::Malformed("short object map key"))?
                    .oid
                    .get();
                let r = OmapRecord::parse(
                    k,
                    v,
                    oid,
                    txn.xid(),
                    txn.block_size() as u32,
                    txn.superblock().block_count.get(),
                )
                .map_err(Error::Malformed)?
                .ok_or(Error::Malformed("missing object map record"))?;
                if out
                    .last()
                    .is_some_and(|&(id, xid, _)| (id, xid) >= (oid, r.xid))
                {
                    return Err(Error::Malformed("unordered object map versions"));
                }
                out.push((oid, r.xid, r.value));
            }
        }
        if counts != Some((out.len() as u64, seen.len() as u64)) {
            return Err(Error::Malformed("object map counts disagree with walk"));
        }
        Ok(out)
    }

    /// What the object map's header says about snapshots, as this transaction
    /// has it: what an earlier edit in the same transaction left, or what is
    /// on disk.
    pub(crate) fn omap_snapshots(&self, txn: &Transaction) -> Result<OmapSnapshots> {
        if let Some(state) = self.omap_snap {
            return Ok(state);
        }
        let block = txn.read(self.omap_header)?;
        let phys =
            pod::read::<OmapPhys>(&block).ok_or(Error::Malformed("short object map header"))?;
        Ok(OmapSnapshots {
            root: phys.snapshot_tree_oid.get(),
            count: phys.snap_count.get(),
            most_recent: phys.most_recent_snap.get(),
        })
    }

    /// Look a key up in one of this volume's physical trees, mid-transaction.
    pub(crate) fn find_physical(
        &self,
        txn: &Transaction,
        root: Paddr,
        mut cmp: impl FnMut(&[u8]) -> Ordering,
    ) -> Result<Option<Vec<u8>>> {
        if root == 0 {
            return Ok(None);
        }
        let (leaf, info) = find_leaf(txn.read(root)?, &mut cmp, |child| txn.read(child as Paddr))?;
        Ok(exact_value(&leaf, &info, &mut cmp)?.map(<[u8]>::to_vec))
    }

    /// Apply a change to the tree of physical extent references.
    pub fn edit_extentref(
        &mut self,
        txn: &mut Transaction,
        key: &[u8],
        change: Edit<'_>,
        cmp: impl FnMut(&[u8]) -> Ordering,
    ) -> Result<()> {
        // A volume that has never held a shared block has no such tree, and a
        // root of zero is that absence, not block zero: editing there would
        // read the container superblock as a node and hand it to the allocator
        // to be replaced and freed.
        if self.extentref_root == 0 {
            if matches!(change, Edit::Remove) {
                return Ok(());
            }
            let root = self.create_physical_tree(
                txn,
                ObjType::BLOCKREFTREE,
                crate::snapshot::EXTENTREF_TREE_FLAGS,
                0,
                0,
            )?;
            self.extentref_root = root;
        }
        let (root, owned) = edit_physical_tree(
            txn,
            self.volume_oid,
            self.extentref_root as u64,
            ObjType::BLOCKREFTREE,
            key,
            change,
            cmp,
        )?;
        self.extentref_root = root as Paddr;
        self.note_owned_blocks(owned)?;
        Ok(())
    }

    /// The root of the extent reference tree as it stands mid-transaction.
    pub fn extentref_root(&self) -> Paddr {
        self.extentref_root
    }

    /// Take the list of entries whose stored spelling has gone, so the caller
    /// can tell whoever caches names about them.
    pub fn take_vanished(&mut self) -> Vec<(u64, Vec<u8>)> {
        core::mem::take(&mut self.vanished)
    }

    /// Note that a snapshot has been taken, so that everything the volume
    /// replaces from here is kept for it.
    pub(crate) fn set_snapshot_xid(&mut self, xid: Xid) {
        self.snap_xid = xid;
    }

    /// Start the volume on a different extent reference tree.
    pub(crate) fn set_extentref_root(&mut self, root: Paddr) {
        self.extentref_root = root;
        // The remembered run belongs to the tree being left behind. Extending
        // it in the new one would claim blocks a snapshot is holding, and
        // freeing them later would take the snapshot's copy with them.
        self.last_pext = None;
    }

    /// Read nodes of this volume's trees as the transaction sees them.
    pub fn source<'a>(&'a self, txn: &'a Transaction) -> TxnSource<'a> {
        TxnSource { writer: self, txn }
    }

    /// Read the volume as the transaction has it, unpublished work included.
    pub fn reader<'a>(&'a self, txn: &'a Transaction) -> crate::volume::Reader<TxnSource<'a>> {
        crate::volume::Reader(self.source(txn))
    }

    /// The filesystem tree's root block, mid-transaction.
    pub fn fs_root_block(&self, txn: &Transaction) -> Result<crate::sync::Arc<Block>> {
        self.fs_node(txn, self.sb.root_tree_oid.get())
    }

    /// A node of the filesystem tree, mid-transaction.
    pub(crate) fn fs_node(&self, txn: &Transaction, oid: Oid) -> Result<crate::sync::Arc<Block>> {
        read_fs_node(txn, &self.omap, &self.moved, oid)
    }

    /// How many more blocks the volume's quota lets it own, counting what
    /// this transaction has given it and taken away; `None` without a quota.
    pub(crate) fn quota_room(&self) -> Result<Option<u64>> {
        let policy = self.sb.space_policy();
        if policy.quota == 0 {
            return Ok(None);
        }
        policy
            .quota_room(self.owned_delta)
            .map(Some)
            .ok_or(Error::Malformed("volume allocation count out of range"))
    }

    pub(crate) fn check_quota_growth(&self, growth: u64) -> Result<()> {
        let policy = self.sb.space_policy();
        if policy.quota != 0 {
            let room = policy
                .quota_room(self.owned_delta)
                .ok_or(Error::Malformed("volume allocation count out of range"))?;
            if growth > room {
                return Err(Error::QuotaExceeded);
            }
        }
        Ok(())
    }

    /// Note blocks this volume gained or gave up outside its trees.
    pub fn note_blocks(&mut self, delta: i64) -> Result<()> {
        let allocated = delta.max(0) as u64;
        let freed = delta.min(0).unsigned_abs();
        self.sb
            .record_data_blocks(allocated, freed)
            .ok_or(Error::Malformed("invalid lifetime block counts"))?;
        self.note_owned_blocks(delta)
    }

    /// Net physical ownership includes metadata written on this volume's behalf.
    pub(crate) fn note_owned_blocks(&mut self, delta: i64) -> Result<()> {
        self.owned_delta = self
            .owned_delta
            .checked_add(delta)
            .ok_or(Error::Malformed("volume block count overflow"))?;
        Ok(())
    }

    /// Whether any snapshot still needs older copies of this volume's objects.
    pub(crate) fn retains_snapshots(&self) -> bool {
        self.sb.num_snapshots.get() > 0
    }

    /// Move the object map's header to follow its tree.
    fn rewrite_omap_header(&mut self, txn: &mut Transaction) -> Result<()> {
        if self.header_names == self.omap_root && self.omap_snap.is_none() {
            return Ok(());
        }
        let mut block = (*txn.read(self.omap_header)?).clone();
        let reuse = txn.is_fresh(self.omap_header);
        let paddr = if reuse {
            self.omap_header
        } else {
            txn.alloc(1)?
        };
        {
            let phys = pod::read_mut::<OmapPhys>(&mut block)
                .ok_or(Error::Malformed("short object map header"))?;
            phys.tree_oid = U64::new(self.omap_root as u64);
            phys.o.oid = U64::new(paddr as u64);
            phys.o.xid = U64::new(txn.xid());
            if let Some(state) = self.omap_snap {
                phys.snapshot_tree_oid = U64::new(state.root);
                phys.snapshot_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
                phys.snap_count = U32::new(state.count);
                phys.most_recent_snap = U64::new(state.most_recent);
            }
        }
        apfuse_core::checksum::seal(&mut block);
        txn.stage(paddr, block)?;
        if !reuse {
            txn.free_owned(self.omap_header, 1, self.volume_oid)?;
        }

        self.omap_header = paddr;
        self.header_names = self.omap_root;
        self.omap_snap = None;
        self.sb.omap_oid = U64::new(paddr as u64);
        Ok(())
    }

    pub(crate) fn encode_superblock(&self, txn: &mut Transaction, sb: &ApfsSuperblock) -> Block {
        let mut block = txn.take_block();
        let (known, tail) = block.split_at_mut(size_of::<ApfsSuperblock>());
        known.copy_from_slice(pod::as_bytes(sb));
        tail.copy_from_slice(&self.superblock_template[known.len()..]);
        apfuse_core::checksum::seal(&mut block);
        block
    }

    /// Write the volume superblock and record where it went.
    ///
    /// The superblock is a virtual object of the container's map, so the
    /// caller has to fold the returned mapping into that map.
    pub fn finish(&mut self, txn: &mut Transaction) -> Result<(Oid, Paddr)> {
        txn.select_volume_space(&self.sb)?;
        self.rewrite_omap_header(txn)?;
        let old = txn.container().resolve_at(
            txn.container().omap(),
            self.volume_oid,
            txn.container().xid(),
        )?;
        let paddr = match self.superblock_at {
            Some(paddr) => paddr,
            None => {
                let paddr = txn.alloc(1)?;
                txn.free_owned(old, 1, self.volume_oid)?;
                paddr
            }
        };
        self.superblock_at = Some(paddr);

        // Settled before the superblock is serialised, since the superblock is
        // what carries it. A transaction may finish several times — a mount
        // leaves a complete state after every operation — so what has already
        // been counted is not counted again.
        self.sb.fs_alloc_count = txn
            .apply_volume_delta(self.sb.space_policy(), self.owned_delta)?
            .into();
        self.owned_delta = 0;
        self.sb.extentref_tree_oid = U64::new(self.extentref_root as u64);
        self.sign(txn.xid());
        self.sb.o = ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(self.volume_oid),
            xid: U64::new(txn.xid()),
            ty: U32::new(Storage::VIRTUAL | ObjType::FS.0),
            subtype: U32::new(0),
        };

        let block = self.encode_superblock(txn, &self.sb);
        txn.stage(paddr, block)?;
        Ok((self.volume_oid, paddr))
    }
}

/// What this engine calls itself in a volume's list of the software that
/// changed it, as macOS and the other Linux driver each name themselves there.
const MODIFIED_BY: &str = concat!("apfs-linux-rs (", env!("CARGO_PKG_VERSION"), ")");
const _: () = assert!(MODIFIED_BY.len() < APFS_MODIFIED_NAMELEN);

impl VolumeWriter {
    /// Put this engine at the head of the volume's history of the software
    /// that changed it, as having changed it in transaction `xid`.
    ///
    /// The history holds the newest first. A run of changes by this engine
    /// is one entry, moved on with each transaction, so a checker finds its
    /// last transaction the volume's newest. The clone information goes with
    /// it: an epoch says from which inode on the volume's `WAS_EVER_CLONED`
    /// flags mean something, and its transaction says until when the
    /// software keeping them up was the last to write. Without an epoch the
    /// volume never promised the flags, and this does not start to.
    fn sign(&mut self, xid: Xid) {
        let mut id = [0; APFS_MODIFIED_NAMELEN];
        id[..MODIFIED_BY.len()].copy_from_slice(MODIFIED_BY.as_bytes());
        let now = self.now();
        let history = &mut self.sb.modified_by;
        if history[0].id != id {
            history.copy_within(..APFS_MAX_HIST - 1, 1);
            history[0].id = id;
        }
        history[0].timestamp = U64::new(now);
        history[0].last_xid = U64::new(xid);
        if self.sb.cloneinfo_id_epoch.get() != 0 {
            self.sb.cloneinfo_xid = U64::new(xid);
        }
    }
}

/// The leaf of a tree where `cmp`'s key belongs, found from the tree's root,
/// with the tree's description from the root.
///
/// Each node has to sit one level below its parent, and the root no deeper
/// than [`crate::tree::MAX_DEPTH`]. Without that, an index node naming itself
/// or an ancestor as its child, checksums intact, keeps the walk going for
/// ever.
fn find_leaf(
    root: crate::sync::Arc<Block>,
    cmp: &mut impl FnMut(&[u8]) -> Ordering,
    mut fetch: impl FnMut(u64) -> Result<crate::sync::Arc<Block>>,
) -> Result<(crate::sync::Arc<Block>, BtreeInfo)> {
    let info = tree_info(&root)?;
    let mut block = root;
    let mut expected = None;
    loop {
        let child = {
            let node = node_view(&block, &info)?;
            check_level(&node, expected)?;
            if node.is_leaf() {
                break;
            }
            expected = Some(node.level() - 1);
            let idx = node
                .checked_search_by(&mut *cmp)
                .map_err(Error::Malformed)?
                .map_or(0, |(i, _)| i);
            node.child(idx)
                .ok_or(Error::Malformed("index node child missing"))?
        };
        block = fetch(child)?;
    }
    Ok((block, info))
}

/// The value stored under exactly `cmp`'s key in a leaf, if there is one.
fn exact_value<'b>(
    leaf: &'b Block,
    info: &BtreeInfo,
    cmp: &mut impl FnMut(&[u8]) -> Ordering,
) -> Result<Option<&'b [u8]>> {
    let node = node_view(leaf, info)?;
    Ok(
        match node.checked_search_by(cmp).map_err(Error::Malformed)? {
            Some((idx, true)) => node.value(idx),
            _ => None,
        },
    )
}

fn validate_key_upgrade_root(root: Paddr, block: &Block) -> Result<BtreeInfo> {
    let hdr = pod::read::<ObjPhys>(block)
        .ok_or(Error::Malformed("short key-upgrade tree header"))?;
    if !hdr.storage().is_physical()
        || hdr.oid.get() != root as u64
        || hdr.kind() != ObjType::BTREE
        || hdr.subkind() != ObjType::KEY_UPGRADE_TREE
    {
        return Err(Error::Malformed("invalid key-upgrade tree header"));
    }
    let info = tree_info(block)?;
    if info.fixed.key_size.get() != 8
        || info.fixed.val_size.get() != 24
        || info.is_hashed()
        || info.child_noheader()
    {
        return Err(Error::Malformed("invalid key-upgrade tree layout"));
    }
    let node = node_view(block, &info)?;
    if !node.is_root() || !node.is_fixed() {
        return Err(Error::Malformed("invalid key-upgrade tree layout"));
    }
    Ok(info)
}

/// Every node of a physical key-upgrade rolling B-tree (`incompat 0x40`,
/// `o_subtype = 0x20`, fixed 8-byte keys / 24-byte values), validated in full.
pub(crate) fn key_upgrade_tree_nodes(
    root: Paddr,
    mut read: impl FnMut(Paddr) -> Result<crate::sync::Arc<Block>>,
) -> Result<(BtreeInfo, Vec<Paddr>)> {
    if root == 0 {
        return Err(Error::Malformed("missing key-upgrade tree root"));
    }
    let root_block = read(root)?;
    let info = validate_key_upgrade_root(root, &root_block)?;
    let nodes = physical_tree_nodes(root, |at| {
        let block = read(at)?;
        let expected = if at == root {
            ObjType::BTREE
        } else {
            ObjType::BTREE_NODE
        };
        let hdr = pod::read::<ObjPhys>(&block)
            .ok_or(Error::Malformed("short key-upgrade tree header"))?;
        if !hdr.storage().is_physical()
            || hdr.oid.get() != at as u64
            || hdr.kind() != expected
            || hdr.subkind() != ObjType::KEY_UPGRADE_TREE
        {
            return Err(Error::Malformed("invalid key-upgrade tree node"));
        }
        let node = node_view(&block, &info)?;
        if !node.is_fixed() {
            return Err(Error::Malformed("non-fixed key-upgrade tree node"));
        }
        if node.len() > node.capacity() {
            return Err(Error::Malformed("key-upgrade tree node key count exceeds table"));
        }
        if !node.is_leaf() {
            let mut slots = Vec::with_capacity(node.len());
            for i in 0..node.len() {
                let child = node
                    .child(i)
                    .ok_or(Error::Malformed("key-upgrade index child missing"))?;
                let range = node
                    .value_range(i)
                    .ok_or(Error::Malformed("invalid key-upgrade index child slot"))?;
                if child == 0 || range.len() != apfuse_core::btree::CHILD_PTR_LEN {
                    return Err(Error::Malformed("invalid key-upgrade index child pointer"));
                }
                slots.push((range.start, range.end));
            }
            slots.sort_unstable_by_key(|&(start, _)| start);
            if slots.windows(2).any(|w| w[0].1 > w[1].0) {
                return Err(Error::Malformed("overlapping key-upgrade index child slots"));
            }
        }
        Ok(block)
    })?;
    if info.node_count.get() != nodes.len() as u64 {
        return Err(Error::Malformed("key-upgrade tree node count mismatch"));
    }
    Ok((info, nodes))
}

/// Every node of a physical tree, each parent before its children.
///
/// A node reached a second time is an error: a tree whose index nodes share a
/// child would be walked once per path to it, which grows exponentially with
/// depth, and the shared blocks would be released more than once. Each node
/// must also be a node of a physical tree, at the level its parent implies,
/// and named by its own address.
pub(crate) fn physical_tree_nodes(
    root: Paddr,
    mut read: impl FnMut(Paddr) -> Result<crate::sync::Arc<Block>>,
) -> Result<Vec<Paddr>> {
    let info = tree_info(&*read(root)?)?;
    let mut pending = vec![(root, None)];
    let mut seen = alloc::collections::BTreeSet::new();
    let mut nodes = Vec::new();
    while let Some((at, level)) = pending.pop() {
        if !seen.insert(at) {
            return Err(Error::Malformed("btree node reached twice"));
        }
        let block = read(at)?;
        let node = node_view(&block, &info)?;
        let header = &node.header().o;
        let kind = if level.is_none() {
            ObjType::BTREE
        } else {
            ObjType::BTREE_NODE
        };
        if header.oid.get() != at as u64
            || !header.storage().is_physical()
            || header.kind() != kind
            || node.is_root() != level.is_none()
        {
            return Err(Error::Malformed("physical btree node identity mismatch"));
        }
        check_level(&node, level)?;
        nodes.push(at);
        if !node.is_leaf() {
            for i in 0..node.len() {
                let child = node
                    .child(i)
                    .ok_or(Error::Malformed("index node child missing"))?;
                pending.push((child as Paddr, Some(node.level() - 1)));
            }
        }
    }
    Ok(nodes)
}

fn tree_info(root: &Block) -> Result<BtreeInfo> {
    root.len()
        .checked_sub(BTREE_INFO_LEN)
        .and_then(|at| pod::read_at::<BtreeInfo>(root, at))
        .copied()
        .ok_or(Error::Malformed("btree root has no info block"))
}

fn node_view<'b>(block: &'b Block, info: &BtreeInfo) -> Result<Node<'b>> {
    Node::new(
        block,
        info.fixed.key_size.get() as usize,
        info.fixed.val_size.get() as usize,
    )
    .ok_or(Error::Malformed("malformed btree node"))
}

/// Check that a node is at the level its parent implies or, for a root
/// (`None`), shallower than any tree this driver walks; and that it is a leaf
/// exactly when it is at level zero.
fn check_level(node: &Node<'_>, expected: Option<u16>) -> Result<()> {
    let level = node.level();
    let placed = match expected {
        Some(expected) => level == expected,
        None => usize::from(level) < crate::tree::MAX_DEPTH,
    };
    if !placed || node.is_leaf() != (level == 0) {
        return Err(Error::Malformed("btree node level out of place"));
    }
    Ok(())
}

/// What an object map records about the snapshots taken over it.
#[derive(Clone, Copy, Debug)]
pub struct OmapSnapshots {
    /// Root of the tree of snapshot transactions, or zero when there is none.
    pub root: u64,
    pub count: u32,
    /// Transaction of the newest snapshot, or zero.
    pub most_recent: Xid,
}

/// Whether a snapshot still reaches the copy of `oid` that is on disk.
///
/// Only the newest snapshot matters: an older copy is reachable exactly when
/// some snapshot was taken at or after the transaction that wrote it, and the
/// newest snapshot is the one furthest along. A copy written after every
/// snapshot is reachable from nothing once it has been replaced.
fn snapshot_holds(
    omap: &Omap,
    oid: Oid,
    xid: Xid,
    snap_xid: Xid,
    txn: &Transaction,
) -> Result<bool> {
    if snap_xid == 0 {
        return Ok(false);
    }
    Ok(txn.container().omap_entry_xid(omap, oid, xid)?.is_some_and(|prev| prev <= snap_xid))
}

/// Reads a volume's tree nodes through an open transaction, so a walk sees the
/// blocks it has staged rather than the ones still on disk.
///
/// It is also the transaction's [`View`](crate::volume::View): a
/// [`Reader`](crate::volume::Reader) over it answers every read with what the
/// operations so far have done, none of it yet published.
pub struct TxnSource<'a> {
    writer: &'a VolumeWriter,
    txn: &'a Transaction,
}

impl crate::tree::NodeSource for TxnSource<'_> {
    fn node_block(
        &self,
        oid: u64,
        kind: crate::tree::ChildKind,
        _check: crate::container::NodeCheck<'_>,
    ) -> Result<crate::sync::Arc<Block>> {
        match kind {
            crate::tree::ChildKind::Virtual => self.writer.fs_node(self.txn, oid),
            crate::tree::ChildKind::Physical => {
                let block = self.txn.read(oid as Paddr)?;
                check_physical_node(&block, oid)?;
                Ok(block)
            }
            crate::tree::ChildKind::Ephemeral => {
                Err(Error::Malformed("ephemeral node in a volume tree"))
            }
        }
    }
}

impl crate::volume::View for TxnSource<'_> {
    #[inline]
    fn superblock(&self) -> &ApfsSuperblock {
        &self.writer.sb
    }
    #[inline]
    fn container(&self) -> &Container {
        self.txn.container()
    }
    #[inline]
    fn xid(&self) -> Xid {
        self.txn.xid()
    }
    fn fs_tree(&self) -> Result<crate::tree::Tree<'_, dyn crate::tree::NodeSource + '_>> {
        let nodes: &dyn crate::tree::NodeSource = self;
        let root = self.writer.fs_root_block(self.txn)?;
        crate::tree::Tree::new(nodes, root, crate::tree::ChildKind::Virtual)
    }
    /// None: only a sealed volume has one, and a sealed volume is never
    /// opened for writing.
    #[inline]
    fn fext_tree(&self) -> Result<Option<crate::tree::Tree<'_, dyn crate::tree::NodeSource + '_>>> {
        Ok(None)
    }
    fn extentref_tree(
        &self,
    ) -> Result<Option<crate::tree::Tree<'_, dyn crate::tree::NodeSource + '_>>> {
        let root = self.writer.extentref_root();
        if root == 0 {
            return Ok(None);
        }
        let nodes: &dyn crate::tree::NodeSource = self;
        let block = self.txn.read(root)?;
        crate::tree::Tree::new(nodes, block, crate::tree::ChildKind::Physical).map(Some)
    }
    #[inline]
    fn read_data(&self, at: u64, buf: &mut [u8]) -> Result<()> {
        self.txn.container().read_data(
            Some(self.txn.staged()),
            at,
            buf,
            self.writer.sb.is_encrypted(),
        )
    }
    #[cfg(feature = "encryption")]
    #[inline]
    fn read_volume_data(&self, at: u64, crypto_at: u64, buf: &mut [u8]) -> Result<()> {
        self.txn
            .container()
            .read_volume_data(Some(self.txn.staged()), at, crypto_at, buf)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::sync::Arc;
    use apfuse_core::btree::tree_flag;
    use apfuse_core::btree_build::{Layout, NodeSpec, build};
    use std::collections::HashMap;

    /// A node of a physical tree of eight-byte keys and values at `at`: a
    /// leaf, or at a higher `level` an index node naming each child by its
    /// address under its first key.
    pub(crate) fn node(at: u64, level: u16, root: bool, entries: &[(u64, u64)]) -> Arc<Block> {
        let keys: Vec<_> = entries.iter().map(|e| e.0.to_le_bytes()).collect();
        let values: Vec<_> = entries.iter().map(|e| e.1.to_le_bytes()).collect();
        let spec = NodeSpec {
            oid: at,
            xid: 1,
            storage: Storage::PHYSICAL,
            subtype: ObjType::OMAP_SNAPSHOT,
            level,
            is_root: root,
            is_leaf: level == 0,
            hashed: false,
            noheader: false,
            layout: Layout::Fixed {
                key_size: 8,
                val_size: 8,
            },
        };
        let mut info = BtreeInfo::default();
        info.fixed.flags = U32::new(tree_flag::PHYSICAL);
        info.fixed.node_size = U32::new(4096);
        info.fixed.key_size = U32::new(8);
        info.fixed.val_size = U32::new(8);
        let mut block = Block::zeroed(4096);
        let records = keys.iter().zip(&values).map(|(k, v)| (&k[..], &v[..]));
        build(&mut block, &spec, records, root.then_some(&info)).expect("the node fits");
        Arc::new(block)
    }

    fn nodes(list: Vec<Arc<Block>>) -> HashMap<u64, Arc<Block>> {
        list.into_iter()
            .map(|b| (pod::read::<ObjPhys>(&b).expect("a header").oid.get(), b))
            .collect()
    }

    fn reader(tree: &HashMap<u64, Arc<Block>>) -> impl FnMut(u64) -> Result<Arc<Block>> + '_ {
        |at| tree.get(&at).cloned().ok_or(Error::Io)
    }

    #[test]
    fn a_lookup_walks_down_to_its_leaf() {
        let tree = nodes(vec![
            node(10, 1, true, &[(1, 11), (5, 12)]),
            node(11, 0, false, &[(1, 100), (2, 200)]),
            node(12, 0, false, &[(5, 500), (6, 600)]),
        ]);
        for (key, want) in [(6, Some(600u64)), (2, Some(200)), (3, None), (0, None)] {
            let mut cmp = keys::u64_key(key);
            let (leaf, info) = find_leaf(Arc::clone(&tree[&10]), &mut cmp, reader(&tree)).unwrap();
            let found = exact_value(&leaf, &info, &mut cmp).unwrap();
            assert_eq!(found, want.map(u64::to_le_bytes).as_ref().map(|v| &v[..]));
        }
    }

    /// An index node naming itself, or an ancestor, as its child. The walk
    /// used to follow it for ever.
    #[test]
    fn a_lookup_through_a_cycle_is_refused() {
        let own = nodes(vec![node(10, 1, true, &[(1, 10)])]);
        let up = nodes(vec![
            node(10, 2, true, &[(1, 11)]),
            node(11, 1, false, &[(1, 10)]),
        ]);
        let deep = nodes(vec![node(10, 40, true, &[(1, 10)])]);
        for tree in [own, up, deep] {
            let mut cmp = keys::u64_key(1);
            let walk = find_leaf(Arc::clone(&tree[&10]), &mut cmp, reader(&tree));
            assert!(matches!(walk, Err(Error::Malformed(_))));
        }
    }

    #[test]
    fn every_node_of_a_tree_is_listed_once_parents_first() {
        let tree = nodes(vec![
            node(10, 1, true, &[(1, 11), (5, 12)]),
            node(11, 0, false, &[(1, 100)]),
            node(12, 0, false, &[(5, 500)]),
        ]);
        let listed = physical_tree_nodes(10, |at| reader(&tree)(at as u64)).unwrap();
        assert_eq!(listed[0], 10);
        let mut sorted = listed.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, [10, 11, 12]);
    }

    /// Index nodes that share children. Each of fourteen levels names the
    /// one below twice, which used to mean 2^14 visits, freeing every block
    /// over and over.
    #[test]
    fn a_tree_whose_nodes_share_a_child_is_refused() {
        let mut list = vec![node(114, 14, true, &[(1, 113), (2, 113)])];
        list.extend((1..14u16).map(|level| {
            let below = 100 + u64::from(level) - 1;
            node(
                100 + u64::from(level),
                level,
                false,
                &[(1, below), (2, below)],
            )
        }));
        list.push(node(100, 0, false, &[(1, 1)]));
        let tree = nodes(list);
        let mut reads = 0;
        let walk = physical_tree_nodes(114, |at| {
            reads += 1;
            reader(&tree)(at as u64)
        });
        assert!(matches!(
            walk,
            Err(Error::Malformed("btree node reached twice"))
        ));
        // Each node once, plus the root for its description.
        assert_eq!(reads, 16);
    }

    #[test]
    fn a_block_out_of_place_in_a_tree_is_refused() {
        let cases = [
            // A child one level too high, the way a cycle back to the root is.
            nodes(vec![
                node(10, 1, true, &[(1, 11)]),
                node(11, 1, false, &[(1, 10)]),
            ]),
            // A child that calls itself a different block.
            nodes(vec![
                node(10, 1, true, &[(1, 11)]),
                node(12, 0, false, &[(1, 1)]),
            ]),
            // A second root inside the tree.
            nodes(vec![
                node(10, 1, true, &[(1, 11)]),
                node(11, 0, true, &[(1, 1)]),
            ]),
        ];
        for mut tree in cases {
            if let Some(stray) = tree.remove(&12) {
                tree.insert(11, stray);
            }
            let walk = physical_tree_nodes(10, |at| reader(&tree)(at as u64));
            assert!(matches!(walk, Err(Error::Malformed(_))));
        }
    }

    #[test]
    fn volume_writer_open_rejects_encryption_rolling() {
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

        let dev = crate::sync::Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 8 * 1024 * 1024])));
        let cx = format_container(
            crate::sync::Arc::clone(&dev) as crate::sync::Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("ErState")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let bs = cx.block_size();
        drop(cx);

        // Set er_state_oid = 1 on the volume superblock and reseal its checksum.
        {
            let mut img = dev.0.lock().unwrap();
            let mut patched = false;
            for block in img.chunks_exact_mut(bs) {
                if &block[32..36] == b"APSB" && apfuse_core::checksum::verify(block) {
                    let sb = pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block)
                        .expect("apsb");
                    sb.er_state_oid = U64::new(1);
                    apfuse_core::checksum::seal(block);
                    patched = true;
                }
            }
            assert!(patched, "expected to patch APSB");
        }

        let cx = Container::open(dev as crate::sync::Arc<dyn crate::device::Device>).expect("open");
        assert!(matches!(
            VolumeWriter::open(&cx, oid),
            Err(Error::Unsupported {
                feature: "encryption rolling in progress",
                bits: 1,
            })
        ));
    }
}
