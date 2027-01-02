// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Snapshots.
//!
//! A snapshot is the volume as it stood at one transaction. Its metadata lives
//! in a tree of its own, keyed by that transaction; the record names the volume
//! superblock the snapshot froze, and reading through that superblock at that
//! transaction gives back exactly what the volume held. Nothing in a snapshot
//! is copied: the object map keeps every mapping a live snapshot still needs,
//! which is why the write path removes a mapping only when none does.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

#[cfg(feature = "rw")]
use apfuse_core::jrec::J_SNAP_METADATA_VAL_HEAD_LEN;
use apfuse_core::jrec::{JKey, RecType, SnapMetadataVal};
use apfuse_core::object::{Oid, Xid};
use apfuse_core::pod;
use apfuse_core::{Error, Result};

use crate::Container;
use crate::container::CxRef;
use crate::volume::Volume;

/// One snapshot of a volume.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Snapshot {
    /// The transaction the volume is frozen at.
    pub xid: Xid,
    pub name: Vec<u8>,
    pub create_time: u64,
    pub change_time: u64,
    /// Physical block of the frozen volume superblock.
    pub sblock_oid: Oid,
    /// The extent reference tree as it stood when the snapshot was taken.
    pub extentref_tree_oid: u64,
    /// Inode the snapshot was taken through, when it was taken of a directory.
    pub inum: u64,
    pub flags: u32,
}

impl Snapshot {
    fn record(xid: Xid, value: &[u8]) -> Result<Self> {
        let v = SnapMetadataVal::parse(value).ok_or(Error::Malformed("invalid snapshot record"))?;
        if xid == 0 || v.sblock_oid == 0 {
            return Err(Error::Malformed("snapshot identity missing"));
        }
        Ok(Self {
            xid,
            name: v.name.to_vec(),
            sblock_oid: v.sblock_oid,
            extentref_tree_oid: v.extentref_tree_oid,
            create_time: v.create_time,
            change_time: v.change_time,
            inum: v.inum,
            flags: v.flags,
        })
    }

    fn metadata(key: &[u8], value: &[u8]) -> Result<Option<Self>> {
        let head = pod::get::<JKey>(key).ok_or(Error::Malformed("short snapshot key"))?;
        if head.rec_type() != RecType::SNAP_METADATA {
            return Ok(None);
        }
        if key.len() != 8 {
            return Err(Error::Malformed("invalid snapshot key length"));
        }
        Self::record(head.obj_id(), value).map(Some)
    }
}

impl Volume<'_> {
    /// Every snapshot of this volume, oldest first.
    pub fn snapshots(&self) -> Result<Vec<Snapshot>> {
        let Some(tree) = self.snap_meta_tree()? else {
            return Ok(Vec::new());
        };
        listed(tree.iter()?)
    }

    /// The snapshot with this name, if the volume has one.
    pub fn snapshot_named(&self, name: &[u8]) -> Result<Option<Snapshot>> {
        let Some(tree) = self.snap_meta_tree()? else {
            return Ok(None);
        };
        lookup_name(&tree, self.xid(), name)
    }
}

/// The snapshots a metadata tree lists, oldest first.
///
/// The tree holds names as well as metadata; the metadata records are the
/// ones keyed by the transaction the snapshot froze. Keys checked to ascend
/// therefore bring them out oldest first, with no sort.
fn listed<S: crate::tree::NodeSource>(
    mut iter: crate::tree::TreeIter<'_, S>,
) -> Result<Vec<Snapshot>> {
    let mut out = Vec::new();
    let mut order = crate::data::Ascending::new(false);
    while let Some(record) = iter.next_with(|key, value| {
        order.check(key)?;
        Snapshot::metadata(key, value)
    })? {
        if let Some(snapshot) = record? {
            out.push(snapshot);
        }
    }
    Ok(out)
}

fn lookup_name<S: crate::tree::NodeSource>(
    tree: &crate::tree::Tree<'_, S>,
    latest: Xid,
    name: &[u8],
) -> Result<Option<Snapshot>> {
    let Some((block, kv)) = tree.lookup(snap_cmp(NO_OBJECT, RecType::SNAP_NAME, name))? else {
        return Ok(None);
    };
    let xid = u64::from_le_bytes(
        crate::tree::slice_of(&block, kv.val)
            .try_into()
            .map_err(|_| Error::Malformed("invalid snapshot name record"))?,
    );
    if xid == 0 || xid > latest {
        return Err(Error::Malformed("invalid snapshot transaction"));
    }
    let (block, kv) = tree
        .lookup(crate::keys::fs_head(xid, RecType::SNAP_METADATA))?
        .ok_or(Error::Malformed("snapshot metadata missing"))?;
    let snap = Snapshot::record(xid, crate::tree::slice_of(&block, kv.val))?;
    if snap.name != name {
        return Err(Error::Malformed(
            "snapshot name index disagrees with metadata",
        ));
    }
    Ok(Some(snap))
}

/// Select a historical view from the live snapshot index. A pending system
/// update can leave the live catalog different from the booted snapshot.
pub fn named(cx: &Container, volume_oid: Oid, name: &[u8]) -> Result<Option<Snapshot>> {
    let live = Volume::superblock_of(cx, volume_oid, cx.xid())?;
    let root = live.snap_meta_tree_oid.get();
    if root == 0 {
        return Ok(None);
    }
    let context = crate::container::TreeCtx::physical(cx);
    let block = cx.read_checked(root as i64, apfuse_core::object::ObjType::BTREE)?;
    let tree = crate::tree::Tree::new(&context, block, crate::tree::ChildKind::Physical)?
        .with_physical_layout(apfuse_core::object::ObjType::SNAPMETATREE);
    lookup_name(&tree, cx.xid(), name)
}

/// Mount a volume as one of its snapshots left it.
///
/// The snapshot's own superblock is read at the transaction it froze, and
/// every tree under it is walked at that transaction, so the object map hands
/// back the blocks that were live then rather than the ones live now.
pub fn mount<'a>(cx: CxRef<'a>, volume_oid: Oid, snapshot: &Snapshot) -> Result<Volume<'a>> {
    Volume::mount_snapshot(cx, volume_oid, snapshot.sblock_oid, snapshot.xid)
}

/// Snapshots of the volume in a container slot, without mounting it.
pub fn list(cx: &Container, volume_oid: Oid) -> Result<Vec<Snapshot>> {
    Volume::open(cx, volume_oid)?.snapshots()
}

// ------------------------------------------------------------------ writing

#[cfg(feature = "rw")]
use apfuse_core::le::{U16, U32, U64};
#[cfg(feature = "rw")]
use apfuse_core::object::{ObjPhys, ObjType, Paddr, Storage};
#[cfg(feature = "rw")]
use apfuse_core::omap::OmapSnapshot;
use core::cmp::Ordering;

#[cfg(feature = "rw")]
use crate::btree_write::Edit;
#[cfg(feature = "rw")]
use crate::txn::Transaction;
#[cfg(feature = "rw")]
use crate::write::{VolumeWriter, edit_physical_tree};

/// Key of a snapshot's metadata: the transaction it froze.
#[cfg(feature = "rw")]
fn metadata_key(xid: Xid) -> [u8; 8] {
    pod::as_bytes(&JKey::new(xid, RecType::SNAP_METADATA))
        .try_into()
        .expect("a j_key is eight bytes")
}

/// Key of a snapshot's name.
///
/// A name record has no object to name, and says so with an object id of all
/// ones; fsck rejects any other. The names therefore sort together, after
/// every metadata record, and form an index of their own.
const NO_OBJECT: u64 = apfuse_core::jrec::OBJ_ID_MASK;

#[cfg(feature = "rw")]
fn name_key(name: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(10 + name.len() + 1);
    key.extend_from_slice(pod::as_bytes(&JKey::new(NO_OBJECT, RecType::SNAP_NAME)));
    key.extend_from_slice(pod::as_bytes(&U16::new(name.len() as u16 + 1)));
    key.extend_from_slice(name);
    key.push(0);
    key
}

/// Compare against a stored `j_snap_name_key`, which is a header, a length and
/// a NUL-terminated name.
/// Order records of the snapshot metadata tree.
///
/// By object and then by kind, as everywhere else in APFS; a name record has
/// no object, so the names sort together after the metadata, and among
/// themselves by the name.
fn snap_cmp(obj_id: u64, ty: RecType, name: &[u8]) -> impl FnMut(&[u8]) -> Ordering + '_ {
    move |stored: &[u8]| {
        let Some(hdr) = pod::get::<JKey>(stored) else {
            return Ordering::Greater;
        };
        let order = hdr.obj_id().cmp(&obj_id).then(hdr.rec_type().0.cmp(&ty.0));
        if order != Ordering::Equal || ty != RecType::SNAP_NAME {
            return order;
        }
        match apfuse_core::jrec::SnapNameKey::parse(stored) {
            Some(k) => k.name.cmp(name),
            None => Ordering::Greater,
        }
    }
}

#[cfg(feature = "rw")]
impl VolumeWriter {
    /// Freeze the volume as it stands, under a name.
    ///
    /// Nothing is copied. The snapshot is a second volume superblock naming
    /// the trees that are live now, kept in the object map under this
    /// transaction; from then on the map holds on to every mapping the
    /// snapshot still reaches, and the blocks under it are never reused.
    #[cfg(feature = "rw")]
    pub fn create_snapshot(&mut self, txn: &mut Transaction, name: &[u8]) -> Result<Xid> {
        txn.select_volume_space(&self.sb)?;
        if !self.sb.valid_key_upgrade_layout() {
            return Err(Error::Malformed("invalid key-upgrade tree layout"));
        }
        if name.is_empty() || name.len() > 255 || name.contains(&0) {
            return Err(Error::Invalid("snapshot name"));
        }
        // Two in one transaction would share a transaction id, so the second
        // would overwrite the first's metadata and leave two names pointing at
        // it.
        if self.omap_snap.is_some() {
            return Err(Error::Exists);
        }
        let xid = txn.xid();
        if self.snapshot_named_here(txn, name)?.is_some() {
            return Err(Error::Exists);
        }

        self.check_catalog_ids(1, true)?;
        // A volume with a physical key-upgrade rolling tree (`incompat 0x40`)
        // cannot share that tree through the object map: deep-copy every node
        // into new physical blocks. The frozen snapshot superblock retains the
        // original root while the live volume takes the newly allocated copy.
        let kept_key_upgrade = self.sb.key_upgrade_tree_oid.get();
        let fresh_key_upgrade = if kept_key_upgrade != 0 {
            Some(self.deep_copy_key_upgrade_tree(txn, kept_key_upgrade as Paddr)?)
        } else {
            None
        };

        // The snapshot keeps the extent reference tree it froze and the volume
        // starts an empty one. From here the volume's tree records only what
        // has changed since: a reference gained is a record of one, a
        // reference given up on an extent the snapshot still holds is a record
        // of minus one, and what neither has touched stays in the snapshot's
        // tree alone. Sharing the tree would leave both claiming the same
        // blocks, and copying it would make every record in the copy a
        // reference macOS does not believe the volume holds.
        let kept_extentref = self.extentref_root() as u64;
        let fresh =
            self.create_physical_tree(txn, ObjType::BLOCKREFTREE, EXTENTREF_TREE_FLAGS, 0, 0)?;
        self.set_extentref_root(fresh);

        // The superblock the snapshot names is a copy of this one, written
        // where it lies rather than through the map: the snapshot record
        // names its address, so the volume can go on rewriting its own.
        let paddr = txn.alloc(1)?;
        let sblock_oid = paddr as u64;
        let inum = self.take_catalog_ids(1, true)?;
        let mut frozen = self.sb.clone();
        // Only the live volume can draw its reservation. Copying the claim
        // to each frozen superblock would promise the same blocks again.
        frozen.fs_reserve_block_count = U64::new(0);
        frozen.omap_oid = U64::new(0);
        frozen.extentref_tree_oid = U64::new(0);
        frozen.snap_meta_tree_oid = U64::new(0);
        frozen.snap_meta_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
        frozen.snap_meta_ext_oid = U64::new(0);
        frozen.key_upgrade_tree_oid = U64::new(kept_key_upgrade);
        frozen.o = ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(sblock_oid),
            xid: U64::new(xid),
            ty: U32::new(Storage::PHYSICAL | ObjType::FS.0),
            subtype: U32::new(0),
        };
        let block = self.encode_superblock(txn, &frozen);
        txn.stage(paddr, block)?;
        // Not counted against the volume: the block belongs to the snapshot,
        // and apfs_fs_alloc_count is what the volume itself holds. The tree
        // handed over is not deducted either — macOS keeps counting it.
        if let Some(new_ku) = fresh_key_upgrade {
            self.sb.key_upgrade_tree_oid = U64::new(new_ku as u64);
        }

        let now = crate::ops::now();
        let value = metadata_value(kept_extentref, sblock_oid, now, now, inum, 0, name);
        let root = match self.sb.snap_meta_tree_oid.get() {
            0 => self.create_physical_tree(
                txn,
                ObjType::SNAPMETATREE,
                SNAP_META_TREE_FLAGS,
                0,
                0,
            )? as u64,
            root => root,
        };
        let (root, owned) = edit_physical_tree(
            txn,
            self.volume_oid,
            root,
            ObjType::SNAPMETATREE,
            &metadata_key(xid),
            Edit::Put(&value),
            snap_cmp(xid, RecType::SNAP_METADATA, &[]),
        )?;
        self.note_owned_blocks(owned)?;
        let (root, owned) = edit_physical_tree(
            txn,
            self.volume_oid,
            root,
            ObjType::SNAPMETATREE,
            &name_key(name),
            Edit::Put(pod::as_bytes(&U64::new(xid))),
            snap_cmp(NO_OBJECT, RecType::SNAP_NAME, name),
        )?;
        self.note_owned_blocks(owned)?;
        self.sb.snap_meta_tree_oid = U64::new(root);
        self.sb.snap_meta_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
        self.sb.num_snapshots = U64::new(
            self.sb
                .num_snapshots
                .get()
                .checked_add(1)
                .ok_or(Error::Malformed("snapshot count out of range"))?,
        );

        // The map has to know a snapshot exists before it will keep the
        // mappings one reaches, and it counts them itself.
        let (key, value) = omap_snapshot_entry(xid);
        let before = self.omap_snapshots(txn)?;
        let root = match before.root {
            0 => self.create_physical_tree(
                txn,
                ObjType::OMAP_SNAPSHOT,
                OMAP_SNAP_TREE_FLAGS,
                8,
                size_of::<OmapSnapshot>() as u32,
            )? as u64,
            root => root,
        };
        let (snap_root, owned) = edit_physical_tree(
            txn,
            self.volume_oid,
            root,
            ObjType::OMAP_SNAPSHOT,
            &key,
            Edit::Put(&value),
            crate::keys::u64_key(xid),
        )?;
        self.note_owned_blocks(owned)?;
        self.omap_snap = Some(crate::write::OmapSnapshots {
            root: snap_root,
            count: before
                .count
                .checked_add(1)
                .ok_or(Error::Malformed("snapshot count out of range"))?,
            most_recent: xid,
        });
        self.set_snapshot_xid(xid);
        Ok(xid)
    }

    #[cfg(feature = "rw")]
    /// Every snapshot this volume has, as the open transaction sees them.
    pub(crate) fn snapshots_here(&self, txn: &Transaction) -> Result<Vec<Snapshot>> {
        use crate::tree::{ChildKind, Tree};

        let root = self.sb.snap_meta_tree_oid.get();
        if root == 0 {
            return Ok(Vec::new());
        }
        let src = self.source(txn);
        let block = txn.read(root as Paddr)?;
        listed(Tree::new(&src, block, ChildKind::Physical)?.iter()?)
    }

    /// The snapshot with this name, as the open transaction sees it.
    #[cfg(feature = "rw")]
    fn snapshot_named_here(&self, txn: &Transaction, name: &[u8]) -> Result<Option<Xid>> {
        let root = self.sb.snap_meta_tree_oid.get();
        if root == 0 {
            return Ok(None);
        }
        let found = self.find_physical(
            txn,
            root as Paddr,
            snap_cmp(NO_OBJECT, RecType::SNAP_NAME, name),
        )?;
        Ok(found.and_then(|v| pod::get::<U64>(&v).map(|x| x.get())))
    }
}

/// Lay out a snapshot's metadata record.
#[cfg(feature = "rw")]
fn metadata_value(
    extentref: u64,
    sblock_oid: Oid,
    created: u64,
    changed: u64,
    inum: u64,
    flags: u32,
    name: &[u8],
) -> Vec<u8> {
    let mut v = Vec::with_capacity(J_SNAP_METADATA_VAL_HEAD_LEN + name.len() + 1);
    v.extend_from_slice(pod::as_bytes(&U64::new(extentref)));
    v.extend_from_slice(pod::as_bytes(&U64::new(sblock_oid)));
    v.extend_from_slice(pod::as_bytes(&U64::new(created)));
    v.extend_from_slice(pod::as_bytes(&U64::new(changed)));
    v.extend_from_slice(pod::as_bytes(&U64::new(inum)));
    v.extend_from_slice(pod::as_bytes(&U32::new(
        Storage::PHYSICAL | ObjType::BTREE.0,
    )));
    v.extend_from_slice(pod::as_bytes(&U32::new(flags)));
    v.extend_from_slice(pod::as_bytes(&U16::new(name.len() as u16 + 1)));
    v.extend_from_slice(name);
    v.push(0);
    v
}

/// A physical tree of variable-length keys, written in key order.
#[cfg(feature = "rw")]
pub(crate) const EXTENTREF_TREE_FLAGS: u32 = apfuse_core::btree::tree_flag::PHYSICAL
    | apfuse_core::btree::tree_flag::SEQUENTIAL_INSERT
    | apfuse_core::btree::tree_flag::KV_NONALIGNED;

/// A physical variable-width tree of snapshot metadata and name records.
#[cfg(feature = "rw")]
const SNAP_META_TREE_FLAGS: u32 =
    apfuse_core::btree::tree_flag::PHYSICAL | apfuse_core::btree::tree_flag::KV_NONALIGNED;

/// A physical tree of eight-byte transaction ids.
#[cfg(feature = "rw")]
const OMAP_SNAP_TREE_FLAGS: u32 = apfuse_core::btree::tree_flag::PHYSICAL
    | apfuse_core::btree::tree_flag::UINT64_KEYS
    | apfuse_core::btree::tree_flag::SEQUENTIAL_INSERT;

/// The object map's own record that a snapshot exists.
///
/// The map keeps a tree of them, keyed by transaction, and the header counts
/// them and names the newest. Without those the map would be free to drop
/// mappings a snapshot still needs.
#[cfg(feature = "rw")]
fn omap_snapshot_entry(xid: Xid) -> ([u8; 8], [u8; 16]) {
    // `omap_snapshot_t` is flags, padding and an unused object id, all zero
    // for a snapshot nothing has reverted or deleted.
    let key: [u8; 8] = pod::as_bytes(&U64::new(xid))
        .try_into()
        .expect("a transaction id is eight bytes");
    (key, [0u8; 16])
}

#[cfg(feature = "rw")]
#[derive(Clone, Copy)]
struct SnapshotSuperblockInfo {
    root_tree_oid: Oid,
    key_upgrade_tree_oid: u64,
    has_key_upgrade_tree: bool,
    valid_key_upgrade_layout: bool,
}

#[cfg(feature = "rw")]
impl VolumeWriter {
    #[cfg(feature = "rw")]
    /// Let a snapshot go.
    ///
    /// What the snapshot alone was holding becomes free: the blocks its own
    /// records named, the copies of objects the map was keeping for it, its
    /// extent reference tree and its superblock. What the volume still uses
    /// stays, which is what the merge below works out.
    pub fn delete_snapshot(&mut self, txn: &mut Transaction, name: &[u8]) -> Result<()> {
        txn.select_volume_space(&self.sb)?;
        if !self.sb.valid_key_upgrade_layout() {
            return Err(Error::Malformed("invalid key-upgrade tree layout"));
        }
        let all = self.snapshots_here(txn)?;
        let Some(at) = all.iter().position(|s| s.name == name) else {
            return Err(Error::NotFound);
        };
        // macOS may have stopped halfway through joining a deleted snapshot's
        // extent counts to its neighbour's. Joining them again could count a
        // release twice and free blocks still in use, and the flag does not say
        // which neighbour it was, so macOS has to finish first.
        let merging = apfuse_core::jrec::snap_meta_flag::MERGE_IN_PROGRESS;
        if let Some(s) = all.iter().find(|s| s.flags & merging != 0) {
            return Err(Error::Unsupported {
                feature: "unfinished snapshot merge",
                bits: s.flags.into(),
            });
        }
        let target = all[at].clone();
        let next = all.get(at + 1).cloned();

        // Validate the snapshot's frozen superblock and collect any physical
        // key-upgrade tree nodes it owns before mutating any volume state.
        let target_sb = self.snapshot_superblock_info(txn, &target)?;
        if !target_sb.valid_key_upgrade_layout
            || target_sb.has_key_upgrade_tree != self.sb.has_key_upgrade_tree()
        {
            return Err(Error::Malformed("invalid snapshot key-upgrade tree layout"));
        }
        let target_ku_nodes = {
            let root = target_sb.key_upgrade_tree_oid as Paddr;
            if root != 0 {
                let (_, nodes) = crate::write::key_upgrade_tree_nodes(root, |at| txn.read(at))?;
                let mut protected = alloc::collections::BTreeSet::new();
                let live_ku = self.sb.key_upgrade_tree_oid.get() as Paddr;
                if live_ku != 0 {
                    let (_, live_nodes) =
                        crate::write::key_upgrade_tree_nodes(live_ku, |at| txn.read(at))?;
                    protected.extend(live_nodes);
                }
                for s in &all {
                    if s.xid == target.xid {
                        continue;
                    }
                    let other_sb = self.snapshot_superblock_info(txn, s)?;
                    if !other_sb.valid_key_upgrade_layout
                        || other_sb.has_key_upgrade_tree != self.sb.has_key_upgrade_tree()
                    {
                        return Err(Error::Malformed("invalid snapshot key-upgrade tree layout"));
                    }
                    let other_ku = other_sb.key_upgrade_tree_oid as Paddr;
                    if other_ku != 0 {
                        let (_, other_nodes) =
                            crate::write::key_upgrade_tree_nodes(other_ku, |at| txn.read(at))?;
                        protected.extend(other_nodes);
                    }
                }
                if nodes.iter().any(|n| protected.contains(n)) {
                    return Err(Error::Malformed("snapshot shares key-upgrade tree node"));
                }
                nodes
            } else {
                Vec::new()
            }
        };

        // Snapshots hold their extent counts as a chain: the oldest holds them
        // outright, each later one holds what changed since the one before,
        // and the volume holds what has changed since the newest. Letting one
        // go joins its link to the next, so what comes after it is replayed
        // onto its tree and the result takes that one's place.
        let after = match &next {
            Some(s) => s.extentref_tree_oid as Paddr,
            None => self.extentref_root(),
        };
        let deltas = self.extentref_records(txn, after)?;
        let kept = self.extentref_root();
        self.set_extentref_root(target.extentref_tree_oid as Paddr);
        // The volume is pointed at the snapshot's tree for as long as the
        // merge takes. A failure anywhere in there must not leave it there:
        // the next checkpoint would name the snapshot's tree as the volume's
        // own, abandoning the volume's, and later releases would free blocks
        // the snapshot is holding.
        let merged = (|w: &mut Self, txn: &mut Transaction| -> Result<Paddr> {
            for d in deltas {
                match d.kind {
                    apfuse_core::jrec::pext_kind::UPDATE => {
                        if d.refcnt == 0 {
                            continue;
                        }
                        w.merge_delta(txn, d.start, d.len, d.refcnt)?;
                    }
                    apfuse_core::jrec::pext_kind::NEW => {
                        if d.refcnt <= 0 {
                            return Err(Error::Malformed("non-positive extent reference count"));
                        }
                        if d.start > apfuse_core::jrec::OBJ_ID_MASK
                            || d.start
                                .checked_add(d.len)
                                .is_none_or(|end| end > apfuse_core::jrec::OBJ_ID_MASK + 1)
                        {
                            return Err(Error::Malformed("extent reference range overflow"));
                        }
                        if let Some(prev) = w.pext_preceding(txn, d.start)?
                            && prev.start.checked_add(prev.len).is_none_or(|end| end > d.start)
                        {
                            return Err(Error::Malformed("overlapping extent reference record"));
                        }
                        if w.unheld_run(txn, d.start, d.len)? < d.len {
                            return Err(Error::Malformed("overlapping extent reference record"));
                        }
                        w.write_pext(txn, d.start, d.len, d.owner, d.refcnt, d.kind)?;
                    }
                    _ => {
                        return Err(Error::Malformed("invalid extent reference kind"));
                    }
                }
            }
            let merged = w.extentref_root();
            w.free_physical_tree(txn, after)?;
            Ok(merged)
        })(self, txn)
        .inspect_err(|_| self.set_extentref_root(kept))?;
        match &next {
            // The snapshot after this one takes the merged tree, and the
            // volume goes on with its own.
            Some(s) => {
                self.set_extentref_root(kept);
                self.rewrite_snapshot_tree(txn, s, merged as u64)?;
            }
            None => self.set_extentref_root(merged),
        }

        // The snapshot's own records, and what the map was keeping for it.
        let xid = target.xid;
        let remaining: Vec<Xid> = all.iter().filter(|s| s.xid != xid).map(|s| s.xid).collect();
        self.forget_snapshot_records(txn, xid, name, remaining.last().copied())?;
        self.release_snapshot_mappings(txn, &all, &target, &remaining)?;
        if !target_ku_nodes.is_empty() {
            for &at in target_ku_nodes.iter().rev() {
                txn.free_owned(at, 1, self.volume_oid)?;
            }
            self.note_owned_blocks(-(target_ku_nodes.len() as i64))?;
        }
        txn.free_owned(target.sblock_oid as Paddr, 1, self.volume_oid)?;

        self.sb.num_snapshots = U64::new(self.sb.num_snapshots.get().saturating_sub(1));
        self.set_snapshot_xid(remaining.last().copied().unwrap_or(0));
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Apply one of the volume's adjustments to the count the snapshot held.
    fn merge_delta(
        &mut self,
        txn: &mut Transaction,
        paddr: u64,
        count: u64,
        delta: i32,
    ) -> Result<()> {
        let mut at = paddr;
        let mut left = count;
        while left > 0 {
            let found = self
                .pext_preceding(txn, at)?
                .filter(|p| at.checked_sub(p.start).is_some_and(|n| n < p.len));
            let Some(p) = found else {
                // The count this adjusts is held by a snapshot older still,
                // so the adjustment carries over as it is. Only the run up to
                // the next record can be taken in one go.
                let taken = self.unheld_run(txn, at, left)?;
                let next_at = at
                    .checked_add(taken)
                    .ok_or(Error::Malformed("extent reference address overflow"))?;
                self.adjust_pext(txn, at, taken, delta)?;
                at = next_at;
                left -= taken;
                continue;
            };
            if !matches!(
                p.kind,
                apfuse_core::jrec::pext_kind::NEW | apfuse_core::jrec::pext_kind::UPDATE
            ) {
                return Err(Error::Malformed("invalid extent reference kind"));
            }
            let p_end = p
                .start
                .checked_add(p.len)
                .ok_or(Error::Malformed("extent reference range overflow"))?;
            let req_end = at
                .checked_add(left)
                .ok_or(Error::Malformed("extent reference range overflow"))?;
            let end = p_end.min(req_end);
            let taken = end - at;
            self.split_pext(txn, &p, at, end)?;
            let refcnt = p
                .refcnt
                .checked_add(delta)
                .ok_or(Error::Malformed("extent reference count out of range"))?;
            match refcnt {
                n if n < 0 && p.kind != apfuse_core::jrec::pext_kind::UPDATE => {
                    return Err(Error::Malformed("extent reference count underflow"));
                }
                // A count kept outright reaching zero means nothing holds
                // these blocks any longer. One kept as a change reaching zero
                // only means the two cancelled; what holds them is older.
                0 if p.kind != apfuse_core::jrec::pext_kind::UPDATE => {
                    txn.free_owned(at as Paddr, taken, self.volume_oid)?;
                    self.note_blocks(-(taken as i64))?;
                }
                0 => {}
                n => self.write_pext(txn, at, taken, p.owner, n, p.kind)?,
            }
            at = end;
            left -= taken;
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Take the snapshot's metadata and name out of the tree that lists them.
    /// Point a snapshot's metadata at a different extent reference tree.
    fn rewrite_snapshot_tree(
        &mut self,
        txn: &mut Transaction,
        snap: &Snapshot,
        root: u64,
    ) -> Result<()> {
        // Only where its extents are kept changes; when it was taken, when it
        // last changed, and its flags are the snapshot's own and stay as they
        // were.
        let value = metadata_value(
            root,
            snap.sblock_oid,
            snap.create_time,
            snap.change_time,
            snap.inum,
            snap.flags,
            &snap.name,
        );
        let (root, owned) = edit_physical_tree(
            txn,
            self.volume_oid,
            self.sb.snap_meta_tree_oid.get(),
            ObjType::SNAPMETATREE,
            &metadata_key(snap.xid),
            Edit::Put(&value),
            snap_cmp(snap.xid, RecType::SNAP_METADATA, &[]),
        )?;
        self.note_owned_blocks(owned)?;
        self.sb.snap_meta_tree_oid = U64::new(root);
        Ok(())
    }

    #[cfg(feature = "rw")]
    fn forget_snapshot_records(
        &mut self,
        txn: &mut Transaction,
        xid: Xid,
        name: &[u8],
        newest_left: Option<Xid>,
    ) -> Result<()> {
        let root = self.sb.snap_meta_tree_oid.get();
        let (root, owned) = edit_physical_tree(
            txn,
            self.volume_oid,
            root,
            ObjType::SNAPMETATREE,
            &metadata_key(xid),
            Edit::Remove,
            snap_cmp(xid, RecType::SNAP_METADATA, &[]),
        )?;
        self.note_owned_blocks(owned)?;
        let (root, owned) = edit_physical_tree(
            txn,
            self.volume_oid,
            root,
            ObjType::SNAPMETATREE,
            &name_key(name),
            Edit::Remove,
            snap_cmp(NO_OBJECT, RecType::SNAP_NAME, name),
        )?;
        self.note_owned_blocks(owned)?;
        self.sb.snap_meta_tree_oid = U64::new(root);

        // The map's own record of it goes with them.
        let before = self.omap_snapshots(txn)?;
        let (snap_root, owned) = edit_physical_tree(
            txn,
            self.volume_oid,
            before.root,
            ObjType::OMAP_SNAPSHOT,
            &omap_snapshot_entry(xid).0,
            Edit::Remove,
            crate::keys::u64_key(xid),
        )?;
        self.note_owned_blocks(owned)?;
        self.omap_snap = Some(crate::write::OmapSnapshots {
            root: snap_root,
            count: before.count.saturating_sub(1),
            most_recent: newest_left.unwrap_or(0),
        });
        Ok(())
    }

    #[cfg(feature = "rw")]
    fn snapshot_superblock_info(
        &self,
        txn: &Transaction,
        snap: &Snapshot,
    ) -> Result<SnapshotSuperblockInfo> {
        let block = txn.read(snap.sblock_oid as Paddr)?;
        let sb = pod::read::<apfuse_core::volume::ApfsSuperblock>(&block)
            .ok_or(Error::Malformed("short frozen volume superblock"))?;
        if !sb.is_snapshot_of(&self.sb, snap.sblock_oid, snap.xid) {
            return Err(Error::Malformed("invalid frozen volume superblock"));
        }
        Ok(SnapshotSuperblockInfo {
            root_tree_oid: sb.root_tree_oid.get(),
            key_upgrade_tree_oid: sb.key_upgrade_tree_oid.get(),
            has_key_upgrade_tree: sb.has_key_upgrade_tree(),
            valid_key_upgrade_layout: sb.valid_key_upgrade_layout(),
        })
    }

    #[cfg(feature = "rw")]
    fn snapshot_catalog_root(&self, txn: &Transaction, snap: &Snapshot) -> Result<Oid> {
        Ok(self.snapshot_superblock_info(txn, snap)?.root_tree_oid)
    }

    #[cfg(feature = "rw")]
    fn catalog_versions(
        txn: &Transaction,
        entries: &[(Oid, Xid, apfuse_core::omap::OmapVal)],
        root: Oid,
        view: Xid,
    ) -> Result<alloc::collections::BTreeSet<(Oid, Xid)>> {
        let mut found = alloc::collections::BTreeSet::new();
        let mut pending = vec![(root, None)];
        let mut expected_count = None;
        while let Some((oid, level)) = pending.pop() {
            let i = entries.partition_point(|&(id, at, _)| (id, at) <= (oid, view));
            let &(id, at, value) = i
                .checked_sub(1)
                .and_then(|i| entries.get(i))
                .filter(|&&(id, _, v)| id == oid && !v.is_deleted())
                .ok_or(Error::NoMapping { oid, xid: view })?;
            if !found.insert((id, at)) {
                return Err(Error::Malformed("catalog node reached twice"));
            }
            let block = txn.read(value.paddr.get())?;
            let node = apfuse_core::catalog_seek::catalog_node(
                &block,
                oid,
                level.is_none(),
                level,
                crate::tree::MAX_DEPTH as u16,
            )
            .map_err(Error::Malformed)?;
            if node.header().o.xid.get() != at {
                return Err(Error::Malformed("catalog mapping generation mismatch"));
            }
            if level.is_none() {
                expected_count = node.info().map(|i| i.node_count.get());
            }
            if !node.is_leaf() {
                for child in 0..node.len() {
                    let ptr = node
                        .value(child)
                        .and_then(|v| <[u8; 8]>::try_from(v).ok())
                        .ok_or(Error::Malformed("invalid catalog child pointer"))?;
                    pending.push((u64::from_le_bytes(ptr), Some(node.level() - 1)));
                }
            }
        }
        if expected_count != Some(found.len() as u64) {
            return Err(Error::Malformed("catalog node count disagrees with walk"));
        }
        Ok(found)
    }

    #[cfg(feature = "rw")]
    /// Drop the mappings the map was keeping only because the snapshot
    /// reached them, and free what they named.
    fn release_snapshot_mappings(
        &mut self,
        txn: &mut Transaction,
        snapshots: &[Snapshot],
        target: &Snapshot,
        remaining: &[Xid],
    ) -> Result<()> {
        let entries = self.omap_entries(txn)?;
        // Older writers could drop a catalog node without a deletion marker.
        // Only reclaim such a version if the deleted snapshot reached it and
        // a verified traversal of every retained view proves it is unreferenced.
        let live_root = self.fs_root_block(txn)?;
        let node_count = apfuse_core::btree::Node::new(&live_root, 0, 0)
            .and_then(|n| n.info())
            .ok_or(Error::Malformed("missing catalog tree info"))?
            .node_count
            .get();
        let newest_live = entries
            .chunk_by(|a, b| a.0 == b.0)
            .filter(|group| !group.last().unwrap().2.is_deleted())
            .count() as u64;
        let mut legacy = alloc::collections::BTreeSet::new();
        if newest_live < node_count {
            return Err(Error::Malformed("too few live mappings for the catalog"));
        }
        if newest_live > node_count {
            legacy = Self::catalog_versions(
                txn,
                &entries,
                self.snapshot_catalog_root(txn, target)?,
                target.xid,
            )?;
            for version in
                Self::catalog_versions(txn, &entries, self.sb.root_tree_oid.get(), txn.xid())?
            {
                legacy.remove(&version);
            }
            for snap in snapshots.iter().filter(|s| s.xid != target.xid) {
                if legacy.is_empty() {
                    break;
                }
                for version in Self::catalog_versions(
                    txn,
                    &entries,
                    self.snapshot_catalog_root(txn, snap)?,
                    snap.xid,
                )? {
                    legacy.remove(&version);
                }
            }
        }

        for versions in entries.chunk_by(|a, b| a.0 == b.0) {
            let mut has_older_live = false;
            for (i, &(oid, at, value)) in versions.iter().enumerate() {
                let visible = match versions.get(i + 1) {
                    None => true,
                    Some(&(_, until, _)) => {
                        let index = remaining.partition_point(|&xid| xid < at);
                        remaining.get(index).is_some_and(|&xid| xid < until)
                    }
                };
                // A tombstone has no storage of its own. It is necessary only
                // while it hides an older live mapping from a retained view.
                if visible
                    && !legacy.contains(&(oid, at))
                    && (!value.is_deleted() || has_older_live)
                {
                    has_older_live |= !value.is_deleted();
                    continue;
                }
                self.omap_remove_at(txn, oid, at)?;
                if i + 1 == versions.len() && has_older_live && !value.is_deleted() {
                    // An older snapshot still needs its version of this legacy
                    // node. Keep it hidden after removing the newer orphan.
                    self.mask_omap(txn, oid, value)?;
                }
                if !value.is_deleted() {
                    let blocks = u64::from(value.size.get()) / txn.block_size() as u64;
                    txn.free_owned(value.paddr.get(), blocks, self.volume_oid)?;
                    self.note_owned_blocks(-(blocks as i64))?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "rw"))]
mod tests {
    use super::*;
    use crate::block::Block;
    use crate::sync::Arc;
    use crate::tree::{ChildKind, NodeSource, Tree};
    use apfuse_core::btree::{BtreeInfo, tree_flag};
    use apfuse_core::btree_build::{Layout, NodeSpec, build};
    use std::collections::HashMap;

    struct Nodes(HashMap<u64, Arc<Block>>);

    impl NodeSource for Nodes {
        fn node_block(
            &self,
            oid: u64,
            _: ChildKind,
            _: crate::container::NodeCheck<'_>,
        ) -> Result<Arc<Block>> {
            self.0.get(&oid).cloned().ok_or(Error::Io)
        }
    }

    fn node(at: u64, level: u16, root: bool, records: &[(Vec<u8>, Vec<u8>)]) -> Arc<Block> {
        let spec = NodeSpec {
            oid: at,
            xid: 1,
            storage: Storage::PHYSICAL,
            subtype: ObjType::SNAPMETATREE,
            level,
            is_root: root,
            is_leaf: level == 0,
            hashed: false,
            noheader: false,
            layout: Layout::Variable,
        };
        let mut info = BtreeInfo::default();
        info.fixed.flags = U32::new(tree_flag::PHYSICAL);
        info.fixed.node_size = U32::new(4096);
        let mut block = Block::zeroed(4096);
        let records = records.iter().map(|(k, v)| (&k[..], &v[..]));
        build(&mut block, &spec, records, root.then_some(&info)).expect("the node fits");
        Arc::new(block)
    }

    fn record(xid: Xid) -> (Vec<u8>, Vec<u8>) {
        let value = metadata_value(0, 100 + xid, 0, 0, 0, 0, b"s");
        (metadata_key(xid).to_vec(), value)
    }

    /// A leaf two index entries both name. Each walk through it listed its
    /// snapshots again, and a deeper tree of such nodes multiplied that by
    /// every level.
    #[test]
    fn a_leaf_reached_twice_is_refused_rather_than_listed_again() {
        let leaf = node(11, 0, false, &[record(1), record(2)]);
        let child = 11u64.to_le_bytes().to_vec();
        let index = [
            (metadata_key(1).to_vec(), child.clone()),
            (metadata_key(2).to_vec(), child),
        ];
        let root = node(10, 1, true, &index);
        let src = Nodes(HashMap::from([(10, Arc::clone(&root)), (11, leaf)]));
        let tree = Tree::new(&src, root, ChildKind::Physical).unwrap();
        assert!(matches!(
            listed(tree.iter().unwrap()),
            Err(Error::Malformed("tree keys out of order"))
        ));

        let whole = node(10, 0, true, &[record(1), record(2)]);
        let tree = Tree::new(&src, whole, ChildKind::Physical).unwrap();
        let xids: Vec<_> = listed(tree.iter().unwrap())
            .unwrap()
            .iter()
            .map(|s| s.xid)
            .collect();
        assert_eq!(xids, [1, 2]);
    }

    /// A volume with snapshots `s1`, `s2` and `s3`, and `flags` set on `flagged`.
    fn session_with_flagged_snapshot(flagged: &[u8], want_flags: u32) -> crate::session::Session {
        use crate::manage::{FormatOptions, VolumeOptions, format_container};
        use crate::session::{Edit as SessionEdit, Session};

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

        let dev = Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 16 * 1024 * 1024])));
        let cx = format_container(
            dev as Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("SnapFlags")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let vol_oid = cx.volume_slots()[0].1;
        let session = Session::open(cx, vol_oid, None, false).expect("open");

        session
            .create_snapshot(b"s1")
            .expect("create s1");
        session
            .create_snapshot(b"s2")
            .expect("create s2");
        session
            .create_snapshot(b"s3")
            .expect("create s3");

        let find = || {
            session
                .snapshots()
                .expect("list snapshots")
                .into_iter()
                .find(|s| s.name == flagged)
                .expect("snapshot present")
        };
        let s = find();
        session
            .change(SessionEdit::Metadata, |w, txn| {
                let value = metadata_value(
                    s.extentref_tree_oid,
                    s.sblock_oid,
                    s.create_time,
                    s.change_time,
                    s.inum,
                    want_flags,
                    &s.name,
                );
                let (root, owned) = crate::write::edit_physical_tree(
                    txn,
                    w.volume_oid,
                    w.sb.snap_meta_tree_oid.get(),
                    ObjType::SNAPMETATREE,
                    &metadata_key(s.xid),
                    crate::btree_write::Edit::Put(&value),
                    snap_cmp(s.xid, RecType::SNAP_METADATA, &[]),
                )?;
                w.note_owned_blocks(owned)?;
                w.sb.snap_meta_tree_oid = U64::new(root);
                Ok(())
            })
            .expect("stamp flags");
        session.sync().expect("sync flags");
        assert_eq!(find().flags, want_flags);
        session
    }

    fn snapshot_flags(session: &crate::session::Session) -> Vec<(Vec<u8>, u32)> {
        let all = session.snapshots().expect("list snapshots");
        all.into_iter().map(|s| (s.name, s.flags)).collect()
    }

    #[test]
    fn delete_snapshot_preserves_successor_flags() {
        // PENDING_DATALESS and a bit this driver has no name for.
        let want_flags = 0x0000_0005;
        let session = session_with_flagged_snapshot(b"s2", want_flags);

        // Deleting s1 rewrites s2's metadata record to adopt the merged extentref tree;
        // s2's flags must survive untouched.
        session
            .delete_snapshot(b"s1")
            .expect("delete s1");
        assert_eq!(
            snapshot_flags(&session),
            [(b"s2".to_vec(), want_flags), (b"s3".to_vec(), 0)],
            "deleting older snapshot must preserve successor snapshot flags"
        );
    }

    #[test]
    fn delete_snapshot_refuses_an_unfinished_merge() {
        let merging = apfuse_core::jrec::snap_meta_flag::MERGE_IN_PROGRESS;
        for flagged in [&b"s1"[..], b"s2", b"s3"] {
            let session = session_with_flagged_snapshot(flagged, merging);
            let before = snapshot_flags(&session);
            for name in [&b"s1"[..], b"s2", b"s3"] {
                let refused = session.delete_snapshot(name);
                assert!(
                    matches!(refused, Err(Error::Unsupported { .. })),
                    "{flagged:?} is being merged, deleting {name:?}: {refused:?}"
                );
            }
            assert_eq!(snapshot_flags(&session), before);
            // A refusal costs nothing else: the volume can still be written.
            session.create_snapshot(b"s4").expect("session still works");
        }
    }

    #[test]
    fn extentref_corrupt_value_fails_closed() {
        use crate::manage::{FormatOptions, VolumeOptions, format_container};
        use crate::session::{Edit as SessionEdit, Session};
        use apfuse_core::jrec::{JKey, RecType};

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

        let dev = Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 16 * 1024 * 1024])));
        let cx = format_container(
            dev as Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("ExtRefVal")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let vol_oid = cx.volume_slots()[0].1;
        let session = Session::open(cx, vol_oid, None, false).expect("open");
        session.create_snapshot(b"snap1").expect("create snap1");
        session
            .change(SessionEdit::Metadata, |w, txn| {
                let key = pod::as_bytes(&JKey::new(500, RecType::EXTENT)).to_vec();
                w.edit_extentref(txn, &key, Edit::Put(&[0u8; 4]), crate::keys::phys_ext(500))?;
                assert!(
                    matches!(
                        w.extentref_records(txn, w.extentref_root()),
                        Err(Error::Malformed(_))
                    ),
                    "extentref_records must reject truncated PhysExtVal"
                );
                assert!(
                    matches!(w.pext_preceding(txn, 500), Err(Error::Malformed(_))),
                    "pext_preceding must reject truncated PhysExtVal"
                );
                assert!(
                    matches!(w.delete_snapshot(txn, b"snap1"), Err(Error::Malformed(_))),
                    "delete_snapshot must reject corrupt extentref record"
                );
                Ok(())
            })
            .expect("check 1");
    }

    #[test]
    fn extentref_unknown_kind_fails_closed() {
        use crate::manage::{FormatOptions, VolumeOptions, format_container};
        use crate::session::{Edit as SessionEdit, Session};
        use apfuse_core::jrec::{JKey, PhysExtVal, RecType};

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

        let dev = Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 16 * 1024 * 1024])));
        let cx = format_container(
            dev as Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("ExtRefKind")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let vol_oid = cx.volume_slots()[0].1;
        let session = Session::open(cx, vol_oid, None, false).expect("open");
        session.create_snapshot(b"snap1").expect("create snap1");
        session
            .change(SessionEdit::Metadata, |w, txn| {
                let key = pod::as_bytes(&JKey::new(600, RecType::EXTENT)).to_vec();
                let bad_kind = PhysExtVal {
                    len: 2,
                    kind: 3,
                    owning_obj_id: 99,
                    refcnt: 1,
                }
                .encode();
                w.edit_extentref(txn, &key, Edit::Put(&bad_kind), crate::keys::phys_ext(600))?;
                assert!(
                    matches!(w.pext_retain(txn, 600, 1), Err(Error::Malformed(_))),
                    "change_refs must reject unknown pext_kind"
                );
                assert!(
                    matches!(w.delete_snapshot(txn, b"snap1"), Err(Error::Malformed(_))),
                    "delete_snapshot must reject unknown pext_kind"
                );
                Ok(())
            })
            .expect("check 2");
    }

    #[test]
    fn snapshot_clone_unlink_and_zero_delta_delete_succeed() {
        use crate::manage::{FormatOptions, VolumeOptions, format_container};
        use crate::ops::NewFile;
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

        let dev = Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 16 * 1024 * 1024])));
        let cx = format_container(
            dev as Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("SnapCloneUnlink")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let vol_oid = cx.volume_slots()[0].1;
        let session = Session::open(cx, vol_oid, None, false).expect("open");
        let bs = session.block_size();
        let data = vec![0x42u8; 2 * bs];

        let file = NewFile {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        let a = session
            .change(SessionEdit::Create { attributes: 0 }, |w, txn| {
                w.create(txn, ROOT_DIR, b"a", file)
            })
            .expect("create a");
        session
            .change(
                SessionEdit::Write {
                    offset: 0,
                    len: data.len(),
                },
                |w, txn| w.write_at(txn, a, 0, &data),
            )
            .expect("write a");
        session.create_snapshot(b"s1").expect("create s1");
        session
            .change(SessionEdit::Namespace, |w, txn| {
                w.clone_file(txn, a, ROOT_DIR, b"b")
            })
            .expect("clone a -> b");
        session.unlink(ROOT_DIR, b"b").expect("unlink b");
        session.sync().expect("sync after unlink");

        // Cancelling UPDATE(+1) with -1 must erase the UPDATE record instead of
        // leaving a zero-delta UPDATE behind.
        session
            .change(SessionEdit::Metadata, |w, txn| {
                let recs = w.extentref_records(txn, w.extentref_root())?;
                assert!(
                    recs.iter()
                        .all(|r| !(r.kind == apfuse_core::jrec::pext_kind::UPDATE && r.refcnt == 0)),
                    "live extentref tree must not retain zero-delta UPDATE records"
                );
                Ok(())
            })
            .expect("check live extentref");

        session
            .delete_snapshot(b"s1")
            .expect("delete_snapshot after clone+unlink must succeed");
        session.sync().expect("sync after delete_snapshot");

        let held = session.read();
        let vol = held.volume();
        let ino_a = vol.inode(a).unwrap().unwrap();
        let mut got = vec![0u8; data.len()];
        assert_eq!(vol.read(&ino_a, 0, &mut got).unwrap(), data.len());
        assert_eq!(got, data);
        drop(held);

        // Pre-existing volumes carrying a zero-delta UPDATE record must still
        // delete snapshots cleanly by skipping it.
        session.create_snapshot(b"s2").expect("create s2");
        session
            .change(SessionEdit::Metadata, |w, txn| {
                w.adjust_pext(txn, 700, 2, 0)?;
                w.delete_snapshot(txn, b"s2")?;
                Ok(())
            })
            .expect("delete_snapshot must skip pre-existing zero-delta UPDATE");
    }

    #[test]
    fn extentref_unheld_run_max_addr_and_bad_key_fail_closed() {
        use crate::manage::{FormatOptions, VolumeOptions, format_container};
        use crate::session::{Edit as SessionEdit, Session};
        use apfuse_core::jrec::{JKey, OBJ_ID_MASK, PhysExtVal, RecType, pext_kind};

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

        let dev = Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 16 * 1024 * 1024])));
        let cx = format_container(
            dev as Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("ExtRefUnheld")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let vol_oid = cx.volume_slots()[0].1;
        let session = Session::open(cx, vol_oid, None, false).expect("open");
        session
            .change(SessionEdit::Metadata, |w, txn| {
                assert!(
                    matches!(w.unheld_run(txn, u64::MAX, 5), Err(Error::Malformed(_))),
                    "unheld_run must reject paddr > OBJ_ID_MASK"
                );
                assert_eq!(w.unheld_run(txn, OBJ_ID_MASK, 5)?, 5);
                let bad_key = pod::as_bytes(&JKey::new(800, RecType::INODE)).to_vec();
                let val = PhysExtVal {
                    len: 1,
                    kind: pext_kind::NEW,
                    owning_obj_id: 99,
                    refcnt: 1,
                }
                .encode();
                w.edit_extentref(txn, &bad_key, Edit::Put(&val), crate::keys::phys_ext(800))?;
                assert!(
                    matches!(w.unheld_run(txn, 790, 20), Err(Error::Malformed(_))),
                    "unheld_run must reject unexpected record type in extentref tree"
                );
                Ok(())
            })
            .expect("check 4");
    }

    #[test]
    fn extentref_write_pext_bounds_fail_closed() {
        use crate::manage::{FormatOptions, VolumeOptions, format_container};
        use crate::session::{Edit as SessionEdit, Session};
        use apfuse_core::jrec::{JKey, OBJ_ID_MASK, PEXT_LEN_MASK, PhysExtVal, RecType, pext_kind};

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

        let dev = Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 16 * 1024 * 1024])));
        let cx = format_container(
            dev as Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("ExtRefLen")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let vol_oid = cx.volume_slots()[0].1;
        let session = Session::open(cx, vol_oid, None, false).expect("open");
        session.create_snapshot(b"snap1").expect("create snap1");
        session
            .change(SessionEdit::Metadata, |w, txn| {
                assert!(
                    matches!(
                        w.write_pext(txn, 900, 0, 1, 1, pext_kind::NEW),
                        Err(Error::Malformed(_))
                    ),
                    "write_pext must reject zero count"
                );
                assert!(
                    matches!(
                        w.write_pext(txn, 900, PEXT_LEN_MASK + 1, 1, 1, pext_kind::NEW),
                        Err(Error::Malformed(_))
                    ),
                    "write_pext must reject count > PEXT_LEN_MASK"
                );
                assert!(
                    matches!(
                        w.write_pext(txn, OBJ_ID_MASK + 1, 1, 1, 1, pext_kind::NEW),
                        Err(Error::Malformed(_))
                    ),
                    "write_pext must reject paddr > OBJ_ID_MASK"
                );
                assert!(
                    matches!(
                        w.write_pext(txn, OBJ_ID_MASK, 2, 1, 1, pext_kind::NEW),
                        Err(Error::Malformed(_))
                    ),
                    "write_pext must reject paddr + count exceeding 60-bit OBJ_ID_MASK"
                );
                assert!(
                    matches!(
                        w.pext_preceding(txn, OBJ_ID_MASK + 1),
                        Err(Error::Malformed(_))
                    ),
                    "pext_preceding must reject paddr > OBJ_ID_MASK"
                );
                // Inject a wrapping NEW record at OBJ_ID_MASK with len=2 and confirm
                // delete_snapshot fails closed before writing it.
                let edge_key = pod::as_bytes(&JKey::new(OBJ_ID_MASK, RecType::EXTENT)).to_vec();
                let edge_val = PhysExtVal {
                    len: 2,
                    kind: pext_kind::NEW,
                    owning_obj_id: 99,
                    refcnt: 1,
                }
                .encode();
                w.edit_extentref(
                    txn,
                    &edge_key,
                    Edit::Put(&edge_val),
                    crate::keys::phys_ext(OBJ_ID_MASK),
                )?;
                assert!(
                    matches!(w.delete_snapshot(txn, b"snap1"), Err(Error::Malformed(_))),
                    "delete_snapshot must reject NEW record overflowing OBJ_ID_MASK"
                );
                Ok(())
            })
            .expect("check 5");
    }
}
