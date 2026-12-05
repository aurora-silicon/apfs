// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Modifying B-trees.
//!
//! Nothing is written in place. Changing a record rebuilds the leaf that holds
//! it and every node above it whose contents change, each into a freshly
//! allocated block, so the checkpoint already on disk keeps seeing the tree
//! it referenced. Nodes are staged unsealed: the transaction computes each
//! one's checksum once, at commit, for what it then holds. Where the
//! rebuilt nodes go, and what identifier a parent then records for them, is
//! left to a [`NodeStore`]: a physical tree's nodes are named by address and
//! so the change reaches the root, while a virtual tree's nodes keep their
//! object ids and gain new object map entries instead.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use core::cmp::Ordering;

use apfuse_core::btree::{BTREE_INFO_LEN, BtreeInfo, Node};
use apfuse_core::btree_build::{Layout, LeafPut, NodeSpec, build_unsealed, put_leaf};
use apfuse_core::le::{U32, U64};
use apfuse_core::object::{ObjType, Oid, Storage, Xid};
use apfuse_core::pod;
use apfuse_core::{Error, Result};

use crate::block::Block;

/// A record as the rebuild sees it, borrowed from the node it came from.
///
/// Rebuilding a node used to copy every record out of it first, which for a
/// leaf holding a hundred of them meant two hundred allocations before any
/// work was done. The block a record came from is held for the whole rebuild,
/// so the bytes can simply be pointed at.
type Rec<'a> = (&'a [u8], &'a [u8]);

/// What to do with a key.
#[derive(Clone, Copy, Debug)]
pub enum Edit<'a> {
    /// Insert, or replace what is already there.
    Put(&'a [u8]),
    /// Remove it if present.
    Remove,
    /// Remove a key confirmed in this transaction, surfacing an inconsistent tree.
    RemoveRequired,
}

/// Where a tree's nodes live.
pub trait NodeStore {
    /// Fetch a node by the identifier its parent recorded.
    fn fetch(&mut self, id: u64) -> Result<crate::sync::Arc<Block>>;

    /// Put a rebuilt node in place of the one `previous` names.
    ///
    /// `build` is handed the object id the new node should carry and the
    /// buffer to write it into. The returned identifier is what the parent
    /// should record.
    fn replace(
        &mut self,
        previous: u64,
        build: &mut dyn FnMut(Oid, &mut Block) -> Result<()>,
    ) -> Result<u64>;

    /// Change a node where it lies, if the store can: a node this
    /// transaction already rewrote, that nothing else holds. `change` returns
    /// whether it made its change; when it returns false it has to have left
    /// the node as it was. `None` means nothing was changed and the caller
    /// rebuilds the node with [`replace`](Self::replace) instead. The node's
    /// parent goes on naming the identifier returned.
    fn patch(
        &mut self,
        _id: u64,
        _change: &mut dyn FnMut(&mut Block) -> Result<bool>,
    ) -> Result<Option<u64>> {
        Ok(None)
    }

    /// Add a node that did not exist before, for a split.
    fn create(&mut self, build: &mut dyn FnMut(Oid, &mut Block) -> Result<()>) -> Result<u64>;

    /// Drop a node that a split or a merge replaced.
    fn destroy(&mut self, id: u64) -> Result<()>;

    /// Whether rewriting this node leaves its parent naming the same thing.
    ///
    /// True for every node of a virtual tree, whose nodes keep their object
    /// ids, and for a block of a physical tree that this transaction allocated
    /// and may therefore write again where it lies.
    fn keeps_identity(&self, id: u64) -> bool;
}

/// What one level became, for the level above to splice in.
///
/// Each entry pairs a child's first key with the identifier the parent should
/// record for it. A level that did not split yields exactly one.
type Splice = Vec<(Vec<u8>, [u8; 8])>;

/// Read a node's records out so it can be rebuilt.
fn records_of<'a>(node: &Node<'a>) -> Result<Vec<Rec<'a>>> {
    // The count is a number off the disk. Reserving from it directly lets a
    // node claiming four billion records ask for a hundred gigabytes, and the
    // mount aborts on the allocation rather than on the malformed node.
    let mut out = Vec::with_capacity(node.len().min(node.capacity()) + 1);
    for i in 0..node.len() {
        // Dropping an entry that will not parse would rebuild the node without
        // it, and the index the descent chose would then name a different
        // record. A node that cannot be read whole cannot be rewritten.
        out.push(
            node.entry(i)
                .ok_or(Error::Malformed("btree entry runs past its node"))?,
        );
    }
    Ok(out)
}

/// Storage class bits a tree's nodes carry, taken from the tree's own flags.
pub fn node_storage(info: &BtreeInfo) -> u32 {
    if info.is_physical() {
        Storage::PHYSICAL
    } else if info.is_ephemeral() {
        Storage::EPHEMERAL
    } else {
        Storage::VIRTUAL
    }
}

fn layout_of(info: &BtreeInfo) -> Layout {
    if info.fixed.key_size.get() > 0 {
        Layout::Fixed {
            key_size: info.fixed.key_size.get() as usize,
            val_size: info.fixed.val_size.get() as usize,
        }
    } else {
        Layout::Variable
    }
}

fn view<'b>(block: &'b Block, info: &BtreeInfo) -> Result<Node<'b>> {
    Node::new(
        block,
        info.fixed.key_size.get() as usize,
        info.fixed.val_size.get() as usize,
    )
    .ok_or(Error::Malformed("malformed btree node"))
}

/// Apply `edit` to the tree rooted at `root_id`.
///
/// `cmp` orders a stored key against the target, as everywhere else. Returns
/// the identifier the root now has, which changes only for a physical tree.
pub fn edit<S: NodeStore>(
    store: &mut S,
    root_id: u64,
    subtype: ObjType,
    xid: Xid,
    key: &[u8],
    change: Edit<'_>,
    mut cmp: impl FnMut(&[u8]) -> Ordering,
) -> Result<u64> {
    let root_block = store.fetch(root_id)?;
    let node_size = root_block.len();
    let info = *node_size
        .checked_sub(BTREE_INFO_LEN)
        .and_then(|off| pod::read_at::<BtreeInfo>(&root_block, off))
        .ok_or(Error::Malformed("btree root has no info block"))?;
    let layout = layout_of(&info);
    // A tree whose nodes are stored encrypted says so in each node's header,
    // and the nodes that replace them have to say it too.
    let encrypted = pod::read::<apfuse_core::object::ObjPhys>(&root_block)
        .map_or(0, |o| o.ty.get() & Storage::ENCRYPTED);
    let storage = node_storage(&info) | encrypted;

    // Descend, keeping each node so the whole path can be rebuilt from it.
    // Room for a deep tree up front: growing these one level at a time costs
    // an allocation per level on every edit.
    let mut ids = Vec::with_capacity(8);
    ids.push(root_id);
    let mut indices: Vec<usize> = Vec::with_capacity(8);
    let mut blocks = Vec::with_capacity(8);
    blocks.push(root_block);
    let mut prev_level: Option<u16> = None;
    loop {
        let child = {
            let node = view(blocks.last().expect("the path starts at the root"), &info)?;
            let level = node.level();
            if node.is_leaf() != (level == 0) {
                return Err(Error::Malformed("btree leaf flag disagrees with level"));
            }
            match prev_level {
                None => {
                    if usize::from(level) >= crate::tree::MAX_DEPTH {
                        return Err(Error::Malformed("btree deeper than 16 levels"));
                    }
                }
                Some(parent_level) => {
                    if level.checked_add(1) != Some(parent_level) {
                        return Err(Error::Malformed("btree child level not one below parent"));
                    }
                }
            }
            prev_level = Some(level);
            if node.is_leaf() {
                break;
            }
            let idx = node.checked_search_by(&mut cmp).map_err(Error::Malformed)?.map_or(0, |(i, _)| i);
            indices.push(idx);
            node.child(idx)
                .ok_or(Error::Malformed("index node child missing"))?
        };
        ids.push(child);
        if ids.len() > crate::tree::MAX_DEPTH {
            return Err(Error::Malformed("btree deeper than 16 levels"));
        }
        blocks.push(store.fetch(child)?);
    }

    // Replacing a value with one the same length changes nothing about the
    // tree's shape: the key stays, the totals stay, and every node above the
    // leaf still names what it named. Patching the bytes where they lie skips
    // the whole rebuild, which is what most of a write path's edits are.
    let leaf_id = *ids.last().expect("the path ends at a leaf");
    if let Edit::Put(value) = change
        && store.keeps_identity(leaf_id)
    {
        let root = depth_is_root(&ids);
        let patched = {
            let leaf = blocks.last().expect("the path ends at a leaf");
            let node = view(leaf, &info)?;
            match node.checked_search_by(&mut cmp).map_err(Error::Malformed)? {
                Some((idx, true)) => node
                    .value(idx)
                    .filter(|v| v.len() == value.len())
                    .map(|v| v.as_ptr() as usize - leaf.as_ptr() as usize),
                _ => None,
            }
        };
        if let Some(at) = patched {
            // The node is written where it lies when this transaction already
            // holds the only copy, and copied otherwise.
            let set = |out: &mut Block| {
                out[at..at + value.len()].copy_from_slice(value);
                if let Some(hdr) = pod::read_mut::<apfuse_core::object::ObjPhys>(out) {
                    hdr.xid = U64::new(xid);
                }
            };
            let leaf = blocks.pop().expect("the path ends at a leaf");
            drop(leaf);
            let placed = match store.patch(leaf_id, &mut |out| {
                set(out);
                Ok(true)
            })? {
                Some(placed) => placed,
                None => {
                    let leaf = store.fetch(leaf_id)?;
                    store.replace(leaf_id, &mut |_, out| {
                        out.copy_from_slice(&leaf);
                        set(out);
                        Ok(())
                    })?
                }
            };
            return Ok(if root { placed } else { root_id });
        }

        // A new record that fits the room this leaf has left goes in where it
        // lies, as long as it is not the leaf's new first key, which the level
        // above names: only the root's totals change besides.
        if matches!(layout, Layout::Variable) {
            let widest = (key.len() as u32, value.len() as u32);
            let totals = root_totals(&info, true, 1, 0, widest).expect("the root has totals");
            let at = node_size - BTREE_INFO_LEN;
            let put = |out: &mut Block, cmp: &mut dyn FnMut(&[u8]) -> Ordering| {
                let put = put_leaf(&mut out[..], key, value, cmp)
                    .ok_or(Error::Malformed("btree leaf out of bounds"))?;
                if put != LeafPut::Rebuild {
                    if root && put == LeafPut::Inserted {
                        out[at..].copy_from_slice(pod::as_bytes(&totals));
                    }
                    if let Some(hdr) = pod::read_mut::<apfuse_core::object::ObjPhys>(out) {
                        hdr.xid = U64::new(xid);
                    }
                }
                Ok::<_, Error>(put)
            };
            let leaf = blocks.pop().expect("the path ends at a leaf");
            drop(leaf);
            let mut outcome = LeafPut::Rebuild;
            let mut tried = false;
            let mut placed = store.patch(leaf_id, &mut |out| {
                tried = true;
                outcome = put(out, &mut cmp)?;
                Ok(outcome != LeafPut::Rebuild)
            })?;
            if placed.is_none() && !tried {
                let leaf = store.fetch(leaf_id)?;
                let mut grown = leaf.as_ref().clone();
                outcome = put(&mut grown, &mut cmp)?;
                if outcome != LeafPut::Rebuild {
                    placed = Some(store.replace(leaf_id, &mut |_, out| {
                        out.copy_from_slice(&grown);
                        Ok(())
                    })?);
                }
            }
            match (placed, outcome) {
                (Some(_), LeafPut::Inserted) if !root => {
                    drop(blocks);
                    return patch_root_totals(store, root_id, &info, &totals, xid);
                }
                (Some(placed), _) => return Ok(if root { placed } else { root_id }),
                // The leaf has no room: the whole path is rebuilt below.
                (None, _) => blocks.push(store.fetch(leaf_id)?),
            }
        }
    }

    let depth = blocks.len();
    let mut key_delta: i64 = 0;
    let mut node_delta: i64 = 0;
    let mut below: Option<Splice> = None;
    let mut new_root = root_id;
    let mut height = depth;
    let mut widest = (0u32, 0u32);

    for level in (0..depth).rev() {
        let is_root = level == 0;
        let is_leaf = level == depth - 1;
        let node_level = (height - 1 - level) as u16;

        let block = &blocks[level];
        let node = view(block, &info)?;

        // A child that kept its identifier and its first key leaves its
        // parent naming what it named, and so every level from here up: only
        // the root's totals can still have moved.
        if !is_leaf
            && let (Some(splice), Some(&idx)) = (below.as_ref(), indices.get(level))
            && let [(key, child)] = &splice[..]
            && node.entry(idx) == Some((&key[..], &child[..]))
        {
            let totals = root_totals(&info, true, key_delta, node_delta, widest)
                .expect("the root has totals");
            drop(blocks);
            return patch_root_totals(store, root_id, &info, &totals, xid);
        }

        let mut records = records_of(&node)?;
        // Whether what this level gained went in after everything it had: a
        // tree filled in key order (inode numbers, file offsets) does that.
        let mut appended = false;

        if is_leaf {
            let at = records.partition_point(|(k, _)| cmp(k) == Ordering::Less);
            let present = records
                .get(at)
                .is_some_and(|(k, _)| cmp(k) == Ordering::Equal);
            match change {
                Edit::Put(value) => {
                    if present {
                        records[at].1 = value;
                    } else {
                        appended = at == records.len();
                        records.insert(at, (key, value));
                        key_delta = 1;
                    }
                }
                Edit::Remove | Edit::RemoveRequired => {
                    if !present && matches!(change, Edit::RemoveRequired) {
                        return Err(Error::Malformed("expected B-tree record disappeared"));
                    }
                    if !present {
                        return Ok(root_id);
                    }
                    records.remove(at);
                    key_delta = -1;
                }
            }
            // The root records the longest key and value the tree holds; both
            // can only be seen where the records themselves are.
            widest = records.iter().fold((0, 0), |(k, v), (rk, rv)| {
                (k.max(rk.len() as u32), v.max(rv.len() as u32))
            });
        }

        // Splice the level below into where its old node stood.
        let spliced = below.take();
        if let (Some(splice), Some(&idx)) = (spliced.as_ref(), indices.get(level)) {
            appended = splice.len() > 1 && idx + 1 == records.len();
            let tail = records.split_off(idx + 1);
            records.pop();
            records.extend(splice.iter().map(|(k, v)| (&k[..], &v[..])));
            records.extend(tail);
        }

        // A node that has lost every record disappears, unless it is the root,
        // which stays as an empty tree.
        if records.is_empty() && !is_root {
            store.destroy(ids[level])?;
            node_delta -= 1;
            below = Some(Vec::new());
            continue;
        }

        let (groups, fits_in_place) =
            split_records(&records, node_size, is_root, is_leaf, layout, appended)?;

        if fits_in_place {
            let group = &records[groups[0].clone()];
            let totals = root_totals(&info, is_root, key_delta, node_delta, widest);
            let placed = store.replace(ids[level], &mut |oid, out| {
                write_node(
                    out,
                    oid,
                    xid,
                    storage,
                    subtype,
                    node_level,
                    is_root,
                    is_leaf,
                    layout,
                    group,
                    totals.as_ref(),
                )
            })?;
            below = group
                .first()
                .map(|(k, _)| vec![(k.to_vec(), U64::new(placed).raw().to_ne_bytes())]);
            if is_root {
                new_root = placed;
            }
            continue;
        }

        // The level no longer fits in one node. Its records become several,
        // and the level above splices them in where the one used to be.
        // Allocate every replacement node before releasing the old one so a
        // mid-split failure (such as ENOSPC) does not destroy the old child
        // before its replacements exist.
        let mut splice: Splice = Vec::with_capacity(groups.len());
        for group in &groups {
            let group = &records[group.clone()];
            let placed = store.create(&mut |oid, out| {
                write_node(
                    out, oid, xid, storage, subtype, node_level, false, is_leaf, layout, group,
                    None,
                )
            })?;
            splice.push((group[0].0.to_vec(), U64::new(placed).raw().to_ne_bytes()));
        }

        if !is_root {
            store.destroy(ids[level])?;
            node_delta += groups.len() as i64 - 1;
            below = Some(splice);
            continue;
        }
        // The root keeps its identity and becomes an index over the new
        // nodes, so every one of them is an addition.
        node_delta += groups.len() as i64;

        // The tree gains a level. The root keeps its identity — whatever names
        // the tree still names it — and becomes an index over the nodes its
        // records went to.
        height += 1;
        let totals = root_totals(&info, true, key_delta, node_delta, widest);
        let index: Vec<Rec<'_>> = splice.iter().map(|(k, v)| (&k[..], &v[..])).collect();
        new_root = store.replace(ids[level], &mut |oid, out| {
            write_node(
                out,
                oid,
                xid,
                storage,
                subtype,
                (height - 1) as u16,
                true,
                false,
                layout,
                &index,
                totals.as_ref(),
            )
        })?;
    }

    collapse_root(
        store, new_root, &info, xid, storage, subtype, layout, node_size,
    )
}

/// Change the value of an existing record without changing its length, in
/// one walk: the record keeps its key and its size, so the tree keeps its
/// shape, and the leaf is changed where it lies when this transaction holds
/// the only copy of it, or copied otherwise.
///
/// For a tree whose nodes keep their identity when rewritten, as a virtual
/// tree's do; on any other the answer is `None` unless the leaf is the
/// transaction's own, and so it is when the key is not in the tree. `change`
/// sees the value and must leave it as it was when it fails. The result is
/// the identifier the tree's parent should record.
pub fn update<S: NodeStore>(
    store: &mut S,
    root_id: u64,
    xid: Xid,
    mut cmp: impl FnMut(&[u8]) -> Ordering,
    change: &mut dyn FnMut(&mut [u8]) -> Result<()>,
) -> Result<Option<u64>> {
    let root_block = store.fetch(root_id)?;
    let info = *root_block
        .len()
        .checked_sub(BTREE_INFO_LEN)
        .and_then(|off| pod::read_at::<BtreeInfo>(&root_block, off))
        .ok_or(Error::Malformed("btree root has no info block"))?;
    let mut leaf_id = root_id;
    let mut block = root_block;
    let mut depth = 1;
    let mut prev_level: Option<u16> = None;
    loop {
        let child = {
            let node = view(&block, &info)?;
            let level = node.level();
            if node.is_leaf() != (level == 0) {
                return Err(Error::Malformed("btree leaf flag disagrees with level"));
            }
            match prev_level {
                None => {
                    if usize::from(level) >= crate::tree::MAX_DEPTH {
                        return Err(Error::Malformed("btree deeper than 16 levels"));
                    }
                }
                Some(parent_level) => {
                    if level.checked_add(1) != Some(parent_level) {
                        return Err(Error::Malformed("btree child level not one below parent"));
                    }
                }
            }
            prev_level = Some(level);
            if node.is_leaf() {
                break;
            }
            let idx = node.checked_search_by(&mut cmp).map_err(Error::Malformed)?.map_or(0, |(i, _)| i);
            node.child(idx).ok_or(Error::Malformed("index node child missing"))?
        };
        depth += 1;
        if depth > crate::tree::MAX_DEPTH {
            return Err(Error::Malformed("btree deeper than 16 levels"));
        }
        leaf_id = child;
        block = store.fetch(child)?;
    }
    if depth > 1 && !store.keeps_identity(leaf_id) {
        return Ok(None);
    }
    let (at, len) = {
        let node = view(&block, &info)?;
        match node.checked_search_by(&mut cmp).map_err(Error::Malformed)? {
            Some((idx, true)) => {
                let value = node.value(idx).ok_or(Error::Malformed("btree value missing"))?;
                (value.as_ptr() as usize - block.as_ptr() as usize, value.len())
            }
            _ => return Ok(None),
        }
    };
    drop(block);
    let mut set = |out: &mut Block| -> Result<()> {
        change(&mut out[at..at + len])?;
        if let Some(hdr) = pod::read_mut::<apfuse_core::object::ObjPhys>(out) {
            hdr.xid = U64::new(xid);
        }
        Ok(())
    };
    let placed = match store.patch(leaf_id, &mut |out| set(out).map(|()| true))? {
        Some(placed) => placed,
        None => {
            let leaf = store.fetch(leaf_id)?;
            store.replace(leaf_id, &mut |oid, out| {
                out.copy_from_slice(&leaf);
                set(out)?;
                if let Some(hdr) = pod::read_mut::<apfuse_core::object::ObjPhys>(out) {
                    hdr.oid = U64::new(oid);
                }
                Ok(())
            })?
        }
    };
    Ok(Some(if depth == 1 { placed } else { root_id }))
}

/// Give the root new totals where nothing else about it changed: its records
/// stay where they are and only the description at its end is rewritten.
fn patch_root_totals<S: NodeStore>(
    store: &mut S,
    root_id: u64,
    info: &BtreeInfo,
    totals: &BtreeInfo,
    xid: Xid,
) -> Result<u64> {
    if pod::as_bytes(totals) == pod::as_bytes(info) {
        return Ok(root_id);
    }
    let set = |out: &mut Block| -> Result<()> {
        let at = out
            .len()
            .checked_sub(BTREE_INFO_LEN)
            .ok_or(Error::Malformed("btree root has no info block"))?;
        out[at..at + BTREE_INFO_LEN].copy_from_slice(pod::as_bytes(totals));
        if let Some(hdr) = pod::read_mut::<apfuse_core::object::ObjPhys>(out) {
            hdr.xid = U64::new(xid);
        }
        Ok(())
    };
    if let Some(placed) = store.patch(root_id, &mut |out| set(out).map(|()| true))? {
        return Ok(placed);
    }
    let root = store.fetch(root_id)?;
    store.replace(root_id, &mut |oid, out| {
        out.copy_from_slice(&root);
        set(out)?;
        if let Some(hdr) = pod::read_mut::<apfuse_core::object::ObjPhys>(out) {
            hdr.oid = U64::new(oid);
        }
        Ok(())
    })
}

/// Whether the path is just a root, so that what replaced the leaf is the
/// tree's new root.
#[inline]
fn depth_is_root(ids: &[u64]) -> bool {
    ids.len() == 1
}

/// Take away the levels a shrinking tree no longer needs.
///
/// A root index node with one child is a level that only costs a descent, and
/// one with no children cannot be descended at all: a tree emptied of its
/// records keeps a root, but it has to be a leaf.
///
/// Each pass moves the root down a level, and the child it takes in has to be
/// one level below it. A child naming the root or itself, checksums intact,
/// would otherwise be copied into the root for ever.
#[allow(
    clippy::too_many_arguments,
    reason = "the tree's shape, as everywhere here"
)]
fn collapse_root<S: NodeStore>(
    store: &mut S,
    mut root: u64,
    info: &BtreeInfo,
    xid: Xid,
    storage: u32,
    subtype: ObjType,
    layout: Layout,
    node_size: usize,
) -> Result<u64> {
    loop {
        let (child_id, mut root_info, root_level) = {
            let block = store.fetch(root)?;
            let node = view(&block, info)?;
            if node.is_leaf() || node.len() > 1 {
                return Ok(root);
            }
            let root_info = *node
                .info()
                .ok_or(Error::Malformed("btree root has no info block"))?;
            let child = match node.is_empty() {
                true => None,
                false => Some(
                    node.child(0)
                        .ok_or(Error::Malformed("index node child missing"))?,
                ),
            };
            (child, root_info, node.level())
        };

        let Some(child_id) = child_id else {
            // Nothing left at all. The root stays, as an empty leaf.
            root_info.node_count = U64::new(1);
            return store.replace(root, &mut |oid, out| {
                write_node(
                    out,
                    oid,
                    xid,
                    storage,
                    subtype,
                    0,
                    true,
                    true,
                    layout,
                    &[],
                    Some(&root_info),
                )
            });
        };

        let child_block = store.fetch(child_id)?;
        let node = view(&child_block, info)?;
        let records = records_of(&node)?;
        let (level, is_leaf) = (node.level(), node.is_leaf());
        if level.checked_add(1) != Some(root_level) || is_leaf != (level == 0) {
            return Err(Error::Malformed("btree node level out of place"));
        }
        // A root reserves space the child did not, so the move only happens
        // when what it held still fits.
        let (_, fits) = split_records(&records, node_size, true, is_leaf, layout, false)?;
        if !fits {
            return Ok(root);
        }

        root_info.node_count = U64::new(root_info.node_count.get().saturating_sub(1));
        root = store.replace(root, &mut |oid, out| {
            write_node(
                out,
                oid,
                xid,
                storage,
                subtype,
                level,
                true,
                is_leaf,
                layout,
                &records,
                Some(&root_info),
            )
        })?;
        drop(child_block);
        store.destroy(child_id)?;
    }
}

/// The tree description a root carries, with this edit's effect applied.
fn root_totals(
    info: &BtreeInfo,
    is_root: bool,
    key_delta: i64,
    node_delta: i64,
    widest: (u32, u32),
) -> Option<BtreeInfo> {
    if !is_root {
        return None;
    }
    let mut info = *info;
    info.key_count = U64::new(info.key_count.get().saturating_add_signed(key_delta));
    info.node_count = U64::new(info.node_count.get().saturating_add_signed(node_delta));
    info.longest_key = U32::new(info.longest_key.get().max(widest.0));
    info.longest_val = U32::new(info.longest_val.get().max(widest.1));
    Some(info)
}

/// Serialise one node's worth of records.
#[allow(
    clippy::too_many_arguments,
    reason = "one call site, all of a node's shape"
)]
fn write_node(
    out: &mut Block,
    oid: Oid,
    xid: Xid,
    storage: u32,
    subtype: ObjType,
    level: u16,
    is_root: bool,
    is_leaf: bool,
    layout: Layout,
    records: &[Rec<'_>],
    info: Option<&BtreeInfo>,
) -> Result<()> {
    let spec = NodeSpec {
        oid,
        xid,
        storage,
        subtype,
        level,
        is_root,
        is_leaf,
        hashed: false,
        noheader: false,
        layout,
    };
    // Staged unsealed: the transaction seals what the node finally holds.
    let records = records.iter().map(|&(k, v)| (k, (!v.is_empty()).then_some(v)));
    build_unsealed(out, &spec, records, info)
        .map(|_| ())
        .ok_or(Error::Malformed(
            "records do not fit the node they were sized for",
        ))
}

/// Divide records into as few nodes as they fit in.
///
/// The second half of the result says whether they still fit the node they
/// came from. A root that has outgrown itself does not, even when its records
/// would fit a single node one level down: a root reserves space for the
/// tree's description, so the tree has to gain a level rather than simply
/// being rewritten.
fn split_records(
    records: &[Rec<'_>],
    node_size: usize,
    is_root: bool,
    is_leaf: bool,
    layout: Layout,
    appended: bool,
) -> Result<(Vec<core::ops::Range<usize>>, bool)> {
    let sizes = || records.iter().map(|(k, v)| k.len() + v.len());
    let mut groups = Vec::new();
    let fits = apfuse_core::btree_build::plan_groups(layout, is_root, is_leaf, node_size, sizes(), |range| {
        groups.push(range);
        true
    })
    .ok_or(Error::Malformed(
        "records cannot be packed into B-tree nodes",
    ))?;
    // A node that overflowed by a record added at its end splits there: the
    // records it had stay together, full, and the new one starts the next
    // node, which is where the next record in key order goes too. Halving it
    // instead leaves every node of a tree filled in order half empty, and
    // splits it twice as often.
    let n = records.len();
    if !fits && appended && n >= 2 {
        let head = |range: core::ops::Range<usize>| {
            apfuse_core::btree_build::plan_groups(
                layout,
                false,
                is_leaf,
                node_size,
                records[range].iter().map(|(k, v)| k.len() + v.len()),
                |_| true,
            ) == Some(true)
        };
        if head(0..n - 1) && head(n - 1..n) {
            return Ok((vec![0..n - 1, n - 1..n], false));
        }
    }
    Ok((groups, fits))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::Arc;
    use alloc::collections::BTreeMap;
    use apfuse_core::btree::{BtreeNodeHeader, tree_flag};

    struct MemStore(BTreeMap<u64, Arc<Block>>);

    impl NodeStore for MemStore {
        fn fetch(&mut self, id: u64) -> Result<Arc<Block>> {
            self.0.get(&id).cloned().ok_or(Error::Malformed("missing node"))
        }
        fn replace(
            &mut self,
            previous: u64,
            build: &mut dyn FnMut(Oid, &mut Block) -> Result<()>,
        ) -> Result<u64> {
            let mut b = Block::zeroed(4096);
            build(previous, &mut b)?;
            self.0.insert(previous, Arc::new(b));
            Ok(previous)
        }
        fn patch(
            &mut self,
            _id: u64,
            _change: &mut dyn FnMut(&mut Block) -> Result<bool>,
        ) -> Result<Option<u64>> {
            Ok(None)
        }
        fn create(&mut self, build: &mut dyn FnMut(Oid, &mut Block) -> Result<()>) -> Result<u64> {
            let id = self.0.keys().next_back().copied().unwrap_or(0) + 1;
            let mut b = Block::zeroed(4096);
            build(id, &mut b)?;
            self.0.insert(id, Arc::new(b));
            Ok(id)
        }
        fn destroy(&mut self, id: u64) -> Result<()> {
            self.0.remove(&id);
            Ok(())
        }
        fn keeps_identity(&self, _id: u64) -> bool {
            false
        }
    }

    fn make_node(
        oid: u64,
        level: u16,
        is_root: bool,
        is_leaf: bool,
        records: &[(&[u8], &[u8])],
    ) -> Block {
        let mut block = Block::zeroed(4096);
        let mut info = BtreeInfo::default();
        info.fixed.flags = apfuse_core::le::U32::new(tree_flag::PHYSICAL);
        info.fixed.node_size = apfuse_core::le::U32::new(4096);
        info.fixed.key_size = apfuse_core::le::U32::new(8);
        info.fixed.val_size = apfuse_core::le::U32::new(8);
        let spec = NodeSpec {
            oid,
            xid: 1,
            storage: Storage::PHYSICAL,
            subtype: ObjType::OMAP_SNAPSHOT,
            level,
            is_root,
            is_leaf,
            hashed: false,
            noheader: false,
            layout: Layout::Fixed {
                key_size: 8,
                val_size: 8,
            },
        };
        let iter = records.iter().map(|&(k, v)| (k, Some(v)));
        build_unsealed(&mut block, &spec, iter, is_root.then_some(&info)).expect("build node");
        block
    }

    #[test]
    fn write_descent_rejects_leaf_level_mismatch_and_non_decreasing_levels() {
        let key = 1u64.to_le_bytes();
        let child_id = 2u64.to_le_bytes();

        // Case 1: leaf flag clear but level == 0.
        let mut bad_root = make_node(1, 1, true, false, &[(&key, &child_id)]);
        pod::read_mut::<BtreeNodeHeader>(&mut bad_root)
            .expect("hdr")
            .level = apfuse_core::le::U16::new(0);
        let mut store = MemStore(BTreeMap::from([(1, Arc::new(bad_root))]));
        let err = edit(
            &mut store,
            1,
            ObjType::OMAP_SNAPSHOT,
            2,
            &key,
            Edit::Put(&child_id),
            |k| k.cmp(&key),
        )
        .expect_err("edit must reject non-leaf at level 0");
        assert!(matches!(err, Error::Malformed(_)));
        let err = update(&mut store, 1, 2, |k| k.cmp(&key), &mut |_| Ok(()))
            .expect_err("update must reject non-leaf at level 0");
        assert!(matches!(err, Error::Malformed(_)));

        // Case 2: parent at level 1 pointing to child at level 1 (non-decreasing).
        let root = make_node(1, 1, true, false, &[(&key, &child_id)]);
        let child = make_node(2, 1, false, false, &[(&key, &child_id)]);
        let mut store = MemStore(BTreeMap::from([(1, Arc::new(root)), (2, Arc::new(child))]));
        let err = edit(
            &mut store,
            1,
            ObjType::OMAP_SNAPSHOT,
            2,
            &key,
            Edit::Put(&child_id),
            |k| k.cmp(&key),
        )
        .expect_err("edit must reject child level >= parent level");
        assert!(matches!(err, Error::Malformed(_)));
        let err = update(&mut store, 1, 2, |k| k.cmp(&key), &mut |_| Ok(()))
            .expect_err("update must reject child level >= parent level");
        assert!(matches!(err, Error::Malformed(_)));

        // Case 3: parent at level 3 skipping straight to leaf at level 0.
        let root = make_node(1, 3, true, false, &[(&key, &child_id)]);
        let leaf = make_node(2, 0, false, true, &[(&key, &child_id)]);
        let mut store = MemStore(BTreeMap::from([(1, Arc::new(root)), (2, Arc::new(leaf))]));
        let err = edit(
            &mut store,
            1,
            ObjType::OMAP_SNAPSHOT,
            2,
            &key,
            Edit::Put(&child_id),
            |k| k.cmp(&key),
        )
        .expect_err("edit must reject skipped child level");
        assert!(matches!(err, Error::Malformed(_)));
        let err = update(&mut store, 1, 2, |k| k.cmp(&key), &mut |_| Ok(()))
            .expect_err("update must reject skipped child level");
        assert!(matches!(err, Error::Malformed(_)));

        // Case 4: root at level >= MAX_DEPTH.
        let root = make_node(1, crate::tree::MAX_DEPTH as u16, true, false, &[(&key, &child_id)]);
        let mut store = MemStore(BTreeMap::from([(1, Arc::new(root))]));
        let err = edit(
            &mut store,
            1,
            ObjType::OMAP_SNAPSHOT,
            2,
            &key,
            Edit::Put(&child_id),
            |k| k.cmp(&key),
        )
        .expect_err("edit must reject root level >= MAX_DEPTH");
        assert!(matches!(err, Error::Malformed(_)));
        let err = update(&mut store, 1, 2, |k| k.cmp(&key), &mut |_| Ok(()))
            .expect_err("update must reject root level >= MAX_DEPTH");
        assert!(matches!(err, Error::Malformed(_)));
    }

    #[test]
    fn non_root_split_enospc_does_not_destroy_old_child() {
        struct FailSecondCreate {
            inner: MemStore,
            creates_left: usize,
            destroyed: Vec<u64>,
        }
        impl NodeStore for FailSecondCreate {
            fn fetch(&mut self, id: u64) -> Result<Arc<Block>> {
                self.inner.fetch(id)
            }
            fn replace(
                &mut self,
                previous: u64,
                build: &mut dyn FnMut(Oid, &mut Block) -> Result<()>,
            ) -> Result<u64> {
                self.inner.replace(previous, build)
            }
            fn patch(
                &mut self,
                id: u64,
                change: &mut dyn FnMut(&mut Block) -> Result<bool>,
            ) -> Result<Option<u64>> {
                self.inner.patch(id, change)
            }
            fn create(
                &mut self,
                build: &mut dyn FnMut(Oid, &mut Block) -> Result<()>,
            ) -> Result<u64> {
                if self.creates_left == 0 {
                    return Err(Error::NoSpace);
                }
                self.creates_left -= 1;
                self.inner.create(build)
            }
            fn destroy(&mut self, id: u64) -> Result<()> {
                self.destroyed.push(id);
                self.inner.destroy(id)
            }
            fn keeps_identity(&self, id: u64) -> bool {
                self.inner.keeps_identity(id)
            }
        }

        // Fill a non-root fixed 8+8 leaf until one more record forces a split
        // (4096 bytes minus 56-byte header holds 202 entries of 4+8+8 = 20 bytes).
        let pairs: Vec<([u8; 8], [u8; 8])> = (1u64..=202)
            .map(|i| (i.to_le_bytes(), i.to_le_bytes()))
            .collect();
        let refs: Vec<(&[u8], &[u8])> = pairs.iter().map(|(k, v)| (&k[..], &v[..])).collect();
        let leaf = make_node(2, 0, false, true, &refs);
        let first_key = 1u64.to_le_bytes();
        let child_id = 2u64.to_le_bytes();
        let root = make_node(1, 1, true, false, &[(&first_key, &child_id)]);
        let mut store = FailSecondCreate {
            inner: MemStore(BTreeMap::from([(1, Arc::new(root)), (2, Arc::new(leaf))])),
            creates_left: 1,
            destroyed: Vec::new(),
        };
        let extra = 203u64.to_le_bytes();
        let err = edit(
            &mut store,
            1,
            ObjType::OMAP_SNAPSHOT,
            2,
            &extra,
            Edit::Put(&extra),
            |k| k.cmp(&extra),
        )
        .expect_err("split must fail on second create ENOSPC");
        assert_eq!(err, Error::NoSpace);
        assert!(
            store.destroyed.is_empty() && store.inner.0.contains_key(&2),
            "old child node must not be destroyed before replacement nodes are created"
        );
    }
}
