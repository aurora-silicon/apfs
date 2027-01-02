// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! B-tree traversal.
//!
//! Walks carry their root-to-leaf path in a fixed-size stack rather than a
//! `Vec`: the depth is bounded, and a lookup that touches only cached nodes
//! should not allocate at all.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::sync::Arc;
use core::cmp::Ordering;

use apfuse_core::btree::{BTREE_INFO_LEN, BtreeInfo, Node};
use apfuse_core::{Error, Result};

use crate::block::Block;
use crate::container::NodeCheck;

/// Deepest tree this driver will walk. APFS trees stay well under ten levels;
/// anything deeper is a corrupt or cyclic image.
/// The deepest tree a walk follows. Even with 4 KiB index nodes of the
/// longest keys, sixteen levels hold over 10^17 records; a deeper path is a
/// loop or a corrupt node. A walk keeps its path inline, so the bound is also
/// what every lookup sets up and moves around.
pub(crate) const MAX_DEPTH: usize = 16;

/// How a node's child pointers are turned into block addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChildKind {
    /// The child oid is the block address.
    Physical,
    /// The child oid must be resolved through an object map.
    Virtual,
    /// The child oid names an object loaded from the checkpoint data area.
    Ephemeral,
}

/// Supplies node blocks to a tree walk.
pub trait NodeSource {
    /// Fetch a child node.
    ///
    /// `check` selects Fletcher-64 verification for ordinary nodes, SHA-256
    /// verification against the parent's recorded digest on an intact sealed
    /// volume, or structural-only headerless loading on a broken-seal volume.
    fn node_block(&self, oid: u64, kind: ChildKind, check: NodeCheck<'_>) -> Result<Arc<Block>>;
}

/// A child pointer together with the digest its parent recorded.
///
/// The digest is copied out because the node it came from is about to be moved
/// into the walk's path.
#[derive(Clone, Copy)]
struct Child {
    oid: u64,
    hash: [u8; apfuse_core::btree::BTREE_NODE_HASH_SIZE_MAX],
    hash_len: usize,
    unverified_noheader: bool,
}

impl Child {
    #[inline]
    fn check(&self) -> NodeCheck<'_> {
        if self.hash_len > 0 {
            NodeCheck::Sha256(&self.hash[..self.hash_len])
        } else if self.unverified_noheader {
            NodeCheck::UnverifiedNoHeader
        } else {
            NodeCheck::Checksum
        }
    }
}

/// Geometry a walk needs to interpret any node of a given tree.
#[derive(Clone, Copy, Debug)]
struct Shape {
    key_size: usize,
    val_size: usize,
    hash_size: usize,
    verify_hashes: bool,
    physical_type: Option<apfuse_core::object::ObjType>,
    /// Added to every stored child identifier. A hashed tree numbers its nodes
    /// from the root outwards and stores the offset, not the object id.
    oid_base: u64,
}

impl Shape {
    #[inline]
    fn view<'b>(&self, buf: &'b Block, is_root: bool) -> Result<Node<'b>> {
        if let Some(ty) = self.physical_type {
            let valid = match ty {
                apfuse_core::object::ObjType::FEXT_TREE => {
                    apfuse_core::integrity::valid_tree_node(buf, false, is_root)
                }
                apfuse_core::object::ObjType::SNAPMETATREE => {
                    apfuse_core::snapshot::valid_index_node(buf, is_root)
                }
                apfuse_core::object::ObjType::FUSION_MIDDLE_TREE => {
                    apfuse_core::fusion::valid_mt_node(buf, is_root)
                }
                _ => false,
            };
            if !valid {
                return Err(Error::Malformed("invalid physical tree node"));
            }
        }
        let node = Node::with_hash_size(buf, self.key_size, self.val_size, self.hash_size)
            .ok_or(Error::Malformed("malformed btree node"))?;
        if node.is_root() != is_root {
            return Err(Error::Malformed("btree node root flag mismatch"));
        }
        if node.is_leaf() != (node.level() == 0) {
            return Err(Error::Malformed("btree node leaf flag disagrees with level"));
        }
        Ok(node)
    }

    fn child_of(&self, node: &Node<'_>, idx: usize) -> Result<Child> {
        let oid = node
            .child(idx)
            .and_then(|o| o.checked_add(self.oid_base))
            .ok_or(Error::Malformed("index node child missing"))?;
        let mut child = Child {
            oid,
            hash: [0; apfuse_core::btree::BTREE_NODE_HASH_SIZE_MAX],
            hash_len: 0,
            unverified_noheader: false,
        };
        if self.hash_size > 0 {
            let stored = node
                .child_hash(idx)
                .and_then(|h| h.get(..self.hash_size))
                .ok_or(Error::Malformed("index entry has no child hash"))?;
            if self.verify_hashes {
                child.hash[..self.hash_size].copy_from_slice(stored);
                child.hash_len = self.hash_size;
            } else {
                child.unverified_noheader = true;
            }
        }
        Ok(child)
    }
}

/// A B-tree rooted at a known block.
pub struct Tree<'s, S: NodeSource + ?Sized> {
    src: &'s S,
    root: Arc<Block>,
    info: BtreeInfo,
    kind: ChildKind,
    shape: Shape,
}

impl<'s, S: NodeSource + ?Sized> Tree<'s, S> {
    /// Adopt `root` as a tree root, taking geometry from its trailing info.
    pub fn new(src: &'s S, root: Arc<Block>, kind: ChildKind) -> Result<Self> {
        let hdr = apfuse_core::pod::read::<apfuse_core::btree::BtreeNodeHeader>(&root)
            .ok_or(Error::Malformed("short btree root header"))?;
        if hdr.flags.get() & apfuse_core::btree::btnode::ROOT == 0 {
            return Err(Error::Malformed("btree root missing root flag"));
        }
        let info = *root
            .len()
            .checked_sub(BTREE_INFO_LEN)
            .and_then(|off| apfuse_core::pod::read_at::<BtreeInfo>(&root, off))
            .ok_or(Error::Malformed("btree root has no info block"))?;
        let shape = Shape {
            key_size: info.fixed.key_size.get() as usize,
            val_size: info.fixed.val_size.get() as usize,
            hash_size: 0,
            verify_hashes: true,
            physical_type: None,
            oid_base: 0,
        };
        Ok(Self {
            src,
            root,
            info,
            kind,
            shape,
        })
    }

    pub(crate) fn with_physical_layout(mut self, ty: apfuse_core::object::ObjType) -> Self {
        self.shape.physical_type = Some(ty);
        self
    }

    /// Declare the child hash width for a sealed volume's tree.
    pub fn with_hash_size(mut self, hash_size: usize) -> Self {
        self.shape.hash_size = hash_size;
        self
    }

    /// Walk a hashed tree whose seal APFS marked broken without verifying child
    /// digests. Index-entry geometry and node structure are still checked.
    pub fn with_unverified_hashes(mut self) -> Self {
        self.shape.verify_hashes = false;
        self
    }

    /// Declare the object id the tree's child pointers are relative to.
    pub fn with_oid_base(mut self, oid_base: u64) -> Self {
        self.shape.oid_base = oid_base;
        self
    }

    #[inline]
    pub fn info(&self) -> &BtreeInfo {
        &self.info
    }

    /// If the root is itself a leaf node, return its contiguous free bytes.
    /// Returns `None` once the tree has split past height 1.
    #[cfg(feature = "rw")]
    pub(crate) fn root_leaf_free_bytes(&self) -> Option<usize> {
        let node = self.shape.view(&self.root, true).ok()?;
        node.is_leaf()
            .then(|| usize::from(node.header().free_space.len.get()))
    }

    #[inline]
    fn cursor(&self, path: Path) -> Cursor<'s, S> {
        Cursor {
            src: self.src,
            kind: self.kind,
            shape: self.shape,
            path,
            exact: false,
            exhausted: false,
        }
    }

    #[inline]
    fn child_of(&self, node: &Node<'_>, idx: usize) -> Result<Child> {
        self.shape.child_of(node, idx)
    }

    /// Walk down to the entry that would precede or match the target.
    ///
    /// `cmp` orders a stored key against the target; the cursor lands on the
    /// greatest entry not exceeding it.
    pub fn seek<F>(&self, mut cmp: F) -> Result<Option<Cursor<'s, S>>>
    where
        F: FnMut(&[u8]) -> Ordering,
    {
        let mut path = Path::new();
        let mut block = Arc::clone(&self.root);
        let mut expected_level: Option<u16> = None;

        loop {
            let (child, next_level) = {
                let node = self.shape.view(&block, path.len == 0)?;
                let level = check_level(&node, expected_level)?;
                if node.is_leaf() {
                    let Some((idx, exact)) = node.checked_search_by(&mut cmp).map_err(Error::Malformed)? else {
                        return Ok(None);
                    };
                    path.push(block, idx)?;
                    let mut cur = self.cursor(path);
                    cur.exact = exact;
                    return Ok(Some(cur));
                }
                // Descend through the greatest separator not exceeding the
                // target; when the target precedes them all the answer, if any,
                // is still in the first child.
                let idx = node.checked_search_by(&mut cmp).map_err(Error::Malformed)?.map_or(0, |(i, _)| i);
                let child = self.child_of(&node, idx)?;
                path.push(Arc::clone(&block), idx)?;
                (child, level - 1)
            };
            expected_level = Some(next_level);
            block = self.src.node_block(child.oid, self.kind, child.check())?;
        }
    }

    /// Position a cursor at the first entry whose key is not less than the
    /// target, which is what a range scan needs.
    pub fn seek_ge<F>(&self, mut cmp: F) -> Result<Option<Cursor<'s, S>>>
    where
        F: FnMut(&[u8]) -> Ordering,
    {
        let mut path = Path::new();
        let mut block = Arc::clone(&self.root);
        let mut expected_level: Option<u16> = None;

        loop {
            let (child, next_level) = {
                let node = self.shape.view(&block, path.len == 0)?;
                let level = check_level(&node, expected_level)?;
                if node.is_leaf() {
                    let idx = node.checked_lower_bound_by(&mut cmp).map_err(Error::Malformed)?;
                    let past_end = idx >= node.len();
                    path.push(Arc::clone(&block), idx)?;
                    let mut cur = self.cursor(path);
                    if past_end && !cur.advance_past_end()? {
                        return Ok(None);
                    }
                    cur.exact = cur
                        .with_entry(|k, _| cmp(k) == Ordering::Equal)?
                        .unwrap_or(false);
                    return Ok(Some(cur));
                }
                // Take the last separator strictly below the target. A
                // comparator that matches on a key prefix — an inode's
                // attributes, a directory's entries — can report several
                // separators equal, and the entries it wants may begin in the
                // child before the first of them.
                let idx = node.checked_prefix_child_by(&mut cmp).map_err(Error::Malformed)?;
                let child = self.child_of(&node, idx)?;
                path.push(Arc::clone(&block), idx)?;
                (child, level - 1)
            };
            expected_level = Some(next_level);
            block = self.src.node_block(child.oid, self.kind, child.check())?;
        }
    }

    /// Position a cursor at the tree's first entry.
    pub fn first(&self) -> Result<Option<Cursor<'s, S>>> {
        let mut path = Path::new();
        let mut block = Arc::clone(&self.root);
        let mut expected_level: Option<u16> = None;
        loop {
            let (child, next_level) = {
                let node = self.shape.view(&block, path.len == 0)?;
                let level = check_level(&node, expected_level)?;
                if node.is_empty() {
                    return Ok(None);
                }
                if node.is_leaf() {
                    path.push(block, 0)?;
                    return Ok(Some(self.cursor(path)));
                }
                let child = self.child_of(&node, 0)?;
                path.push(Arc::clone(&block), 0)?;
                (child, level - 1)
            };
            expected_level = Some(next_level);
            block = self.src.node_block(child.oid, self.kind, child.check())?;
        }
    }

    /// Exact-match lookup returning the matching entry.
    pub fn lookup<F>(&self, cmp: F) -> Result<Option<(Arc<Block>, KeyVal)>>
    where
        F: FnMut(&[u8]) -> Ordering,
    {
        let Some(cur) = self.seek(cmp)? else {
            return Ok(None);
        };
        if !cur.exact {
            return Ok(None);
        }
        Ok(cur.current_raw())
    }

    /// Iterate every leaf entry in key order.
    pub fn iter(&self) -> Result<TreeIter<'s, S>> {
        Ok(TreeIter {
            cursor: self.first()?,
            done: false,
        })
    }
}

/// Root-to-leaf path, held inline so a walk needs no allocation.
struct Path {
    frames: [Option<(Arc<Block>, usize)>; MAX_DEPTH],
    len: usize,
}

impl Path {
    #[inline]
    fn new() -> Self {
        Self {
            frames: core::array::from_fn(|_| None),
            len: 0,
        }
    }

    #[inline]
    fn push(&mut self, block: Arc<Block>, idx: usize) -> Result<()> {
        if self.len == MAX_DEPTH {
            return Err(Error::Malformed("btree deeper than 16 levels"));
        }
        self.frames[self.len] = Some((block, idx));
        self.len += 1;
        Ok(())
    }

    #[inline]
    fn pop(&mut self) {
        debug_assert!(self.len > 0);
        self.len -= 1;
        self.frames[self.len] = None;
    }

    #[inline]
    fn at(&self, depth: usize) -> &(Arc<Block>, usize) {
        self.frames[depth]
            .as_ref()
            .expect("frames below len are occupied")
    }

    #[inline]
    fn index_mut(&mut self, depth: usize) -> &mut usize {
        &mut self.frames[depth]
            .as_mut()
            .expect("frames below len are occupied")
            .1
    }
}

/// Byte extents of the entry a cursor points at, relative to its leaf block.
#[derive(Clone, Copy, Debug)]
pub struct KeyVal {
    pub key: (usize, usize),
    pub val: (usize, usize),
}

/// A position in a tree, able to step forward through the leaves.
pub struct Cursor<'s, S: NodeSource + ?Sized> {
    src: &'s S,
    kind: ChildKind,
    shape: Shape,
    path: Path,
    exact: bool,
    /// Set once the walk has run off the end; the cursor then holds no entry.
    exhausted: bool,
}

impl<S: NodeSource + ?Sized> Cursor<'_, S> {
    #[inline]
    pub fn matched_exactly(&self) -> bool {
        self.exact
    }

    /// Key and value of the current entry, borrowed from the leaf block.
    pub fn entry(&self) -> Result<Option<(&[u8], &[u8])>> {
        if self.exhausted {
            return Ok(None);
        }
        let d = self.path.len - 1;
        let (block, idx) = self.path.at(d);
        let record = self
            .shape
            .view(block, d == 0)?
            .entry(*idx)
            .ok_or(Error::Malformed("invalid B-tree cursor entry"))?;
        Ok(Some(record))
    }

    /// The entry after the current one, when it is in the same leaf: what a
    /// caller can learn about its neighbour without reading another node.
    pub fn next_in_leaf(&self) -> Option<(&[u8], &[u8])> {
        if self.exhausted {
            return None;
        }
        let d = self.path.len - 1;
        let (block, idx) = self.path.at(d);
        self.shape.view(block, d == 0).ok()?.entry(idx.checked_add(1)?)
    }

    /// Apply `f` to the current entry.
    pub fn with_entry<T>(&self, f: impl FnOnce(&[u8], &[u8]) -> T) -> Result<Option<T>> {
        Ok(self.entry()?.map(|(k, v)| f(k, v)))
    }

    /// The leaf block plus offsets of the current entry, for callers that need
    /// to keep the data alive past the borrow.
    pub fn current_raw(&self) -> Option<(Arc<Block>, KeyVal)> {
        if self.exhausted {
            return None;
        }
        let d = self.path.len - 1;
        let (block, idx) = self.path.at(d);
        let node = self.shape.view(block, d == 0).ok()?;
        let (k, v) = node.entry(*idx)?;
        let base = block.as_ptr() as usize;
        Some((
            Arc::clone(block),
            KeyVal {
                key: (k.as_ptr() as usize - base, k.len()),
                val: (v.as_ptr() as usize - base, v.len()),
            },
        ))
    }

    /// Advance to the next leaf entry, returning false at the end of the tree.
    #[allow(clippy::should_implement_trait, reason = "fallible, so not Iterator")]
    pub fn next(&mut self) -> Result<bool> {
        if self.exhausted {
            return Ok(false);
        }
        let leaf = self.path.len - 1;
        match self.node_len(leaf) {
            Ok(n) if self.path.at(leaf).1 + 1 < n => {
                *self.path.index_mut(leaf) += 1;
                return Ok(true);
            }
            Ok(_) => {}
            Err(e) => {
                self.exhausted = true;
                return Err(e);
            }
        }
        let advanced = self.advance_past_end();
        if !matches!(advanced, Ok(true)) {
            // A failed climb leaves the path on an interior node, whose
            // entries must never be served as records.
            self.exhausted = true;
        }
        advanced
    }

    /// Move to the first entry of the following leaf, for a cursor parked one
    /// past the end of its own.
    fn advance_past_end(&mut self) -> Result<bool> {
        while self.path.len > 1 {
            self.path.pop();
            let d = self.path.len - 1;
            if self.path.at(d).1 + 1 < self.node_len(d)? {
                *self.path.index_mut(d) += 1;
                self.descend_leftmost()?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn descend_leftmost(&mut self) -> Result<()> {
        let mut expected_level: Option<u16> = None;
        loop {
            let (child, next_level) = {
                let d = self.path.len - 1;
                let (block, idx) = self.path.at(d);
                let node = self.shape.view(block, d == 0)?;
                let level = check_level(&node, expected_level)?;
                if node.is_leaf() {
                    return Ok(());
                }
                if node.is_empty() {
                    return Err(Error::Malformed("empty btree interior node"));
                }
                (self.shape.child_of(&node, *idx)?, level - 1)
            };
            let block = self.src.node_block(child.oid, self.kind, child.check())?;
            self.path.push(block, 0)?;
            expected_level = Some(next_level);
        }
    }

    #[inline]
    fn node_len(&self, depth: usize) -> Result<usize> {
        let (block, _) = self.path.at(depth);
        Ok(self.shape.view(block, depth == 0)?.len())
    }
}

#[inline]
fn check_level(node: &Node<'_>, expected: Option<u16>) -> Result<u16> {
    let level = node.level();
    if level as usize >= MAX_DEPTH {
        return Err(Error::Malformed("btree deeper than 16 levels"));
    }
    if let Some(want) = expected
        && level != want
    {
        return Err(Error::Malformed("btree node level out of order"));
    }
    Ok(level)
}

/// Forward iteration over every entry of a tree.
pub struct TreeIter<'s, S: NodeSource + ?Sized> {
    cursor: Option<Cursor<'s, S>>,
    done: bool,
}

impl<S: NodeSource + ?Sized> TreeIter<'_, S> {
    /// Apply `f` to the next entry. Returns `Ok(None)` at the end.
    pub fn next_with<T>(&mut self, f: impl FnOnce(&[u8], &[u8]) -> T) -> Result<Option<T>> {
        if self.done {
            return Ok(None);
        }
        let Some(cur) = self.cursor.as_mut() else {
            self.done = true;
            return Ok(None);
        };
        let out = cur.with_entry(f)?;
        if !cur.next()? {
            self.done = true;
        }
        Ok(out)
    }
}

/// Address a cursor entry inside its owning block.
#[inline]
pub fn slice_of(block: &Block, at: (usize, usize)) -> &[u8] {
    &block[at.0..at.0 + at.1]
}

#[cfg(test)]
mod tests {
    use super::*;
    use apfuse_core::btree::{BtreeInfo, BtreeNodeHeader, btnode, tree_flag};
    use apfuse_core::btree_build::{Layout, NodeSpec, build};
    use apfuse_core::le::{U16, U32};
    use apfuse_core::object::{ObjType, Storage};

    struct MapSource(crate::collections::BTreeMap<u64, Arc<Block>>);

    impl NodeSource for MapSource {
        fn node_block(&self, id: u64, _kind: ChildKind, _check: NodeCheck<'_>) -> Result<Arc<Block>> {
            self.0
                .get(&id)
                .cloned()
                .ok_or(Error::NoMapping { oid: id, xid: 1 })
        }
    }

    fn make_node(
        oid: u64,
        level: u16,
        is_root: bool,
        is_leaf: bool,
        entries: &[(u64, u64)],
    ) -> Arc<Block> {
        let mut blk = Block::zeroed(4096);
        let mut info = BtreeInfo::default();
        info.fixed.flags = U32::new(tree_flag::KV_NONALIGNED);
        info.fixed.node_size = U32::new(4096);
        let spec = NodeSpec {
            oid,
            xid: 1,
            storage: Storage::VIRTUAL,
            subtype: ObjType::FSTREE,
            level,
            is_root,
            is_leaf,
            hashed: false,
            noheader: false,
            layout: Layout::Variable,
        };
        let raw: alloc::vec::Vec<([u8; 8], [u8; 8])> = entries
            .iter()
            .map(|&(k, v)| (k.to_le_bytes(), v.to_le_bytes()))
            .collect();
        build(
            &mut blk,
            &spec,
            raw.iter().map(|(k, v)| (&k[..], &v[..])),
            is_root.then_some(&info),
        )
        .expect("build node");
        Arc::new(blk)
    }

    #[test]
    fn tree_rejects_bad_root_level_and_leaf_flags() {
        let src = MapSource(crate::collections::BTreeMap::new());

        // 1. Root block missing btnode::ROOT flag is rejected by Tree::new.
        let non_root = make_node(1, 0, false, true, &[(1, 10)]);
        assert!(matches!(
            Tree::new(&src, non_root, ChildKind::Virtual),
            Err(Error::Malformed("btree root missing root flag"))
        ));

        // 2. Child with btnode::ROOT set is rejected on descent.
        let mut map = crate::collections::BTreeMap::new();
        map.insert(2, make_node(2, 0, true, true, &[(1, 10)]));
        let root = make_node(1, 1, true, false, &[(1, 2)]);
        let src = MapSource(map);
        let tree = Tree::new(&src, root, ChildKind::Virtual).expect("new");
        assert!(matches!(
            tree.first(),
            Err(Error::Malformed("btree node root flag mismatch"))
        ));
        assert!(matches!(
            tree.seek(crate::keys::u64_key(1)),
            Err(Error::Malformed("btree node root flag mismatch"))
        ));
        assert!(matches!(
            tree.seek_ge(crate::keys::u64_key(1)),
            Err(Error::Malformed("btree node root flag mismatch"))
        ));

        // 3. Self-looping interior node (level 1 -> level 1) is rejected on first hop.
        let mut map = crate::collections::BTreeMap::new();
        map.insert(2, make_node(2, 1, false, false, &[(1, 2)]));
        let root = make_node(1, 1, true, false, &[(1, 2)]);
        let src = MapSource(map);
        let tree = Tree::new(&src, root, ChildKind::Virtual).expect("new");
        assert!(matches!(
            tree.first(),
            Err(Error::Malformed("btree node level out of order"))
        ));

        // 4. Skipped level (level 2 -> level 0) is rejected.
        let mut map = crate::collections::BTreeMap::new();
        map.insert(2, make_node(2, 0, false, true, &[(1, 10)]));
        let root = make_node(1, 2, true, false, &[(1, 2)]);
        let src = MapSource(map);
        let tree = Tree::new(&src, root, ChildKind::Virtual).expect("new");
        assert!(matches!(
            tree.first(),
            Err(Error::Malformed("btree node level out of order"))
        ));

        // 5. Leaf flag mismatch (LEAF set with level=1) is rejected.
        let mut bad_leaf = (*make_node(1, 0, true, true, &[(1, 10)])).clone();
        {
            let h = apfuse_core::pod::read_mut::<BtreeNodeHeader>(&mut bad_leaf).unwrap();
            h.flags = U16::new(btnode::ROOT | btnode::LEAF);
            h.level = U16::new(1);
        }
        let src = MapSource(crate::collections::BTreeMap::new());
        let tree = Tree::new(&src, Arc::new(bad_leaf), ChildKind::Virtual).expect("new");
        assert!(matches!(
            tree.first(),
            Err(Error::Malformed("btree node leaf flag disagrees with level"))
        ));

        // 6. descend_leftmost (stepping across siblings via iter) rejects corrupt second child.
        let mut map = crate::collections::BTreeMap::new();
        map.insert(2, make_node(2, 0, false, true, &[(1, 10)]));
        map.insert(3, make_node(3, 0, true, true, &[(2, 20)]));
        let root = make_node(1, 1, true, false, &[(1, 2), (2, 3)]);
        let src = MapSource(map);
        let tree = Tree::new(&src, root, ChildKind::Virtual).expect("new");
        let mut cur = tree.first().expect("first").expect("entry");
        assert!(matches!(
            cur.next(),
            Err(Error::Malformed("btree node root flag mismatch"))
        ));
    }
}
