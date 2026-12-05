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
    /// `expect` is the digest the parent's index entry recorded for the child.
    /// It is present only on a sealed volume, where those nodes carry no
    /// checksum of their own and the digest is their whole integrity story.
    fn node_block(&self, oid: u64, kind: ChildKind, expect: Option<&[u8]>) -> Result<Arc<Block>>;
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
}

impl Child {
    #[inline]
    fn expect(&self) -> Option<&[u8]> {
        (self.hash_len > 0).then(|| &self.hash[..self.hash_len])
    }
}

/// Geometry a walk needs to interpret any node of a given tree.
#[derive(Clone, Copy, Debug)]
struct Shape {
    key_size: usize,
    val_size: usize,
    hash_size: usize,
    physical_type: Option<apfuse_core::object::ObjType>,
    /// Added to every stored child identifier. A hashed tree numbers its nodes
    /// from the root outwards and stores the offset, not the object id.
    oid_base: u64,
}

impl Shape {
    #[inline]
    fn view<'b>(&self, buf: &'b Block) -> Result<Node<'b>> {
        if let Some(ty) = self.physical_type {
            let root = apfuse_core::pod::read::<apfuse_core::btree::BtreeNodeHeader>(buf)
                .is_some_and(|h| h.flags.get() & apfuse_core::btree::btnode::ROOT != 0);
            let valid = match ty {
                apfuse_core::object::ObjType::FEXT_TREE => {
                    apfuse_core::integrity::valid_tree_node(buf, false, root)
                }
                apfuse_core::object::ObjType::SNAPMETATREE => {
                    apfuse_core::snapshot::valid_index_node(buf, root)
                }
                _ => false,
            };
            if !valid {
                return Err(Error::Malformed("invalid physical tree node"));
            }
        }
        Node::with_hash_size(buf, self.key_size, self.val_size, self.hash_size)
            .ok_or(Error::Malformed("malformed btree node"))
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
        };
        if self.hash_size > 0 {
            let stored = node
                .child_hash(idx)
                .and_then(|h| h.get(..self.hash_size))
                .ok_or(Error::Malformed("index entry has no child hash"))?;
            child.hash[..self.hash_size].copy_from_slice(stored);
            child.hash_len = self.hash_size;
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
        let info = *root
            .len()
            .checked_sub(BTREE_INFO_LEN)
            .and_then(|off| apfuse_core::pod::read_at::<BtreeInfo>(&root, off))
            .ok_or(Error::Malformed("btree root has no info block"))?;
        let shape = Shape {
            key_size: info.fixed.key_size.get() as usize,
            val_size: info.fixed.val_size.get() as usize,
            hash_size: 0,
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
        let node = self.shape.view(&self.root).ok()?;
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

        loop {
            let child = {
                let node = self.shape.view(&block)?;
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
                child
            };
            block = self.src.node_block(child.oid, self.kind, child.expect())?;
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

        loop {
            let child = {
                let node = self.shape.view(&block)?;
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
                child
            };
            block = self.src.node_block(child.oid, self.kind, child.expect())?;
        }
    }

    /// Position a cursor at the tree's first entry.
    pub fn first(&self) -> Result<Option<Cursor<'s, S>>> {
        let mut path = Path::new();
        let mut block = Arc::clone(&self.root);
        loop {
            let child = {
                let node = self.shape.view(&block)?;
                if node.is_empty() {
                    return Ok(None);
                }
                if node.is_leaf() {
                    path.push(block, 0)?;
                    return Ok(Some(self.cursor(path)));
                }
                let child = self.child_of(&node, 0)?;
                path.push(Arc::clone(&block), 0)?;
                child
            };
            block = self.src.node_block(child.oid, self.kind, child.expect())?;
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
        let (block, idx) = self.path.at(self.path.len - 1);
        let record = self.shape.view(block)?.entry(*idx).ok_or(Error::Malformed("invalid B-tree cursor entry"))?;
        Ok(Some(record))
    }

    /// The entry after the current one, when it is in the same leaf: what a
    /// caller can learn about its neighbour without reading another node.
    pub fn next_in_leaf(&self) -> Option<(&[u8], &[u8])> {
        if self.exhausted {
            return None;
        }
        let (block, idx) = self.path.at(self.path.len - 1);
        self.shape.view(block).ok()?.entry(idx.checked_add(1)?)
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
        let (block, idx) = self.path.at(self.path.len - 1);
        let node = self.shape.view(block).ok()?;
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
        loop {
            let child = {
                let (block, idx) = self.path.at(self.path.len - 1);
                let node = self.shape.view(block)?;
                if node.is_leaf() {
                    return Ok(());
                }
                self.shape.child_of(&node, *idx)?
            };
            let block = self.src.node_block(child.oid, self.kind, child.expect())?;
            self.path.push(block, 0)?;
        }
    }

    #[inline]
    fn node_len(&self, depth: usize) -> Result<usize> {
        let (block, _) = self.path.at(depth);
        Ok(self.shape.view(block)?.len())
    }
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
