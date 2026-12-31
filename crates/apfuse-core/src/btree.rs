// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! B-tree node layout and search.
//!
//! A node is a self-contained block: a fixed header, a table of contents
//! growing forward, keys after it, and values packed backwards from the end.
//! Nothing is copied out — every accessor hands back a slice into the block.

use core::cmp::Ordering;

use crate::le::{U16, U32, U64};
use crate::object::ObjPhys;
use crate::on_disk;
use crate::pod::{self};

pub const BTREE_NODE_SIZE_DEFAULT: usize = 4096;
pub const BTREE_NODE_MIN_ENTRY_COUNT: usize = 4;
pub const BTREE_TOC_ENTRY_INCREMENT: usize = 8;
pub const BTREE_NODE_HASH_SIZE_MAX: usize = 64;

/// Bytes of `BtreeNodeHeader` that precede the node's storage area.
const HDR_LEN: usize = 56;
/// Width of an index node's child pointer.
pub const CHILD_PTR_LEN: usize = 8;

pub mod btnode {
    pub const ROOT: u16 = 0x0001;
    pub const LEAF: u16 = 0x0002;
    pub const FIXED_KV_SIZE: u16 = 0x0004;
    /// Index entries carry a hash of the child node (sealed volumes).
    pub const HASHED: u16 = 0x0008;
    /// Node has no `ObjPhys` prefix.
    pub const NOHEADER: u16 = 0x0010;
    pub const CHECK_KOFF_INVAL: u16 = 0x8000;
}

/// Tree-wide flags, stored in `BtreeInfoFixed::flags`.
pub mod tree_flag {
    /// Keys are bare `u64` and compare numerically.
    pub const UINT64_KEYS: u32 = 0x0001;
    pub const SEQUENTIAL_INSERT: u32 = 0x0002;
    /// Keys may exist with no value attached.
    pub const ALLOW_GHOSTS: u32 = 0x0004;
    pub const EPHEMERAL: u32 = 0x0008;
    /// Child pointers are physical block addresses, not virtual oids.
    pub const PHYSICAL: u32 = 0x0010;
    pub const NONPERSISTENT: u32 = 0x0020;
    pub const KV_NONALIGNED: u32 = 0x0040;
    pub const HASHED: u32 = 0x0080;
    pub const NOHEADER: u32 = 0x0100;
}

/// A `(offset, length)` pair inside a node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct NLoc {
    pub off: U16,
    pub len: U16,
}
on_disk!(NLoc, 4, 2);
crate::assert_no_padding!(NLoc, [off, len]);

/// Table-of-contents entry for a variable-size node.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct KvLoc {
    pub k: NLoc,
    pub v: NLoc,
}
on_disk!(KvLoc, 8, 2);
crate::assert_no_padding!(KvLoc, [k, v]);

/// Table-of-contents entry for a fixed-size node.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct KvOff {
    pub k: U16,
    pub v: U16,
}
on_disk!(KvOff, 4, 2);
crate::assert_no_padding!(KvOff, [k, v]);

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct BtreeNodeHeader {
    pub o: ObjPhys,
    pub flags: U16,
    /// Zero at the leaves, increasing towards the root.
    pub level: U16,
    pub nkeys: U32,
    pub table_space: NLoc,
    pub free_space: NLoc,
    pub key_free_list: NLoc,
    pub val_free_list: NLoc,
}
on_disk!(BtreeNodeHeader, HDR_LEN, 8);
crate::assert_no_padding!(
    BtreeNodeHeader,
    [
        o,
        flags,
        level,
        nkeys,
        table_space,
        free_space,
        key_free_list,
        val_free_list
    ]
);

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct BtreeInfoFixed {
    pub flags: U32,
    pub node_size: U32,
    /// Non-zero only when every key in the tree is the same size.
    pub key_size: U32,
    pub val_size: U32,
}
on_disk!(BtreeInfoFixed, 16, 4);
crate::assert_no_padding!(BtreeInfoFixed, [flags, node_size, key_size, val_size]);

/// Trailer of a root node describing the whole tree.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct BtreeInfo {
    pub fixed: BtreeInfoFixed,
    pub longest_key: U32,
    pub longest_val: U32,
    pub key_count: U64,
    pub node_count: U64,
}
on_disk!(BtreeInfo, 40, 8);
crate::assert_no_padding!(
    BtreeInfo,
    [fixed, longest_key, longest_val, key_count, node_count]
);

pub const BTREE_INFO_LEN: usize = 40;

impl BtreeInfo {
    #[inline]
    pub fn is_physical(&self) -> bool {
        self.fixed.flags.get() & tree_flag::PHYSICAL != 0
    }
    #[inline]
    pub fn is_ephemeral(&self) -> bool {
        self.fixed.flags.get() & tree_flag::EPHEMERAL != 0
    }
    #[inline]
    pub fn is_hashed(&self) -> bool {
        self.fixed.flags.get() & tree_flag::HASHED != 0
    }
    #[inline]
    pub fn allows_ghosts(&self) -> bool {
        self.fixed.flags.get() & tree_flag::ALLOW_GHOSTS != 0
    }
    /// Child nodes are stored without an object header.
    #[inline]
    pub fn child_noheader(&self) -> bool {
        self.fixed.flags.get() & tree_flag::NOHEADER != 0
    }
}

/// Index-node value in a hashed tree.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct BtnIndexNodeVal {
    pub child_oid: U64,
    pub child_hash: [u8; BTREE_NODE_HASH_SIZE_MAX],
}
on_disk!(BtnIndexNodeVal, 72, 8);

/// Read-only view of one B-tree node.
///
/// `BTNODE_NOHEADER` does not change this layout. macOS still reserves the
/// thirty-two header bytes and simply leaves them zeroed, so a node from a
/// sealed volume is parsed exactly like any other; only its checksum and
/// object identity are absent.
#[derive(Clone, Copy)]
pub struct Node<'a> {
    buf: &'a [u8],
    hdr: &'a BtreeNodeHeader,
    /// The table of contents, resolved once.
    toc: &'a [u8],
    /// Base offset of the key area.
    key_base: usize,
    /// Values are addressed backwards from here.
    val_base: usize,
    key_size: usize,
    val_size: usize,
    hash_size: usize,
}

impl<'a> Node<'a> {
    /// Interpret `buf` as a node. `key_size` and `val_size` come from the
    /// root's [`BtreeInfo`] and are only consulted for fixed-layout nodes.
    pub fn new(buf: &'a [u8], key_size: usize, val_size: usize) -> Option<Self> {
        Self::with_hash_size(buf, key_size, val_size, 0)
    }

    /// As [`Node::new`], for a sealed volume's tree whose index entries carry a
    /// hash of each child alongside its identifier.
    pub fn with_hash_size(
        buf: &'a [u8],
        key_size: usize,
        val_size: usize,
        hash_size: usize,
    ) -> Option<Self> {
        let hdr = pod::read::<BtreeNodeHeader>(buf)?;

        let data_off = HDR_LEN;
        let ts = hdr.table_space;
        let key_base = data_off
            .checked_add(ts.off.get() as usize)?
            .checked_add(ts.len.get() as usize)?;
        if key_base > buf.len() {
            return None;
        }

        let is_root = hdr.flags.get() & btnode::ROOT != 0;
        let val_base = if is_root {
            buf.len().checked_sub(BTREE_INFO_LEN)?
        } else {
            buf.len()
        };

        let toc_start = HDR_LEN + ts.off.get() as usize;
        let toc = buf.get(toc_start..toc_start + ts.len.get() as usize)?;

        let node = Self {
            buf,
            hdr,
            toc,
            key_base,
            val_base,
            key_size,
            val_size,
            hash_size,
        };
        (key_base <= val_base && node.len() <= node.capacity()).then_some(node)
    }

    #[inline]
    pub fn header(&self) -> &BtreeNodeHeader {
        self.hdr
    }
    #[inline]
    pub fn flags(&self) -> u16 {
        self.hdr.flags.get()
    }
    #[inline]
    pub fn level(&self) -> u16 {
        self.hdr.level.get()
    }
    #[inline]
    pub fn len(&self) -> usize {
        self.hdr.nkeys.get() as usize
    }

    /// Most records this node's own table of contents has room for.
    ///
    /// `len` is a number off the disk and can say anything; this is what the
    /// block could actually describe, so a caller sizing a buffer from a node
    /// has something true to bound it by.
    #[inline]
    pub fn capacity(&self) -> usize {
        let entry = if self.is_fixed() { 4 } else { 8 };
        self.toc.len() / entry
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    #[inline]
    pub fn is_leaf(&self) -> bool {
        self.flags() & btnode::LEAF != 0
    }
    #[inline]
    pub fn is_root(&self) -> bool {
        self.flags() & btnode::ROOT != 0
    }
    #[inline]
    pub fn is_fixed(&self) -> bool {
        self.flags() & btnode::FIXED_KV_SIZE != 0
    }
    #[inline]
    pub fn is_hashed(&self) -> bool {
        self.flags() & btnode::HASHED != 0
    }

    /// Tree description, present only in the root node.
    pub fn info(&self) -> Option<&'a BtreeInfo> {
        if !self.is_root() {
            return None;
        }
        pod::read_at(self.buf, self.buf.len().checked_sub(BTREE_INFO_LEN)?)
    }

    /// Key and value extents of entry `i`, as `(key_off, key_len, val_off, val_len)`
    /// with offsets already resolved to absolute positions in the block.
    #[inline]
    fn locate(&self, i: usize) -> Option<(usize, usize, usize, usize)> {
        if i >= self.len() {
            return None;
        }
        let toc = self.toc;
        let (ko, kl, vo, vl) = if self.is_fixed() {
            let e: KvOff = pod::get_at(toc, i * 4)?;
            let koff = self.key_base.checked_add(e.k.get() as usize)?;
            // Ghost entries in fixed nodes are flagged by an all-ones offset.
            let (voff, vlen) = if e.v.get() == u16::MAX {
                (self.val_base, 0)
            } else {
                // An index node stores a child pointer, not a record, however
                // wide the tree's values are. Using the record width would run
                // the last entry off the end of the node.
                let vlen = if self.is_leaf() {
                    self.val_size
                } else if self.is_hashed() {
                    CHILD_PTR_LEN + self.hash_size
                } else {
                    CHILD_PTR_LEN
                };
                (self.val_base.checked_sub(e.v.get() as usize)?, vlen)
            };
            (koff, self.key_size, voff, vlen)
        } else {
            let e: KvLoc = pod::get_at(toc, i * 8)?;
            let koff = self.key_base.checked_add(e.k.off.get() as usize)?;
            let (voff, vlen) = if e.v.off.get() == u16::MAX {
                (self.val_base, 0)
            } else {
                (
                    self.val_base.checked_sub(e.v.off.get() as usize)?,
                    e.v.len.get() as usize,
                )
            };
            (koff, e.k.len.get() as usize, voff, vlen)
        };
        // Neither region may point into the table, the other region, or
        // the tree-info footer. This also covers zero-length ghost values.
        (ko.checked_add(kl)? <= vo && vo.checked_add(vl)? <= self.val_base)
            .then_some((ko, kl, vo, vl))
    }

    #[inline]
    pub fn key(&self, i: usize) -> Option<&'a [u8]> {
        let (ko, kl, ..) = self.locate(i)?;
        self.buf.get(ko..ko.checked_add(kl)?)
    }

    #[inline]
    pub fn value(&self, i: usize) -> Option<&'a [u8]> {
        let (.., vo, vl) = self.locate(i)?;
        self.buf.get(vo..vo.checked_add(vl)?)
    }

    /// Byte range of entry `i`'s value inside the node buffer.
    #[inline]
    pub fn value_range(&self, i: usize) -> Option<core::ops::Range<usize>> {
        let (.., vo, vl) = self.locate(i)?;
        let end = vo.checked_add(vl)?;
        (end <= self.buf.len()).then_some(vo..end)
    }

    #[inline]
    pub fn entry(&self, i: usize) -> Option<(&'a [u8], &'a [u8])> {
        let (ko, kl, vo, vl) = self.locate(i)?;
        Some((
            self.buf.get(ko..ko.checked_add(kl)?)?,
            self.buf.get(vo..vo.checked_add(vl)?)?,
        ))
    }

    /// A ghost has no value. A stored zero-length value still has a valid
    /// offset; writers must preserve that distinction when moving records.
    pub fn is_ghost(&self, i: usize) -> Option<bool> {
        if i >= self.len() {
            return None;
        }
        if self.is_fixed() {
            Some(pod::get_at::<KvOff>(self.toc, i * 4)?.v.get() == u16::MAX)
        } else {
            Some(pod::get_at::<KvLoc>(self.toc, i * 8)?.v.off.get() == u16::MAX)
        }
    }

    /// Index-node child pointer: a virtual oid, or a physical block address for
    /// trees flagged `BTREE_PHYSICAL`.
    pub fn child(&self, i: usize) -> Option<u64> {
        debug_assert!(!self.is_leaf());
        let v = self.value(i)?;
        pod::get::<U64>(v).map(|o| o.get())
    }

    /// Hash recorded alongside child `i` in a sealed volume's tree.
    pub fn child_hash(&self, i: usize) -> Option<&'a [u8]> {
        if !self.is_hashed() || self.is_leaf() || self.hash_size == 0 {
            return None;
        }
        let hash = self.value(i)?.get(CHILD_PTR_LEN..)?;
        (hash.len() == self.hash_size).then_some(hash)
    }

    /// Index of the last entry whose key compares `Less` or `Equal` to the
    /// target, together with whether that entry matched exactly.
    ///
    /// `cmp` receives the stored key and returns its ordering relative to the
    /// target. This is the descent primitive: interior nodes need the greatest
    /// key not exceeding the target, and so do range lookups at the leaves.
    #[inline]
    pub fn search_by<F>(&self, cmp: F) -> Option<(usize, bool)>
    where
        F: FnMut(&[u8]) -> Ordering,
    {
        self.checked_search_by(cmp).ok().flatten()
    }

    /// A missing predecessor is distinct from an unreadable key slot.
    #[inline]
    pub fn checked_search_by<F>(&self, mut cmp: F) -> Result<Option<(usize, bool)>, &'static str>
    where
        F: FnMut(&[u8]) -> Ordering,
    {
        let n = self.len();
        if n == 0 {
            return Ok(None);
        }
        let (mut lo, mut hi) = (0usize, n);
        let mut found: Option<(usize, bool)> = None;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let k = self.key(mid).ok_or("invalid B-tree search key")?;
            match cmp(k) {
                Ordering::Less => {
                    found = Some((mid, false));
                    lo = mid + 1;
                }
                Ordering::Equal => return Ok(Some((mid, true))),
                Ordering::Greater => hi = mid,
            }
        }
        Ok(found)
    }

    /// Index of the first entry whose key compares `Greater` or `Equal`.
    #[inline]
    pub fn lower_bound_by<F>(&self, mut cmp: F) -> usize
    where
        F: FnMut(&[u8]) -> Ordering,
    {
        prefix_bound(self.len(), false, |i| {
            Ok::<_, core::convert::Infallible>(self.key(i).map(&mut cmp).unwrap_or(Ordering::Greater))
        })
        .expect("infallible comparator")
    }

    #[inline]
    pub fn checked_lower_bound_by<F>(&self, mut cmp: F) -> Result<usize, &'static str>
    where
        F: FnMut(&[u8]) -> Ordering,
    {
        prefix_bound(self.len(), false, |i| {
            self.key(i).map(&mut cmp).ok_or("invalid B-tree search key")
        })
    }

    pub fn checked_prefix_child_by<F>(&self, mut cmp: F) -> Result<usize, &'static str>
    where
        F: FnMut(&[u8]) -> Ordering,
    {
        prefix_bound(self.len(), true, |i| {
            self.key(i).map(&mut cmp).ok_or("invalid B-tree search key")
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = (&'a [u8], &'a [u8])> + '_ {
        (0..self.len()).filter_map(move |i| self.entry(i))
    }
}

/// Find a prefix in a leaf, or the first child that might contain it.
pub fn prefix_bound<E>(
    count: usize,
    internal: bool,
    mut compare_at: impl FnMut(usize) -> Result<Ordering, E>,
) -> Result<usize, E> {
    let (mut lo, mut hi) = (0, count);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if compare_at(mid)? == Ordering::Less {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    // Each separator is its child's first key. A run equal under a prefix
    // comparator can begin in the preceding child and span several leaves.
    Ok(if internal { lo.saturating_sub(1) } else { lo })
}

/// Find the last slot at or below the target, including the last equal slot.
pub fn floor_bound<E>(
    count: usize,
    mut compare_at: impl FnMut(usize) -> Result<Ordering, E>,
) -> Result<Option<usize>, E> {
    // The insertion point after the equal range has the floor on its left.
    let upper = prefix_bound(count, false, |i| {
        Ok(match compare_at(i)? {
            Ordering::Greater => Ordering::Greater,
            _ => Ordering::Less,
        })
    })?;
    Ok(upper.checked_sub(1))
}

impl core::fmt::Debug for Node<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Node")
            .field("level", &self.level())
            .field("nkeys", &self.len())
            .field("leaf", &self.is_leaf())
            .field("root", &self.is_root())
            .field("fixed", &self.is_fixed())
            .finish()
    }
}

#[cfg(test)]
mod layout_tests {
    use super::*;

    #[test]
    fn prefix_walk_starts_before_the_first_equal_separator() {
        let leaves = [[1, 2], [2, 2], [2, 3], [4, 5]];
        for target in 0..=6 {
            let cmp = |i: usize| Ok::<_, ()>(leaves[i][0].cmp(&target));
            let child = prefix_bound(leaves.len(), true, cmp).unwrap();
            let slot = prefix_bound(2, false, |i| Ok::<_, ()>(leaves[child][i].cmp(&target))).unwrap();
            let expected = leaves.iter().flatten().take_while(|key| **key < target).count();
            assert_eq!(child * 2 + slot, expected);
        }
        let keys = [1, 2, 2, 3];
        for target in 0..=4 {
            let floor = floor_bound(keys.len(), |i| Ok::<_, ()>(keys[i].cmp(&target))).unwrap();
            assert_eq!(floor, keys.iter().rposition(|key| *key <= target));
        }
        assert_eq!(prefix_bound(4, true, |_| Err::<Ordering, _>("read failed")), Err("read failed"));
    }

    #[test]
    fn entries_stay_between_the_toc_and_root_footer() {
        let mut words = [0u64; 32];
        let block = pod::as_bytes_mut(&mut words);
        let hdr = pod::read_mut::<BtreeNodeHeader>(block).unwrap();
        hdr.flags = U16::new(btnode::LEAF | btnode::ROOT);
        hdr.nkeys = U32::new(1);
        hdr.table_space.len = U16::new(8);
        let valid = [0u16, 8, 8, 8];
        for (i, v) in valid.into_iter().enumerate() {
            block[HDR_LEN + i * 2..HDR_LEN + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        assert!(Node::new(block, 0, 0).unwrap().entry(0).is_some());
        block[HDR_LEN + 6..HDR_LEN + 8].copy_from_slice(&9u16.to_le_bytes());
        assert!(Node::new(block, 0, 0).unwrap().entry(0).is_none());
        let hdr = pod::read_mut::<BtreeNodeHeader>(block).unwrap();
        hdr.nkeys = U32::new(2);
        assert!(Node::new(block, 0, 0).is_none());
    }

    #[test]
    fn child_hash_requires_exact_hash_size() {
        let mut words = [0u64; 32];
        let block = pod::as_bytes_mut(&mut words);
        let hdr = pod::read_mut::<BtreeNodeHeader>(block).unwrap();
        hdr.flags = U16::new(btnode::HASHED);
        hdr.level = U16::new(1);
        hdr.nkeys = U32::new(1);
        hdr.table_space.len = U16::new(8);
        // k.off=0, k.len=8, v.off=40, v.len=40 (8-byte ptr + 32-byte hash)
        let exact = [0u16, 8, 40, 40];
        for (i, v) in exact.into_iter().enumerate() {
            block[HDR_LEN + i * 2..HDR_LEN + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        assert_eq!(Node::with_hash_size(block, 0, 0, 32).unwrap().child_hash(0).unwrap().len(), 32);

        // Short hash (31 bytes) and oversized hash (33 bytes) must both be rejected.
        for bad_vlen in [39u16, 41u16] {
            let toc = [0u16, 8, bad_vlen, bad_vlen];
            for (i, v) in toc.into_iter().enumerate() {
                block[HDR_LEN + i * 2..HDR_LEN + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
            }
            assert!(Node::with_hash_size(block, 0, 0, 32).unwrap().child_hash(0).is_none());
        }
    }
}
