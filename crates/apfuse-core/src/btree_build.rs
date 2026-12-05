// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Serialising B-tree nodes.
//!
//! Modifying a node rebuilds it from its records rather than patching around
//! the free lists APFS maintains. A node is at most 64 KiB, so the rebuild is
//! a bounded copy, and the result is compact: no free lists to track, no
//! fragmentation to accumulate, and one code path for insert, update, delete
//! and split.

use crate::btree::{
    BTREE_INFO_LEN, BTREE_TOC_ENTRY_INCREMENT, BtreeInfo, BtreeNodeHeader, KvLoc, KvOff, NLoc,
    btnode,
};
use crate::checksum;
use crate::le::{U16, U32, U64};
use crate::object::{ObjPhys, ObjType, Oid, Xid};
use crate::pod;

/// Bytes of `BtreeNodeHeader` before the node's storage area.
const HDR_LEN: usize = 56;
/// Sentinel offset for an empty free list.
const NO_FREE_LIST: u16 = 0xFFFF;
/// Width of an index node's child pointer.
const CHILD_PTR_LEN: usize = 8;

/// How a node's entries are laid out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Every key and value is the same size; the table of contents holds bare
    /// offsets.
    Fixed { key_size: usize, val_size: usize },
    /// Keys and values vary; the table of contents holds offset and length.
    Variable,
}

impl Layout {
    #[inline]
    pub fn toc_entry_len(self) -> usize {
        match self {
            Layout::Fixed { .. } => size_of::<KvOff>(),
            Layout::Variable => size_of::<KvLoc>(),
        }
    }
}

/// Entries a node's table of contents should hold.
///
/// A node with variable-size records sizes its table to what it holds, rounded
/// up so the next few inserts need not move the keys. A fixed-layout node
/// instead gets a table big enough for everything the node could hold, from
/// the outset — macOS writes them that way and `fsck_apfs` rejects a smaller
/// one. The table can still be larger than that when the records are smaller
/// than their nominal size, as a free queue's are when a run of one block is
/// recorded by its key alone.
pub fn toc_entries(
    layout: Layout,
    is_root: bool,
    is_leaf: bool,
    node_size: usize,
    count: usize,
) -> Option<usize> {
    let Layout::Fixed { key_size, val_size } = layout else {
        return count
            .max(1)
            .checked_next_multiple_of(BTREE_TOC_ENTRY_INCREMENT);
    };
    let payload = node_size.checked_sub(HDR_LEN)?;
    let usable = payload.checked_sub(if is_root { BTREE_INFO_LEN } else { 0 })?;
    let width = size_of::<KvOff>();
    let value = if is_leaf { val_size } else { CHILD_PTR_LEN };
    let cost = key_size.checked_add(value)?.checked_add(width)?;

    // Fixed offsets occupy four bytes. Reserve complete pairs so the key
    // area begins on an eight-byte boundary. Use the same nominal table
    // for roots and children. The root's footer reduces its data capacity.
    let pairs = payload / cost / 2;
    let reserved = (pairs * 2).max(2);
    if count <= reserved {
        return Some(reserved);
    }
    if count <= usable / cost {
        // A non-root node can sometimes fit one further full-size record.
        return count.checked_next_multiple_of(2);
    }
    // Ghost leaf records can exceed the nominal capacity. Grow from the
    // initial reservation in APFS table increments.
    let extra = (count - reserved).checked_next_multiple_of(BTREE_TOC_ENTRY_INCREMENT)?;
    reserved.checked_add(extra)
}

/// Space a node has for records, once its fixed overhead is accounted for.
#[inline]
pub fn usable_space(node_size: usize, is_root: bool) -> usize {
    node_size.saturating_sub(HDR_LEN + if is_root { BTREE_INFO_LEN } else { 0 })
}

/// Bytes one record costs, including its table-of-contents entry.
#[inline]
pub fn record_cost(layout: Layout, key_len: usize, val_len: usize) -> usize {
    layout.toc_entry_len() + key_len + val_len
}

/// Partition a consecutive run of key/value byte lengths into nodes. The
/// callback receives complete contiguous ranges. The result is true when the
/// original node fits, including its root trailer if present.
pub fn plan_groups(
    layout: Layout,
    root: bool,
    leaf: bool,
    node_size: usize,
    sizes: impl ExactSizeIterator<Item = usize> + Clone,
    mut emit: impl FnMut(core::ops::Range<usize>) -> bool,
) -> Option<bool> {
    if !(HDR_LEN + BTREE_INFO_LEN..=65536).contains(&node_size) {
        return None;
    }
    let fits = |count: usize, bytes: usize, is_root: bool| -> Option<bool> {
        let toc = toc_entries(layout, is_root, leaf, node_size, count)?
            .checked_mul(layout.toc_entry_len())?;
        Some(bytes.checked_add(toc)? <= usable_space(node_size, is_root))
    };
    let count = sizes.len();
    let total = sizes.clone().try_fold(0usize, usize::checked_add)?;
    if fits(count, total, root)? {
        return emit(0..count).then_some(true);
    }

    if count == 0 {
        return None;
    }

    // First count the minimum number of packed children. Then aim for equal
    // payload bytes while enforcing the real TOC cost on every insertion.
    let mut bytes = 0usize;
    let mut entries = 0usize;
    let mut pieces = 1usize;
    for size in sizes.clone() {
        let next = bytes.checked_add(size)?;
        if !fits(entries + 1, next, false)? {
            if entries == 0 || !fits(1, size, false)? {
                return None;
            }
            pieces += 1;
            bytes = 0;
            entries = 0;
        }
        bytes += size;
        entries += 1;
    }
    let target = total.div_ceil(pieces.max(2));
    let mut start = 0;
    bytes = 0;
    for (i, size) in sizes.enumerate() {
        if i > start && (bytes >= target || !fits(i - start + 1, bytes.checked_add(size)?, false)?)
        {
            if !emit(start..i) {
                return None;
            }
            bytes = 0;
            start = i;
        }
        bytes += size;
    }
    emit(start..count).then_some(false)
}

/// Description of the node to write.
#[derive(Clone, Copy, Debug)]
pub struct NodeSpec {
    pub oid: Oid,
    pub xid: Xid,
    /// Storage class and flags for the object header.
    pub storage: u32,
    pub subtype: ObjType,
    pub level: u16,
    pub is_root: bool,
    pub is_leaf: bool,
    /// Index entries carry a child digest, on a sealed volume.
    pub hashed: bool,
    /// The object header is present but left zeroed.
    pub noheader: bool,
    pub layout: Layout,
}

/// Write `records` into `out` as a complete node.
///
/// `info` is written only for a root node. Returns the number of bytes the
/// records occupy, or `None` when they do not fit.
pub fn build<'a>(
    out: &mut [u8],
    spec: &NodeSpec,
    records: impl ExactSizeIterator<Item = (&'a [u8], &'a [u8])> + Clone,
    info: Option<&BtreeInfo>,
) -> Option<usize> {
    let used = build_unsealed(
        out,
        spec,
        records.map(|(k, v)| (k, (!v.is_empty()).then_some(v))),
        info,
    )?;
    if !spec.noheader {
        checksum::seal(out);
    }
    Some(used)
}

/// Encode a staged node. The transaction seals its final contents at commit.
/// A missing value denotes a ghost record; an empty stored value has a real offset.
pub fn build_unsealed<K: AsRef<[u8]>, V: AsRef<[u8]>>(
    out: &mut [u8],
    spec: &NodeSpec,
    records: impl ExactSizeIterator<Item = (K, Option<V>)>,
    info: Option<&BtreeInfo>,
) -> Option<usize> {
    let node_size = out.len();
    let count = records.len();
    let entry_len = spec.layout.toc_entry_len();

    let toc_entries = toc_entries(spec.layout, spec.is_root, spec.is_leaf, node_size, count)?;
    let toc_len = toc_entries.checked_mul(entry_len)?;

    let val_base = node_size.checked_sub(if spec.is_root { BTREE_INFO_LEN } else { 0 })?;
    let key_base = HDR_LEN.checked_add(toc_len)?;
    if key_base > val_base || node_size > 65536 || (info.is_some() && !spec.is_root) {
        return None;
    }

    if let (Layout::Fixed { key_size, val_size }, Some(info)) = (spec.layout, info)
        && (key_size != info.fixed.key_size.get() as usize
            || val_size != info.fixed.val_size.get() as usize)
    {
        return None;
    }

    out.fill(0);

    let mut key_at = key_base;
    let mut val_end = val_base;
    for (i, (key, value)) in records.enumerate() {
        let k = key.as_ref();
        let v = value.as_ref().map_or(&[][..], AsRef::as_ref);
        if let Layout::Fixed { key_size, val_size } = spec.layout {
            // The reader infers these lengths. A stored record with a different
            // width would decode bytes belonging to another record.
            if k.len() != key_size || (!spec.is_leaf && value.is_none()) {
                return None;
            }
            if value.is_some() {
                if spec.is_leaf && v.len() != val_size {
                    return None;
                }
                if !spec.is_leaf && !spec.hashed && v.len() != CHILD_PTR_LEN {
                    return None;
                }
            }
        }
        if key_at + k.len() > val_end.checked_sub(v.len())? {
            return None;
        }
        out[key_at..key_at + k.len()].copy_from_slice(k);
        val_end -= v.len();
        out[val_end..val_end + v.len()].copy_from_slice(v);

        let toc = HDR_LEN + i * entry_len;
        match spec.layout {
            Layout::Fixed { .. } => {
                let e = KvOff {
                    k: U16::new((key_at - key_base) as u16),
                    v: U16::new(if value.is_none() {
                        NO_FREE_LIST
                    } else {
                        (val_base - val_end) as u16
                    }),
                };
                out[toc..toc + entry_len].copy_from_slice(pod::as_bytes(&e));
            }
            Layout::Variable => {
                let e = KvLoc {
                    k: NLoc {
                        off: U16::new((key_at - key_base) as u16),
                        len: U16::new(k.len() as u16),
                    },
                    v: NLoc {
                        off: U16::new(if value.is_none() {
                            NO_FREE_LIST
                        } else {
                            (val_base - val_end) as u16
                        }),
                        len: U16::new(v.len() as u16),
                    },
                };
                out[toc..toc + entry_len].copy_from_slice(pod::as_bytes(&e));
            }
        }
        key_at += k.len();
    }

    let mut flags = 0u16;
    if spec.is_root {
        flags |= btnode::ROOT;
    }
    if spec.is_leaf {
        flags |= btnode::LEAF;
    }
    if matches!(spec.layout, Layout::Fixed { .. }) {
        flags |= btnode::FIXED_KV_SIZE;
    }
    if spec.hashed {
        flags |= btnode::HASHED;
    }
    if spec.noheader {
        flags |= btnode::NOHEADER;
    }

    let hdr = BtreeNodeHeader {
        o: ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(spec.oid),
            xid: U64::new(spec.xid),
            ty: U32::new(spec.storage | ObjType::BTREE_NODE.0),
            subtype: U32::new(spec.subtype.0),
        },
        flags: U16::new(flags),
        level: U16::new(spec.level),
        nkeys: U32::new(count as u32),
        table_space: NLoc {
            off: U16::new(0),
            len: U16::new(toc_len as u16),
        },
        free_space: NLoc {
            off: U16::new((key_at - key_base) as u16),
            len: U16::new((val_end - key_at) as u16),
        },
        key_free_list: NLoc {
            off: U16::new(NO_FREE_LIST),
            len: U16::new(0),
        },
        val_free_list: NLoc {
            off: U16::new(NO_FREE_LIST),
            len: U16::new(0),
        },
    };
    // A root node's own header is the tree's, so the root records the type of
    // the whole tree rather than of a node.
    let mut hdr = hdr;
    if spec.is_root {
        hdr.o.ty = U32::new(spec.storage | ObjType::BTREE.0);
    }
    out[..HDR_LEN].copy_from_slice(pod::as_bytes(&hdr));

    if let Some(info) = info {
        let at = node_size - BTREE_INFO_LEN;
        out[at..].copy_from_slice(pod::as_bytes(info));
    }

    Some(key_at - key_base + (val_base - val_end) + toc_len)
}

/// A transaction-owned leaf can accept some edits without rebuilding its
/// parent path. A new first key in a non-root leaf still needs a separator.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LeafPut {
    Inserted,
    Replaced,
    Rebuild,
}

/// Edit a transaction-owned variable-width leaf. An unsupported edit returns
/// `Rebuild` before touching the block. Invalid bounds return `None`.
pub fn put_leaf<F>(buf: &mut [u8], key: &[u8], value: &[u8], mut compare: F) -> Option<LeafPut>
where
    F: FnMut(&[u8]) -> core::cmp::Ordering,
{
    use crate::btree::Node;
    use core::cmp::Ordering;
    if key.len() < 8 {
        return None;
    }
    let node = Node::new(buf, 0, 0)?;
    if !node.is_leaf() || node.is_fixed() || node.is_empty() || node.is_hashed() {
        return Some(LeafPut::Rebuild);
    }
    let n = node.len();
    let header = *node.header();
    let toc = HDR_LEN + usize::from(header.table_space.off.get());
    let keys = toc + usize::from(header.table_space.len.get());
    let values = buf.len() - if node.is_root() { BTREE_INFO_LEN } else { 0 };
    let free = keys.checked_add(header.free_space.off.get().into())?;
    let end = free.checked_add(header.free_space.len.get().into())?;
    if end > values {
        return None;
    }
    let (mut lo, mut hi) = (0, n);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let (stored, old_value) = node.entry(mid)?;
        if stored.len() < 8 {
            return None;
        }
        match compare(stored) {
            Ordering::Less => lo = mid + 1,
            Ordering::Greater => hi = mid,
            Ordering::Equal => {
                if stored != key || old_value.len() != value.len() || node.is_ghost(mid)? {
                    return Some(LeafPut::Rebuild);
                }
                let off = old_value.as_ptr().addr().checked_sub(buf.as_ptr().addr())?;
                if off < end {
                    return None;
                }
                buf.get_mut(off..off.checked_add(value.len())?)?
                    .copy_from_slice(value);
                return Some(LeafPut::Replaced);
            }
        }
    }
    if (!node.is_root() && lo == 0)
        || n == node.capacity()
        || key.len().checked_add(value.len())? > end - free
    {
        return Some(LeafPut::Rebuild);
    }
    // Verify the claimed free window [free, end) does not overlap any existing
    // live key or non-ghost value before writing into the node in place.
    let base = buf.as_ptr().addr();
    for i in 0..n {
        let (k, v) = node.entry(i)?;
        let k_off = k.as_ptr().addr().checked_sub(base)?;
        if k_off.checked_add(k.len())? > free {
            return None;
        }
        if !node.is_ghost(i)? {
            let v_off = v.as_ptr().addr().checked_sub(base)?;
            if v_off < end {
                return None;
            }
        }
    }
    let val = end - value.len();
    let loc = KvLoc {
        k: NLoc {
            off: header.free_space.off,
            len: u16::try_from(key.len()).ok()?.into(),
        },
        v: NLoc {
            off: u16::try_from(values - val).ok()?.into(),
            len: u16::try_from(value.len()).ok()?.into(),
        },
    };
    let free_space = NLoc {
        off: u16::try_from(free + key.len() - keys).ok()?.into(),
        len: u16::try_from(val - (free + key.len())).ok()?.into(),
    };
    let width = size_of::<KvLoc>();
    let at = toc + lo * width;
    buf.copy_within(at..toc + n * width, at + width);
    buf[at..at + width].copy_from_slice(pod::as_bytes(&loc));
    buf[free..free + key.len()].copy_from_slice(key);
    buf[val..end].copy_from_slice(value);
    let header = pod::read_mut::<BtreeNodeHeader>(buf)?;
    header.nkeys = ((n + 1) as u32).into();
    header.free_space = free_space;
    Some(LeafPut::Inserted)
}

#[cfg(test)]
mod split_tests {
    use super::*;
    #[test]
    fn native_fixed_tables_reserve_aligned_key_areas() {
        for (bs, omap_bytes, queue_bytes) in [(4096, 448, 576), (16384, 1808, 2328)] {
            for (value, expected) in [(16, omap_bytes), (8, queue_bytes)] {
                let layout = Layout::Fixed {
                    key_size: 16,
                    val_size: value,
                };
                for root in [true, false] {
                    assert_eq!(
                        toc_entries(layout, root, true, bs, 1).unwrap() * 4,
                        expected
                    );
                    assert_eq!(
                        toc_entries(layout, root, false, bs, 1).unwrap() * 4,
                        queue_bytes
                    );
                }
            }
        }
    }

    #[test]
    fn fixed_node_planning_and_packing_agree_at_capacity() {
        use crate::btree::Node;
        for bs in [4096, 8192, 16384, 32768, 65536] {
            for root in [true, false] {
                for (leaf, value_size, ghost) in
                    [(true, 16, false), (false, 8, false), (true, 0, true)]
                {
                    let layout = Layout::Fixed {
                        key_size: 16,
                        val_size: 16,
                    };
                    let spec = NodeSpec {
                        oid: 20,
                        xid: 10,
                        storage: 0,
                        subtype: ObjType::OMAP,
                        level: u16::from(!leaf),
                        is_root: root,
                        is_leaf: leaf,
                        hashed: false,
                        noheader: false,
                        layout,
                    };
                    let body = 16 + value_size;
                    let limit = usable_space(bs, root) / (body + 4);
                    let mut out = alloc::vec![0; bs];
                    for count in limit - 2..=limit + 1 {
                        let fits =
                            plan_groups(layout, root, leaf, bs, (0..count).map(|_| body), |_| true)
                                .unwrap();
                        let records = (0..count).map(|i| {
                            let mut k = [0; 16];
                            k[..8].copy_from_slice(&(i as u64).to_le_bytes());
                            (k, (!ghost).then_some(&[7u8; 16][..value_size]))
                        });
                        let packed = build_unsealed(&mut out, &spec, records, None).is_some();
                        assert_eq!(fits, packed, "bs={bs} root={root} count={count}");
                        if packed {
                            let node = Node::new(&out, 16, 16).unwrap();
                            assert_eq!(node.len(), count);
                            for i in 0..count {
                                let (k, v) = node.entry(i).unwrap();
                                assert_eq!(&k[..8], &(i as u64).to_le_bytes());
                                assert_eq!(v, &[7u8; 16][..value_size]);
                                assert_eq!(node.is_ghost(i), Some(ghost));
                                assert_eq!(k.as_ptr().addr() % 8, 0);
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn fixed_records_cannot_disagree_with_the_implicit_width() {
        let mut spec = NodeSpec {
            oid: 5,
            xid: 2,
            storage: 0,
            subtype: ObjType::OMAP,
            level: 0,
            is_root: false,
            is_leaf: true,
            hashed: false,
            noheader: false,
            layout: Layout::Fixed {
                key_size: 16,
                val_size: 16,
            },
        };
        let mut out = [0; 4096];
        let key = [0u8; 16];
        let val = [1u8; 16];
        assert!(
            build_unsealed(&mut out, &spec, [(key, Some(&val[..8]))].into_iter(), None).is_none()
        );
        assert!(
            build_unsealed(&mut out, &spec, [(&key[..8], Some(val))].into_iter(), None).is_none()
        );
        spec.is_leaf = false;
        spec.level = 1;
        assert!(build_unsealed(&mut out, &spec, [(key, Some(val))].into_iter(), None).is_none());
        assert!(
            build_unsealed(&mut out, &spec, [(key, None::<[u8; 8]>)].into_iter(), None).is_none()
        );
        assert!(
            build_unsealed(&mut out, &spec, [(key, Some(&val[..8]))].into_iter(), None).is_some()
        );
    }

    #[test]
    fn staged_leaf_put_preserves_neighbors_and_separator() {
        let zero = 0u64.to_le_bytes();
        let one = 1u64.to_le_bytes();
        let two = 2u64.to_le_bytes();
        let three = 3u64.to_le_bytes();
        let mut buf = [0u8; 4096];
        let mut spec = NodeSpec {
            oid: 50,
            xid: 8,
            level: 0,
            is_root: false,
            is_leaf: true,
            storage: 0,
            subtype: ObjType::FSTREE,
            hashed: false,
            noheader: false,
            layout: Layout::Variable,
        };
        let records = [
            (one.as_slice(), b"aaaa".as_slice()),
            (three.as_slice(), b"cccc".as_slice()),
        ];
        build(&mut buf, &spec, records.into_iter(), None).unwrap();
        let before = buf;
        assert_eq!(
            put_leaf(&mut buf, &zero, b"dddd", |k| k.cmp(&zero)),
            Some(LeafPut::Rebuild)
        );
        assert_eq!(buf, before);
        assert_eq!(
            put_leaf(&mut buf, &two, b"bbbb", |k| k.cmp(&two)),
            Some(LeafPut::Inserted)
        );
        assert_eq!(
            put_leaf(&mut buf, &one, b"zzzz", |k| k.cmp(&one)),
            Some(LeafPut::Replaced)
        );
        let saved = buf;
        assert_eq!(
            put_leaf(&mut buf, &two, b"short", |k| k.cmp(&two)),
            Some(LeafPut::Rebuild)
        );
        assert_eq!(buf, saved);
        let node = crate::btree::Node::new(&buf, 0, 0).unwrap();
        assert_eq!(node.entry(0), Some((one.as_slice(), b"zzzz".as_slice())));
        assert_eq!(node.entry(1), Some((two.as_slice(), b"bbbb".as_slice())));
        assert_eq!(node.entry(2), Some((three.as_slice(), b"cccc".as_slice())));
        spec.is_root = true;
        let info = crate::btree::BtreeInfo::default();
        build(&mut buf, &spec, records.into_iter(), Some(&info)).unwrap();
        assert_eq!(
            put_leaf(&mut buf, &zero, &[], |k| k.cmp(&zero)),
            Some(LeafPut::Inserted)
        );
        let node = crate::btree::Node::new(&buf, 0, 0).unwrap();
        assert_eq!(node.is_ghost(0), Some(false));
        assert_eq!(node.value(0), Some(&[][..]));
    }

    #[test]
    fn balances_variable_records_and_counts_real_toc_space() {
        let costs = [40, 40, 255, 3200, 260, 36, 3100, 380, 64, 3800, 100];
        let mut next = 0;
        let mut nodes = 0;
        let fits = plan_groups(Layout::Variable, true, true, 4096, costs.into_iter(), |r| {
            assert_eq!(r.start, next);
            assert!(!r.is_empty());
            let toc = toc_entries(Layout::Variable, false, true, 4096, r.len()).unwrap() * 8;
            assert!(toc + costs[r.clone()].iter().sum::<usize>() <= usable_space(4096, false));
            next = r.end;
            nodes += 1;
            true
        });
        assert_eq!(fits, Some(false));
        assert_eq!(next, costs.len());
        assert!(nodes >= 3);
    }

    #[test]
    fn root_trailer_can_force_a_single_child_and_oversize_records_are_refused() {
        let body = usable_space(4096, false) - BTREE_TOC_ENTRY_INCREMENT * 8;
        let fits = plan_groups(
            Layout::Variable,
            true,
            true,
            4096,
            [body].into_iter(),
            |r| r == (0..1),
        );
        assert_eq!(fits, Some(false));
        assert_eq!(
            plan_groups(
                Layout::Variable,
                false,
                true,
                4096,
                [body].into_iter(),
                |_| true
            ),
            Some(true)
        );
        assert_eq!(
            plan_groups(
                Layout::Variable,
                false,
                true,
                4096,
                [body + 1].into_iter(),
                |_| true
            ),
            None
        );
    }

    #[test]
    fn put_leaf_rejects_free_space_overlapping_live_keys_or_values() {
        let k0 = 10u64.to_le_bytes();
        let v0 = [0xAAu8; 16];
        let k1 = 30u64.to_le_bytes();
        let v1 = [0xBBu8; 16];
        let k_mid = 20u64.to_le_bytes();
        let v_mid = [0xCCu8; 16];

        let mut base = alloc::vec![0u8; 4096];
        let info = BtreeInfo::default();
        let spec = NodeSpec {
            oid: 1,
            xid: 1,
            storage: crate::object::Storage::VIRTUAL,
            subtype: crate::object::ObjType::FS,
            level: 0,
            is_root: true,
            is_leaf: true,
            hashed: false,
            noheader: false,
            layout: Layout::Variable,
        };
        let recs: [(&[u8], Option<&[u8]>); 2] = [(&k0[..], Some(&v0[..])), (&k1[..], Some(&v1[..]))];
        assert!(build_unsealed(&mut base, &spec, recs.into_iter(), Some(&info)).is_some());

        // Corrupt free_space.off backwards so it overlaps k1 in the key area.
        let mut bad_key = base.clone();
        {
            let h = pod::read_mut::<BtreeNodeHeader>(&mut bad_key).unwrap();
            let orig_off = h.free_space.off.get();
            assert!(orig_off >= 4);
            h.free_space.off = (orig_off - 4).into();
        }
        let snap = bad_key.clone();
        assert_eq!(put_leaf(&mut bad_key, &k_mid, &v_mid, |k| k.cmp(&k_mid[..])), None);
        assert_eq!(bad_key, snap, "must not mutate node when free_space overlaps a key");

        // Corrupt free_space.len forwards so end overlaps v0/v1 in the value area.
        let mut bad_val = base.clone();
        {
            let h = pod::read_mut::<BtreeNodeHeader>(&mut bad_val).unwrap();
            let orig_len = h.free_space.len.get();
            h.free_space.len = (orig_len + 4).into();
        }
        let snap = bad_val.clone();
        assert_eq!(put_leaf(&mut bad_val, &k_mid, &v_mid, |k| k.cmp(&k_mid[..])), None);
        assert_eq!(bad_val, snap, "must not mutate node when free_space overlaps a value");

        // Uncorrupted node inserts cleanly.
        assert_eq!(
            put_leaf(&mut base, &k_mid, &v_mid, |k| k.cmp(&k_mid[..])),
            Some(LeafPut::Inserted)
        );
    }
}
