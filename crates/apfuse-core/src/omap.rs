// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Object map: translates virtual object ids to physical block addresses,
//! versioned by transaction id so that snapshots can pin older copies.

use crate::le::{I64, U32, U64};
use crate::object::{ObjPhys, Oid, Xid};
use crate::on_disk;

pub mod omap_flag {
    /// Space for this map is allocated by the caller, not the space manager.
    pub const MANUALLY_MANAGED: u32 = 0x1;
    pub const ENCRYPTING: u32 = 0x2;
    pub const DECRYPTING: u32 = 0x4;
    pub const KEYROLLING: u32 = 0x8;
    pub const CRYPTO_GENERATION: u32 = 0x10;
    pub const VALID: u32 = 0x1F;
}

pub mod omap_val_flag {
    /// Entry is a tombstone kept alive for an in-flight snapshot.
    pub const DELETED: u32 = 0x1;
    pub const SAVED: u32 = 0x2;
    pub const ENCRYPTED: u32 = 0x4;
    /// Target block has no `ObjPhys` header.
    pub const NOHEADER: u32 = 0x8;
    pub const CRYPTO_GENERATION: u32 = 0x10;
}

pub mod omap_snapshot_flag {
    pub const DELETED: u32 = 0x1;
    pub const REVERTED: u32 = 0x2;
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OmapPhys {
    pub o: ObjPhys,
    pub flags: U32,
    pub snap_count: U32,
    pub tree_type: U32,
    pub snapshot_tree_type: U32,
    pub tree_oid: U64,
    pub snapshot_tree_oid: U64,
    pub most_recent_snap: U64,
    pub pending_revert_min: U64,
    pub pending_revert_max: U64,
}
on_disk!(OmapPhys, 88, 8);
crate::assert_no_padding!(
    OmapPhys,
    [
        o,
        flags,
        snap_count,
        tree_type,
        snapshot_tree_type,
        tree_oid,
        snapshot_tree_oid,
        most_recent_snap,
        pending_revert_min,
        pending_revert_max
    ]
);

/// Key of the object map tree. Ordered by `oid` then `xid`; a lookup finds the
/// newest entry whose `xid` does not exceed the transaction being read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct OmapKey {
    pub oid: U64,
    pub xid: U64,
}
on_disk!(OmapKey, 16, 8);
crate::assert_no_padding!(OmapKey, [oid, xid]);

impl OmapKey {
    #[inline]
    pub fn new(oid: Oid, xid: Xid) -> Self {
        Self {
            oid: U64::new(oid),
            xid: U64::new(xid),
        }
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OmapVal {
    pub flags: U32,
    /// Object size in bytes; a multiple of the container block size.
    pub size: U32,
    pub paddr: I64,
}
on_disk!(OmapVal, 16, 8);
crate::assert_no_padding!(OmapVal, [flags, size, paddr]);

impl OmapVal {
    /// Interpret the predecessor returned by an object-map search. A different
    /// object or a tombstone means there is no mapping at the requested XID.
    pub fn lookup_record(
        key: &[u8],
        value: &[u8],
        oid: Oid,
        xid: Xid,
        block_size: u32,
        block_count: u64,
    ) -> Result<Option<Self>, &'static str> {
        Self::lookup_record_with_bounds(
            key,
            value,
            oid,
            xid,
            crate::fusion::AddressBounds::single(u64::from(block_size), block_count),
        )
    }

    /// Like [`Self::lookup_record`], accepting physical addresses on either
    /// tier of a Fusion container when `bounds.tier2_blocks > 0`.
    pub fn lookup_record_with_bounds(
        key: &[u8],
        value: &[u8],
        oid: Oid,
        xid: Xid,
        bounds: crate::fusion::AddressBounds,
    ) -> Result<Option<Self>, &'static str> {
        Ok(
            OmapRecord::parse_with_bounds(key, value, oid, xid, bounds)?
                .and_then(OmapRecord::live),
        )
    }
    #[inline]
    pub fn is_deleted(&self) -> bool {
        self.flags.get() & omap_val_flag::DELETED != 0
    }
    #[inline]
    pub fn is_encrypted(&self) -> bool {
        self.flags.get() & omap_val_flag::ENCRYPTED != 0
    }
    #[inline]
    pub fn has_no_header(&self) -> bool {
        self.flags.get() & omap_val_flag::NOHEADER != 0
    }
}

/// The actual predecessor key and value, including a retained deletion marker.
#[derive(Clone, Copy, Debug)]
pub struct OmapRecord {
    pub xid: Xid,
    pub value: OmapVal,
}

impl OmapRecord {
    pub fn live(self) -> Option<OmapVal> {
        (!self.value.is_deleted()).then_some(self.value)
    }

    pub fn parse(
        key: &[u8],
        value: &[u8],
        oid: Oid,
        xid: Xid,
        block_size: u32,
        block_count: u64,
    ) -> Result<Option<Self>, &'static str> {
        Self::parse_with_bounds(
            key,
            value,
            oid,
            xid,
            crate::fusion::AddressBounds::single(u64::from(block_size), block_count),
        )
    }

    /// Like [`Self::parse`], validating the mapped run against single-device
    /// or Fusion two-tier [`AddressBounds`](crate::fusion::AddressBounds).
    pub fn parse_with_bounds(
        key: &[u8],
        value: &[u8],
        oid: Oid,
        xid: Xid,
        bounds: crate::fusion::AddressBounds,
    ) -> Result<Option<Self>, &'static str> {
        if key.len() != core::mem::size_of::<OmapKey>()
            || value.len() != core::mem::size_of::<OmapVal>()
        {
            return Err("invalid object map record width");
        }
        let key = crate::pod::get::<OmapKey>(key).ok_or("short object map key")?;
        if key.oid.get() != oid {
            return Ok(None);
        }
        if oid == 0 || key.xid.get() > xid {
            return Err("invalid object map identity");
        }
        let val = crate::pod::get::<OmapVal>(value).ok_or("short object map value")?;
        let record = Self {
            xid: key.xid.get(),
            value: val,
        };
        if val.is_deleted() {
            return Ok(Some(record));
        }
        let size = u64::from(val.size.get());
        let at = val.paddr.get();
        let bs = bounds.block_size;
        if !bs.is_power_of_two() || size == 0 || size & (bs - 1) != 0 || at <= 0 {
            return Err("invalid object map extent");
        }
        let blocks = size >> bs.trailing_zeros();
        if !bounds.contains_blocks(at as u64, blocks) {
            return Err("object map extent exceeds container");
        }
        Ok(Some(record))
    }
}

/// A single step in a physical object-map descent. A transaction supplies
/// staged bytes here while an immutable reader supplies its cached blocks.
#[derive(Debug)]
pub enum LookupStep<T = OmapVal> {
    Child { address: u64, level: u16 },
    Leaf(Option<T>),
}

pub fn lookup_step(
    block: &[u8],
    address: u64,
    expected_level: Option<u16>,
    oid: Oid,
    xid: Xid,
    blocks: u64,
) -> Result<LookupStep, &'static str> {
    Ok(
        match version_step(block, address, expected_level, oid, xid, blocks)? {
            LookupStep::Child { address, level } => LookupStep::Child { address, level },
            LookupStep::Leaf(record) => LookupStep::Leaf(record.and_then(OmapRecord::live)),
        },
    )
}

/// Check a physical object-map node before searching or enumerating it.
pub fn node_at(
    block: &[u8],
    address: u64,
    expected_level: Option<u16>,
) -> Result<crate::btree::Node<'_>, &'static str> {
    let node = crate::btree::Node::new(block, 16, 16).ok_or("invalid object map node")?;
    let header = &node.header().o;
    let root = expected_level.is_none();
    let kind = if root {
        crate::object::ObjType::BTREE
    } else {
        crate::object::ObjType::BTREE_NODE
    };
    if header.oid.get() != address
        || !header.storage().is_physical()
        || header.kind() != kind
        || header.subkind() != crate::object::ObjType::OMAP
        || !node.is_fixed()
        || node.is_hashed()
        || node.is_root() != root
        || node.is_leaf() != (node.level() == 0)
        || (node.is_empty() && !(root && node.is_leaf()))
        || expected_level.is_some_and(|level| level != node.level())
    {
        return Err("object map node identity or level mismatch");
    }
    if root {
        let info = node.info().ok_or("missing object map root trailer")?;
        if !info.is_physical()
            || info.fixed.node_size.get() as usize != block.len()
            || info.fixed.key_size.get() != 16
            || info.fixed.val_size.get() != 16
        {
            return Err("invalid object map root layout");
        }
    }
    Ok(node)
}

pub fn version_step(
    block: &[u8],
    address: u64,
    expected_level: Option<u16>,
    oid: Oid,
    xid: Xid,
    blocks: u64,
) -> Result<LookupStep<OmapRecord>, &'static str> {
    version_step_with_bounds(
        block,
        address,
        expected_level,
        oid,
        xid,
        crate::fusion::AddressBounds::single(block.len() as u64, blocks),
    )
}

/// Like [`version_step`], allowing child pointers and leaf mappings on either
/// tier of a Fusion container when `bounds.tier2_blocks > 0`.
pub fn version_step_with_bounds(
    block: &[u8],
    address: u64,
    expected_level: Option<u16>,
    oid: Oid,
    xid: Xid,
    bounds: crate::fusion::AddressBounds,
) -> Result<LookupStep<OmapRecord>, &'static str> {
    let node = node_at(block, address, expected_level)?;
    let index = node.checked_search_by(|bytes| {
        // Fixed-layout keys have the exact 16-byte object-map key width.
        let key = crate::pod::get::<OmapKey>(bytes).expect("fixed width object map key");
        (key.oid.get(), key.xid.get()).cmp(&(oid, xid))
    })?;
    if node.is_leaf() {
        let Some((i, _)) = index else {
            return Ok(LookupStep::Leaf(None));
        };
        let (key, value) = node.entry(i).ok_or("invalid object map entry")?;
        return OmapRecord::parse_with_bounds(key, value, oid, xid, bounds).map(LookupStep::Leaf);
    }
    let i = index.map_or(0, |(i, _)| i);
    let child = node
        .child(i)
        .filter(|&addr| addr != 0 && bounds.contains_block(addr))
        .ok_or("invalid physical object map child")?;
    Ok(LookupStep::Child {
        address: child,
        level: node.level() - 1,
    })
}

/// Advance a mapping in a transaction-owned leaf when its sorted position
/// and its parent's separator both stay valid. Fixed record widths keep the
/// TOC, space accounting and tree-wide record count unchanged.
pub fn replace_leaf_version(
    block: &mut [u8],
    oid: Oid,
    old: Xid,
    new: Xid,
    value: OmapVal,
    blocks: u64,
) -> Result<bool, &'static str> {
    let node = crate::btree::Node::new(block, 16, 16).ok_or("invalid object map leaf")?;
    if !node.is_fixed() || !node.is_leaf() || node.level() != 0 || old > new {
        return Err("invalid object map version edit");
    }
    let key = OmapKey::new(oid, new);
    OmapRecord::parse(
        crate::pod::as_bytes(&key),
        crate::pod::as_bytes(&value),
        oid,
        new,
        block.len() as u32,
        blocks,
    )?;
    let Some((i, true)) = node.checked_search_by(|k| {
        let k = crate::pod::get::<OmapKey>(k).expect("fixed width object map key");
        (k.oid.get(), k.xid.get()).cmp(&(oid, old))
    })?
    else {
        return Err("object map predecessor disappeared");
    };
    if new != old {
        if !node.is_root() && (i == 0 || i + 1 == node.len()) {
            return Ok(false);
        }
        if i + 1 < node.len() {
            let next = node
                .key(i + 1)
                .and_then(crate::pod::get::<OmapKey>)
                .ok_or("invalid adjacent object map key")?;
            if (oid, new) >= (next.oid.get(), next.xid.get()) {
                return Ok(false);
            }
        }
    }
    let (k, v) = node.entry(i).ok_or("invalid object map entry")?;
    if k.len() != 16 || v.len() != 16 {
        return Err("invalid object map record width");
    }
    let key_at = k.as_ptr().addr() - block.as_ptr().addr();
    let val_at = v.as_ptr().addr() - block.as_ptr().addr();
    block[key_at + 8..key_at + 16].copy_from_slice(&new.to_le_bytes());
    block[val_at..val_at + 16].copy_from_slice(crate::pod::as_bytes(&value));
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rekey_preserves_leaf_order_and_never_edits_a_shared_separator() {
        use crate::btree_build::{Layout, NodeSpec, build};
        use crate::object::{ObjType, Storage};
        let value = OmapVal {
            flags: 0.into(),
            size: 4096.into(),
            paddr: 10.into(),
        };
        let replacement = OmapVal {
            paddr: 11.into(),
            ..value
        };
        let keys =
            [(16, 4), (20, 5), (20, 9), (24, 3)].map(|(id, version)| OmapKey::new(id, version));
        for root in [false, true] {
            let spec = NodeSpec {
                oid: 2,
                xid: 10,
                storage: Storage::PHYSICAL,
                subtype: ObjType::OMAP,
                level: 0,
                is_root: root,
                is_leaf: true,
                hashed: false,
                noheader: false,
                layout: Layout::Fixed {
                    key_size: 16,
                    val_size: 16,
                },
            };
            let mut buf = [0; 4096];
            build(
                &mut buf,
                &spec,
                keys.iter()
                    .map(|k| (crate::pod::as_bytes(k), crate::pod::as_bytes(&value))),
                None,
            )
            .unwrap();
            let before = buf;
            assert_eq!(
                replace_leaf_version(&mut buf, 20, 5, 9, replacement, 100),
                Ok(false)
            );
            assert_eq!(buf, before);
            if !root {
                assert_eq!(
                    replace_leaf_version(&mut buf, 16, 4, 6, replacement, 100),
                    Ok(false)
                );
                assert_eq!(
                    replace_leaf_version(&mut buf, 24, 3, 6, replacement, 100),
                    Ok(false)
                );
                assert_eq!(buf, before);
            }
            assert_eq!(
                replace_leaf_version(&mut buf, 20, 5, 8, replacement, 100),
                Ok(true)
            );
            let node = crate::btree::Node::new(&buf, 16, 16).unwrap();
            let (k, v) = node.entry(1).unwrap();
            assert_eq!(crate::pod::get::<OmapKey>(k), Some(OmapKey::new(20, 8)));
            assert_eq!(crate::pod::get::<OmapVal>(v).unwrap().paddr.get(), 11);
            assert_eq!(node.len(), 4);
        }
    }

    #[test]
    fn retained_deletion_marker_has_a_predecessor_version_but_no_live_address() {
        let key = OmapKey::new(20, 8);
        let value = OmapVal {
            flags: omap_val_flag::DELETED.into(),
            size: 0.into(),
            paddr: 0.into(),
        };
        let key = crate::pod::as_bytes(&key);
        let bytes = crate::pod::as_bytes(&value);
        let record = OmapRecord::parse(key, bytes, 20, 10, 4096, 100)
            .unwrap()
            .unwrap();
        assert_eq!(record.xid, 8);
        assert!(record.live().is_none());
        assert!(
            OmapRecord::parse(key, bytes, 21, 10, 4096, 100)
                .unwrap()
                .is_none()
        );
        assert!(OmapRecord::parse(key, &bytes[..8], 20, 10, 4096, 100).is_err());
    }

    #[test]
    fn validates_only_live_mapping_extents() {
        let key = OmapKey::new(7, 4);
        let key = crate::pod::as_bytes(&key);
        let check = |oid, xid, start, size, flags| {
            let val = OmapVal {
                flags: U32::new(flags),
                size: U32::new(size),
                paddr: I64::new(start),
            };
            OmapVal::lookup_record(key, crate::pod::as_bytes(&val), oid, xid, 4096, 100)
                .map(|v| v.map(|m| m.paddr.get()))
        };
        assert_eq!(check(7, 5, 98, 8192, 0), Ok(Some(98)));
        assert_eq!(check(7, 5, 0, 0, omap_val_flag::DELETED), Ok(None));
        assert_eq!(check(8, 3, 98, 8192, 0), Ok(None));
        assert!(check(7, 3, 98, 8192, 0).is_err());
        assert!(check(7, 5, 99, 8192, 0).is_err());
        assert!(check(7, 5, -1, 4096, 0).is_err());
        assert!(check(7, 5, 1, 4097, 0).is_err());
    }
}

/// Value of the object map's snapshot tree; the key is the bare `xid`.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct OmapSnapshot {
    pub flags: U32,
    pub pad: U32,
    pub oid: U64,
}
on_disk!(OmapSnapshot, 16, 8);
