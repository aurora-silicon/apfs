// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Physical snapshot-superblock references in the snapshot metadata tree.
use crate::{
    le::{U16, U32, U64},
    pod,
};

#[derive(Clone, Copy, Debug)]
pub struct SnapMetadataVal<'a> {
    pub extentref_tree_oid: u64,
    pub sblock_oid: u64,
    pub create_time: u64,
    pub change_time: u64,
    pub inum: u64,
    pub extentref_tree_type: u32,
    pub flags: u32,
    pub name: &'a [u8],
}

pub const J_SNAP_METADATA_VAL_HEAD_LEN: usize = 50;

impl<'a> SnapMetadataVal<'a> {
    pub fn parse(v: &'a [u8]) -> Option<Self> {
        let u64_at = |i| pod::get_at::<U64>(v, i).map(|n| n.get());
        let u32_at = |i| pod::get_at::<U32>(v, i).map(|n| n.get());
        let len = usize::from(pod::get_at::<U16>(v, 48)?.get());
        let raw = v.get(J_SNAP_METADATA_VAL_HEAD_LEN..)?;
        if raw.len() != len {
            return None;
        }
        let name = raw.strip_suffix(&[0])?;
        if name.is_empty() || name.contains(&0) {
            return None;
        }
        Some(Self {
            extentref_tree_oid: u64_at(0)?,
            sblock_oid: u64_at(8)?,
            create_time: u64_at(16)?,
            change_time: u64_at(24)?,
            inum: u64_at(32)?,
            extentref_tree_type: u32_at(40)?,
            flags: u32_at(44)?,
            name,
        })
    }
}

/// Snapshot names and metadata use a physical, variable-size tree.
pub fn valid_index_node(block: &[u8], root: bool) -> bool {
    use crate::{btree::Node, object::ObjType};
    let Some(node) = Node::new(block, 0, 0) else {
        return false;
    };
    let hdr = &node.header().o;
    node.is_root() == root
        && node.is_leaf() == (node.level() == 0)
        && !node.is_fixed()
        && hdr.storage().is_physical()
        && hdr.subkind() == ObjType::SNAPMETATREE
        && hdr.kind()
            == if root {
                ObjType::BTREE
            } else {
                ObjType::BTREE_NODE
            }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn snapshot_name_is_bounded_and_terminated() {
        let mut record = [0; 54];
        record[48..50].copy_from_slice(&4u16.to_le_bytes());
        record[50..].copy_from_slice(b"old\0");
        assert_eq!(SnapMetadataVal::parse(&record).unwrap().name, b"old");
        assert!(SnapMetadataVal::parse(&record[..53]).is_none());
        record[51] = 0;
        assert!(SnapMetadataVal::parse(&record).is_none());
    }
}
