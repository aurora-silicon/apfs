// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Allocation-free lower-bound lookup in an unsealed, virtual catalog tree.
use core::cmp::Ordering;

use crate::btree::{Node, prefix_bound};
use crate::object::ObjType;

#[derive(Clone, Copy, Debug)]
struct Position {
    oid: u64,
    level: Option<u16>,
    // A known slot when advancing from an exhausted leaf. Otherwise search by key.
    slot: Option<usize>,
}

#[derive(Debug)]
pub struct CatalogSeek {
    root: u64,
    max_depth: u16,
    position: Position,
    // The nearest right-hand subtree is the only one needed for a lower bound.
    successor: Option<Position>,
}

#[derive(Debug)]
pub enum Step<'a> {
    Next,
    Found(&'a [u8], &'a [u8]),
    End,
}

/// Validate a virtual catalog node before following its children.
pub fn catalog_node(
    bytes: &[u8],
    oid: u64,
    root: bool,
    expected_level: Option<u16>,
    max_depth: u16,
) -> Result<Node<'_>, &'static str> {
    let node = Node::new(bytes, 0, 0).ok_or("invalid catalog node layout")?;
    let header = &node.header().o;
    if header.oid.get() != oid
        || !header.storage().is_virtual()
        || header.subkind() != ObjType::FSTREE
        || header.kind()
            != (if root {
                ObjType::BTREE
            } else {
                ObjType::BTREE_NODE
            })
        || node.is_root() != root
        || node.is_fixed()
        || node.is_hashed()
        || node.is_leaf() != (node.level() == 0)
        || expected_level.is_some_and(|level| level != node.level())
        || node.level() >= max_depth
        || (node.is_empty() && !(root && node.is_leaf()))
    {
        return Err("invalid catalog node identity or level");
    }
    Ok(node)
}

impl CatalogSeek {
    pub fn new(root: u64, max_depth: u16) -> Self {
        Self {
            root,
            max_depth,
            position: Position {
                oid: root,
                level: None,
                slot: None,
            },
            successor: None,
        }
    }

    pub fn oid(&self) -> u64 {
        self.position.oid
    }

    /// The caller pins the node for this step and may release it before loading the next.
    pub fn step<'a>(
        &mut self,
        bytes: &'a [u8],
        mut compare: impl FnMut(&[u8]) -> Ordering,
    ) -> Result<Step<'a>, &'static str> {
        let pos = self.position;
        let node = catalog_node(
            bytes,
            pos.oid,
            pos.oid == self.root,
            pos.level,
            self.max_depth,
        )?;
        let index = match pos.slot {
            Some(i) => i,
            None => prefix_bound(node.len(), !node.is_leaf(), |i| {
                let key = node
                    .key(i)
                    .filter(|k| k.len() >= 8)
                    .ok_or("invalid catalog search key")?;
                Ok(compare(key))
            })?,
        };
        if node.is_leaf() && index == node.len() {
            if let Some(next) = self.successor.take() {
                self.position = next;
                return Ok(Step::Next);
            }
            return Ok(Step::End);
        }
        let (key, value) = node.entry(index).ok_or("invalid catalog entry")?;
        if key.len() < 8 || value.is_empty() {
            return Err("missing catalog key or value");
        }
        if node.is_leaf() {
            if compare(key) == Ordering::Less {
                return Err("catalog separator precedes the requested range");
            }
            return Ok(Step::Found(key, value));
        }
        let oid = u64::from_le_bytes(value.try_into().map_err(|_| "invalid catalog child")?);
        if oid == 0 {
            return Err("missing catalog child");
        }
        if pos.slot.is_none() && index + 1 < node.len() {
            self.successor = Some(Position {
                oid: pos.oid,
                level: Some(node.level()),
                slot: Some(index + 1),
            });
        }
        self.position = Position {
            oid,
            level: Some(node.level() - 1),
            slot: pos.slot.map(|_| 0),
        };
        Ok(Step::Next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::btree_build::{Layout, NodeSpec, build_unsealed};
    use alloc::vec::Vec;

    fn node(oid: u64, level: u16, rows: &[(u64, u64)]) -> Vec<u8> {
        let mut buf = alloc::vec![0; 4096];
        let spec = NodeSpec {
            oid,
            xid: 17,
            storage: 0,
            subtype: ObjType::FSTREE,
            level,
            is_root: oid == 1,
            is_leaf: level == 0,
            hashed: false,
            noheader: false,
            layout: Layout::Variable,
        };
        build_unsealed(
            &mut buf,
            &spec,
            rows.iter()
                .map(|&(k, v)| (k.to_le_bytes(), Some(v.to_le_bytes()))),
            None,
        )
        .unwrap();
        buf
    }

    #[test]
    fn seek_across_leaves_and_internal_subtrees() {
        let nodes = [
            node(1, 2, &[(10, 2), (50, 3)]),
            node(2, 1, &[(10, 4), (30, 5)]),
            node(3, 1, &[(50, 6), (70, 7)]),
            node(4, 0, &[(10, 1), (20, 2)]),
            node(5, 0, &[(30, 3), (40, 4)]),
            node(6, 0, &[(50, 5), (60, 6)]),
            node(7, 0, &[(70, 7), (80, 8)]),
        ];
        for target in 0..=81 {
            let mut seek = CatalogSeek::new(1, 8);
            let found = loop {
                let buf = &nodes[seek.oid() as usize - 1];
                match seek
                    .step(buf, |k| {
                        u64::from_le_bytes(k.try_into().unwrap()).cmp(&target)
                    })
                    .unwrap()
                {
                    Step::Next => continue,
                    Step::End => break None,
                    Step::Found(k, _) => break Some(u64::from_le_bytes(k.try_into().unwrap())),
                }
            };
            assert_eq!(found, (1..=8).map(|i| i * 10).find(|k| *k >= target));
        }
    }

    #[test]
    fn empty_root_is_a_valid_end_and_a_mismatched_child_is_an_error() {
        let mut seek = CatalogSeek::new(1, 8);
        assert!(matches!(
            seek.step(&node(1, 0, &[]), |_| Ordering::Equal),
            Ok(Step::End)
        ));
        assert!(matches!(
            seek.step(&node(1, 1, &[(10, 2)]), |_| Ordering::Equal),
            Ok(Step::Next)
        ));
        assert!(
            seek.step(&node(3, 0, &[(10, 42)]), |_| Ordering::Equal)
                .is_err()
        );
    }
}
