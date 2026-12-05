// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Coalescing the physical block runs held for older checkpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct FreeRun {
    pub xid: u64,
    pub start: u64,
    pub blocks: u64,
}

impl FreeRun {
    /// Single-block releases are ghosts. Index entries always contain their child OID.
    pub fn record(self, child: Option<u64>) -> ([u8; 16], Option<[u8; 8]>) {
        let mut key = [0; 16];
        key[..8].copy_from_slice(&self.xid.to_le_bytes());
        key[8..].copy_from_slice(&self.start.to_le_bytes());
        let value = child.or_else(|| (self.blocks != 1).then_some(self.blocks));
        (key, value.map(u64::to_le_bytes))
    }

    /// Decode a fixed-width free-queue leaf entry before it can reach a bitmap.
    pub fn decode(
        key: &[u8],
        value: &[u8],
        ghost: bool,
        checkpoint: u64,
        base: u64,
        blocks: u64,
    ) -> Option<Self> {
        let key: &[u8; 16] = key.try_into().ok()?;
        let xid = u64::from_le_bytes(key[..8].try_into().ok()?);
        let start = u64::from_le_bytes(key[8..].try_into().ok()?);
        let count = if ghost && value.is_empty() {
            1
        } else if !ghost {
            u64::from_le_bytes(value.try_into().ok()?)
        } else {
            return None;
        };
        if xid == 0
            || xid > checkpoint
            || count == 0
            || start < base
            || start.checked_add(count)? > base.checked_add(blocks)?
        {
            return None;
        }
        Some(Self {
            xid,
            start,
            blocks: count,
        })
    }
}

/// Spaceman counts released blocks, not leaf records; its oldest generation
/// is zero exactly when the queue is empty.
pub fn matches_summary(runs: impl Iterator<Item = (u64, u64)>, blocks: u64, oldest: u64) -> bool {
    let mut total = 0u64;
    let mut first = None;
    for (xid, n) in runs {
        let Some(next) = total.checked_add(n) else {
            return false;
        };
        total = next;
        first = Some(first.map_or(xid, |previous: u64| previous.min(xid)));
    }
    total == blocks && first.unwrap_or(0) == oldest
}

/// Index queued runs by physical address. No physical block can appear twice
/// while a release is still pending, whether in the same or different
/// generations; adjacent runs from the same generation are coalesced.
pub fn index_by_address(runs: &mut [FreeRun]) -> Option<usize> {
    crate::sort::heapsort_by_key(runs, |r| r.start);
    let mut used: usize = 0;
    for index in 0..runs.len() {
        let next = runs[index];
        if next.blocks == 0 {
            return None;
        }
        let _end = next.start.checked_add(next.blocks)?;
        if used > 0 {
            let last = &mut runs[used - 1];
            let last_end = last.start + last.blocks;
            if next.start < last_end {
                return None;
            }
            if last.xid == next.xid && next.start == last_end {
                last.blocks = last.blocks.checked_add(next.blocks)?;
                continue;
            }
        }
        runs[used] = next;
        used += 1;
    }
    Some(used)
}

/// Store the compacted runs in APFS free-queue key order.
pub fn compact(runs: &mut [FreeRun]) -> Option<usize> {
    let n = index_by_address(runs)?;
    crate::sort::heapsort_by_key(&mut runs[..n], |r| (r.xid, r.start));
    Some(n)
}

/// Update the root trailer for the complete leaf set, including when the
/// root itself contains index records. Preserve historical maximum lengths.
pub fn describe(info: &mut crate::btree::BtreeInfo, runs: &[FreeRun]) -> Option<u64> {
    if info.fixed.key_size.get() != 16 || info.fixed.val_size.get() != 8 {
        return None;
    }
    let blocks = runs.iter().try_fold(0u64, |n, r| n.checked_add(r.blocks))?;
    info.key_count = (runs.len() as u64).into();
    info.longest_key = 16.into();
    if runs.iter().any(|r| r.blocks > 1) {
        info.longest_val = 8.into();
    }
    Some(blocks)
}

const LAYOUT: crate::btree_build::Layout = crate::btree_build::Layout::Fixed {
    key_size: 16,
    val_size: 8,
};

/// Largest consecutive prefix that fits. Only a one-block leaf release
/// omits its eight-byte value. Internal entries always hold a child OID.
pub fn packed_prefix(bs: usize, root: bool, leaf: bool, runs: &[FreeRun]) -> Option<usize> {
    use crate::btree_build::{toc_entries, usable_space};

    let capacity = node_capacity(bs, root)?;
    if !leaf || runs.len() <= capacity {
        return Some(runs.len().min(capacity));
    }
    let usable = usable_space(bs, root);
    let mut bytes = 0;
    for (i, run) in runs.iter().enumerate() {
        bytes += if run.blocks == 1 { 16 } else { 24 };
        let slots = toc_entries(LAYOUT, root, true, bs, i + 1)?;
        if bytes + slots * LAYOUT.toc_entry_len() > usable {
            return Some(i);
        }
    }
    Some(runs.len())
}

/// Encode and checksum a free-queue node for the current checkpoint.
pub fn pack_node(
    out: &mut [u8],
    oid: u64,
    xid: u64,
    level: u16,
    runs: &[FreeRun],
    children: Option<&[u64]>,
    info: Option<&crate::btree::BtreeInfo>,
) -> Option<()> {
    use crate::btree_build::{NodeSpec, build_unsealed};
    use crate::object::{ObjType, Storage};

    if (level == 0) != children.is_none() || children.is_some_and(|c| c.len() != runs.len()) {
        return None;
    }
    let spec = NodeSpec {
        oid,
        xid,
        level,
        is_root: info.is_some(),
        is_leaf: level == 0,
        hashed: false,
        noheader: false,
        storage: Storage::EPHEMERAL,
        subtype: ObjType::SPACEMAN_FREE_QUEUE,
        layout: LAYOUT,
    };
    let records = runs
        .iter()
        .enumerate()
        .map(|(i, r)| r.record(children.map(|c| c[i])));
    build_unsealed(out, &spec, records, info)?;
    crate::checksum::seal(out);
    Some(())
}

/// Capacity with an eight-byte value in every slot.
pub fn node_capacity(bs: usize, root: bool) -> Option<usize> {
    use crate::btree_build::{toc_entries, usable_space};
    let usable = usable_space(bs, root);
    let limit = usable / (24 + LAYOUT.toc_entry_len());
    let slots = toc_entries(LAYOUT, root, true, bs, limit)?;
    Some(limit.min(usable.checked_sub(slots * LAYOUT.toc_entry_len())? / 24))
}

/// Start another checkpoint while there is still room to publish the
/// current operation. Budget for full-size records and leave half the leaf
/// capacity for pending volume, container and allocator metadata.
pub fn checkpoint_threshold(block_size: usize, node_limit: u16) -> usize {
    if !(4096..=65536).contains(&block_size) {
        return 1;
    }
    let records = node_capacity(block_size, true).unwrap_or(0);
    (records * usize::from(node_limit.saturating_sub(1).max(1)) / 2).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mixed_ghost_leaf_prefix_is_maximal_and_index_entries_keep_values() {
        let runs: alloc::vec::Vec<_> = (0..4096)
            .map(|i| FreeRun {
                xid: 10,
                start: 5 * i + 1,
                blocks: if i % 3 == 0 { 2 } else { 1 },
            })
            .collect();
        for size in [4096, 8192, 16384, 32768, 65536] {
            for root in [true, false] {
                let mut out = alloc::vec![0; size];
                let mut info = crate::btree::BtreeInfo::default();
                info.fixed.key_size = 16.into();
                info.fixed.val_size = 8.into();
                let trailer = root.then_some(&info);
                let leaf = packed_prefix(size, root, true, &runs).unwrap();
                let internal = packed_prefix(size, root, false, &runs).unwrap();
                assert!(leaf > internal);
                assert!(pack_node(&mut out, 30, 10, 0, &runs[..leaf], None, trailer).is_some());
                assert!(crate::checksum::verify(&out));
                let node = crate::btree::Node::new(&out, 16, 8).unwrap();
                for (i, run) in runs[..leaf].iter().enumerate() {
                    let (key, value) = node.entry(i).unwrap();
                    assert_eq!(
                        FreeRun::decode(key, value, node.is_ghost(i).unwrap(), 10, 0, u64::MAX),
                        Some(*run)
                    );
                }
                assert!(pack_node(&mut out, 30, 10, 0, &runs[..leaf + 1], None, trailer).is_none());
                let children = alloc::vec![42; internal + 1];
                assert!(
                    pack_node(
                        &mut out,
                        30,
                        10,
                        1,
                        &runs[..internal],
                        Some(&children[..internal]),
                        trailer
                    )
                    .is_some()
                );
                assert!(
                    pack_node(
                        &mut out,
                        30,
                        10,
                        1,
                        &runs[..internal + 1],
                        Some(&children),
                        trailer
                    )
                    .is_none()
                );
            }
        }
    }

    #[test]
    fn first_counted_run_updates_the_tree_wide_value_length() {
        let mut info = crate::btree::BtreeInfo::default();
        info.fixed.key_size = 16.into();
        info.fixed.val_size = 8.into();
        let mut run = FreeRun {
            xid: 5,
            start: 9,
            blocks: 1,
        };
        assert_eq!(describe(&mut info, &[run]), Some(1));
        assert_eq!(info.longest_val.get(), 0);
        assert_eq!(run.record(None).1, None);
        run.blocks = 2;
        assert_eq!(describe(&mut info, &[run]), Some(2));
        assert_eq!(info.longest_val.get(), 8);
        assert_eq!(run.record(None).1, Some(2u64.to_le_bytes()));
        assert_eq!(describe(&mut info, &[]), Some(0));
        assert_eq!(info.longest_val.get(), 8);
    }
    #[test]
    fn queued_blocks_keep_their_release_generation_and_pool_bounds() {
        let mut key = [0; 16];
        key[..8].copy_from_slice(&8u64.to_le_bytes());
        key[8..].copy_from_slice(&31u64.to_le_bytes());
        assert_eq!(
            FreeRun::decode(&key, &[], true, 8, 16, 16).unwrap().blocks,
            1
        );
        assert!(FreeRun::decode(&key, &[], true, 7, 16, 16).is_none());
        assert!(FreeRun::decode(&key, &2u64.to_le_bytes(), false, 8, 16, 16).is_none());
        assert!(FreeRun::decode(&key, &[], false, 8, 16, 16).is_none());
    }

    #[test]
    fn coalesces_only_touching_blocks_of_the_same_generation() {
        let run = |xid, start, blocks| FreeRun { xid, start, blocks };
        let mut records = [
            run(5, 13, 2),
            run(4, 9, 1),
            run(5, 10, 3),
            run(5, 15, 1),
            run(5, 17, 1),
        ];
        let n = compact(&mut records).unwrap();
        assert_eq!(&records[..n], &[run(4, 9, 1), run(5, 10, 6), run(5, 17, 1)]);
        assert!(compact(&mut [run(1, u64::MAX, 1)]).is_none());
        assert!(compact(&mut [run(1, 9, 5), run(2, 11, 1)]).is_none());
        // Overlapping runs within the same generation must also be rejected.
        assert!(compact(&mut [run(5, 10, 3), run(5, 12, 2)]).is_none());
        assert!(index_by_address(&mut [run(5, 100, 10), run(5, 102, 4)]).is_none());
    }
}
