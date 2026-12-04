// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Relocate consecutive dirty file blocks without preserving arbitrary folio
//! or old file-record boundaries in the new on-disk extent map.
use crate::extent::{ExtentTree, FileExtent, replace};

/// Storage operations performed under one transaction lock. The caller aborts
/// publication on any error after allocation. A zero COW prefix denotes
/// an exclusive run already allocated by the current transaction.
pub trait WritebackTree: ExtentTree {
    /// Count blocks requiring replacement. Sharing an allocation in an open
    /// transaction protects it just like publication of a checkpoint does.
    fn published_prefix(&mut self, phys: u64, blocks: u64) -> Result<u64, Self::Error>;
    fn allocate_data(&mut self, pos: u64, wanted: u64) -> Result<(u64, u64), Self::Error>;
    fn claim_data(&mut self, phys: u64, blocks: u64) -> Result<(), Self::Error>;
    fn remove_extents(&mut self, records: &[FileExtent]) -> Result<(), Self::Error>;
}

const MAX_RECORDS: usize = 16;

/// Return the physical destination for the leading part of the dirty range.
/// The first record covers `from` and starts on committed storage. Limit one
/// edit to the caller's free-queue budget and one physical claim per record.
pub fn relocate<T: WritebackTree>(
    tree: &mut T,
    first: FileExtent,
    from: u64,
    bytes: u64,
    bs: u64,
    device_blocks: u64,
    budget: usize,
) -> Result<FileExtent, T::Error> {
    let invalid = || tree.malformed();
    if !bs.is_power_of_two() || (from | bytes) & (bs - 1) != 0 || bytes == 0 || budget == 0 {
        return Err(invalid());
    }
    let end = from.checked_add(bytes).ok_or_else(invalid)?;
    let mut records = [first; MAX_RECORDS];
    let mut nr = 0;
    let mut at = from;
    let mut old = first;
    loop {
        let old_end = old
            .logical
            .checked_add(old.len)
            .ok_or_else(|| tree.malformed())?;
        if old.is_hole()
            || (old.logical | old.len) & (bs - 1) != 0
            || !(old.logical..old_end).contains(&at)
            || old
                .phys
                .checked_add(old.len / bs)
                .is_none_or(|last| last > device_blocks)
        {
            return Err(tree.malformed());
        }
        let phys = old.phys + (at - old.logical) / bs;
        let wanted = (end.min(old_end) - at) / bs;
        let blocks = tree.published_prefix(phys, wanted)?;
        if blocks > wanted || (blocks == 0 && nr == 0) {
            return Err(tree.malformed());
        }
        if blocks == 0 {
            break;
        }
        records[nr] = old;
        nr += 1;
        at += blocks * bs;
        if at == end
            || at != old_end
            || first.flags != 0
            || first.crypto != 0
            || nr >= budget.min(MAX_RECORDS)
        {
            break;
        }
        let (next, recorded) = tree.lookup(false, at, end - at)?;
        if !recorded || next.is_hole() || next.logical != at {
            // A dirty range already owns data blocks. Reject a missing,
            // overlapping, or sparse record before replacing any keys.
            return Err(tree.malformed());
        }
        if next.crypto != first.crypto || next.flags != first.flags {
            break;
        }
        old = next;
    }

    let planned = (at - from) / bs;
    let (fresh, blocks) = tree.allocate_data(from, planned)?;
    let fresh_end = fresh.checked_add(blocks).ok_or_else(|| tree.malformed())?;
    if blocks == 0 || blocks > planned || fresh == 0 || fresh_end > device_blocks {
        return Err(tree.malformed());
    }
    let len = blocks * bs;
    let stop = from + len;
    let used = &records[..nr];
    // Check the full destination against every displaced source before editing.
    for old in used {
        if fresh < old.phys + old.len / bs && old.phys < fresh_end {
            return Err(tree.malformed());
        }
    }
    let mut new = first
        .relocated(
            from,
            blocks.min((first.end() - from) / bs),
            fresh,
            bs,
            device_blocks,
        )
        .ok_or_else(|| tree.malformed())?;
    new.len = len;
    tree.claim_data(fresh, blocks)?;
    if stop <= first.end() {
        replace(tree, &first, true, &new, bs)?;
        return Ok(new);
    }

    let used = &used[..used.partition_point(|e| e.logical < stop)];
    // The first key is either retained as a prefix or overwritten by the
    // final put. All remaining displaced keys can be erased leaf by leaf.
    tree.remove_extents(&used[1..])?;
    for old in used {
        let at = old.logical.max(from);
        let until = old.end().min(stop);
        if old.logical < at {
            let prefix = old
                .slice(old.logical, at - old.logical, old.logical, bs)
                .ok_or_else(|| tree.malformed())?;
            tree.put_destination(&prefix)?;
        }
        if until < old.end() {
            let suffix = old
                .slice(until, old.end() - until, until, bs)
                .ok_or_else(|| tree.malformed())?;
            tree.put_destination(&suffix)?;
        }
        tree.release(old.phys + (at - old.logical) / bs, (until - at) / bs)?;
    }
    tree.put_destination(&new)?;
    Ok(new)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{vec, vec::Vec};

    const BS: u64 = 4096;

    fn extent(at: u64, blocks: u64, phys: u64) -> FileExtent {
        FileExtent {
            logical: at * BS,
            len: blocks * BS,
            phys,
            crypto: 0,
            flags: 0,
        }
    }

    struct Tree {
        records: Vec<FileExtent>,
        fresh: u64,
        max_allocation: u64,
        unpublished: Option<u64>,
        claims: Vec<(u64, u64)>,
        releases: Vec<(u64, u64)>,
    }

    impl Tree {
        fn new() -> Self {
            Self {
                records: vec![extent(0, 3, 90), extent(3, 2, 12), extent(5, 4, 70)],
                fresh: 150,
                max_allocation: 10,
                unpublished: None,
                claims: Vec::new(),
                releases: Vec::new(),
            }
        }

        fn run(&mut self, blocks: u64, budget: usize) -> Result<FileExtent, ()> {
            let first = self.records[0];
            relocate(self, first, BS, blocks * BS, BS, 200, budget)
        }
    }

    impl ExtentTree for Tree {
        type Error = ();
        fn malformed(&self) {}
        fn lookup(&mut self, _: bool, at: u64, limit: u64) -> Result<(FileExtent, bool), ()> {
            Ok(self
                .records
                .iter()
                .find(|e| (e.logical..e.end()).contains(&at))
                .map(|e| (*e, true))
                .unwrap_or((extent(at / BS, limit / BS, 0), false)))
        }
        fn next_source(&mut self, at: u64) -> Result<Option<FileExtent>, ()> {
            Ok(self.records.iter().find(|e| e.logical >= at).copied())
        }
        fn put_destination(&mut self, record: &FileExtent) -> Result<(), ()> {
            self.records.retain(|e| e.logical != record.logical);
            self.records.push(*record);
            self.records.sort_unstable_by_key(|e| e.logical);
            Ok(())
        }
        fn retain(&mut self, _: u64, _: u64) -> Result<(), ()> {
            unreachable!()
        }
        fn release(&mut self, phys: u64, blocks: u64) -> Result<(), ()> {
            self.releases.push((phys, blocks));
            Ok(())
        }
    }
    impl WritebackTree for Tree {
        fn published_prefix(&mut self, phys: u64, blocks: u64) -> Result<u64, ()> {
            Ok(self
                .unpublished
                .and_then(|p| p.checked_sub(phys))
                .map_or(blocks, |gap| blocks.min(gap)))
        }
        fn allocate_data(&mut self, _: u64, wanted: u64) -> Result<(u64, u64), ()> {
            Ok((self.fresh, wanted.min(self.max_allocation)))
        }
        fn claim_data(&mut self, phys: u64, blocks: u64) -> Result<(), ()> {
            self.claims.push((phys, blocks));
            Ok(())
        }
        fn remove_extents(&mut self, records: &[FileExtent]) -> Result<(), ()> {
            for old in records {
                let i = self.records.iter().position(|e| e == old).ok_or(())?;
                self.records.remove(i);
            }
            Ok(())
        }
    }

    #[test]
    fn covers_multiple_records_without_losing_edges_or_claims() {
        for cap in 1..=8 {
            for budget in 1..=3 {
                let mut tree = Tree::new();
                let original = tree.records.clone();
                tree.max_allocation = cap;
                let got = tree.run(7, budget).unwrap();
                let take = cap.min([2, 4, 7][budget - 1]);
                assert_eq!(got, extent(1, take, 150));
                assert_eq!(tree.claims, [(150, take)]);
                let released: Vec<_> = tree.releases.iter().flat_map(|&(p, n)| p..p + n).collect();
                let before: Vec<_> = original
                    .iter()
                    .flat_map(|e| e.phys..e.phys + e.len / BS)
                    .collect();
                assert_eq!(released, before[1..1 + take as usize]);
                let mut expected = before;
                for n in 0..take {
                    expected[(1 + n) as usize] = 150 + n;
                }
                let mut next = 0;
                for e in &tree.records {
                    assert_eq!(e.logical, next);
                    next = e.end();
                    assert_eq!(
                        expected[(e.logical / BS) as usize..(next / BS) as usize],
                        (e.phys..e.phys + e.len / BS).collect::<Vec<_>>()
                    );
                }
                assert_eq!(next, 9 * BS);
            }
        }
    }

    #[test]
    fn fresh_and_keyed_extents_terminate_a_plain_run() {
        let mut tree = Tree::new();
        tree.unpublished = Some(12);
        assert_eq!(tree.run(7, 16).unwrap().len, 2 * BS);
        let mut tree = Tree::new();
        tree.records[1].crypto = 7;
        assert_eq!(tree.run(7, 16).unwrap().len, 2 * BS);
        let mut tree = Tree::new();
        tree.records[0].flags = crate::extent::FEXT_CRYPTO_FLAG;
        tree.records[0].crypto = 90;
        let new = tree.run(7, 16).unwrap();
        assert_eq!((new.len, new.crypto), (2 * BS, 150));
    }

    #[test]
    fn stops_within_a_record_when_its_remaining_blocks_are_fresh() {
        let mut tree = Tree::new();
        tree.unpublished = Some(92);
        assert_eq!(tree.run(7, 16).unwrap(), extent(1, 1, 150));
        assert_eq!(tree.releases, [(91, 1)]);
        assert!(tree.records.contains(&extent(2, 1, 92)));
    }

    #[test]
    fn aliasing_any_displaced_run_aborts_before_tree_edits() {
        let mut tree = Tree::new();
        tree.fresh = 69;
        let original = tree.records.clone();
        assert!(tree.run(7, 16).is_err());
        assert_eq!(tree.records, original);
        assert!(tree.claims.is_empty() && tree.releases.is_empty());
    }
}
