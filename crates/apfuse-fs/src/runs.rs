// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Sets of block numbers, kept as runs.
//!
//! The page cache's path to the disk keeps several of these: the blocks
//! promised to a file's dirty data, the blocks held for writes in flight, and
//! the blocks a transaction claimed for file data. All of them grow and shrink
//! a run at a time, so they are kept as disjoint runs rather than as blocks.

use crate::collections::BTreeMap;

/// Block numbers, as disjoint and non-adjacent half-open runs.
#[derive(Clone, Debug, Default)]
pub struct RunSet {
    /// Each run's start, mapped to its end.
    runs: BTreeMap<u64, u64>,
    /// How many blocks the runs hold together.
    blocks: u64,
}

impl RunSet {
    pub const fn new() -> Self {
        Self {
            runs: BTreeMap::new(),
            blocks: 0,
        }
    }

    /// How many blocks the set holds.
    #[inline]
    pub fn blocks(&self) -> u64 {
        self.blocks
    }

    /// How many disjoint runs the set holds.
    #[inline]
    pub fn run_count(&self) -> usize {
        self.runs.len()
    }

    /// Whether `[start, end)` overlaps or abuts any run already in the set.
    #[inline]
    pub fn touches(&self, start: u64, end: u64) -> bool {
        start < end
            && self
                .overlap(start.saturating_sub(1), end.saturating_add(1))
                .is_some()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.blocks == 0
    }

    /// The run holding `at`, or the first one after it.
    fn run_at_or_after(&self, at: u64) -> Option<(u64, u64)> {
        let before = self
            .runs
            .range(..=at)
            .next_back()
            .filter(|&(_, &end)| end > at);
        before
            .or_else(|| self.runs.range(at..).next())
            .map(|(&s, &e)| (s, e))
    }

    /// The first run sharing a block with `[start, end)`.
    pub fn overlap(&self, start: u64, end: u64) -> Option<(u64, u64)> {
        if start >= end {
            return None;
        }
        self.run_at_or_after(start).filter(|&(s, _)| s < end)
    }

    /// Whether the set holds `at`, and for how many blocks from it, up to
    /// `end`, that stays so.
    pub fn span(&self, at: u64, end: u64) -> (bool, u64) {
        if at >= end {
            return (false, 0);
        }
        match self.overlap(at, end) {
            Some((s, e)) if s <= at => (true, e.min(end) - at),
            Some((s, _)) => (false, s - at),
            None => (false, end - at),
        }
    }

    /// How many blocks of `[start, end)` the set holds.
    pub fn count(&self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let mut at = start;
        let mut held = 0;
        while let Some((s, e)) = self.overlap(at, end) {
            held += e.min(end) - s.max(at);
            at = e;
        }
        held
    }

    /// Add `[start, end)`, returning how many blocks were not there already.
    pub fn insert(&mut self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let added = end - start - self.count(start, end);
        // Swallow every run the new one touches, adjacent ones included.
        let (mut from, mut to) = (start, end);
        while let Some((s, e)) = self
            .run_at_or_after(from.saturating_sub(1))
            .filter(|&(s, _)| s <= to)
        {
            self.runs.remove(&s);
            self.blocks -= e - s;
            from = from.min(s);
            to = to.max(e);
        }
        self.runs.insert(from, to);
        self.blocks += to - from;
        added
    }

    /// Take `[start, end)` out, returning how many blocks it held.
    pub fn remove(&mut self, start: u64, end: u64) -> u64 {
        if start >= end {
            return 0;
        }
        let mut taken = 0;
        while let Some((s, e)) = self.overlap(start, end) {
            self.runs.remove(&s);
            self.blocks -= e - s;
            if s < start {
                self.runs.insert(s, start);
                self.blocks += start - s;
            }
            if e > end {
                self.runs.insert(end, e);
                self.blocks += e - end;
            }
            taken += e.min(end) - s.max(start);
        }
        taken
    }

    /// Every run, in order.
    pub fn iter(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.runs.iter().map(|(&s, &e)| (s, e))
    }
}

#[cfg(test)]
mod tests {
    use super::RunSet;

    /// The same set kept as one flag per block.
    fn naive(set: &RunSet, len: u64) -> alloc::vec::Vec<bool> {
        (0..len).map(|b| set.count(b, b + 1) == 1).collect()
    }

    #[test]
    fn runs_match_a_block_at_a_time_model() {
        let mut set = RunSet::new();
        let mut model = [false; 64];
        let mut x = 0x2545_f491_4f6c_dd1du64;
        for _ in 0..4000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let a = x % 64;
            let b = (x >> 8) % 64;
            let (s, e) = (a.min(b), a.max(b) + 1);
            let before = model[s as usize..e as usize].iter().filter(|&&f| f).count() as u64;
            if x & 1 == 0 {
                assert_eq!(set.insert(s, e), e - s - before);
                model[s as usize..e as usize].fill(true);
            } else {
                assert_eq!(set.remove(s, e), before);
                model[s as usize..e as usize].fill(false);
            }
            assert_eq!(naive(&set, 64), model);
            assert_eq!(set.blocks(), model.iter().filter(|&&f| f).count() as u64);
            // Runs never touch: a set built from them would merge them.
            let runs: alloc::vec::Vec<_> = set.iter().collect();
            assert!(runs.windows(2).all(|w| w[0].1 < w[1].0));
            let at = (x >> 16) % 64;
            let inside = model[at as usize];
            let run = (at..64).take_while(|&b| model[b as usize] == inside).count() as u64;
            assert_eq!(set.span(at, 64), (inside, run));
        }
    }

    #[test]
    fn inverted_and_empty_ranges_preserve_invariants() {
        let mut set = RunSet::new();
        assert_eq!(set.insert(0, 100), 100);
        for (s, e) in [(50, 10), (50, 50), (100, 0), (120, 80)] {
            assert_eq!(set.overlap(s, e), None);
            assert_eq!(set.span(s, e), (false, 0));
            assert_eq!(set.count(s, e), 0);
            assert_eq!(set.remove(s, e), 0);
        }
        assert_eq!(set.blocks(), 100);
        let runs: alloc::vec::Vec<_> = set.iter().collect();
        assert_eq!(runs, alloc::vec![(0, 100)]);
    }
}
