// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Constant-stack, non-recursive sorting for kernel-stack safety.
//!
//! `core::slice::sort_unstable*` uses a recursive quicksort (`ipnsort`) whose
//! per-frame spill on aarch64 exceeds 1 KiB for 24-byte elements; twenty levels
//! of recursion on a fragmented free-space queue overflow a 32 KiB kernel
//! stack. `heapsort_by` and `heapsort_by_key` run in O(n log n) worst-case
//! time, O(1) extra space, and O(1) stack with no recursion.

use core::cmp::Ordering;

/// Sort `slice` in place using `cmp` with O(1) stack and no recursion.
pub fn heapsort_by<T, F>(slice: &mut [T], mut cmp: F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    let len = slice.len();
    if len < 2 {
        return;
    }
    let mut start = len / 2;
    while start > 0 {
        start -= 1;
        sift_down(slice, start, len, &mut cmp);
    }
    let mut end = len;
    while end > 1 {
        end -= 1;
        slice.swap(0, end);
        sift_down(slice, 0, end, &mut cmp);
    }
}

/// Sort `slice` in place by key `key` with O(1) stack and no recursion.
pub fn heapsort_by_key<T, K, F>(slice: &mut [T], mut key: F)
where
    K: Ord,
    F: FnMut(&T) -> K,
{
    heapsort_by(slice, |a, b| key(a).cmp(&key(b)));
}

#[inline]
fn sift_down<T, F>(slice: &mut [T], mut root: usize, end: usize, cmp: &mut F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    loop {
        let left = root * 2 + 1;
        if left >= end {
            return;
        }
        let mut child = left;
        let right = left + 1;
        if right < end && cmp(&slice[left], &slice[right]) == Ordering::Less {
            child = right;
        }
        if cmp(&slice[root], &slice[child]) != Ordering::Less {
            return;
        }
        slice.swap(root, child);
        root = child;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    #[test]
    fn handles_small_and_degenerate_inputs() {
        let mut empty: [u64; 0] = [];
        heapsort_by_key(&mut empty, |&x| x);

        let mut one = [42u64];
        heapsort_by_key(&mut one, |&x| x);
        assert_eq!(one, [42]);

        let mut two = [9u64, 3];
        heapsort_by_key(&mut two, |&x| x);
        assert_eq!(two, [3, 9]);

        let mut dups = [5u64, 1, 5, 1, 3, 3, 5, 0, 0];
        heapsort_by_key(&mut dups, |&x| x);
        assert_eq!(dups, [0, 0, 1, 1, 3, 3, 5, 5, 5]);

        let mut rev: Vec<u64> = (0..1024).rev().collect();
        heapsort_by_key(&mut rev, |&x| x);
        assert!(rev.windows(2).all(|w| w[0] <= w[1]));
    }

    #[test]
    fn sorts_large_pseudo_random_slice() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut data: Vec<(u64, u64)> = Vec::with_capacity(65_536);
        for i in 0..65_536u64 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            data.push((state, i));
        }
        let mut expected = data.clone();
        expected.sort_unstable_by_key(|&(k, _)| k);
        heapsort_by_key(&mut data, |&(k, _)| k);
        assert_eq!(data.len(), expected.len());
        assert!(data.windows(2).all(|w| w[0].0 <= w[1].0));
        // Same multiset of keys.
        let mut k1: Vec<u64> = data.iter().map(|&(k, _)| k).collect();
        let mut k2: Vec<u64> = expected.iter().map(|&(k, _)| k).collect();
        k1.sort_unstable();
        k2.sort_unstable();
        assert_eq!(k1, k2);
    }

    #[test]
    fn free_queue_compact_large_fragmented_input() {
        use crate::free_queue::{FreeRun, compact};
        let mut runs: Vec<FreeRun> = Vec::with_capacity(32_768);
        let mut state = 0x517c_c1b7_2722_0a95u64;
        for i in 0..32_768u64 {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
            let xid = (state % 4) + 1;
            let start = ((i * 7919) % 32_768) * 2 + 100;
            runs.push(FreeRun {
                xid,
                start,
                blocks: 1,
            });
        }
        let n = compact(&mut runs).expect("non-overlapping fragmented runs compact");
        assert_eq!(n, 32_768);
        assert!(
            runs[..n]
                .windows(2)
                .all(|w| (w[0].xid, w[0].start) < (w[1].xid, w[1].start))
        );
    }
}
