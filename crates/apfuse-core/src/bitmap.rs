// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Search and update little-endian APFS allocation bitmaps.

/// First run of `count` free blocks at or after `from`.
///
/// A chunk is thirty-two thousand bits, and allocation is the largest
/// single cost of a metadata-heavy transaction, so this walks words rather
/// than bits: a word that is wholly taken is stepped over, and within a
/// mixed word the runs of free blocks are found by counting trailing ones
/// and zeros rather than by testing each bit.
pub fn find_run(bm: &[u8], bits: usize, from: usize, count: usize) -> Option<usize> {
    if count == 0 || count > bits || bits.div_ceil(8) > bm.len() {
        return None;
    }
    if count == 1 {
        return free_bit(bm, from, bits);
    }
    let from = from.min(bits);
    // Blocks before `from`, and past the end of the chunk, are treated as
    // taken, so a run can never be reported outside the range.
    let mut base = from & !63;
    let mut mask = (1u64 << (from - base)) - 1;
    // Free blocks found so far, ending where the current word begins.
    let mut run = 0usize;
    while base < bits {
        let word = word_at(bm, base, bits) | mask;
        mask = 0;
        if word == u64::MAX {
            run = 0;
            base += 64;
            continue;
        }
        if word == 0 {
            run += 64;
            if run >= count {
                return Some(base + 64 - run);
            }
            base += 64;
            continue;
        }
        // Free blocks at the start of this word finish the run carried in.
        let lead = word.trailing_zeros() as usize;
        if lead > 0 && run + lead >= count {
            return Some(base - run);
        }
        let mut b = lead;
        while b < 64 {
            b += (word >> b).trailing_ones() as usize;
            if b >= 64 {
                break;
            }
            // Shifting a word right leaves zeros behind it, which would
            // read as free blocks past the end of the word.
            let free = ((word >> b).trailing_zeros() as usize).min(64 - b);
            if free >= count {
                return Some(base + b);
            }
            b += free;
        }
        run = word.leading_zeros() as usize;
        base += 64;
    }
    None
}

/// Mark a run, returning how many blocks actually changed state.
///
/// The count is what the chunk's free count is adjusted by, so a run that
/// was already in the state asked for does not make the tally drift.
pub fn set_run(bm: &mut [u8], start: usize, count: usize, allocated: bool) -> Option<usize> {
    let end = start.checked_add(count)?;
    if end.div_ceil(8) > bm.len() {
        return None;
    }
    if count == 0 {
        return Some(0);
    }
    // One block is what almost every allocation asks for.
    if count == 1 {
        let (byte, bit) = (start / 8, 1u8 << (start % 8));
        let was = bm[byte] & bit != 0;
        if allocated {
            bm[byte] |= bit;
        } else {
            bm[byte] &= !bit;
        }
        return Some(usize::from(was != allocated));
    }
    let (first, last) = (start / 8, (end - 1) / 8);
    let touched = &mut bm[first..=last];
    // Only the bits inside the run count, and only one pass over them:
    // what changes is the taken blocks in it, or the free ones.
    let mut taken = 0usize;

    // Whole bytes are a memset; only the two ends need masking.
    let lo = start % 8;
    let hi = end - last * 8;
    let fill = if allocated { u8::MAX } else { 0 };
    fn apply(byte: &mut u8, m: u8, allocated: bool) -> usize {
        let was = (*byte & m).count_ones();
        if allocated {
            *byte |= m;
        } else {
            *byte &= !m;
        }
        was as usize
    }
    if first == last {
        taken += apply(
            &mut touched[0],
            (u8::MAX << lo) & (u8::MAX >> (8 - hi)),
            allocated,
        );
    } else {
        taken += apply(&mut touched[0], u8::MAX << lo, allocated);
        let n = touched.len();
        for byte in &mut touched[1..n - 1] {
            taken += byte.count_ones() as usize;
            *byte = fill;
        }
        taken += apply(&mut touched[n - 1], u8::MAX >> (8 - hi), allocated);
    }
    Some(if allocated { count - taken } else { taken })
}

/// Sixty-four blocks of a chunk bitmap, with anything past the chunk's end
/// read as taken.
#[inline]
fn word_at(bm: &[u8], base: usize, bits: usize) -> u64 {
    let byte = base / 8;
    let have = (bits - base).min(64);
    let mut word = u64::MAX;
    if have == 64 && byte + 8 <= bm.len() {
        return u64::from_le_bytes(bm[byte..byte + 8].try_into().expect("eight bytes"));
    }
    for i in 0..have {
        if bm[byte + i / 8] >> (i % 8) & 1 == 0 {
            word &= !(1u64 << i);
        }
    }
    word
}

/// First clear bit in `[from, to)`, found a word at a time.
#[inline]
pub fn free_bit(bm: &[u8], from: usize, to: usize) -> Option<usize> {
    if to.div_ceil(8) > bm.len() || from >= to {
        return None;
    }
    let mut base = from & !63;
    let mut mask = (1u64 << (from - base)) - 1;
    while base < to {
        let word = word_at(bm, base, to) | mask;
        mask = 0;
        if word != u64::MAX {
            return Some(base + word.trailing_ones() as usize);
        }
        base += 64;
    }
    None
}
