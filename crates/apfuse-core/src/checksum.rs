// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! APFS block integrity checksum.
//!
//! Every checksummed object begins with an 8-byte Fletcher-64 covering the rest
//! of the block. Apple's variant folds the two 32-bit sums into complement form
//! so that the stored value is itself part of the protected stream.

const MODULUS: u64 = 0xFFFF_FFFF;

/// Fletcher-64 sums over `words` interpreted as little-endian `u32`.
///
/// Reduce once per 64 KiB. A checkpoint can map a single checksummed object
/// across many blocks. Carrying both residues across chunks preserves the
/// recurrence without overflowing the second sum.
#[inline]
fn sums(words: &[u8]) -> (u64, u64) {
    debug_assert_eq!(words.len() % 4, 0);
    let mut sum1: u64 = 0;
    let mut sum2: u64 = 0;

    for group in words.chunks(65536) {
        let mut chunks = group.chunks_exact(16);
        for c in &mut chunks {
            // Four words per iteration; the weighted form lets the adds for sum2
            // issue independently instead of serialising on sum1.
            let a = u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64;
            let b = u32::from_le_bytes([c[4], c[5], c[6], c[7]]) as u64;
            let d = u32::from_le_bytes([c[8], c[9], c[10], c[11]]) as u64;
            let e = u32::from_le_bytes([c[12], c[13], c[14], c[15]]) as u64;
            sum2 += 4 * sum1 + 4 * a + 3 * b + 2 * d + e;
            sum1 += a + b + d + e;
        }
        for c in chunks.remainder().chunks_exact(4) {
            sum1 += u32::from_le_bytes([c[0], c[1], c[2], c[3]]) as u64;
            sum2 += sum1;
        }

        sum1 %= MODULUS;
        sum2 %= MODULUS;
    }
    (sum1, sum2)
}

/// Compute the checksum stored in the first eight bytes of a block.
///
/// `body` is the block *without* those eight bytes.
#[inline]
pub fn fletcher64(body: &[u8]) -> u64 {
    let (sum1, sum2) = sums(body);
    let low = MODULUS - ((sum1 + sum2) % MODULUS);
    let high = MODULUS - ((sum1 + low) % MODULUS);
    (high << 32) | low
}

/// Verify a checksummed object block.
#[inline]
pub fn verify(block: &[u8]) -> bool {
    if block.len() < 8 || !block.len().is_multiple_of(4) {
        return false;
    }
    let stored = u64::from_le_bytes(block[..8].try_into().expect("8 bytes"));
    fletcher64(&block[8..]) == stored
}

/// Stamp the checksum for `block` in place.
#[inline]
pub fn seal(block: &mut [u8]) {
    debug_assert!(block.len() >= 8);
    let ck = fletcher64(&block[8..]);
    block[..8].copy_from_slice(&ck.to_le_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_short() {
        assert!(!verify(&[0u8; 4]));
        assert_eq!(fletcher64(&[]), 0xFFFF_FFFF_FFFF_FFFF);
    }

    #[test]
    fn round_trip() {
        let mut block = [0u8; 4096];
        for (i, b) in block[8..].iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        seal(&mut block);
        assert!(verify(&block));
        block[100] ^= 1;
        assert!(!verify(&block));
    }

    #[test]
    fn multiblock_object_matches_reference() {
        let data = alloc::vec![0xfe; 1024 * 1024];
        let mut a = 0;
        let mut b = 0;
        for word in data.chunks_exact(4) {
            a = (a + u32::from_le_bytes(word.try_into().unwrap()) as u64) % MODULUS;
            b = (b + a) % MODULUS;
        }
        assert_eq!(sums(&data), (a, b));
        assert!(!verify(&[0xff; 9]));
    }

    #[test]
    fn unrolled_matches_scalar() {
        // The 4-word weighted step must agree with the plain recurrence.
        let mut data = [0u8; 512];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(97).wrapping_add(11);
        }
        let (s1, s2) = sums(&data);
        let (mut r1, mut r2) = (0u64, 0u64);
        for c in data.chunks_exact(4) {
            r1 += u32::from_le_bytes(c.try_into().unwrap()) as u64;
            r2 += r1;
        }
        assert_eq!((s1, s2), (r1 % MODULUS, r2 % MODULUS));
    }
}
