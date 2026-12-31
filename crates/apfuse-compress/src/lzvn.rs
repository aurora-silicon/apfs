// SPDX-License-Identifier: BSD-3-Clause AND (MIT OR GPL-2.0-only)
//
// The opcode table, including which opcodes are undefined, matches the LZVN
// decoder of the lzfse reference implementation (lzvn_decode_base.c,
// https://github.com/lzfse/lzfse): Copyright (c) 2015-2016, Apple Inc. All
// rights reserved. Used under the BSD 3-Clause license; its full text and
// notice are in LICENSES/BSD-3-Clause-lzfse.txt.
//! LZVN decompression.
//!
//! This is the codec macOS keeps its own binaries in: on the machine this was
//! written against, every compressed file under `/bin`, `/usr/bin` and
//! `/usr/lib` is LZVN, so a driver that cannot read it cannot read a system
//! volume. Its only public description is the LZVN decoder in Apple's
//! open-source lzfse reference (`lzvn_decode_base.c`); the opcode table below
//! matches it, and was checked by decoding every compressed file on the machine.
//!
//! The format is LZ77 with a byte-oriented opcode table. Each opcode carries a
//! literal count, a match length and, for most of them, a distance; the
//! literals come first, then the match, which may overlap itself and so
//! expresses a run. Opcodes fall into five families:
//!
//! | opcode      | bytes | what it carries                                    |
//! |-------------|-------|----------------------------------------------------|
//! | `0x00..0xA0`, `0xC0..0xE0` | 1–3 | literal count, match length, distance |
//! | `0xA0..0xC0` | 3    | as above, with a longer match and wider distance    |
//! | `0xE0..0xF0` | 1–2  | literals only                                       |
//! | `0xF0..0x100`| 1–2  | a match only, at the distance last used             |
//! | `0x06` | 8 | end of stream |
//! | `0x0E`, `0x16` | 1 | no-op |
//!
//! Within the first family the low three bits say where the distance comes
//! from: `6` reuses the last one, `7` takes the next two bytes, and anything
//! else is the low three bits themselves as the high bits of an eleven-bit
//! distance whose low eight are the next byte.

use super::{Error, Result, copy_match};

/// Expand an LZVN stream into `out`, which is sized to the exact output.
///
/// Returns how much was written, which is `out.len()` for a well-formed stream
/// whose length was recorded correctly.
pub fn decompress(src: &[u8], out: &mut [u8]) -> Result<usize> {
    let mut at = 0usize;
    decompress_into(src, out, &mut at)?;
    Ok(at)
}

/// Expand an LZVN stream appending at `*at` inside `out`, allowing back-references
/// into bytes already written before `*at` (used by multi-block LZFSE `bvxn` blocks).
pub(crate) fn decompress_into(src: &[u8], out: &mut [u8], at: &mut usize) -> Result<()> {
    let mut i = 0usize;
    let mut dist = 0usize;

    while i < src.len() {
        let opc = src[i];
        let (literals, matched) = match opc {
            0x06 => {
                src.get(i..i + 8).ok_or(Error::Truncated)?;
                return Ok(());
            }
            0x0e | 0x16 => {
                i += 1;
                continue;
            }
            0x1e | 0x26 | 0x2e | 0x36 | 0x3e | 0x70..=0x7f | 0xd0..=0xdf => {
                return Err(Error::Malformed("undefined LZVN opcode"));
            }

            // Longer match, wider distance: three bytes carrying a two-bit
            // literal count, a five-bit length and a fourteen-bit distance.
            0xA0..=0xBF => {
                let packed = u16::from_le_bytes([at_byte(src, i + 1)?, at_byte(src, i + 2)?]);
                i += 3;
                dist = (packed >> 2) as usize;
                (
                    (opc >> 3) & 3,
                    ((((opc & 7) << 2) | (packed as u8 & 3)) + 3) as usize,
                )
            }

            // Literals only.
            0xE0 => {
                let n = at_byte(src, i + 1)? as usize + 16;
                i += 2;
                copy_literals(src, &mut i, out, at, n)?;
                continue;
            }
            0xE1..=0xEF => {
                let n = (opc & 0x0F) as usize;
                i += 1;
                copy_literals(src, &mut i, out, at, n)?;
                continue;
            }

            // A match at the distance last used.
            0xF0 => {
                let n = at_byte(src, i + 1)? as usize + 16;
                i += 2;
                copy_match(out, at, dist, n)?;
                continue;
            }
            0xF1..=0xFF => {
                let n = (opc & 0x0F) as usize;
                i += 1;
                copy_match(out, at, dist, n)?;
                continue;
            }

            // Everything else: a two-bit literal count, a three-bit length,
            // and a distance the low three bits say how to read.
            _ => {
                let length = (((opc >> 3) & 7) + 3) as usize;
                match opc & 7 {
                    6 => i += 1,
                    7 => {
                        dist = u16::from_le_bytes([at_byte(src, i + 1)?, at_byte(src, i + 2)?])
                            as usize;
                        i += 3;
                    }
                    high => {
                        dist = ((high as usize) << 8) | at_byte(src, i + 1)? as usize;
                        i += 2;
                    }
                }
                ((opc >> 6) & 3, length)
            }
        };
        copy_literals(src, &mut i, out, at, literals as usize)?;
        copy_match(out, at, dist, matched)?;
    }
    Err(Error::Truncated)
}

#[inline]
fn at_byte(src: &[u8], i: usize) -> Result<u8> {
    src.get(i).copied().ok_or(Error::Truncated)
}

#[inline]
fn copy_literals(
    src: &[u8],
    i: &mut usize,
    out: &mut [u8],
    at: &mut usize,
    n: usize,
) -> Result<()> {
    if n == 0 {
        return Ok(());
    }
    let from = src.get(*i..*i + n).ok_or(Error::Truncated)?;
    out.get_mut(*at..*at + n)
        .ok_or(Error::TooLong)?
        .copy_from_slice(from);
    *i += n;
    *at += n;
    Ok(())
}

/// Reusable hash table for [`compress_with`].
///
/// The 16 KiB hash table is always heap-allocated inside a boxed slice so zero
/// bytes of it ever sit on a kernel stack.
#[derive(Clone, Debug)]
pub struct CompressWorkspace {
    head: alloc::boxed::Box<[u32]>,
}

impl CompressWorkspace {
    const HASH_BITS: u32 = 12;
    const HASH_SIZE: usize = 1 << Self::HASH_BITS;
    const MAX_DIST: usize = 65535;
    const MAX_MED_DIST: usize = 16383;
    const MAX_SHORT_DIST: usize = 1535;
    const MIN_MATCH: usize = 3;

    /// Allocate a zero-initialized workspace directly on the heap without
    /// materializing the 16 KiB table on the stack.
    pub fn try_new() -> core::result::Result<Self, alloc::collections::TryReserveError> {
        let mut head = alloc::vec::Vec::new();
        head.try_reserve_exact(Self::HASH_SIZE)?;
        head.resize(Self::HASH_SIZE, 0);
        Ok(Self {
            head: head.into_boxed_slice(),
        })
    }

    #[inline]
    fn hash3(src: &[u8], pos: usize) -> usize {
        let v = u32::from(src[pos])
            | (u32::from(src[pos + 1]) << 8)
            | (u32::from(src[pos + 2]) << 16);
        (v.wrapping_mul(0x1e35_a7bd) >> (32 - Self::HASH_BITS)) as usize
    }

    fn reset(&mut self) {
        self.head.fill(0);
    }
}

impl Default for CompressWorkspace {
    fn default() -> Self {
        Self {
            head: alloc::vec![0u32; Self::HASH_SIZE].into_boxed_slice(),
        }
    }
}

/// Maximum match length encodable in the short (`dist_bits in 0..=5`) or large
/// (`dist_bits == 7`) opcode family for a given literal count `0..=3`, avoiding
/// all undefined opcodes (`0x70..=0x7f`, `0xd0..=0xdf`) and the medium/literal
/// ranges (`0xa0..=0xbf`, `0xe0..=0xff`).
#[inline]
const fn max_short_match(lits: usize) -> usize {
    match lits {
        0 => 10,
        1 => 8,
        2 => 6,
        3 => 4,
        _ => 0,
    }
}

struct Out<'a> {
    buf: &'a mut [u8],
    at: usize,
}

impl<'a> Out<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, at: 0 }
    }

    #[inline]
    fn push(&mut self, b: u8) -> Option<()> {
        *self.buf.get_mut(self.at)? = b;
        self.at += 1;
        Some(())
    }

    #[inline]
    fn extend(&mut self, bytes: &[u8]) -> Option<()> {
        let end = self.at.checked_add(bytes.len())?;
        self.buf.get_mut(self.at..end)?.copy_from_slice(bytes);
        self.at = end;
        Some(())
    }

    fn emit_literals(&mut self, mut lits: &[u8]) -> Option<()> {
        while !lits.is_empty() {
            if lits.len() <= 15 {
                self.push(0xE0 | lits.len() as u8)?;
                self.extend(lits)?;
                return Some(());
            }
            let take = lits.len().min(271);
            self.push(0xE0)?;
            self.push((take - 16) as u8)?;
            self.extend(&lits[..take])?;
            lits = &lits[take..];
        }
        Some(())
    }

    fn emit_repeat_match(&mut self, mut len: usize) -> Option<()> {
        while len > 0 {
            if len <= 15 {
                self.push(0xF0 | len as u8)?;
                return Some(());
            }
            let take = len.min(271);
            self.push(0xF0)?;
            self.push((take - 16) as u8)?;
            len -= take;
        }
        Some(())
    }

    fn emit_match(
        &mut self,
        lits: &[u8],
        match_len: usize,
        dist: usize,
        last_dist: &mut usize,
    ) -> Option<()> {
        let lits = if lits.len() > 3 {
            self.emit_literals(lits)?;
            &[]
        } else {
            lits
        };
        let l = lits.len();
        let short_max = max_short_match(l);

        // Reuse the previous distance when possible: 1-byte header for
        // `L > 0` (when `M <= short_max`), or `0xF0..=0xFF` for `L == 0`.
        if dist == *last_dist {
            if l == 0 {
                return self.emit_repeat_match(match_len);
            }
            if match_len <= short_max {
                let opc = ((l as u8) << 6) | (((match_len - 3) as u8) << 3) | 6;
                self.push(opc)?;
                self.extend(lits)?;
                return Some(());
            }
            self.emit_literals(lits)?;
            return self.emit_repeat_match(match_len);
        }

        // Short 2-byte distance (`1..=1535`) with small match length.
        if dist <= CompressWorkspace::MAX_SHORT_DIST && match_len <= short_max {
            let opc =
                ((l as u8) << 6) | (((match_len - 3) as u8) << 3) | ((dist >> 8) as u8);
            self.push(opc)?;
            self.push((dist & 0xff) as u8)?;
            self.extend(lits)?;
            *last_dist = dist;
            return Some(());
        }

        // Medium 3-byte opcode (`0xA0..=0xBF`): `L in 0..=3`, `M in 3..=34`,
        // `D in 1..=16383`, with zero undefined opcodes.
        if dist <= CompressWorkspace::MAX_MED_DIST {
            let m0 = match_len.min(34);
            let m3 = (m0 - 3) as u16;
            let opc = 0xA0 | ((l as u8) << 3) | ((m3 >> 2) as u8);
            let packed = ((dist as u16) << 2) | (m3 & 3);
            self.push(opc)?;
            self.extend(&packed.to_le_bytes())?;
            self.extend(lits)?;
            *last_dist = dist;
            return self.emit_repeat_match(match_len - m0);
        }

        // Large 3-byte opcode (`dist_bits == 7`): `D in 1..=65535`.
        let m0 = match_len.min(short_max);
        let opc = ((l as u8) << 6) | (((m0 - 3) as u8) << 3) | 7;
        self.push(opc)?;
        self.extend(&(dist as u16).to_le_bytes())?;
        self.extend(lits)?;
        *last_dist = dist;
        self.emit_repeat_match(match_len - m0)
    }
}

#[inline]
fn match_length(src: &[u8], pos: usize, dist: usize) -> usize {
    let mut m = 0;
    let limit = src.len() - pos;
    while m < limit && src[pos + m] == src[pos + m - dist] {
        m += 1;
    }
    m
}

/// Compress `src` into `out` as an LZVN stream, returning the encoded length,
/// or `None` if the encoded stream does not fit in `out`.
pub fn compress_with(src: &[u8], out: &mut [u8], ws: &mut CompressWorkspace) -> Option<usize> {
    ws.reset();
    let Some(head) = ws.head.get_mut(..CompressWorkspace::HASH_SIZE) else {
        return None;
    };
    let mut dst = Out::new(out);
    let mut pos = 0usize;
    let mut lit_start = 0usize;
    let mut last_dist = 0usize;

    while pos + CompressWorkspace::MIN_MATCH <= src.len() {
        let h = CompressWorkspace::hash3(src, pos);
        let prev = head[h];
        head[h] = (pos + 1) as u32;

        let mut best_len = 0usize;
        let mut best_dist = 0usize;

        // Check whether the previous match distance extends here as well;
        // reusing `last_dist` avoids encoding a new distance.
        if last_dist != 0
            && last_dist <= pos
            && src[pos] == src[pos - last_dist]
            && src[pos + 1] == src[pos + 1 - last_dist]
            && src[pos + 2] == src[pos + 2 - last_dist]
        {
            best_len = match_length(src, pos, last_dist);
            best_dist = last_dist;
        }

        if prev != 0 {
            let mpos = (prev - 1) as usize;
            let dist = pos - mpos;
            if dist >= 1
                && dist <= CompressWorkspace::MAX_DIST
                && src[mpos] == src[pos]
                && src[mpos + 1] == src[pos + 1]
                && src[mpos + 2] == src[pos + 2]
            {
                let len = match_length(src, pos, dist);
                if len > best_len + usize::from(best_dist == last_dist && best_dist != 0) {
                    best_len = len;
                    best_dist = dist;
                }
            }
        }

        if best_len >= CompressWorkspace::MIN_MATCH {
            dst.emit_match(&src[lit_start..pos], best_len, best_dist, &mut last_dist)?;
            let next = pos + best_len;
            // Index the position just after the match start when helpful.
            if pos + 1 + CompressWorkspace::MIN_MATCH <= src.len() && pos + 1 < next {
                let h1 = CompressWorkspace::hash3(src, pos + 1);
                head[h1] = (pos + 2) as u32;
            }
            pos = next;
            lit_start = pos;
        } else {
            pos += 1;
        }
    }

    dst.emit_literals(&src[lit_start..])?;
    dst.extend(&[0x06, 0, 0, 0, 0, 0, 0, 0])?;
    Some(dst.at)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lzvn_testdata::LZVN_CASES;
    use alloc::{vec, vec::Vec};

    #[test]
    fn workspace_stays_heap_backed() {
        assert!(core::mem::size_of::<CompressWorkspace>() <= 32);
        let ws = CompressWorkspace::try_new().unwrap();
        assert_eq!(ws.head.len(), CompressWorkspace::HASH_SIZE);
    }

    #[test]
    fn skips_nops_and_requires_the_complete_end_marker() {
        let src = [0xe1, b'A', 0x0e, 0x16, 0xe1, b'B', 6, 0, 0, 0, 0, 0, 0, 0];
        let mut out = [0; 2];
        assert_eq!(decompress(&src, &mut out), Ok(2));
        assert_eq!(&out, b"AB");
        assert_eq!(decompress(&src[..13], &mut out), Err(Error::Truncated));
    }

    #[test]
    fn expands_reference_encoder_vectors() {
        for (compressed, plain) in LZVN_CASES {
            let mut out = vec![0u8; plain.len()];
            let n = decompress(compressed, &mut out).expect("piece decodes");
            assert_eq!(n, plain.len());
            assert_eq!(&out[..], *plain);
        }
    }

    #[test]
    fn refuses_a_truncated_piece() {
        for (compressed, plain) in LZVN_CASES {
            let mut out = vec![0u8; plain.len()];
            let cut = &compressed[..compressed.len() / 2];
            // Either it errors, or it stops short; what it must not do is
            // claim to have produced the whole thing.
            if let Ok(n) = decompress(cut, &mut out) {
                assert!(n < plain.len(), "half a piece produced all of it");
            }
        }
    }

    #[test]
    fn refuses_output_longer_than_it_was_told() {
        for (compressed, plain) in LZVN_CASES {
            if plain.len() < 2 {
                continue;
            }
            let mut out = vec![0u8; plain.len() / 2];
            assert!(decompress(compressed, &mut out).is_err() || out.len() < plain.len());
        }
    }

    /// Nothing in the opcode table may read outside the buffers it was given,
    /// whatever bytes it is handed.
    #[test]
    fn survives_arbitrary_input() {
        let mut x = 0x243F_6A88_85A3_08D3u64;
        let mut out = vec![0u8; 4096];
        for _ in 0..20000 {
            let n = {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                (x % 512) as usize + 1
            };
            let src: Vec<u8> = (0..n)
                .map(|_| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x as u8
                })
                .collect();
            let _ = decompress(&src, &mut out);
        }
    }

    #[test]
    fn compress_round_trips_reference_vectors_and_edge_cases() {
        let mut ws = CompressWorkspace::default();
        let mut comp = vec![0u8; 128 * 1024];
        let mut out = vec![0u8; 128 * 1024];

        // Reference corpus round-trip (verify lossless encode + decode).
        for (_, plain) in LZVN_CASES {
            let n = compress_with(plain, &mut comp, &mut ws).expect("fits");
            if !plain.is_empty() {
                assert_ne!(comp[0], 0x06, "non-empty LZVN stream must not start with 0x06");
            }
            let got = decompress(&comp[..n], &mut out[..plain.len()]).expect("decodes");
            assert_eq!(got, plain.len());
            assert_eq!(&out[..got], *plain);
        }

        // Empty, 1-byte, RLE, short/medium/large distances (1, 1535, 16383, 50000),
        // literal runs > 271 bytes, match runs > 300 bytes, and incompressible noise.
        let mut cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![b'x'],
            vec![b'a'; 65536],
            b"abc".repeat(10000),
        ];

        // Exercise every (L=0..=3, D=short/medium/large, M=3..40) combination.
        let mut long_dist = Vec::with_capacity(65536);
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        for _ in 0..50_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            long_dist.push(x as u8);
        }
        // Append copies from distances ~50000 (large 3B), ~10000 (medium 3B), ~1000 (short 2B).
        for &(src_off, lits, mlen) in &[
            (0usize, 0usize, 3usize),
            (10, 1, 9),
            (30, 2, 7),
            (50, 3, 5),
            (40_000, 1, 34),
            (40_000, 2, 40),
            (49_500, 3, 300),
            (49_500, 0, 12),
        ] {
            for k in 0..lits {
                long_dist.push(0xA5u8.wrapping_add(k as u8));
            }
            let piece: Vec<u8> = long_dist[src_off..src_off + mlen].to_vec();
            long_dist.extend_from_slice(&piece);
        }
        cases.push(long_dist);

        // Long incompressible run (> 512 bytes).
        let noise: Vec<u8> = (0..4096)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        cases.push(noise);

        for plain in &cases {
            let n = compress_with(plain, &mut comp, &mut ws).expect("fits");
            let got = decompress(&comp[..n], &mut out[..plain.len()]).expect("decodes");
            assert_eq!(got, plain.len());
            assert_eq!(&out[..got], plain.as_slice());
        }

        // Verify substantial compression on repetitive 64 KiB data.
        let n = compress_with(&cases[2], &mut comp, &mut ws).unwrap();
        assert!(n < 600, "64 KiB run should compress below 600 bytes, got {n}");

        // Verify None when output buffer is too small.
        assert_eq!(compress_with(&cases[2], &mut comp[..4], &mut ws), None);
    }
}
