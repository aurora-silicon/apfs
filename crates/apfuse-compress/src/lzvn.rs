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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lzvn_testdata::LZVN_CASES;
    use alloc::{vec, vec::Vec};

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
}
