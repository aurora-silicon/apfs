// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Freestanding `no_std` LZBITMAP (`ZBM\x09`) decompressor for APFS `decmpfs`
//! compression kinds 13 (inline) and 14 (resource fork).
//!
//! An LZBITMAP stream starts with the 4-byte magic `ZBM\x09` followed by a
//! sequence of chunks up to a 6-byte terminator whose decompressed length is
//! zero. Each chunk holds up to 32 KiB of uncompressed data:
//!
//! - Uncompressed chunks have `len == decmp_len + 6` and carry raw bytes
//!   immediately after the 6-byte header.
//! - Compressed chunks begin with a 15-byte header giving the chunk length,
//!   decompressed length, and three 24-bit offsets (`meta_off_1`, `meta_off_2`,
//!   `meta_off_3`) into the chunk:
//!   - `[15..]` holds literal bytes;
//!   - `meta_off_1` holds 1- or 2-byte little-endian backward match periods;
//!   - `meta_off_2` holds ad-hoc 8-bit bitmaps;
//!   - `meta_off_3` holds a stream of 4-bit control nibbles (low nibble first);
//!   - the final 17 bytes hold twelve 10-bit descriptors packed LSB-first
//!     (8-bit literal/match bitmap + 2-bit period byte count in `0..=2`).
//!
//! Each control nibble selects either an ad-hoc bitmap (`0..=2`, with the
//! nibble itself as the period byte count), one of the 12 table descriptors
//! (`3..=14`), or introduces a repetition count (`15`, starting at 4 and
//! summing each following nibble until a nibble other than `15` appears).
//! For each bit `0..8` of a bitmap, `1` copies the next literal byte and `0`
//! copies from `period` bytes earlier in the output stream (which may reach
//! back into earlier chunks).

use super::{Error, Result};

const MAGIC: &[u8; 4] = b"ZBM\x09";
const COMMON_HDR_LEN: usize = 6;
const CMP_HDR_LEN: usize = 15;
const MAX_CHUNK_OUTPUT: usize = 0x8000;
const BITMAP_TABLE_COUNT: usize = 12;
const BITMAP_TRAILER_LEN: usize = 17;
const BITMAP_BASE: u8 = 3;
const MAX_PERIOD_BYTES: u8 = 2;
const REPEAT_NIBBLE: u8 = 0x0f;

#[derive(Clone, Copy, Default)]
struct Descriptor {
    bitmap: u8,
    period_bytes: u8,
}

#[inline]
fn read_u24_le(buf: &[u8], off: usize) -> Result<usize> {
    let bytes = buf.get(off..off + 3).ok_or(Error::Truncated)?;
    Ok(bytes[0] as usize | ((bytes[1] as usize) << 8) | ((bytes[2] as usize) << 16))
}

struct NibbleStream<'a> {
    buf: &'a [u8],
    byte: usize,
    high: bool,
}

impl<'a> NibbleStream<'a> {
    fn new(buf: &'a [u8], start: usize) -> Self {
        Self {
            buf,
            byte: start,
            high: false,
        }
    }

    #[inline]
    fn peek(&self) -> Option<u8> {
        let b = *self.buf.get(self.byte)?;
        Some(if self.high { b >> 4 } else { b & 0x0f })
    }

    #[inline]
    fn next(&mut self) -> Result<u8> {
        let b = *self.buf.get(self.byte).ok_or(Error::Truncated)?;
        if !self.high {
            self.high = true;
            Ok(b & 0x0f)
        } else {
            self.high = false;
            self.byte += 1;
            Ok(b >> 4)
        }
    }
}

fn parse_descriptor_table(trailer: &[u8]) -> Result<[Descriptor; BITMAP_TABLE_COUNT]> {
    if trailer.len() < BITMAP_TRAILER_LEN {
        return Err(Error::Truncated);
    }
    let mut table = [Descriptor::default(); BITMAP_TABLE_COUNT];
    for (i, slot) in table.iter_mut().enumerate() {
        let bit_pos = i * 10;
        let byte_idx = bit_pos / 8;
        let bit_off = bit_pos % 8;
        // Max bit_pos is 110 -> byte_idx = 13, byte_idx + 2 = 15 < 17.
        let word = u32::from(trailer[byte_idx])
            | (u32::from(trailer[byte_idx + 1]) << 8)
            | (u32::from(trailer[byte_idx + 2]) << 16);
        let entry = (word >> bit_off) & 0x3ff;
        let period_bytes = ((entry >> 8) & 0x3) as u8;
        if period_bytes > MAX_PERIOD_BYTES {
            return Err(Error::Malformed("invalid LZBITMAP period byte count"));
        }
        *slot = Descriptor {
            bitmap: (entry & 0xff) as u8,
            period_bytes,
        };
    }
    Ok(table)
}

fn decode_compressed_chunk(
    chunk: &[u8],
    decmp_len: usize,
    out: &mut [u8],
    out_base: usize,
) -> Result<()> {
    if chunk.len() < CMP_HDR_LEN + BITMAP_TRAILER_LEN {
        return Err(Error::Malformed("truncated LZBITMAP compressed chunk"));
    }
    let meta_off_1 = read_u24_le(chunk, 6)?;
    let meta_off_2 = read_u24_le(chunk, 9)?;
    let meta_off_3 = read_u24_le(chunk, 12)?;
    if meta_off_1 < CMP_HDR_LEN
        || meta_off_2 < CMP_HDR_LEN
        || meta_off_3 < CMP_HDR_LEN
        || meta_off_1 >= chunk.len()
        || meta_off_2 >= chunk.len()
        || meta_off_3 >= chunk.len()
    {
        return Err(Error::Malformed("LZBITMAP metadata offset out of bounds"));
    }

    let table = parse_descriptor_table(&chunk[chunk.len() - BITMAP_TRAILER_LEN..])?;

    let mut data_pos = CMP_HDR_LEN;
    let mut m1 = meta_off_1;
    let mut m2 = meta_off_2;
    let mut m3 = NibbleStream::new(chunk, meta_off_3);
    let mut period: usize = 8;
    let mut written: usize = 0;

    while written < decmp_len {
        let bmp_num = m3.next()?;
        if bmp_num == REPEAT_NIBBLE {
            return Err(Error::Malformed("unexpected LZBITMAP repeat marker"));
        }

        // Only check for a following repeat sequence when more than 8 bytes
        // remain; otherwise trailing nibble padding or descriptor bits could be
        // misread as a repeat count.
        let repeat = if decmp_len - written > 8 && m3.peek() == Some(REPEAT_NIBBLE) {
            let _ = m3.next()?;
            let mut total: usize = 4;
            loop {
                let n = m3.next()?;
                total = total
                    .checked_add(usize::from(n))
                    .ok_or(Error::Malformed("LZBITMAP repeat count overflow"))?;
                if n != REPEAT_NIBBLE {
                    break;
                }
            }
            let max_groups = (decmp_len - written).div_ceil(8);
            if total > max_groups {
                return Err(Error::Malformed("LZBITMAP repeat past chunk end"));
            }
            total
        } else {
            1
        };

        for _ in 0..repeat {
            let desc = if bmp_num >= BITMAP_BASE {
                table[usize::from(bmp_num - BITMAP_BASE)]
            } else {
                let bitmap = *chunk.get(m2).ok_or(Error::Truncated)?;
                m2 += 1;
                Descriptor {
                    bitmap,
                    period_bytes: bmp_num,
                }
            };

            if desc.period_bytes != 0 {
                let mut p: usize = 0;
                for shift in 0..usize::from(desc.period_bytes) {
                    let b = *chunk.get(m1).ok_or(Error::Truncated)?;
                    m1 += 1;
                    p |= usize::from(b) << (shift * 8);
                }
                period = p;
            }
            if period == 0 {
                return Err(Error::Malformed("zero LZBITMAP match period"));
            }

            let step = (decmp_len - written).min(8);
            for bit in 0..step {
                let dst_idx = out_base + written;
                if (desc.bitmap >> bit) & 1 != 0 {
                    let lit = *chunk.get(data_pos).ok_or(Error::Truncated)?;
                    data_pos += 1;
                    out[dst_idx] = lit;
                } else {
                    if dst_idx < period {
                        return Err(Error::Malformed("LZBITMAP match before start of output"));
                    }
                    out[dst_idx] = out[dst_idx - period];
                }
                written += 1;
            }
        }
    }

    Ok(())
}

/// Expand an LZBITMAP (`ZBM\x09`) stream into `out`, returning the number of
/// decompressed bytes produced.
pub fn decompress(src: &[u8], out: &mut [u8]) -> Result<usize> {
    if src.len() < MAGIC.len() {
        return Err(Error::Truncated);
    }
    if &src[..MAGIC.len()] != MAGIC {
        return Err(Error::Malformed("bad LZBITMAP magic"));
    }

    let mut pos = MAGIC.len();
    let mut out_pos = 0usize;

    loop {
        if src.len() - pos < COMMON_HDR_LEN {
            return Err(Error::Truncated);
        }
        let chunk_len = read_u24_le(src, pos)?;
        let decmp_len = read_u24_le(src, pos + 3)?;

        if chunk_len < COMMON_HDR_LEN {
            return Err(Error::Malformed("short LZBITMAP chunk length"));
        }
        if chunk_len > src.len() - pos {
            return Err(Error::Truncated);
        }
        if decmp_len > MAX_CHUNK_OUTPUT {
            return Err(Error::Malformed("LZBITMAP chunk exceeds 32 KiB"));
        }

        let end_out = out_pos.checked_add(decmp_len).ok_or(Error::TooLong)?;
        if end_out > out.len() {
            return Err(Error::TooLong);
        }

        let chunk = &src[pos..pos + chunk_len];
        pos += chunk_len;

        if decmp_len == 0 {
            if chunk_len != COMMON_HDR_LEN {
                return Err(Error::Malformed("malformed LZBITMAP terminating chunk"));
            }
            return Ok(out_pos);
        }

        if chunk_len == decmp_len + COMMON_HDR_LEN {
            out[out_pos..end_out].copy_from_slice(&chunk[COMMON_HDR_LEN..]);
        } else {
            decode_compressed_chunk(chunk, decmp_len, out, out_pos)?;
        }
        out_pos = end_out;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    fn push_u24(dst: &mut Vec<u8>, v: usize) {
        dst.push((v & 0xff) as u8);
        dst.push(((v >> 8) & 0xff) as u8);
        dst.push(((v >> 16) & 0xff) as u8);
    }

    fn encode_trailer(descs: &[Descriptor; BITMAP_TABLE_COUNT]) -> [u8; BITMAP_TRAILER_LEN] {
        let mut trailer = [0u8; BITMAP_TRAILER_LEN];
        for (i, d) in descs.iter().enumerate() {
            let entry = u32::from(d.bitmap) | (u32::from(d.period_bytes) << 8);
            let bit_pos = i * 10;
            let byte_idx = bit_pos / 8;
            let bit_off = bit_pos % 8;
            let shifted = entry << bit_off;
            trailer[byte_idx] |= (shifted & 0xff) as u8;
            trailer[byte_idx + 1] |= ((shifted >> 8) & 0xff) as u8;
            trailer[byte_idx + 2] |= ((shifted >> 16) & 0xff) as u8;
        }
        trailer
    }

    fn pack_nibbles(nibbles: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for pair in nibbles.chunks(2) {
            let lo = pair[0] & 0x0f;
            let hi = pair.get(1).copied().unwrap_or(0) & 0x0f;
            out.push(lo | (hi << 4));
        }
        out
    }

    fn build_compressed_chunk(
        decmp_len: usize,
        literals: &[u8],
        meta1: &[u8],
        meta2: &[u8],
        nibbles: &[u8],
        descs: &[Descriptor; BITMAP_TABLE_COUNT],
    ) -> Vec<u8> {
        let meta3 = pack_nibbles(nibbles);
        let trailer = encode_trailer(descs);
        let off1 = CMP_HDR_LEN + literals.len();
        let off2 = off1 + meta1.len();
        let off3 = off2 + meta2.len();
        let total_len = off3 + meta3.len() + trailer.len();

        let mut chunk = Vec::with_capacity(total_len);
        push_u24(&mut chunk, total_len);
        push_u24(&mut chunk, decmp_len);
        push_u24(&mut chunk, off1);
        push_u24(&mut chunk, off2);
        push_u24(&mut chunk, off3);
        chunk.extend_from_slice(literals);
        chunk.extend_from_slice(meta1);
        chunk.extend_from_slice(meta2);
        chunk.extend_from_slice(&meta3);
        chunk.extend_from_slice(&trailer);
        chunk
    }

    fn append_terminator(stream: &mut Vec<u8>) {
        push_u24(stream, COMMON_HDR_LEN);
        push_u24(stream, 0);
    }

    #[test]
    fn empty_stream_and_uncompressed_chunk() {
        let mut empty = MAGIC.to_vec();
        append_terminator(&mut empty);
        let mut out = [];
        assert_eq!(decompress(&empty, &mut out).unwrap(), 0);

        let payload = b"hello uncompressed lzbitmap chunk!";
        let mut raw = MAGIC.to_vec();
        push_u24(&mut raw, COMMON_HDR_LEN + payload.len());
        push_u24(&mut raw, payload.len());
        raw.extend_from_slice(payload);
        append_terminator(&mut raw);
        let mut dst = vec![0u8; payload.len()];
        assert_eq!(decompress(&raw, &mut dst).unwrap(), payload.len());
        assert_eq!(&dst, payload);
    }

    #[test]
    fn compressed_chunk_table_adhoc_periods_repeats_and_tail() {
        // Build 61 bytes:
        // Group 0 (bytes 0..8): 8 literals "ABCDEFGH" via table slot 0 (nibble 3).
        // Group 1 (bytes 8..16): default period=8, bitmap=0x00 -> "ABCDEFGH" via table slot 1 (nibble 4).
        // Groups 2..6 (5 groups = 40 bytes, bytes 16..56): ad-hoc bitmap 0x01 with 1-byte period=1
        //   Wait: use table slot 2 (bitmap=0x00, period_bytes=0) repeated 5 times (nibble 5, 0xf, 1)
        //   after setting period=1 via ad-hoc nibble 1 (bitmap=0x01 -> literal 'Z', then 7 repeats of 'Z').
        // Let's keep it crystal-clear:
        //   group 0 (8B): nibble 3 (table[0]: bmp=0xff, p=0) -> "ABCDEFGH"
        //   group 1 (8B): nibble 1 (ad-hoc: bmp=0x01, p=1 -> period=1, lit='Z') -> "ZZZZZZZZ"
        //   groups 2..7 (5 groups = 40B): nibble 4 (table[1]: bmp=0x00, p=0) + repeat 5 (0xf, 0x1) -> 40 'Z's
        //   group 7 (5B tail): nibble 2 (ad-hoc: bmp=0x04, p=2 -> period=56, lit='!') ->
        //     bits 0,1 from offset 0,1 ("AB"), bit 2 literal '!', bits 3,4 from offset 3,4 ("DE") -> "AB!DE"
        let mut descs = [Descriptor::default(); BITMAP_TABLE_COUNT];
        descs[0] = Descriptor {
            bitmap: 0xff,
            period_bytes: 0,
        };
        descs[1] = Descriptor {
            bitmap: 0x00,
            period_bytes: 0,
        };
        let literals = b"ABCDEFGHZ!";
        let meta1 = [1u8, 56u8, 0u8]; // 1-byte period 1, then 2-byte LE period 56
        let meta2 = [0x01u8, 0x04u8]; // ad-hoc bitmaps for nibbles 1 and 2
        let nibbles = [3, 1, 4, 0x0f, 1, 2];

        let mut stream = MAGIC.to_vec();
        stream.extend_from_slice(&build_compressed_chunk(
            61, &literals[..], &meta1, &meta2, &nibbles, &descs,
        ));
        append_terminator(&mut stream);

        let mut expected = Vec::new();
        expected.extend_from_slice(b"ABCDEFGH");
        expected.extend_from_slice(&[b'Z'; 48]);
        expected.extend_from_slice(b"AB!DE");
        assert_eq!(expected.len(), 61);

        let mut dst = vec![0u8; 61];
        assert_eq!(decompress(&stream, &mut dst).unwrap(), 61);
        assert_eq!(dst, expected);
    }

    #[test]
    fn cross_chunk_history_and_multi_nibble_repeat() {
        // Chunk 1: 32 KiB uncompressed filled with deterministic bytes.
        let mut c1 = vec![0u8; MAX_CHUNK_OUTPUT];
        for (i, b) in c1.iter_mut().enumerate() {
            *b = (i as u8).wrapping_mul(31).wrapping_add(7);
        }
        // Chunk 2: 200 bytes (25 groups of 8) copied directly from 32 KiB earlier
        // in chunk 1 using 2-byte period = 0x8000 and multi-nibble repeat 25 = 4 + 15 + 6.
        let mut descs = [Descriptor::default(); BITMAP_TABLE_COUNT];
        descs[11] = Descriptor {
            bitmap: 0x00,
            period_bytes: 2,
        };
        descs[10] = Descriptor {
            bitmap: 0x00,
            period_bytes: 0,
        };
        // First group sets period = 0x8000 via table[11] (nibble 14), then 24 groups
        // repeat table[10] (nibble 13) via 0xf, 0xf, 5 (4 + 15 + 5 = 24).
        let meta1 = (MAX_CHUNK_OUTPUT as u16).to_le_bytes();
        let nibbles = [14, 13, 0x0f, 0x0f, 5];

        let mut stream = MAGIC.to_vec();
        push_u24(&mut stream, COMMON_HDR_LEN + c1.len());
        push_u24(&mut stream, c1.len());
        stream.extend_from_slice(&c1);
        stream.extend_from_slice(&build_compressed_chunk(
            200,
            &[],
            &meta1,
            &[],
            &nibbles,
            &descs,
        ));
        append_terminator(&mut stream);

        let mut dst = vec![0u8; MAX_CHUNK_OUTPUT + 200];
        assert_eq!(decompress(&stream, &mut dst).unwrap(), dst.len());
        assert_eq!(&dst[..MAX_CHUNK_OUTPUT], &c1[..]);
        assert_eq!(&dst[MAX_CHUNK_OUTPUT..], &c1[..200]);
    }

    #[test]
    fn rejects_malformed_and_hostile_streams() {
        let mut out = [0u8; 64];
        assert_eq!(decompress(b"ZBM", &mut out), Err(Error::Truncated));
        assert!(matches!(
            decompress(b"ZBM\x08", &mut out),
            Err(Error::Malformed(_))
        ));
        // Missing terminator.
        assert_eq!(decompress(MAGIC, &mut out), Err(Error::Truncated));

        // Period == 0.
        let descs = [Descriptor::default(); BITMAP_TABLE_COUNT];
        let mut bad_period = MAGIC.to_vec();
        bad_period.extend_from_slice(&build_compressed_chunk(
            8,
            &[],
            &[0],
            &[0x00],
            &[1],
            &descs,
        ));
        append_terminator(&mut bad_period);
        assert!(matches!(
            decompress(&bad_period, &mut out),
            Err(Error::Malformed(_))
        ));

        // Match before start of output (initial period 8, bitmap 0x00 at offset 0).
        let mut bad_back = MAGIC.to_vec();
        bad_back.extend_from_slice(&build_compressed_chunk(8, &[], &[], &[0x00], &[0], &descs));
        append_terminator(&mut bad_back);
        assert!(matches!(
            decompress(&bad_back, &mut out),
            Err(Error::Malformed(_))
        ));

        // Invalid descriptor period_bytes == 3.
        let mut bad_desc = [Descriptor::default(); BITMAP_TABLE_COUNT];
        bad_desc[0].period_bytes = 3;
        let mut bad_trailer = MAGIC.to_vec();
        bad_trailer.extend_from_slice(&build_compressed_chunk(
            8,
            b"12345678",
            &[],
            &[],
            &[3],
            &bad_desc,
        ));
        append_terminator(&mut bad_trailer);
        assert!(matches!(
            decompress(&bad_trailer, &mut out),
            Err(Error::Malformed(_))
        ));

        // Repeat past chunk end.
        let mut bad_repeat = MAGIC.to_vec();
        bad_repeat.extend_from_slice(&build_compressed_chunk(
            16,
            b"12345678",
            &[],
            &[0xff],
            &[0, 0x0f, 0], // repeat = 4 > ceil(16/8) = 2
            &descs,
        ));
        append_terminator(&mut bad_repeat);
        assert!(matches!(
            decompress(&bad_repeat, &mut out),
            Err(Error::Malformed(_))
        ));

        // Output buffer too small.
        let mut small_out = [0u8; 4];
        let mut raw = MAGIC.to_vec();
        push_u24(&mut raw, COMMON_HDR_LEN + 8);
        push_u24(&mut raw, 8);
        raw.extend_from_slice(b"12345678");
        append_terminator(&mut raw);
        assert_eq!(decompress(&raw, &mut small_out), Err(Error::TooLong));
    }

    #[test]
    fn survives_arbitrary_input() {
        let mut seed = 0x5a42_4d09_u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 33) as u8
        };
        let mut buf = [0u8; 256];
        let mut out = [0u8; 1024];
        for n in 0..400 {
            let len = (n % 200) + 4;
            buf[..4].copy_from_slice(MAGIC);
            for b in &mut buf[4..len] {
                *b = next();
            }
            let _ = decompress(&buf[..len], &mut out);
        }
    }
}
