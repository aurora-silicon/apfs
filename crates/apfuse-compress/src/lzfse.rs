// SPDX-License-Identifier: BSD-3-Clause AND (MIT OR GPL-2.0-only)
//
// Derived from the lzfse reference implementation,
// https://github.com/lzfse/lzfse: Copyright (c) 2015-2016, Apple Inc.
// All rights reserved. Used under the BSD 3-Clause license; its full text
// and notice are in LICENSES/BSD-3-Clause-lzfse.txt. Changes and the rest
// of this file are MIT OR GPL-2.0-only.
//! LZFSE decompression (Apple's Finite State Entropy + LZ77 codec).
//!
//! Used by APFS `com.apple.decmpfs` compression kinds 11 (inline) and 12
//! (resource fork, 64 KiB chunks). Supports all five LZFSE block formats:
//!
//! - `bvx$` — end of stream
//! - `bvx-` — uncompressed raw block
//! - `bvxn` — LZVN-compressed block
//! - `bvx1` — FSE-compressed block with uncompressed frequency tables
//! - `bvx2` — FSE-compressed block with bit-packed header and VLC frequency tables
//!
//! All decode tables live in [`Workspace`]; literals are decoded lazily four
//! bytes at a time directly into the output buffer so no separate literal
//! staging buffer is required.

use super::{Error, Result, copy_match, lzvn};

const MAGIC_EOS: u32 = u32::from_le_bytes(*b"bvx$");
const MAGIC_RAW: u32 = u32::from_le_bytes(*b"bvx-");
const MAGIC_LZVN: u32 = u32::from_le_bytes(*b"bvxn");
const MAGIC_V1: u32 = u32::from_le_bytes(*b"bvx1");
const MAGIC_V2: u32 = u32::from_le_bytes(*b"bvx2");

const V1_HEADER_LEN: usize = 772;
const V2_PREFIX_LEN: usize = 32;

const MAX_MATCHES_PER_BLOCK: usize = 10_000;
const MAX_LITERALS_PER_BLOCK: usize = 4 * MAX_MATCHES_PER_BLOCK;

const L_STATES: usize = 64;
const M_STATES: usize = 64;
const D_STATES: usize = 256;
const LIT_STATES: usize = 1024;

const L_SYMBOLS: usize = 20;
const M_SYMBOLS: usize = 20;
const D_SYMBOLS: usize = 64;
const LIT_SYMBOLS: usize = 256;
const TOTAL_FREQS: usize = L_SYMBOLS + M_SYMBOLS + D_SYMBOLS + LIT_SYMBOLS;

const L_EXTRA: [u8; L_SYMBOLS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8,
];
const L_BASE: [u32; L_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 20, 28, 60,
];

const M_EXTRA: [u8; M_SYMBOLS] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11,
];
const M_BASE: [u32; M_SYMBOLS] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 24, 56, 312,
];

const D_EXTRA: [u8; D_SYMBOLS] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7,
    8, 8, 8, 8, 9, 9, 9, 9, 10, 10, 10, 10, 11, 11, 11, 11, 12, 12, 12, 12, 13, 13, 13, 13, 14, 14,
    14, 14, 15, 15, 15, 15,
];
const D_BASE: [u32; D_SYMBOLS] = [
    0, 1, 2, 3, 4, 6, 8, 10, 12, 16, 20, 24, 28, 36, 44, 52, 60, 76, 92, 108, 124, 156, 188, 220,
    252, 316, 380, 444, 508, 636, 764, 892, 1020, 1276, 1532, 1788, 2044, 2556, 3068, 3580, 4092,
    5116, 6140, 7164, 8188, 10236, 12284, 14332, 16380, 20476, 24572, 28668, 32764, 40956, 49148,
    57340, 65532, 81916, 98300, 114684, 131068, 163836, 196604, 229372,
];

/// Prefix-code bit widths for `bvx2` frequency-table values indexed by the low 5 bits.
const FREQ_NBITS: [u8; 32] = [
    2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2, 14, 2, 3, 2, 5, 2, 3, 2, 8, 2, 3, 2, 5, 2, 3, 2,
    14,
];

/// Prefix-code base values for `bvx2` frequency-table values (0xff = escape for 8/14-bit codes).
const FREQ_VALUE: [u8; 32] = [
    0, 2, 1, 4, 0, 3, 1, 0xff, 0, 2, 1, 5, 0, 3, 1, 0xff, 0, 2, 1, 6, 0, 3, 1, 0xff, 0, 2, 1, 7, 0,
    3, 1, 0xff,
];

#[derive(Clone, Copy, Debug, Default)]
struct LitEntry {
    k: u8,
    symbol: u8,
    delta: i16,
}

#[derive(Clone, Copy, Debug, Default)]
struct ValueEntry {
    total_bits: u8,
    value_bits: u8,
    delta: i16,
    vbase: u32,
}

/// Reusable FSE decode tables (~7 KiB), intended to live on the heap in callers
/// rather than on a kernel stack.
#[derive(Clone, Debug)]
pub struct Workspace {
    l_table: [ValueEntry; L_STATES],
    m_table: [ValueEntry; M_STATES],
    d_table: [ValueEntry; D_STATES],
    lit_table: [LitEntry; LIT_STATES],
}

impl Default for Workspace {
    fn default() -> Self {
        Self {
            l_table: [ValueEntry::default(); L_STATES],
            m_table: [ValueEntry::default(); M_STATES],
            d_table: [ValueEntry::default(); D_STATES],
            lit_table: [LitEntry::default(); LIT_STATES],
        }
    }
}

/// Expand an LZFSE stream into `out`, allocating tables on the stack.
///
/// Kernel and repeated callers should prefer [`decompress_with`] with a
/// heap-allocated [`Workspace`].
pub fn decompress(src: &[u8], out: &mut [u8]) -> Result<usize> {
    let mut ws = Workspace::default();
    decompress_with(src, out, &mut ws)
}

/// Expand an LZFSE stream into `out`, reusing `ws` for FSE decode tables.
///
/// Returns the number of bytes written (equal to `out.len()` for a well-formed
/// stream whose length matches the caller's expectation).
pub fn decompress_with(src: &[u8], out: &mut [u8], ws: &mut Workspace) -> Result<usize> {
    decode(src, out, ws).map(|(written, _)| written)
}

/// Decode exactly one stream. Reject trailing data and any output length
/// other than the declared size supplied by the enclosing format.
pub fn decompress_exact(src: &[u8], out: &mut [u8]) -> Result<()> {
    let (written, consumed) = decode(src, out, &mut Workspace::default())?;
    if written != out.len() || consumed != src.len() {
        return Err(Error::Malformed("LZFSE stream length mismatch"));
    }
    Ok(())
}

fn decode(src: &[u8], out: &mut [u8], ws: &mut Workspace) -> Result<(usize, usize)> {
    let mut pos = 0usize;
    let mut at = 0usize;

    loop {
        let magic = read_u32(src, pos)?;
        match magic {
            MAGIC_EOS => return Ok((at, pos + 4)),
            MAGIC_RAW => {
                let n_raw = read_u32(src, pos.checked_add(4).ok_or(Error::Truncated)?)? as usize;
                let data_start = pos.checked_add(8).ok_or(Error::Truncated)?;
                let data_end = data_start.checked_add(n_raw).ok_or(Error::Truncated)?;
                let data = src.get(data_start..data_end).ok_or(Error::Truncated)?;
                let dst = out
                    .get_mut(at..at.checked_add(n_raw).ok_or(Error::TooLong)?)
                    .ok_or(Error::TooLong)?;
                dst.copy_from_slice(data);
                at += n_raw;
                pos = data_end;
            }
            MAGIC_LZVN => {
                let n_raw = read_u32(src, pos.checked_add(4).ok_or(Error::Truncated)?)? as usize;
                let n_pay = read_u32(src, pos.checked_add(8).ok_or(Error::Truncated)?)? as usize;
                let end = at.checked_add(n_raw).ok_or(Error::TooLong)?;
                if end > out.len() {
                    return Err(Error::TooLong);
                }
                let pay_start = pos.checked_add(12).ok_or(Error::Truncated)?;
                let pay_end = pay_start.checked_add(n_pay).ok_or(Error::Truncated)?;
                let payload = src.get(pay_start..pay_end).ok_or(Error::Truncated)?;
                let start = at;
                lzvn::decompress_into(payload, &mut out[..end], &mut at)?;
                if at - start != n_raw {
                    return Err(Error::Malformed("LZFSE LZVN block size mismatch"));
                }
                pos = pay_end;
            }
            MAGIC_V1 => {
                let (hdr, freqs) = parse_v1_header(src, pos)?;
                pos = decode_fse_block(src, pos + V1_HEADER_LEN, &hdr, &freqs, out, &mut at, ws)?;
            }
            MAGIC_V2 => {
                let (hdr, freqs, header_size) = parse_v2_header(src, pos)?;
                pos = decode_fse_block(src, pos + header_size, &hdr, &freqs, out, &mut at, ws)?;
            }
            _ => return Err(Error::Malformed("unknown LZFSE block magic")),
        }
    }
}

struct FseHeader {
    n_raw_bytes: usize,
    n_literals: usize,
    n_matches: usize,
    n_literal_payload_bytes: usize,
    n_lmd_payload_bytes: usize,
    literal_bits: i32,
    literal_state: [usize; 4],
    lmd_bits: i32,
    l_state: usize,
    m_state: usize,
    d_state: usize,
}

fn parse_v1_header(src: &[u8], pos: usize) -> Result<(FseHeader, [u16; TOTAL_FREQS])> {
    let h = src
        .get(pos..pos + V1_HEADER_LEN)
        .ok_or(Error::Truncated)?;
    let n_raw_bytes = read_u32(h, 4)? as usize;
    let n_payload_bytes = read_u32(h, 8)? as usize;
    let n_literals = read_u32(h, 12)? as usize;
    let n_matches = read_u32(h, 16)? as usize;
    let n_literal_payload_bytes = read_u32(h, 20)? as usize;
    let n_lmd_payload_bytes = read_u32(h, 24)? as usize;
    if n_literal_payload_bytes.checked_add(n_lmd_payload_bytes) != Some(n_payload_bytes) {
        return Err(Error::Malformed("LZFSE v1 payload length mismatch"));
    }
    let literal_bits = i32::from_le_bytes(h[28..32].try_into().unwrap());
    let literal_state = [
        read_u16(h, 32)? as usize,
        read_u16(h, 34)? as usize,
        read_u16(h, 36)? as usize,
        read_u16(h, 38)? as usize,
    ];
    let lmd_bits = i32::from_le_bytes(h[40..44].try_into().unwrap());
    let l_state = read_u16(h, 44)? as usize;
    let m_state = read_u16(h, 46)? as usize;
    let d_state = read_u16(h, 48)? as usize;

    let mut freqs = [0u16; TOTAL_FREQS];
    for (i, slot) in freqs.iter_mut().enumerate() {
        *slot = read_u16(h, 50 + i * 2)?;
    }

    let hdr = FseHeader {
        n_raw_bytes,
        n_literals,
        n_matches,
        n_literal_payload_bytes,
        n_lmd_payload_bytes,
        literal_bits,
        literal_state,
        lmd_bits,
        l_state,
        m_state,
        d_state,
    };
    validate_fse_header(&hdr)?;
    Ok((hdr, freqs))
}

fn parse_v2_header(src: &[u8], pos: usize) -> Result<(FseHeader, [u16; TOTAL_FREQS], usize)> {
    let prefix = src
        .get(pos..pos + V2_PREFIX_LEN)
        .ok_or(Error::Truncated)?;
    let n_raw_bytes = read_u32(prefix, 4)? as usize;
    let p0 = u64::from_le_bytes(prefix[8..16].try_into().unwrap());
    let p1 = u64::from_le_bytes(prefix[16..24].try_into().unwrap());
    let p2 = u64::from_le_bytes(prefix[24..32].try_into().unwrap());

    let n_literals = field(p0, 0, 20) as usize;
    let n_literal_payload_bytes = field(p0, 20, 20) as usize;
    let n_matches = field(p0, 40, 20) as usize;
    let literal_bits = field(p0, 60, 3) as i32 - 7;

    let literal_state = [
        field(p1, 0, 10) as usize,
        field(p1, 10, 10) as usize,
        field(p1, 20, 10) as usize,
        field(p1, 30, 10) as usize,
    ];
    let n_lmd_payload_bytes = field(p1, 40, 20) as usize;
    let lmd_bits = field(p1, 60, 3) as i32 - 7;

    let header_size = field(p2, 0, 32) as usize;
    let l_state = field(p2, 32, 10) as usize;
    let m_state = field(p2, 42, 10) as usize;
    let d_state = field(p2, 52, 10) as usize;

    if header_size < V2_PREFIX_LEN {
        return Err(Error::Malformed("LZFSE v2 header too small"));
    }
    let freq_bytes = src
        .get(pos + V2_PREFIX_LEN..pos.checked_add(header_size).ok_or(Error::Truncated)?)
        .ok_or(Error::Truncated)?;

    let mut freqs = [0u16; TOTAL_FREQS];
    decode_v2_freqs(freq_bytes, &mut freqs)?;

    let hdr = FseHeader {
        n_raw_bytes,
        n_literals,
        n_matches,
        n_literal_payload_bytes,
        n_lmd_payload_bytes,
        literal_bits,
        literal_state,
        lmd_bits,
        l_state,
        m_state,
        d_state,
    };
    validate_fse_header(&hdr)?;
    Ok((hdr, freqs, header_size))
}

fn validate_fse_header(hdr: &FseHeader) -> Result<()> {
    if hdr.n_literals > MAX_LITERALS_PER_BLOCK {
        return Err(Error::Malformed("LZFSE literal count exceeds block limit"));
    }
    if hdr.n_matches > MAX_MATCHES_PER_BLOCK {
        return Err(Error::Malformed("LZFSE match count exceeds block limit"));
    }
    if hdr.n_literals % 4 != 0 {
        return Err(Error::Malformed("LZFSE literal count not a multiple of 4"));
    }
    if !(-7..=0).contains(&hdr.literal_bits) || !(-7..=0).contains(&hdr.lmd_bits) {
        return Err(Error::Malformed("invalid LZFSE bitstream bit count"));
    }
    if hdr.literal_state.iter().any(|&s| s >= LIT_STATES)
        || hdr.l_state >= L_STATES
        || hdr.m_state >= M_STATES
        || hdr.d_state >= D_STATES
    {
        return Err(Error::Malformed("invalid LZFSE initial FSE state"));
    }
    Ok(())
}

fn decode_v2_freqs(src: &[u8], out: &mut [u16; TOTAL_FREQS]) -> Result<()> {
    let mut acc = 0u32;
    let mut nbits = 0u32;
    let mut pos = 0usize;

    for slot in out.iter_mut() {
        while nbits < 14 && pos < src.len() {
            acc |= u32::from(src[pos]) << nbits;
            nbits += 8;
            pos += 1;
        }
        let idx = (acc & 0x1f) as usize;
        let k = u32::from(FREQ_NBITS[idx]);
        if nbits < k {
            return Err(Error::Truncated);
        }
        let v = match k {
            8 => 8 + ((acc >> 4) & 0x0f),
            14 => 24 + ((acc >> 4) & 0x3ff),
            _ => u32::from(FREQ_VALUE[idx]),
        };
        acc >>= k;
        nbits -= k;
        *slot = v as u16;
    }
    Ok(())
}

fn decode_fse_block(
    src: &[u8],
    payload_pos: usize,
    hdr: &FseHeader,
    freqs: &[u16; TOTAL_FREQS],
    out: &mut [u8],
    at: &mut usize,
    ws: &mut Workspace,
) -> Result<usize> {
    let block_end = at.checked_add(hdr.n_raw_bytes).ok_or(Error::TooLong)?;
    if block_end > out.len() {
        return Err(Error::TooLong);
    }

    let lit_end = payload_pos
        .checked_add(hdr.n_literal_payload_bytes)
        .ok_or(Error::Truncated)?;
    let lmd_end = lit_end
        .checked_add(hdr.n_lmd_payload_bytes)
        .ok_or(Error::Truncated)?;
    let lit_payload = src.get(payload_pos..lit_end).ok_or(Error::Truncated)?;
    let lmd_payload = src.get(lit_end..lmd_end).ok_or(Error::Truncated)?;

    init_value_table(&freqs[0..20], &L_EXTRA, &L_BASE, &mut ws.l_table)?;
    init_value_table(&freqs[20..40], &M_EXTRA, &M_BASE, &mut ws.m_table)?;
    init_value_table(&freqs[40..104], &D_EXTRA, &D_BASE, &mut ws.d_table)?;
    init_lit_table(&freqs[104..360], &mut ws.lit_table)?;

    let mut lits = LiteralStream::new(lit_payload, hdr.literal_bits, hdr.literal_state, hdr.n_literals, &ws.lit_table)?;
    let mut lmd = BackBits::new(lmd_payload, hdr.lmd_bits)?;

    let mut l_state = hdr.l_state;
    let mut m_state = hdr.m_state;
    let mut d_state = hdr.d_state;
    let mut prev_d = 0usize;
    let block_start = *at;

    for _ in 0..hdr.n_matches {
        lmd.flush();

        let l = decode_value(&mut l_state, &ws.l_table, &mut lmd)? as usize;
        let m = decode_value(&mut m_state, &ws.m_table, &mut lmd)? as usize;
        let d = decode_value(&mut d_state, &ws.d_table, &mut lmd)? as usize;
        if d != 0 {
            prev_d = d;
        }

        lits.copy_into(&mut out[..block_end], at, l)?;
        if m > 0 {
            copy_match(&mut out[..block_end], at, prev_d, m)?;
        }
    }

    if *at - block_start != hdr.n_raw_bytes {
        return Err(Error::Malformed("LZFSE FSE block size mismatch"));
    }
    Ok(lmd_end)
}

fn init_lit_table(freqs: &[u16], table: &mut [LitEntry; LIT_STATES]) -> Result<()> {
    let sum: u32 = freqs.iter().map(|&f| u32::from(f)).sum();
    if sum != LIT_STATES as u32 {
        return Err(Error::Malformed("LZFSE literal frequency sum mismatch"));
    }
    let n_log2 = LIT_STATES.trailing_zeros();
    let mut idx = 0usize;
    for (sym, &freq) in freqs.iter().enumerate() {
        let f = usize::from(freq);
        if f == 0 {
            continue;
        }
        let k = n_log2 - (15 - freq.leading_zeros());
        let j0 = ((2 * LIT_STATES) >> k) - f;
        for j in 0..f {
            let entry = if j < j0 {
                LitEntry {
                    k: k as u8,
                    symbol: sym as u8,
                    delta: (((f + j) << k) as i32 - LIT_STATES as i32) as i16,
                }
            } else {
                LitEntry {
                    k: (k - 1) as u8,
                    symbol: sym as u8,
                    delta: ((j - j0) << (k - 1)) as i16,
                }
            };
            table[idx] = entry;
            idx += 1;
        }
    }
    Ok(())
}

fn init_value_table<const N: usize>(
    freqs: &[u16],
    extra: &[u8],
    base: &[u32],
    table: &mut [ValueEntry; N],
) -> Result<()> {
    let sum: u32 = freqs.iter().map(|&f| u32::from(f)).sum();
    if sum != N as u32 {
        return Err(Error::Malformed("LZFSE LMD frequency sum mismatch"));
    }
    let n_log2 = N.trailing_zeros();
    let mut idx = 0usize;
    for (sym, &freq) in freqs.iter().enumerate() {
        let f = usize::from(freq);
        if f == 0 {
            continue;
        }
        let k = n_log2 - (15 - freq.leading_zeros());
        let j0 = ((2 * N) >> k) - f;
        let vb = extra[sym];
        let vbase = base[sym];
        for j in 0..f {
            let entry = if j < j0 {
                ValueEntry {
                    total_bits: k as u8 + vb,
                    value_bits: vb,
                    delta: (((f + j) << k) as i32 - N as i32) as i16,
                    vbase,
                }
            } else {
                ValueEntry {
                    total_bits: (k - 1) as u8 + vb,
                    value_bits: vb,
                    delta: ((j - j0) << (k - 1)) as i16,
                    vbase,
                }
            };
            table[idx] = entry;
            idx += 1;
        }
    }
    Ok(())
}

#[inline]
fn decode_value<const N: usize>(
    state: &mut usize,
    table: &[ValueEntry; N],
    bits: &mut BackBits<'_>,
) -> Result<u32> {
    let entry = *table.get(*state).ok_or(Error::Malformed("LZFSE FSE state out of range"))?;
    let raw = bits.pull(u32::from(entry.total_bits))?;
    let vb = u32::from(entry.value_bits);
    let next = i32::from(entry.delta) + (raw >> vb) as i32;
    if next < 0 || next as usize >= N {
        return Err(Error::Malformed("LZFSE FSE state transition out of range"));
    }
    *state = next as usize;
    let mask = (1u32 << vb) - 1;
    Ok(entry.vbase + (raw & mask))
}

struct LiteralStream<'a, 'b> {
    bits: BackBits<'a>,
    state: [usize; 4],
    buf: [u8; 4],
    buf_pos: usize,
    remaining: usize,
    table: &'b [LitEntry; LIT_STATES],
}

impl<'a, 'b> LiteralStream<'a, 'b> {
    fn new(
        payload: &'a [u8],
        init_bits: i32,
        state: [usize; 4],
        n_literals: usize,
        table: &'b [LitEntry; LIT_STATES],
    ) -> Result<Self> {
        Ok(Self {
            bits: BackBits::new(payload, init_bits)?,
            state,
            buf: [0; 4],
            buf_pos: 4,
            remaining: n_literals,
            table,
        })
    }

    fn copy_into(&mut self, out: &mut [u8], at: &mut usize, mut len: usize) -> Result<()> {
        if len > self.remaining {
            return Err(Error::Malformed("LZFSE literal count exceeded"));
        }
        let end = at.checked_add(len).ok_or(Error::TooLong)?;
        if end > out.len() {
            return Err(Error::TooLong);
        }
        while len > 0 {
            if self.buf_pos == 4 {
                self.bits.flush();
                for i in 0..4 {
                    let entry = *self
                        .table
                        .get(self.state[i])
                        .ok_or(Error::Malformed("LZFSE literal state out of range"))?;
                    let pulled = self.bits.pull(u32::from(entry.k))? as i32;
                    let next = i32::from(entry.delta) + pulled;
                    if next < 0 || next as usize >= LIT_STATES {
                        return Err(Error::Malformed("LZFSE literal state transition out of range"));
                    }
                    self.state[i] = next as usize;
                    self.buf[i] = entry.symbol;
                }
                self.buf_pos = 0;
            }
            let take = len.min(4 - self.buf_pos);
            out[*at..*at + take].copy_from_slice(&self.buf[self.buf_pos..self.buf_pos + take]);
            self.buf_pos += take;
            *at += take;
            len -= take;
            self.remaining -= take;
        }
        Ok(())
    }
}

/// Backward-reading FSE bitstream reader matching Apple's `fse_in_stream`.
struct BackBits<'a> {
    buf: &'a [u8],
    pos: usize,
    accum: u64,
    nbits: u32,
}

impl<'a> BackBits<'a> {
    fn new(buf: &'a [u8], init_bits: i32) -> Result<Self> {
        let take = buf.len().min(if init_bits != 0 { 7 } else { 8 });
        let pos = buf.len() - take;
        let nbits_i = init_bits + (take as i32) * 8;
        if nbits_i < 0 {
            return Err(Error::Truncated);
        }
        let nbits = nbits_i as u32;
        let mut accum = load_le(&buf[pos..pos + take]);
        if nbits < 64 {
            accum &= (1u64 << nbits) - 1;
        }
        Ok(Self {
            buf,
            pos,
            accum,
            nbits,
        })
    }

    #[inline]
    fn flush(&mut self) {
        if self.nbits >= 56 || self.pos == 0 {
            return;
        }
        let want = ((63 - self.nbits) >> 3) as usize;
        let take = want.min(self.pos);
        if take == 0 {
            return;
        }
        self.pos -= take;
        let v = load_le(&self.buf[self.pos..self.pos + take]);
        self.accum = (self.accum << (take * 8)) | v;
        self.nbits += (take * 8) as u32;
    }

    #[inline]
    fn pull(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        if n > self.nbits {
            return Err(Error::Truncated);
        }
        self.nbits -= n;
        let val = (self.accum >> self.nbits) as u32;
        self.accum &= (1u64 << self.nbits) - 1;
        Ok(val)
    }
}

#[inline]
fn load_le(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        v |= u64::from(b) << (i * 8);
    }
    v
}

#[inline]
fn field(word: u64, offset: u32, width: u32) -> u64 {
    (word >> offset) & ((1u64 << width) - 1)
}

#[inline]
fn read_u32(src: &[u8], at: usize) -> Result<u32> {
    let end = at.checked_add(4).ok_or(Error::Truncated)?;
    let bytes = src.get(at..end).ok_or(Error::Truncated)?;
    Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
}

#[inline]
fn read_u16(src: &[u8], at: usize) -> Result<u16> {
    let end = at.checked_add(2).ok_or(Error::Truncated)?;
    let bytes = src.get(at..end).ok_or(Error::Truncated)?;
    Ok(u16::from_le_bytes(bytes.try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn exact_stream_checks_both_boundaries() {
        let src = b"bvx-\x03\0\0\0abcbvx$";
        let mut out = [0; 3];
        super::decompress_exact(src, &mut out).unwrap();
        assert_eq!(&out, b"abc");
        assert!(super::decompress_exact(src, &mut [0; 2]).is_err());
        assert!(super::decompress_exact(src, &mut [0; 4]).is_err());
        assert!(super::decompress_exact(&src[..src.len() - 1], &mut out).is_err());
        let extra = b"bvx-\x03\0\0\0abcbvx$bvx$";
        assert!(super::decompress_exact(extra, &mut out).is_err());
        assert_eq!(super::decompress(extra, &mut out).unwrap(), 3);
    }

    use super::*;
    use alloc::{vec, vec::Vec};

    /// Real `bvxn` stream produced by Apple's libcompression for `"Hello LZFSE via LZVN block! " * 20`.
    const VECTOR_BVXN: &[u8] = &[
        98, 118, 120, 110, 48, 2, 0, 0, 47, 0, 0, 0, 239, 72, 101, 108, 108, 111, 32, 76, 90, 70,
        83, 69, 32, 118, 105, 97, 0, 10, 234, 86, 78, 32, 98, 108, 111, 99, 107, 33, 32, 56, 28,
        240, 255, 240, 232, 227, 107, 33, 32, 6, 0, 0, 0, 0, 0, 0, 0, 98, 118, 120, 36,
    ];

    /// Real `bvx2` stream produced by Apple's libcompression for
    /// `"APFS LZFSE compression test 0123456789 abcdefghijklmnopqrstuvwxyz! " * 120`.
    const VECTOR_BVX2: &[u8] = &[
        98, 118, 120, 50, 104, 31, 0, 0, 68, 0, 208, 2, 0, 5, 0, 112, 20, 141, 229, 19, 94, 17, 0,
        96, 176, 0, 0, 0, 60, 188, 64, 15, 239, 192, 21, 0, 0, 0, 0, 87, 87, 0, 0, 0, 0, 240, 27,
        188, 32, 191, 1, 0, 0, 0, 252, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        192, 87, 113, 7, 0, 0, 0, 119, 119, 119, 119, 119, 119, 119, 119, 119, 119, 0, 192, 29,
        112, 247, 6, 0, 112, 7, 220, 193, 27, 0, 0, 119, 0, 112, 119, 247, 6, 220, 125, 5, 119,
        119, 119, 111, 192, 221, 221, 221, 27, 240, 6, 124, 5, 111, 192, 221, 27, 240, 36, 124, 5,
        119, 119, 119, 119, 119, 119, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 76, 147, 43, 31, 83, 83, 155, 148, 255,
        161, 28, 5, 195, 184, 209, 170, 171, 45, 181, 18, 135, 206, 178, 179, 24, 195, 215, 255,
        177, 146, 119, 120, 142, 15, 173, 73, 55, 143, 28, 88, 130, 53, 13, 0, 0, 0, 0, 0, 0, 0, 0,
        192, 35, 253, 127, 255, 127, 252, 255, 96, 98, 118, 120, 36,
    ];

    /// Real `bvx2` stream for 16 KiB of zeros (exercises single-symbol literal table,
    /// zero-byte literal payload, and 11-bit extra match lengths).
    const VECTOR_ZEROS: &[u8] = &[
        98, 118, 120, 50, 0, 64, 0, 0, 4, 0, 0, 0, 0, 8, 0, 112, 0, 0, 0, 0, 0, 20, 0, 64, 132, 0,
        0, 0, 52, 224, 0, 14, 143, 193, 1, 7, 0, 0, 0, 0, 7, 0, 0, 0, 0, 240, 32, 60, 50, 143, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 60, 250, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        128, 222, 253, 255, 255, 255, 231, 255, 254, 143, 255, 27, 98, 118, 120, 36,
    ];

    #[test]
    fn decodes_raw_and_empty_blocks() {
        let mut src = Vec::new();
        src.extend_from_slice(b"bvx-");
        src.extend_from_slice(&0u32.to_le_bytes());
        src.extend_from_slice(b"bvx$");
        let mut out = [];
        assert_eq!(decompress(&src, &mut out), Ok(0));

        let mut src = Vec::new();
        src.extend_from_slice(b"bvx-");
        src.extend_from_slice(&5u32.to_le_bytes());
        src.extend_from_slice(b"hello");
        src.extend_from_slice(b"bvx-");
        src.extend_from_slice(&6u32.to_le_bytes());
        src.extend_from_slice(b" world");
        src.extend_from_slice(b"bvx$");
        let mut out = [0u8; 11];
        assert_eq!(decompress(&src, &mut out), Ok(11));
        assert_eq!(&out, b"hello world");
    }

    #[test]
    fn decodes_bvxn_block() {
        let expected = b"Hello LZFSE via LZVN block! ".repeat(20);
        let mut out = vec![0u8; expected.len()];
        assert_eq!(decompress(VECTOR_BVXN, &mut out), Ok(expected.len()));
        assert_eq!(out, expected);
    }

    #[test]
    fn decodes_bvx2_and_zero_run_blocks() {
        let expected =
            b"APFS LZFSE compression test 0123456789 abcdefghijklmnopqrstuvwxyz! ".repeat(120);
        let mut out = vec![0u8; expected.len()];
        assert_eq!(decompress(VECTOR_BVX2, &mut out), Ok(expected.len()));
        assert_eq!(out, expected);

        let mut zeros = vec![0xa5u8; 16384];
        assert_eq!(decompress(VECTOR_ZEROS, &mut zeros), Ok(16384));
        assert!(zeros.iter().all(|&b| b == 0));
    }

    #[test]
    fn decodes_bvx1_772_byte_header_and_multi_block_chain() {
        // Repack VECTOR_BVX2 into a bvx1 (uncompressed 772-byte header) block,
        // then chain bvx1 + bvx- + bvxn + bvx$.
        let (hdr, freqs, header_size) = parse_v2_header(VECTOR_BVX2, 0).unwrap();
        let mut bvx1 = Vec::with_capacity(V1_HEADER_LEN + VECTOR_BVX2.len());
        bvx1.extend_from_slice(b"bvx1");
        bvx1.extend_from_slice(&(hdr.n_raw_bytes as u32).to_le_bytes());
        bvx1.extend_from_slice(
            &((hdr.n_literal_payload_bytes + hdr.n_lmd_payload_bytes) as u32).to_le_bytes(),
        );
        bvx1.extend_from_slice(&(hdr.n_literals as u32).to_le_bytes());
        bvx1.extend_from_slice(&(hdr.n_matches as u32).to_le_bytes());
        bvx1.extend_from_slice(&(hdr.n_literal_payload_bytes as u32).to_le_bytes());
        bvx1.extend_from_slice(&(hdr.n_lmd_payload_bytes as u32).to_le_bytes());
        bvx1.extend_from_slice(&hdr.literal_bits.to_le_bytes());
        for s in hdr.literal_state {
            bvx1.extend_from_slice(&(s as u16).to_le_bytes());
        }
        bvx1.extend_from_slice(&hdr.lmd_bits.to_le_bytes());
        bvx1.extend_from_slice(&(hdr.l_state as u16).to_le_bytes());
        bvx1.extend_from_slice(&(hdr.m_state as u16).to_le_bytes());
        bvx1.extend_from_slice(&(hdr.d_state as u16).to_le_bytes());
        for f in freqs {
            bvx1.extend_from_slice(&f.to_le_bytes());
        }
        bvx1.extend_from_slice(&[0u8; 2]); // C struct tail padding
        assert_eq!(bvx1.len(), V1_HEADER_LEN);
        bvx1.extend_from_slice(&VECTOR_BVX2[header_size..VECTOR_BVX2.len() - 4]);

        // Append a raw block and the bvxn block (without its trailing bvx$, re-adding bvx$ at end).
        bvx1.extend_from_slice(b"bvx-");
        bvx1.extend_from_slice(&4u32.to_le_bytes());
        bvx1.extend_from_slice(b"TAIL");
        bvx1.extend_from_slice(VECTOR_BVXN);

        let mut expected =
            b"APFS LZFSE compression test 0123456789 abcdefghijklmnopqrstuvwxyz! ".repeat(120);
        expected.extend_from_slice(b"TAIL");
        expected.extend_from_slice(&b"Hello LZFSE via LZVN block! ".repeat(20));

        let mut out = vec![0u8; expected.len()];
        assert_eq!(decompress(&bvx1, &mut out), Ok(expected.len()));
        assert_eq!(out, expected);
    }

    #[test]
    fn rejects_corrupt_and_truncated_streams() {
        let mut out = vec![0u8; 16384];
        // Truncated at every prefix of VECTOR_BVX2 and VECTOR_BVXN.
        for cut in 0..VECTOR_BVX2.len() {
            assert!(decompress(&VECTOR_BVX2[..cut], &mut out).is_err());
        }
        for cut in 0..VECTOR_BVXN.len() {
            assert!(decompress(&VECTOR_BVXN[..cut], &mut out).is_err());
        }
        // Unknown magic.
        assert_eq!(
            decompress(b"bvx?1234", &mut out),
            Err(Error::Malformed("unknown LZFSE block magic"))
        );
        // Output buffer too small.
        let mut small = [0u8; 10];
        assert_eq!(decompress(VECTOR_BVX2, &mut small), Err(Error::TooLong));
        assert_eq!(decompress(VECTOR_BVXN, &mut small), Err(Error::TooLong));
        // Corrupt header_size < 32 in bvx2.
        let mut bad = VECTOR_BVX2.to_vec();
        bad[24..28].copy_from_slice(&16u32.to_le_bytes());
        assert_eq!(
            decompress(&bad, &mut out),
            Err(Error::Malformed("LZFSE v2 header too small"))
        );
        // Corrupt n_literals not a multiple of 4.
        let mut bad = VECTOR_BVX2.to_vec();
        bad[8] |= 1;
        assert_eq!(
            decompress(&bad, &mut out),
            Err(Error::Malformed("LZFSE literal count not a multiple of 4"))
        );
        // Corrupt n_literals > MAX_LITERALS_PER_BLOCK in bvx2 and bvx1.
        let mut bad = VECTOR_BVX2.to_vec();
        let p0 = u64::from_le_bytes(bad[8..16].try_into().unwrap());
        let p0_lit = (p0 & !0x000f_ffffu64) | ((MAX_LITERALS_PER_BLOCK + 4) as u64);
        bad[8..16].copy_from_slice(&p0_lit.to_le_bytes());
        assert_eq!(
            decompress(&bad, &mut out),
            Err(Error::Malformed("LZFSE literal count exceeds block limit"))
        );
        let mut bad_v1 = vec![0u8; V1_HEADER_LEN];
        bad_v1[0..4].copy_from_slice(b"bvx1");
        bad_v1[12..16].copy_from_slice(&((MAX_LITERALS_PER_BLOCK + 4) as u32).to_le_bytes());
        assert_eq!(
            decompress(&bad_v1, &mut out),
            Err(Error::Malformed("LZFSE literal count exceeds block limit"))
        );
        // Corrupt n_matches > MAX_MATCHES_PER_BLOCK in bvx2 and bvx1.
        let mut bad = VECTOR_BVX2.to_vec();
        let p0 = u64::from_le_bytes(bad[8..16].try_into().unwrap());
        let p0_mat = (p0 & !(0x000f_ffffu64 << 40)) | (((MAX_MATCHES_PER_BLOCK + 1) as u64) << 40);
        bad[8..16].copy_from_slice(&p0_mat.to_le_bytes());
        assert_eq!(
            decompress(&bad, &mut out),
            Err(Error::Malformed("LZFSE match count exceeds block limit"))
        );
        let mut bad_v1 = vec![0u8; V1_HEADER_LEN];
        bad_v1[0..4].copy_from_slice(b"bvx1");
        bad_v1[16..20].copy_from_slice(&((MAX_MATCHES_PER_BLOCK + 1) as u32).to_le_bytes());
        assert_eq!(
            decompress(&bad_v1, &mut out),
            Err(Error::Malformed("LZFSE match count exceeds block limit"))
        );
        // Corrupt frequency sum.
        let mut bad = VECTOR_BVX2.to_vec();
        bad[32] ^= 0xff;
        assert!(decompress(&bad, &mut out).is_err());
        // Maximum 32-bit block lengths must not overflow slice-end arithmetic.
        assert_eq!(
            decompress(b"bvx-\xff\xff\xff\xff", &mut out),
            Err(Error::Truncated)
        );
        assert_eq!(
            decompress(b"bvxn\x00\x00\x00\x00\xff\xff\xff\xff", &mut out),
            Err(Error::Truncated)
        );
    }

    #[test]
    fn survives_arbitrary_input() {
        let mut ws = Workspace::default();
        let mut out = vec![0u8; 4096];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next_u8 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        };
        let magics = [*b"bvx$", *b"bvx-", *b"bvxn", *b"bvx1", *b"bvx2"];
        for case in 0..500usize {
            let len = (case * 37) % 1024;
            let mut src = Vec::with_capacity(len + 4);
            src.extend_from_slice(&magics[case % magics.len()]);
            for _ in 0..len {
                src.push(next_u8());
            }
            let _ = decompress_with(&src, &mut out, &mut ws);
        }
        // Single-bit flips across real bvx2 and bvxn vectors never panic.
        for base in [VECTOR_BVX2, VECTOR_BVXN, VECTOR_ZEROS] {
            let mut buf = base.to_vec();
            for i in 0..buf.len() {
                buf[i] ^= 0x55;
                let _ = decompress_with(&buf, &mut out, &mut ws);
                buf[i] ^= 0x55;
            }
        }
    }
}
