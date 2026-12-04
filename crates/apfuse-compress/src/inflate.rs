// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! DEFLATE decompression, to RFC 1951.
//!
//! Written for one job: expanding a decmpfs chunk into a buffer whose size is
//! already known. There is no streaming interface and no window management,
//! because a chunk is at most 64 KiB and its length is recorded before it.

use super::{Error, Result};

/// Longest code the format allows, for literals, lengths and distances alike.
const MAX_BITS: usize = 15;

/// Order the code-length alphabet's own lengths arrive in.
const LENGTH_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Base length and extra bits for length codes 257..=285.
const LENGTH_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LENGTH_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];

/// Base distance and extra bits for distance codes 0..=29.
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// A canonical Huffman decoder.
///
/// Short codes use an eight-bit prefix lookup. Longer codes use the
/// canonical counts and the symbols in length order.
#[derive(Clone, Debug)]
struct Huffman<const N: usize> {
    counts: [u16; MAX_BITS + 1],
    symbols: [u16; N],
    /// Short codes are packed as (symbol << 4) | bit count.
    fast: [u16; 256],
}

impl<const N: usize> Huffman<N> {
    const EMPTY: Self = Self {
        counts: [0; MAX_BITS + 1],
        symbols: [0; N],
        fast: [0; 256],
    };

    fn build(&mut self, lengths: &[u8], allow_single: bool) -> Result<()> {
        if lengths.len() > N {
            return Err(Error::Malformed("too many symbols"));
        }
        self.counts.fill(0);
        self.fast.fill(0);
        for &len in lengths {
            if len as usize > MAX_BITS {
                return Err(Error::Malformed("code longer than the format allows"));
            }
            if len != 0 {
                self.counts[len as usize] += 1;
            }
        }
        let mut left = 1i32;
        let mut first = [0u16; MAX_BITS + 1];
        let mut next = [0u16; MAX_BITS + 1];
        for len in 1..=MAX_BITS {
            left = (left << 1) - i32::from(self.counts[len]);
            if left < 0 {
                return Err(Error::Malformed("over-subscribed code set"));
            }
            first[len] = (first[len - 1] + self.counts[len - 1]) << 1;
            next[len] = next[len - 1] + self.counts[len - 1];
        }
        if left != 0
            && !(allow_single && (self.counts[2..].iter().all(|&n| n == 0) && self.counts[1] <= 1))
        {
            return Err(Error::Malformed("incomplete code set"));
        }
        for (sym, &n) in lengths.iter().enumerate() {
            let len = n as usize;
            if len == 0 {
                continue;
            }
            self.symbols[next[len] as usize] = sym as u16;
            next[len] += 1;
            if len <= 8 {
                let rev = (first[len].reverse_bits() >> (16 - len)) as usize;
                for at in (rev..256).step_by(1 << len) {
                    self.fast[at] = ((sym as u16) << 4) | u16::from(n);
                }
                first[len] += 1;
            }
        }
        Ok(())
    }

    #[inline]
    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16> {
        if bits.fill(8) {
            let entry = self.fast[(bits.acc & 255) as usize];
            if entry != 0 {
                bits.drop_bits(u32::from(entry & 15));
                return Ok(entry >> 4);
            }
        }
        let (mut code, mut first, mut index) = (0u32, 0u32, 0u32);
        for len in 1..=MAX_BITS {
            code = (code << 1) | bits.take(1)?;
            let count = u32::from(self.counts[len]);
            if code < first + count {
                return Ok(self.symbols[(index + code - first) as usize]);
            }
            index += count;
            first = (first + count) << 1;
        }
        Err(Error::Malformed("code not in the set"))
    }
}

/// Reused across blocks and decmpfs chunks. All fields have a valid zero
/// representation, including the flag tracking the fixed trees.
#[derive(Clone, Debug)]
pub struct Workspace {
    lit: Huffman<288>,
    dist: Huffman<32>,
    fixed: bool,
}
impl Default for Workspace {
    fn default() -> Self {
        Self {
            lit: Huffman::EMPTY,
            dist: Huffman::EMPTY,
            fixed: false,
        }
    }
}

struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
    acc: u32,
}
impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            bit: 0,
            acc: 0,
        }
    }
    #[inline]
    fn fill(&mut self, n: u32) -> bool {
        while self.bit < n {
            let Some(&byte) = self.data.get(self.pos) else {
                return false;
            };
            self.acc |= u32::from(byte) << self.bit;
            self.pos += 1;
            self.bit += 8;
        }
        true
    }
    #[inline]
    fn drop_bits(&mut self, n: u32) {
        self.acc >>= n;
        self.bit -= n;
    }
    #[inline]
    fn take(&mut self, n: u32) -> Result<u32> {
        if !self.fill(n) {
            return Err(Error::Truncated);
        }
        let value = self.acc & ((1 << n) - 1);
        self.drop_bits(n);
        Ok(value)
    }
    fn used_bytes(&self) -> usize {
        self.pos - (self.bit / 8) as usize
    }
    fn align(&mut self) {
        self.pos = self.used_bytes();
        self.bit = 0;
        self.acc = 0;
    }
}

/// Expand a DEFLATE stream into `out`, which is sized to the exact output.
pub fn inflate(src: &[u8], out: &mut [u8]) -> Result<usize> {
    inflate_at(src, out, &mut Workspace::default(), 32768).map(|(written, _)| written)
}

/// As `inflate`, also reporting how much of the input the stream used, so a
/// caller can find what follows it.
fn inflate_at(
    src: &[u8],
    out: &mut [u8],
    ws: &mut Workspace,
    window: usize,
) -> Result<(usize, usize)> {
    let mut bits = Bits::new(src);
    let mut at = 0usize;
    loop {
        let last = bits.take(1)?;
        match bits.take(2)? {
            0 => {
                bits.align();
                let len = *bits.data.get(bits.pos).ok_or(Error::Truncated)? as usize
                    | (*bits.data.get(bits.pos + 1).ok_or(Error::Truncated)? as usize) << 8;
                let nlen = *bits.data.get(bits.pos + 2).ok_or(Error::Truncated)? as usize
                    | (*bits.data.get(bits.pos + 3).ok_or(Error::Truncated)? as usize) << 8;
                if len != !nlen & 0xFFFF {
                    return Err(Error::Malformed(
                        "stored block length is not its complement",
                    ));
                }
                bits.pos += 4;
                let end = bits.pos.checked_add(len).ok_or(Error::Truncated)?;
                let block = bits.data.get(bits.pos..end).ok_or(Error::Truncated)?;
                out.get_mut(at..at + len)
                    .ok_or(Error::TooLong)?
                    .copy_from_slice(block);
                bits.pos = end;
                at += len;
            }
            1 => {
                // Built once however many fixed blocks a stream holds.
                if !ws.fixed {
                    fixed_tables(ws)?;
                    ws.fixed = true;
                }
                at = block(&mut bits, &ws.lit, &ws.dist, out, at, window)?;
            }
            2 => {
                ws.fixed = false;
                dynamic_tables(&mut bits, ws)?;
                at = block(&mut bits, &ws.lit, &ws.dist, out, at, window)?;
            }
            _ => return Err(Error::Malformed("reserved block type")),
        }
        if last == 1 {
            return Ok((at, bits.used_bytes()));
        }
    }
}

fn fixed_tables(ws: &mut Workspace) -> Result<()> {
    let mut lengths = [0u8; 288];
    lengths[..144].fill(8);
    lengths[144..256].fill(9);
    lengths[256..280].fill(7);
    lengths[280..].fill(8);
    ws.lit.build(&lengths, false)?;
    ws.dist.build(&[5; 32], false)
}

fn dynamic_tables(bits: &mut Bits<'_>, ws: &mut Workspace) -> Result<()> {
    let hlit = bits.take(5)? as usize + 257;
    let hdist = bits.take(5)? as usize + 1;
    let hclen = bits.take(4)? as usize + 4;
    if hlit > 286 || hdist > 32 {
        return Err(Error::Malformed("too many codes"));
    }
    let mut code_lengths = [0u8; 19];
    for &i in LENGTH_ORDER.iter().take(hclen) {
        code_lengths[i] = bits.take(3)? as u8;
    }
    let mut codes = Huffman::<19>::EMPTY;
    codes.build(&code_lengths, false)?;

    let mut buf = [0u8; 286 + 32];
    let lengths = &mut buf[..hlit + hdist];
    let mut i = 0usize;
    while i < lengths.len() {
        let sym = codes.decode(bits)?;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                let previous = *lengths
                    .get(i.wrapping_sub(1))
                    .ok_or(Error::Malformed("a repeat with nothing before it"))?;
                let n = 3 + bits.take(2)? as usize;
                for _ in 0..n {
                    *lengths
                        .get_mut(i)
                        .ok_or(Error::Malformed("repeat runs past the table"))? = previous;
                    i += 1;
                }
            }
            17 | 18 => {
                let n = if sym == 17 {
                    3 + bits.take(3)? as usize
                } else {
                    11 + bits.take(7)? as usize
                };
                if i + n > lengths.len() {
                    return Err(Error::Malformed("repeat runs past the table"));
                }
                i += n;
            }
            _ => return Err(Error::Malformed("code length symbol out of range")),
        }
    }
    if lengths[256] == 0 {
        return Err(Error::Malformed("missing end of block code"));
    }
    ws.lit.build(&lengths[..hlit], true)?;
    ws.dist.build(&lengths[hlit..], true)
}

fn block(
    bits: &mut Bits<'_>,
    lit: &Huffman<288>,
    dist: &Huffman<32>,
    out: &mut [u8],
    mut at: usize,
    window: usize,
) -> Result<usize> {
    loop {
        let sym = lit.decode(bits)?;
        match sym {
            0..=255 => {
                *out.get_mut(at).ok_or(Error::TooLong)? = sym as u8;
                at += 1;
            }
            256 => return Ok(at),
            257..=285 => {
                let i = sym as usize - 257;
                let len = LENGTH_BASE[i] as usize + bits.take(LENGTH_EXTRA[i] as u32)? as usize;
                let d = dist.decode(bits)? as usize;
                if d >= DIST_BASE.len() {
                    return Err(Error::Malformed("distance code out of range"));
                }
                let back = DIST_BASE[d] as usize + bits.take(DIST_EXTRA[d] as u32)? as usize;
                if back > window {
                    return Err(Error::Malformed("match exceeds zlib window"));
                }
                super::copy_match(out, &mut at, back, len)?;
            }
            _ => return Err(Error::Malformed("literal or length symbol out of range")),
        }
    }
}

/// Expand a zlib stream — a two-byte header, a DEFLATE stream and a checksum.
pub fn zlib(src: &[u8], out: &mut [u8]) -> Result<usize> {
    zlib_with(src, out, &mut Workspace::default())
}

pub fn zlib_with(src: &[u8], out: &mut [u8], ws: &mut Workspace) -> Result<usize> {
    let (cmf, flg) = match src {
        [a, b, ..] => (*a, *b),
        _ => return Err(Error::Truncated),
    };
    if cmf & 0x0F != 8 || cmf >> 4 > 7 {
        return Err(Error::Malformed("not a deflate stream"));
    }
    if !(cmf as u16 * 256 + flg as u16).is_multiple_of(31) {
        return Err(Error::Malformed("zlib header check failed"));
    }
    if flg & 0x20 != 0 {
        return Err(Error::Malformed("preset dictionary"));
    }
    let (written, used) = inflate_at(&src[2..], out, ws, 1 << ((cmf >> 4) + 8))?;

    // The checksum is the only thing that catches a stream that decodes to
    // something, just not to what was compressed. Without it the sole test on
    // a piece is its length, which a bit flip does not change.
    let tail = src.get(2 + used..2 + used + 4).ok_or(Error::Truncated)?;
    let want = u32::from_be_bytes([tail[0], tail[1], tail[2], tail[3]]);
    if adler32(&out[..written]) != want {
        return Err(Error::Malformed("zlib checksum does not match"));
    }
    Ok(written)
}

/// Adler-32, as RFC 1950 defines it.
fn adler32(data: &[u8]) -> u32 {
    const BASE: u32 = 65521;
    let (mut a, mut b) = (1u32, 0u32);
    // 5552 is the most bytes that can be added before `b` could overflow.
    for block in data.chunks(5552) {
        let mut words = block.chunks_exact(4);
        for w in &mut words {
            let [p, q, r, s] = [
                u32::from(w[0]),
                u32::from(w[1]),
                u32::from(w[2]),
                u32::from(w[3]),
            ];
            // Sum the four successive values of a in one step. The chunk
            // bound above proves the additions fit even on all-0xff input.
            b = b
                .wrapping_add(a.wrapping_mul(4))
                .wrapping_add(4 * p + 3 * q + 2 * r + s);
            a = a.wrapping_add(p + q + r + s);
        }
        for &byte in words.remainder() {
            a = a.wrapping_add(u32::from(byte));
            b = b.wrapping_add(a);
        }
        a %= BASE;
        b %= BASE;
    }
    (b << 16) | a
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Streams produced by zlib itself, at every level, over inputs that push
    /// the format down each of its three block types.
    #[test]
    fn adler_chunk_boundaries() {
        for n in [0, 1, 5551, 5552, 5553, 65536] {
            let bytes = vec![255; n];
            let (mut a, mut b) = (1u32, 0u32);
            for &byte in &bytes {
                a = (a + u32::from(byte)) % 65521;
                b = (a + b) % 65521;
            }
            assert_eq!(adler32(&bytes), b << 16 | a);
        }
    }

    #[test]
    fn matches_streams_zlib_produced() {
        for (compressed, plain) in crate::testdata::ZLIB_CASES {
            let mut out = vec![0u8; plain.len()];
            let n = zlib(compressed, &mut out).expect("stream decodes");
            assert_eq!(n, plain.len());
            assert_eq!(&out[..], *plain);
        }
    }

    #[test]
    fn refuses_a_truncated_stream() {
        // The last four bytes are the Adler-32, which this reader does not
        // check — a chunk's length is recorded before it — so a stream has to
        // lose real content before it can be called truncated.
        for (compressed, plain) in crate::testdata::ZLIB_CASES {
            if compressed.len() < 32 {
                continue;
            }
            let mut out = vec![0u8; plain.len()];
            let cut = &compressed[..compressed.len() * 3 / 4];
            assert!(
                zlib(cut, &mut out).is_err(),
                "a stream missing a quarter of itself decoded"
            );
        }
    }

    /// A stream that still decodes but no longer to what was compressed is
    /// what the checksum is for; the length alone does not notice.
    #[test]
    fn refuses_a_stream_whose_checksum_does_not_match() {
        for (compressed, plain) in crate::testdata::ZLIB_CASES {
            if plain.len() < 64 {
                continue;
            }
            let mut damaged = compressed.to_vec();
            let n = damaged.len();
            damaged[n - 1] ^= 1;
            let mut out = vec![0u8; plain.len()];
            assert!(
                zlib(&damaged, &mut out).is_err(),
                "a stream with a wrong checksum was accepted"
            );
        }
    }

    #[test]
    fn refuses_output_longer_than_it_was_told() {
        for (compressed, plain) in crate::testdata::ZLIB_CASES {
            if plain.is_empty() {
                continue;
            }
            let mut out = vec![0u8; plain.len() - 1];
            assert_eq!(zlib(compressed, &mut out), Err(Error::TooLong));
        }
    }
}
