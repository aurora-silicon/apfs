// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! SHA-256, used by sealed volumes for file and B-tree node hashes.

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[derive(Clone)]
#[allow(
    missing_debug_implementations,
    reason = "hash state can contain application data"
)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buffered: usize,
    len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub const OUTPUT_LEN: usize = 32;

    pub const fn new() -> Self {
        Self {
            state: H0,
            buf: [0; 64],
            buffered: 0,
            len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        if self.buffered > 0 {
            let take = (64 - self.buffered).min(data.len());
            self.buf[self.buffered..self.buffered + take].copy_from_slice(&data[..take]);
            self.buffered += take;
            data = &data[take..];
            if self.buffered < 64 {
                return;
            }
            let block = self.buf;
            self.compress(&block);
            self.buffered = 0;
        }
        let mut chunks = data.chunks_exact(64);
        for c in &mut chunks {
            self.compress(c.try_into().expect("64 bytes"));
        }
        let rest = chunks.remainder();
        self.buf[..rest.len()].copy_from_slice(rest);
        self.buffered = rest.len();
    }

    pub fn finish(mut self) -> [u8; 32] {
        let bits = self.len.wrapping_mul(8);
        // Append 0x80, pad with zeros to 56 bytes, then the bit length. When
        // the message ends past byte 55 the padding spills into a second block.
        self.buf[self.buffered] = 0x80;
        self.buffered += 1;
        if self.buffered > 56 {
            self.buf[self.buffered..].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buffered = 0;
        }
        self.buf[self.buffered..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }

    /// Finish hashing and erase the internal hash state and block buffer.
    pub fn finish_zeroize(mut self) -> [u8; 32] {
        let bits = self.len.wrapping_mul(8);
        self.buf[self.buffered] = 0x80;
        self.buffered += 1;
        if self.buffered > 56 {
            self.buf[self.buffered..].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buffered = 0;
        }
        self.buf[self.buffered..56].fill(0);
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        // SAFETY: `state` and `buf` are valid for writes of their own sizes.
        unsafe {
            for w in self.state.iter_mut() {
                core::ptr::write_volatile(w, 0);
            }
            for b in self.buf.iter_mut() {
                core::ptr::write_volatile(b, 0);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        out
    }

    #[inline]
    fn compress(&mut self, block: &[u8; 64]) {
        #[cfg(all(target_arch = "aarch64", not(target_abi = "softfloat")))]
        if crate::cpu::has_sha2() {
            // SAFETY: guarded by a runtime feature check.
            unsafe { compress_neon(&mut self.state, block) };
            return;
        }
        self.compress_generic(block);
    }

    fn compress_generic(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in self.state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }
}

/// SHA-256 block compression using the ARMv8 cryptographic extension.
///
/// # Safety
///
/// The `sha2` and `neon` features must be available on the running CPU.
#[cfg(all(target_arch = "aarch64", not(target_abi = "softfloat")))]
#[target_feature(enable = "sha2")]
unsafe fn compress_neon(state: &mut [u32; 8], block: &[u8; 64]) {
    use core::arch::aarch64::*;

    // SAFETY: `state` holds eight `u32` and `block` sixty-four bytes, so every
    // load below is in bounds; the intrinsics need only the enabled features.
    unsafe {
        let mut abcd = vld1q_u32(state.as_ptr());
        let mut efgh = vld1q_u32(state.as_ptr().add(4));
        let abcd0 = abcd;
        let efgh0 = efgh;

        // The message schedule words are big-endian on the wire.
        let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr())));
        let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(16))));
        let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(32))));
        let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(48))));

        macro_rules! rounds {
            ($cur:ident, $a:ident, $b:ident, $c:ident, $i:expr, schedule) => {{
                let t = vaddq_u32($cur, vld1q_u32(K.as_ptr().add($i)));
                $cur = vsha256su0q_u32($cur, $a);
                let hold = abcd;
                abcd = vsha256hq_u32(abcd, efgh, t);
                efgh = vsha256h2q_u32(efgh, hold, t);
                $cur = vsha256su1q_u32($cur, $b, $c);
            }};
            ($cur:ident, $i:expr) => {{
                let t = vaddq_u32($cur, vld1q_u32(K.as_ptr().add($i)));
                let hold = abcd;
                abcd = vsha256hq_u32(abcd, efgh, t);
                efgh = vsha256h2q_u32(efgh, hold, t);
            }};
        }

        rounds!(m0, m1, m2, m3, 0, schedule);
        rounds!(m1, m2, m3, m0, 4, schedule);
        rounds!(m2, m3, m0, m1, 8, schedule);
        rounds!(m3, m0, m1, m2, 12, schedule);
        rounds!(m0, m1, m2, m3, 16, schedule);
        rounds!(m1, m2, m3, m0, 20, schedule);
        rounds!(m2, m3, m0, m1, 24, schedule);
        rounds!(m3, m0, m1, m2, 28, schedule);
        rounds!(m0, m1, m2, m3, 32, schedule);
        rounds!(m1, m2, m3, m0, 36, schedule);
        rounds!(m2, m3, m0, m1, 40, schedule);
        rounds!(m3, m0, m1, m2, 44, schedule);
        rounds!(m0, 48);
        rounds!(m1, 52);
        rounds!(m2, 56);
        rounds!(m3, 60);

        vst1q_u32(state.as_mut_ptr(), vaddq_u32(abcd, abcd0));
        vst1q_u32(state.as_mut_ptr().add(4), vaddq_u32(efgh, efgh0));
    }
}

pub fn digest(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finish()
}

/// Hash `data` and erase the internal hash state and block buffer before returning.
pub fn digest_zeroize(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finish_zeroize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::{format, string::String, vec::Vec};

    fn hex(d: [u8; 32]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn known_vectors() {
        assert_eq!(
            hex(digest(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(digest(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(digest(&[b'a'; 1_000_000])),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
    }

    /// The accelerated block function must agree with the portable one on
    /// every state, not just on whole messages.
    #[test]
    #[cfg(all(target_arch = "aarch64", not(target_abi = "softfloat")))]
    fn accelerated_block_matches_the_portable_one() {
        if !crate::cpu::has_sha2() {
            return;
        }
        let mut block = [0u8; 64];
        for round in 0..8u32 {
            for (i, b) in block.iter_mut().enumerate() {
                *b = (i as u32).wrapping_mul(31).wrapping_add(round) as u8;
            }
            let mut a = Sha256::new();
            let mut b = Sha256::new();
            a.compress_generic(&block);
            // SAFETY: guarded by the feature check above.
            unsafe { super::compress_neon(&mut b.state, &block) };
            assert_eq!(a.state, b.state, "round {round}");
        }
    }

    #[test]
    fn incremental_matches_one_shot() {
        let data: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let mut h = Sha256::new();
        for chunk in data.chunks(7) {
            h.update(chunk);
        }
        assert_eq!(h.finish(), digest(&data));
    }
}
