// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! AES, as APFS uses it.
//!
//! Two key sizes are needed: 128-bit halves for the XTS that protects file
//! data, and 256-bit for the key wrapping that protects the keys themselves.
//! The implementation is the straightforward table-driven one, with the
//! substitution and mix-column steps folded into four lookup tables per
//! direction, which is what makes a block a handful of loads rather than a
//! byte-at-a-time transform.
//!
//! Table lookups are not constant-time. Nothing here handles a key that an
//! attacker can make the driver use repeatedly on chosen data: the keys come
//! off the disk being mounted, and the alternative — a bitsliced
//! implementation — would cost more than it protects here.

/// The AES S-box.
const SBOX: [u8; 256] = {
    let mut sbox = [0u8; 256];
    // Multiplicative inverse in GF(2^8) followed by the affine transform,
    // computed rather than tabulated so that the constant is checkable.
    let mut p: u8 = 1;
    let mut q: u8 = 1;
    loop {
        // p *= 3
        p = p ^ (p << 1) ^ if p & 0x80 != 0 { 0x1b } else { 0 };
        // q /= 3
        q ^= q << 1;
        q ^= q << 2;
        q ^= q << 4;
        if q & 0x80 != 0 {
            q ^= 0x09;
        }
        let x = q ^ q.rotate_left(1) ^ q.rotate_left(2) ^ q.rotate_left(3) ^ q.rotate_left(4);
        sbox[p as usize] = x ^ 0x63;
        if p == 1 {
            break;
        }
    }
    sbox[0] = 0x63;
    sbox
};

const INV_SBOX: [u8; 256] = {
    let mut inv = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        inv[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    inv
};

const fn xtime(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

const fn mul(a: u8, b: u8) -> u8 {
    let mut result = 0u8;
    let mut a = a;
    let mut b = b;
    while b != 0 {
        if b & 1 != 0 {
            result ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    result
}

/// `T0` for encryption; the other three are rotations of it.
const TE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = SBOX[i];
        t[i] = u32::from_be_bytes([mul(s, 2), s, s, mul(s, 3)]);
        i += 1;
    }
    t
};

const TD: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = INV_SBOX[i];
        t[i] = u32::from_be_bytes([mul(s, 14), mul(s, 9), mul(s, 13), mul(s, 11)]);
        i += 1;
    }
    t
};

#[inline(always)]
fn te(i: usize, shift: u32) -> u32 {
    TE[i].rotate_left(shift)
}

#[inline(always)]
fn td(i: usize, shift: u32) -> u32 {
    TD[i].rotate_left(shift)
}

/// An expanded AES key, ready to transform blocks.
#[derive(Clone)]
pub struct Aes {
    /// Round keys, as words, for encryption.
    enc: [u32; 60],
    /// Round keys for decryption, already passed through the inverse mix.
    dec: [u32; 60],
    rounds: usize,
}

impl Drop for Aes {
    fn drop(&mut self) {
        use crate::Zeroize;
        self.enc.zeroize();
        self.dec.zeroize();
    }
}

impl Aes {
    /// Expand a 128-bit or 256-bit key.
    pub fn new(key: &[u8]) -> Option<Self> {
        let nk = match key.len() {
            16 => 4,
            32 => 8,
            _ => return None,
        };
        let rounds = nk + 6;
        let words = 4 * (rounds + 1);

        let mut enc = [0u32; 60];
        for (i, word) in enc.iter_mut().take(nk).enumerate() {
            *word =
                u32::from_be_bytes([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
        }
        let mut rcon = 1u8;
        for i in nk..words {
            let mut temp = enc[i - 1];
            if i % nk == 0 {
                temp = sub_word(temp.rotate_left(8)) ^ ((rcon as u32) << 24);
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                temp = sub_word(temp);
            }
            enc[i] = enc[i - nk] ^ temp;
        }

        // The decryption schedule is the encryption one in reverse, with the
        // inverse mix applied to every round key but the first and last.
        let mut dec = [0u32; 60];
        for round in 0..=rounds {
            for j in 0..4 {
                let w = enc[4 * (rounds - round) + j];
                dec[4 * round + j] = if round == 0 || round == rounds {
                    w
                } else {
                    inv_mix(w)
                };
            }
        }

        Some(Self { enc, dec, rounds })
    }

    /// Transform one block in place.
    pub fn encrypt_block(&self, block: &mut [u8; 16]) {
        let mut s = load(block);
        add_round_key(&mut s, &self.enc[0..4]);
        for round in 1..self.rounds {
            s = round_enc(s, &self.enc[4 * round..4 * round + 4]);
        }
        s = last_round_enc(s, &self.enc[4 * self.rounds..4 * self.rounds + 4]);
        store(block, s);
    }

    /// Undo one block in place.
    pub fn decrypt_block(&self, block: &mut [u8; 16]) {
        let mut s = load(block);
        add_round_key(&mut s, &self.dec[0..4]);
        for round in 1..self.rounds {
            s = round_dec(s, &self.dec[4 * round..4 * round + 4]);
        }
        s = last_round_dec(s, &self.dec[4 * self.rounds..4 * self.rounds + 4]);
        store(block, s);
    }
}

fn sub_word(w: u32) -> u32 {
    let b = w.to_be_bytes();
    u32::from_be_bytes([
        SBOX[b[0] as usize],
        SBOX[b[1] as usize],
        SBOX[b[2] as usize],
        SBOX[b[3] as usize],
    ])
}

fn inv_mix(w: u32) -> u32 {
    let b = w.to_be_bytes();
    let m = |x: u8, y: u8, z: u8, t: u8| mul(b[0], x) ^ mul(b[1], y) ^ mul(b[2], z) ^ mul(b[3], t);
    u32::from_be_bytes([
        m(14, 11, 13, 9),
        m(9, 14, 11, 13),
        m(13, 9, 14, 11),
        m(11, 13, 9, 14),
    ])
}

#[inline(always)]
fn load(block: &[u8; 16]) -> [u32; 4] {
    let mut s = [0u32; 4];
    for (i, word) in s.iter_mut().enumerate() {
        *word = u32::from_be_bytes([
            block[4 * i],
            block[4 * i + 1],
            block[4 * i + 2],
            block[4 * i + 3],
        ]);
    }
    s
}

#[inline(always)]
fn store(block: &mut [u8; 16], s: [u32; 4]) {
    for (i, word) in s.iter().enumerate() {
        block[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
}

#[inline(always)]
fn add_round_key(s: &mut [u32; 4], key: &[u32]) {
    for (word, k) in s.iter_mut().zip(key) {
        *word ^= k;
    }
}

#[inline(always)]
fn round_enc(s: [u32; 4], key: &[u32]) -> [u32; 4] {
    let mut out = [0u32; 4];
    for (i, o) in out.iter_mut().enumerate() {
        let a = (s[i] >> 24) as usize;
        let b = ((s[(i + 1) % 4] >> 16) & 0xff) as usize;
        let c = ((s[(i + 2) % 4] >> 8) & 0xff) as usize;
        let d = (s[(i + 3) % 4] & 0xff) as usize;
        *o = te(a, 0) ^ te(b, 24) ^ te(c, 16) ^ te(d, 8) ^ key[i];
    }
    out
}

#[inline(always)]
fn last_round_enc(s: [u32; 4], key: &[u32]) -> [u32; 4] {
    let mut out = [0u32; 4];
    for (i, o) in out.iter_mut().enumerate() {
        let a = SBOX[(s[i] >> 24) as usize] as u32;
        let b = SBOX[((s[(i + 1) % 4] >> 16) & 0xff) as usize] as u32;
        let c = SBOX[((s[(i + 2) % 4] >> 8) & 0xff) as usize] as u32;
        let d = SBOX[(s[(i + 3) % 4] & 0xff) as usize] as u32;
        *o = (a << 24) ^ (b << 16) ^ (c << 8) ^ d ^ key[i];
    }
    out
}

#[inline(always)]
fn round_dec(s: [u32; 4], key: &[u32]) -> [u32; 4] {
    let mut out = [0u32; 4];
    for (i, o) in out.iter_mut().enumerate() {
        let a = (s[i] >> 24) as usize;
        let b = ((s[(i + 3) % 4] >> 16) & 0xff) as usize;
        let c = ((s[(i + 2) % 4] >> 8) & 0xff) as usize;
        let d = (s[(i + 1) % 4] & 0xff) as usize;
        *o = td(a, 0) ^ td(b, 24) ^ td(c, 16) ^ td(d, 8) ^ key[i];
    }
    out
}

#[inline(always)]
fn last_round_dec(s: [u32; 4], key: &[u32]) -> [u32; 4] {
    let mut out = [0u32; 4];
    for (i, o) in out.iter_mut().enumerate() {
        let a = INV_SBOX[(s[i] >> 24) as usize] as u32;
        let b = INV_SBOX[((s[(i + 3) % 4] >> 16) & 0xff) as usize] as u32;
        let c = INV_SBOX[((s[(i + 2) % 4] >> 8) & 0xff) as usize] as u32;
        let d = INV_SBOX[(s[(i + 1) % 4] & 0xff) as usize] as u32;
        *o = (a << 24) ^ (b << 16) ^ (c << 8) ^ d ^ key[i];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// FIPS-197 appendix C.1 and C.3.
    #[test]
    fn matches_the_published_vectors() {
        for (key, plain, cipher) in [
            (
                "000102030405060708090a0b0c0d0e0f",
                "00112233445566778899aabbccddeeff",
                "69c4e0d86a7b0430d8cdb78070b4c55a",
            ),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "00112233445566778899aabbccddeeff",
                "8ea2b7ca516745bfeafc49904b496089",
            ),
        ] {
            let aes = Aes::new(&hex(key)).expect("key size");
            let mut block: [u8; 16] = hex(plain).try_into().expect("block");
            aes.encrypt_block(&mut block);
            assert_eq!(block.to_vec(), hex(cipher));
            aes.decrypt_block(&mut block);
            assert_eq!(block.to_vec(), hex(plain));
        }
    }

    /// The S-box is computed; this is the published one.
    #[test]
    fn the_sbox_is_the_published_one() {
        assert_eq!(SBOX[0x00], 0x63);
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(SBOX[0xff], 0x16);
        for i in 0..256 {
            assert_eq!(INV_SBOX[SBOX[i] as usize], i as u8);
        }
    }
}
