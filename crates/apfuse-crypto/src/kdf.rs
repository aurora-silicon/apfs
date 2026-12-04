// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Turning a password into a key, and unwrapping a key with another.
use alloc::vec::Vec;

use crate::Zeroize;
use crate::sha256::Sha256;

const BLOCK: usize = 64;

/// HMAC-SHA-256 over one message.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut padded = [0u8; BLOCK];
    if key.len() > BLOCK {
        padded[..32].copy_from_slice(&crate::sha256::digest_zeroize(key));
    } else {
        padded[..key.len()].copy_from_slice(key);
    }

    let mut ipad = padded.map(|b| b ^ 0x36);
    let mut inner = Sha256::new();
    inner.update(&ipad);
    ipad.zeroize();
    inner.update(message);
    let mut inner_hash = inner.finish_zeroize();

    let mut opad = padded.map(|b| b ^ 0x5c);
    padded.zeroize();
    let mut outer = Sha256::new();
    outer.update(&opad);
    opad.zeroize();
    outer.update(&inner_hash);
    inner_hash.zeroize();
    outer.finish_zeroize()
}

/// PBKDF2 over HMAC-SHA-256, producing `out.len()` bytes.
///
/// APFS derives the key that unwraps a volume's own key this way, from the
/// password and the salt the keybag records.
pub fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    for (block, chunk) in out.chunks_mut(32).enumerate() {
        let mut seed = salt.to_vec();
        seed.extend_from_slice(&(block as u32 + 1).to_be_bytes());
        let mut u = hmac_sha256(password, &seed);
        let mut acc = u;
        for _ in 1..iterations.max(1) {
            let next = hmac_sha256(password, &u);
            u.zeroize();
            u = next;
            for (a, b) in acc.iter_mut().zip(u) {
                *a ^= b;
            }
        }
        let n = chunk.len().min(32);
        chunk[..n].copy_from_slice(&acc[..n]);
        u.zeroize();
        acc.zeroize();
    }
}

/// The default initial value of RFC 3394 key wrapping.
const IV: u64 = 0xA6A6_A6A6_A6A6_A6A6;

/// Unwrap a key wrapped with AES, as RFC 3394 describes.
///
/// Returns `None` when the integrity value does not come back, which is what
/// says the wrapping key was wrong — and so, for a volume, that the password
/// was wrong.
pub fn unwrap_key(kek: &[u8], wrapped: &[u8]) -> Option<Vec<u8>> {
    if wrapped.len() < 24 || !wrapped.len().is_multiple_of(8) {
        return None;
    }
    let aes = crate::aes::Aes::new(kek)?;
    let n = wrapped.len() / 8 - 1;
    let mut a = u64::from_be_bytes(wrapped[..8].try_into().ok()?);
    let mut r: Vec<u64> = wrapped[8..]
        .chunks_exact(8)
        .map(|c| u64::from_be_bytes(c.try_into().expect("eight bytes")))
        .collect();

    let mut block = [0u8; 16];
    for j in (0..6).rev() {
        for i in (1..=n).rev() {
            let t = (n * j + i) as u64;
            block[..8].copy_from_slice(&(a ^ t).to_be_bytes());
            block[8..].copy_from_slice(&r[i - 1].to_be_bytes());
            aes.decrypt_block(&mut block);
            a = u64::from_be_bytes(block[..8].try_into().expect("eight bytes"));
            r[i - 1] = u64::from_be_bytes(block[8..].try_into().expect("eight bytes"));
        }
    }
    block.zeroize();
    let ok = a == IV;
    let out = if ok {
        Some(r.iter().flat_map(|w| w.to_be_bytes()).collect())
    } else {
        None
    };
    r.zeroize();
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

    /// RFC 4231 test case 2.
    #[test]
    fn hmac_matches_the_published_vector() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac.to_vec(),
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }

    /// RFC 7914 section 11's PBKDF2-HMAC-SHA-256 vector.
    #[test]
    fn pbkdf2_matches_the_published_vector() {
        let mut out = [0u8; 40];
        pbkdf2_sha256(b"passwd", b"salt", 1, &mut out);
        assert_eq!(out[..16].to_vec(), hex("55ac046e56e3089fec1691c22544b605"));
    }

    /// RFC 3394 section 4.6, a 256-bit key under a 256-bit KEK.
    #[test]
    fn unwrap_matches_the_published_vector() {
        let kek = hex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F");
        let wrapped = hex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326\
             CBC7F0E71A99F43BFB988B9B7A02DD21");
        let key = unwrap_key(&kek, &wrapped).expect("unwraps");
        assert_eq!(
            key,
            hex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
        );
    }

    /// The wrong key is rejected rather than producing rubbish.
    #[test]
    fn a_wrong_key_is_refused() {
        let kek = [0u8; 32];
        let wrapped = hex("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326\
             CBC7F0E71A99F43BFB988B9B7A02DD21");
        assert!(unwrap_key(&kek, &wrapped).is_none());
    }
}
