// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! AES-XTS, the mode APFS encrypts blocks with.
//!
//! Each unit of 512 bytes is encrypted under a tweak of its own, derived from
//! a number the caller supplies — for file data the data stream's crypto
//! identifier plus the offset, for a keybag the address of the block. The
//! tweak advances by one for every unit, and within a unit it is multiplied
//! through the field for every sixteen bytes.

use crate::aes::Aes;

/// Bytes a single tweak covers.
pub const UNIT: usize = 512;

/// An AES-XTS key: the data key and the tweak key.
pub struct Xts {
    data: Aes,
    tweak: Aes,
}

impl Xts {
    /// Take a 32-byte key as the two halves XTS is defined over.
    pub fn new(key: &[u8; 32]) -> Option<Self> {
        Some(Self {
            data: Aes::new(&key[..16])?,
            tweak: Aes::new(&key[16..])?,
        })
    }

    /// Both halves the same, which is how a keybag is keyed by its own UUID.
    pub fn with_repeated(key: &[u8]) -> Option<Self> {
        Some(Self {
            data: Aes::new(key)?,
            tweak: Aes::new(key)?,
        })
    }

    /// Decrypt in place. `first` is the tweak of the first unit in `buf`.
    pub fn decrypt(&self, buf: &mut [u8], first: u64) {
        assert_eq!(buf.len() % 16, 0, "XTS has no ciphertext stealing here");
        for (i, unit) in buf.chunks_mut(UNIT).enumerate() {
            self.unit(unit, first.wrapping_add(i as u64), false);
        }
    }

    /// Encrypt in place, the same way round.
    pub fn encrypt(&self, buf: &mut [u8], first: u64) {
        assert_eq!(buf.len() % 16, 0, "XTS has no ciphertext stealing here");
        for (i, unit) in buf.chunks_mut(UNIT).enumerate() {
            self.unit(unit, first.wrapping_add(i as u64), true);
        }
    }

    fn unit(&self, unit: &mut [u8], tweak: u64, encrypting: bool) {
        let mut t = [0u8; 16];
        t[..8].copy_from_slice(&tweak.to_le_bytes());
        self.raw(unit, t, encrypting);
    }

    fn raw(&self, unit: &mut [u8], tweak: [u8; 16], encrypting: bool) {
        let mut t = tweak;
        self.tweak.encrypt_block(&mut t);

        for chunk in unit.chunks_mut(16) {
            // A trailing partial block would need ciphertext stealing; APFS
            // never produces one, since every unit is a whole 512 bytes.
            if chunk.len() < 16 {
                break;
            }
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            for (b, k) in block.iter_mut().zip(t) {
                *b ^= k;
            }
            if encrypting {
                self.data.encrypt_block(&mut block);
            } else {
                self.data.decrypt_block(&mut block);
            }
            for (b, k) in block.iter_mut().zip(t) {
                *b ^= k;
            }
            chunk.copy_from_slice(&block);
            t = double(t);
        }
    }
}

/// Multiply the tweak by the field's generator.
#[inline]
fn double(t: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for (o, b) in out.iter_mut().zip(t) {
        *o = (b << 1) | carry;
        carry = b >> 7;
    }
    if carry != 0 {
        out[0] ^= 0x87;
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

    /// IEEE 1619 vector 4, the first data unit of a 512-byte sector.
    #[test]
    fn matches_the_published_vector() {
        let key: [u8; 32] = hex("2718281828459045235360287471352631415926535897932384626433832795")
            .try_into()
            .expect("key");
        let xts = Xts::new(&key).expect("key size");
        let mut data: Vec<u8> = (0..512).map(|i| i as u8).collect();
        xts.encrypt(&mut data, 0);
        assert_eq!(
            data[..32].to_vec(),
            hex("27a7479befa1d476489f308cd4cfa6e2a96e4bbe3208ff25287dd3819616e89c")
        );
        xts.decrypt(&mut data, 0);
        assert_eq!(data[..4].to_vec(), vec![0, 1, 2, 3]);
    }

    /// The same keys with a sequence number of one, which is what checks that
    /// the tweak is encoded the way the standard says.
    #[test]
    fn a_nonzero_tweak_matches_too() {
        let key: [u8; 32] = hex("2718281828459045235360287471352631415926535897932384626433832795")
            .try_into()
            .expect("key");
        let xts = Xts::new(&key).expect("key size");
        let mut data: Vec<u8> = (0..512).map(|i| i as u8).collect();
        xts.encrypt(&mut data, 1);
        assert_eq!(data[..16].to_vec(), hex("bbf9d6a74a7465fee20f42adf9a623fc"));

        let mut data: Vec<u8> = (0..512).map(|i| i as u8).collect();
        xts.encrypt(&mut data, 0x1122_3344);
        assert_eq!(data[..16].to_vec(), hex("ded35e0bfe8d6c5a4927a46ade7ce9f7"));
    }

    #[test]
    #[should_panic(expected = "XTS has no ciphertext stealing here")]
    fn rejects_non_16_byte_aligned_buffer() {
        let key = [0x42u8; 32];
        let xts = Xts::new(&key).expect("key size");
        let mut buf = [0u8; 24];
        xts.encrypt(&mut buf, 0);
    }
}
