// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! CRC-32C (Castagnoli), the checksum APFS folds filenames through.
//!
//! Apple keeps the raw register rather than applying the usual final
//! complement, so this exposes the running state directly.

/// Reflected CRC-32C polynomial.
const POLY: u32 = 0x82F6_3B78;

const fn build_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ POLY
            } else {
                crc >> 1
            };
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

static TABLE: [u32; 256] = build_table();

#[inline]
fn update_u32_sw(crc: u32, v: u32) -> u32 {
    let mut c = crc;
    let b = v.to_le_bytes();
    c = TABLE[((c ^ b[0] as u32) & 0xFF) as usize] ^ (c >> 8);
    c = TABLE[((c ^ b[1] as u32) & 0xFF) as usize] ^ (c >> 8);
    c = TABLE[((c ^ b[2] as u32) & 0xFF) as usize] ^ (c >> 8);
    c = TABLE[((c ^ b[3] as u32) & 0xFF) as usize] ^ (c >> 8);
    c
}

/// # Safety
///
/// The `crc` feature must be available on the running CPU.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn update_u32_hw(crc: u32, v: u32) -> u32 {
    core::arch::aarch64::__crc32cw(crc, v)
}

/// # Safety
///
/// SSE4.2 must be available on the running CPU.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "sse4.2")]
unsafe fn update_u32_hw(crc: u32, v: u32) -> u32 {
    // The enabling target feature is all this intrinsic requires.
    core::arch::x86_64::_mm_crc32_u32(crc, v)
}

/// Fold one little-endian 32-bit word into the running checksum.
///
/// The generic Linux and x86-64 targets do not enable the CRC instructions at
/// compile time, so the choice is made once at runtime rather than leaving a
/// table lookup on hardware that has them.
#[inline]
pub fn update_u32(crc: u32, v: u32) -> u32 {
    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    if crate::cpu::has_crc() {
        // SAFETY: the feature was just confirmed present.
        return unsafe { update_u32_hw(crc, v) };
    }
    update_u32_sw(crc, v)
}

/// Fold a byte string into the running checksum.
pub fn update(mut crc: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        crc = update_u32(crc, u32::from_le_bytes([c[0], c[1], c[2], c[3]]));
    }
    for &b in chunks.remainder() {
        crc = TABLE[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc
}

pub const INIT: u32 = 0xFFFF_FFFF;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_known_vector() {
        // "123456789" has CRC-32C 0xE3069283 after the final complement.
        let crc = update(INIT, b"123456789");
        assert_eq!(!crc, 0xE306_9283);
    }

    #[test]
    fn dispatch_matches_software() {
        let data: [u32; 8] = [0, 1, 0xFFFF_FFFF, 0x1234_5678, 42, 7, 0xDEAD_BEEF, 0x0BAD];
        let mut hw = INIT;
        let mut sw = INIT;
        for &v in &data {
            hw = update_u32(hw, v);
            sw = update_u32_sw(sw, v);
        }
        assert_eq!(hw, sw);
    }
}
