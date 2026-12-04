// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Runtime detection of the instructions that make hashing cheap.
//!
//! Compile-time feature gates are not enough: the generic Linux targets do not
//! enable the cryptographic extensions, so a driver built once and run
//! everywhere would silently take the table-driven path on hardware that has
//! the instructions.

use core::sync::atomic::{AtomicU8, Ordering};

const UNKNOWN: u8 = 0;
const ABSENT: u8 = 1;
const PRESENT: u8 = 2;

static SHA2: AtomicU8 = AtomicU8::new(UNKNOWN);
static CRC: AtomicU8 = AtomicU8::new(UNKNOWN);

#[inline]
fn cached(slot: &AtomicU8, probe: impl FnOnce() -> bool) -> bool {
    match slot.load(Ordering::Relaxed) {
        PRESENT => true,
        ABSENT => false,
        _ => {
            let found = probe();
            slot.store(if found { PRESENT } else { ABSENT }, Ordering::Relaxed);
            found
        }
    }
}

/// SHA-256 instructions: ARMv8 cryptographic extension, or x86 SHA-NI.
#[inline]
pub fn has_sha2() -> bool {
    cached(&SHA2, || {
        #[cfg(all(target_arch = "aarch64", feature = "std"))]
        {
            std::arch::is_aarch64_feature_detected!("sha2")
        }
        #[cfg(all(target_arch = "aarch64", not(feature = "std")))]
        {
            cfg!(target_feature = "sha2")
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            false
        }
    })
}

/// CRC-32C instructions.
#[inline]
pub fn has_crc() -> bool {
    cached(&CRC, || {
        #[cfg(all(target_arch = "aarch64", feature = "std"))]
        {
            std::arch::is_aarch64_feature_detected!("crc")
        }
        #[cfg(all(target_arch = "x86_64", feature = "std"))]
        {
            std::arch::is_x86_feature_detected!("sse4.2")
        }
        #[cfg(not(all(any(target_arch = "aarch64", target_arch = "x86_64"), feature = "std")))]
        {
            cfg!(any(target_feature = "crc", target_feature = "sse4.2"))
        }
    })
}
