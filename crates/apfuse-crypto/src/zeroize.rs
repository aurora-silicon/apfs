// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Erasing key material when we are done with it.
//!
//! A plain `fill(0)` on a buffer about to be dropped is dead code, and the
//! compiler is entitled to remove it. Volatile writes are not removable, and
//! the fence stops the stores being sunk past the end of the value's life.

use core::sync::atomic::{Ordering, compiler_fence};

pub trait Zeroize {
    fn zeroize(&mut self);
}

impl Zeroize for [u8] {
    #[inline]
    fn zeroize(&mut self) {
        // SAFETY: the slice is valid for writes of its own length, and a byte
        // is valid for every bit pattern.
        unsafe {
            for byte in self.iter_mut() {
                core::ptr::write_volatile(byte, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl<const N: usize> Zeroize for [u8; N] {
    #[inline]
    fn zeroize(&mut self) {
        self[..].zeroize();
    }
}

impl Zeroize for alloc::vec::Vec<u8> {
    #[inline]
    fn zeroize(&mut self) {
        // Down to nothing first, so that the capacity beyond the length —
        // which may hold an earlier, longer secret — is erased too.
        self.clear();
        self.resize(self.capacity(), 0);
        self[..].zeroize();
        self.clear();
    }
}

impl<const N: usize> Zeroize for [u32; N] {
    #[inline]
    fn zeroize(&mut self) {
        // SAFETY: as above; a `u32` is valid for every bit pattern.
        unsafe {
            for word in self.iter_mut() {
                core::ptr::write_volatile(word, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Zeroize for [u64] {
    #[inline]
    fn zeroize(&mut self) {
        // SAFETY: the slice is valid for writes of its own length, and a `u64`
        // is valid for every bit pattern.
        unsafe {
            for word in self.iter_mut() {
                core::ptr::write_volatile(word, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
    }
}

impl Zeroize for alloc::vec::Vec<u64> {
    #[inline]
    fn zeroize(&mut self) {
        self.clear();
        self.resize(self.capacity(), 0);
        self[..].zeroize();
        self.clear();
    }
}
