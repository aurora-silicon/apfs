// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Aligned block buffers.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use alloc::alloc::{Layout, alloc_zeroed, dealloc};
use core::ops::{Deref, DerefMut};
use core::ptr::NonNull;

/// Alignment used for every block buffer. Matching the page size keeps buffers
/// usable for direct I/O without a bounce copy.
pub const BLOCK_ALIGN: usize = 4096;

/// A heap block aligned for both direct I/O and in-place structure reads.
pub struct Block {
    ptr: NonNull<u8>,
    len: usize,
}

// SAFETY: `Block` owns its allocation exclusively; there is no interior mutability.
unsafe impl Send for Block {}
unsafe impl Sync for Block {}

impl Block {
    pub fn zeroed(len: usize) -> Self {
        assert!(
            len > 0 && len.is_multiple_of(BLOCK_ALIGN),
            "block size must be a multiple of {BLOCK_ALIGN}"
        );
        let layout = Layout::from_size_align(len, BLOCK_ALIGN).expect("valid layout");
        // SAFETY: layout has non-zero size. `alloc_zeroed` hands back fresh
        // pages from the kernel, which are already zero, so a page-sized
        // request costs no memset.
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).unwrap_or_else(|| alloc::alloc::handle_alloc_error(layout));
        Self { ptr, len }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Deref for Block {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        // SAFETY: `ptr` owns `len` initialised bytes for the lifetime of self.
        unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}

impl DerefMut for Block {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: as `deref`, with unique access guaranteed by `&mut self`.
        unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

impl Drop for Block {
    fn drop(&mut self) {
        let layout = Layout::from_size_align(self.len, BLOCK_ALIGN).expect("valid layout");
        // SAFETY: `ptr` came from `alloc` with this exact layout.
        unsafe { dealloc(self.ptr.as_ptr(), layout) };
    }
}

impl Clone for Block {
    fn clone(&self) -> Self {
        let mut b = Block::zeroed(self.len);
        b.copy_from_slice(self);
        b
    }
}

impl core::fmt::Debug for Block {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Block({} bytes)", self.len)
    }
}
