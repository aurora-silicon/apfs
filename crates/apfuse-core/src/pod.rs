// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Zero-copy reinterpretation of block buffers as on-disk structures.

use core::mem::{align_of, size_of};

/// Types that are valid for any bit pattern, so a block of disk bytes can be
/// reinterpreted as one.
///
/// This says nothing about padding: reading is sound either way, because the
/// bytes come from disk and every one of them is initialised. Writing a
/// structure back out is the direction that needs padding-freedom, and that is
/// [`NoPadding`]'s job.
///
/// # Safety
///
/// Implementors must be `#[repr(C)]` or `#[repr(transparent)]`, contain only
/// other `Pod` fields, and have no invalid bit patterns (so: no `bool`, `char`,
/// enums, references, or `NonZero*`).
pub unsafe trait Pod: Copy + 'static {}

/// A [`Pod`] whose every byte belongs to a field, so its in-memory image can be
/// handed to the block layer verbatim.
///
/// # Safety
///
/// The type must contain no padding, interior or trailing. Use
/// [`assert_no_padding!`] to prove it, which is the only way this trait should
/// ever be implemented.
pub unsafe trait NoPadding: Pod {}

macro_rules! pod_prims {
    ($($t:ty),* $(,)?) => {
        $(
            // SAFETY: every bit pattern of a primitive integer is a valid
            // value, and integers have no padding.
            unsafe impl Pod for $t {}
            // SAFETY: as above.
            unsafe impl NoPadding for $t {}
        )*
    };
}
pod_prims!(u8, i8, u16, i16, u32, i32, u64, i64, u128, i128);

// SAFETY: an array is a contiguous run of its element type, so it inherits
// both the "any bit pattern" and the "no padding" properties.
unsafe impl<T: Pod, const N: usize> Pod for [T; N] {}
// SAFETY: as above.
unsafe impl<T: NoPadding, const N: usize> NoPadding for [T; N] {}

macro_rules! pod_le {
    ($($t:ty),* $(,)?) => {
        $(
            // SAFETY: a transparent wrapper around a primitive integer.
            unsafe impl Pod for $t {}
            // SAFETY: as above.
            unsafe impl NoPadding for $t {}
        )*
    };
}
pod_le!(
    crate::le::U16,
    crate::le::U32,
    crate::le::U64,
    crate::le::I32,
    crate::le::I64,
);

/// Reinterpret the head of `buf` as a `T`.
///
/// Returns `None` when the buffer is too short or insufficiently aligned. Block
/// buffers produced by [`crate::block`] are always 8-byte aligned, so the
/// alignment check folds away for callers that use them.
#[inline]
pub fn read<T: Pod>(buf: &[u8]) -> Option<&T> {
    if buf.len() < size_of::<T>() || !buf.as_ptr().cast::<T>().is_aligned() {
        return None;
    }
    // SAFETY: length and alignment checked above; `T: Pod` accepts any bit pattern.
    Some(unsafe { &*buf.as_ptr().cast::<T>() })
}

/// Reinterpret the head of `buf` as a mutable `T`.
///
/// The bound is [`NoPadding`] rather than [`Pod`]: storing through a reference
/// to a structure with padding may leave the padding bytes undefined, and the
/// buffer they sit in is about to be read back as bytes and written to disk.
#[inline]
pub fn read_mut<T: NoPadding>(buf: &mut [u8]) -> Option<&mut T> {
    if buf.len() < size_of::<T>() || !buf.as_ptr().cast::<T>().is_aligned() {
        return None;
    }
    // SAFETY: as `read`, and the exclusive borrow of `buf` forbids aliasing.
    Some(unsafe { &mut *buf.as_mut_ptr().cast::<T>() })
}

/// Copy a `T` out of `buf` without requiring alignment.
///
/// B-tree nodes pack keys and values back to back, so records inside them are
/// rarely aligned. Reading by value costs one register-width copy and lets the
/// caller keep using the same structure definitions.
#[inline]
pub fn get<T: Pod>(buf: &[u8]) -> Option<T> {
    if buf.len() < size_of::<T>() {
        return None;
    }
    // SAFETY: length checked; `T: Pod` accepts any bit pattern and the read is
    // explicitly unaligned.
    Some(unsafe { buf.as_ptr().cast::<T>().read_unaligned() })
}

/// Copy a `T` out of `buf` at byte offset `off` without requiring alignment.
#[inline]
pub fn get_at<T: Pod>(buf: &[u8], off: usize) -> Option<T> {
    get(buf.get(off..)?)
}

/// Copy a `T` to the heap.
///
/// `Box::new(*value)` builds the copy on the stack before moving it, and for
/// the kilobyte-sized superblocks and the 2.5 KiB space manager that is more
/// than a kernel stack frame should hold. This copies straight into the
/// allocation.
pub fn boxed<T: Pod>(value: &T) -> alloc::boxed::Box<T> {
    let mut boxed = alloc::boxed::Box::<T>::new_uninit();
    // SAFETY: `value` and the new allocation are distinct and each hold one
    // `T`, so after the copy the allocation holds a valid one.
    unsafe {
        core::ptr::copy_nonoverlapping(value, boxed.as_mut_ptr(), 1);
        boxed.assume_init()
    }
}

/// Reinterpret a `T` at byte offset `off` within `buf`.
#[inline]
pub fn read_at<T: Pod>(buf: &[u8], off: usize) -> Option<&T> {
    read(buf.get(off..)?)
}

/// Reinterpret `n` consecutive `T` starting at byte offset `off`.
#[inline]
pub fn slice_at<T: Pod>(buf: &[u8], off: usize, n: usize) -> Option<&[T]> {
    let bytes = size_of::<T>().checked_mul(n)?;
    let sub = buf.get(off..off.checked_add(bytes)?)?;
    if !sub.as_ptr().cast::<T>().is_aligned() {
        return None;
    }
    // SAFETY: the subslice covers exactly `n * size_of::<T>()` bytes and is aligned.
    Some(unsafe { core::slice::from_raw_parts(sub.as_ptr().cast::<T>(), n) })
}

/// View a `T` as its on-disk bytes.
#[inline]
pub fn as_bytes<T: NoPadding>(v: &T) -> &[u8] {
    // SAFETY: `T: NoPadding` has no padding and no invalid patterns, so every
    // byte is initialised and readable.
    unsafe { core::slice::from_raw_parts((v as *const T).cast::<u8>(), size_of::<T>()) }
}

/// View a `T` as its mutable on-disk bytes.
#[inline]
pub fn as_bytes_mut<T: NoPadding>(v: &mut T) -> &mut [u8] {
    // SAFETY: as `as_bytes`; any byte pattern written back is a valid `T`.
    unsafe { core::slice::from_raw_parts_mut((v as *mut T).cast::<u8>(), size_of::<T>()) }
}

/// Declare a structure as a faithful image of its on-disk form.
///
/// Every APFS structure is `#[repr(C)]` over little-endian integer newtypes and
/// fixed-size byte arrays, none of which have invalid bit patterns, so any
/// block of bytes is a valid value. The size assertion is what catches a field
/// list that has drifted from the layout on disk.
#[macro_export]
macro_rules! on_disk {
    ($t:ty, $size:expr) => {
        // SAFETY: `#[repr(C)]` over `Pod` fields only, no invalid bit patterns,
        // and the size is asserted below to match the documented layout.
        unsafe impl $crate::pod::Pod for $t {}
        $crate::assert_layout!($t, $size);
    };
    ($t:ty, $size:expr, $align:expr) => {
        // SAFETY: as above.
        unsafe impl $crate::pod::Pod for $t {}
        $crate::assert_layout!($t, $size, $align);
    };
}

/// Size of a field, usable only when the field's own type is padding-free.
///
/// The bound is what makes [`assert_no_padding!`] recursive: a field whose type
/// contains padding is rejected here rather than hidden inside a contiguous
/// offset check.
#[doc(hidden)]
pub const fn field_size<F: NoPadding>(_: &F) -> usize {
    size_of::<F>()
}

/// Prove a structure has no padding, so it may be written back byte for byte.
///
/// Every field must be listed in declaration order. The fields must be
/// contiguous, the last must end at the structure's size, and each field's own
/// type must already be padding-free.
#[macro_export]
macro_rules! assert_no_padding {
    ($t:ty, [$($f:ident),+ $(,)?]) => {
        const _: () = {
            // SAFETY: every field of an on-disk structure is an integer, a
            // little-endian wrapper around one, or an array of those, for all
            // of which the all-zero pattern is a valid value. The value exists
            // only so that each field can name its type.
            let v: $t = unsafe { ::core::mem::MaybeUninit::<$t>::zeroed().assume_init() };
            let mut end = 0usize;
            $(
                assert!(
                    ::core::mem::offset_of!($t, $f) == end,
                    concat!("padding before ", stringify!($t), "::", stringify!($f)),
                );
                end += $crate::pod::field_size(&v.$f);
            )+
            assert!(
                end == ::core::mem::size_of::<$t>(),
                concat!(stringify!($t), " has trailing padding"),
            );
        };
        // SAFETY: the assertions above prove every byte belongs to a field
        // whose own type is padding-free.
        unsafe impl $crate::pod::NoPadding for $t {}
    };
}

/// Compile-time assertion that a structure matches its documented on-disk size.
#[macro_export]
macro_rules! assert_layout {
    ($t:ty, $size:expr) => {
        const _: () = {
            assert!(
                ::core::mem::size_of::<$t>() == $size,
                concat!(stringify!($t), " has the wrong on-disk size"),
            );
        };
    };
    ($t:ty, $size:expr, $align:expr) => {
        $crate::assert_layout!($t, $size);
        const _: () = {
            assert!(::core::mem::align_of::<$t>() == $align);
        };
    };
}

#[doc(hidden)]
pub const fn _align_check<T>() -> usize {
    align_of::<T>()
}
