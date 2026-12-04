// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Reading and writing the fixed-layout structures of the FUSE protocol.
//!
//! These are kernel ABI structures, always native-endian and naturally
//! aligned, but a request buffer offset is not guaranteed to be aligned, so
//! everything is copied rather than reinterpreted in place.

use std::mem::size_of;

/// Structures that are plain data: `#[repr(C)]`, integer fields only.
///
/// # Safety
///
/// The type must have no padding and no invalid bit patterns. Implement it
/// only through [`no_padding!`], which proves the first and is only applied to
/// integer-and-array structures, which have none of the second.
pub unsafe trait Plain: Copy + 'static {}

macro_rules! plain_prims {
    ($($t:ty),* $(,)?) => {$(
        // SAFETY: every bit pattern of a primitive integer is a valid value,
        // and integers have no padding.
        unsafe impl Plain for $t {}
    )*};
}
plain_prims!(u8, i8, u16, i16, u32, i32, u64, i64);

// SAFETY: an array is a contiguous run of its element type, so it inherits
// both properties.
unsafe impl<T: Plain, const N: usize> Plain for [T; N] {}

/// Size of a field, usable only where the field's own type is padding-free.
const fn field_size<F: Plain>(_: &F) -> usize {
    size_of::<F>()
}

/// Prove a protocol structure has no padding, then declare it [`Plain`].
///
/// `bytes_of` hands a structure's bytes to the kernel, so a padding byte would
/// be an uninitialised byte leaving the process. Fields must be listed in
/// declaration order.
macro_rules! no_padding {
    ($t:ty, [$($f:ident),+ $(,)?]) => {
        const _: () = {
            // SAFETY: every field is an integer or an array of them, for all of
            // which the all-zero pattern is a valid value. The value exists
            // only so that each field can name its type.
            let v: $t = unsafe { ::core::mem::MaybeUninit::<$t>::zeroed().assume_init() };
            let mut end = 0usize;
            $(
                assert!(
                    ::core::mem::offset_of!($t, $f) == end,
                    concat!("padding before ", stringify!($t), "::", stringify!($f)),
                );
                end += field_size(&v.$f);
            )+
            assert!(
                end == size_of::<$t>(),
                concat!(stringify!($t), " has trailing padding"),
            );
        };
        // SAFETY: the assertions above prove every byte belongs to a field
        // whose own type is padding-free.
        unsafe impl Plain for $t {}
    };
}

use crate::abi::*;

no_padding!(
    InHeader,
    [
        len,
        opcode,
        unique,
        nodeid,
        uid,
        gid,
        pid,
        total_extlen,
        padding
    ]
);
no_padding!(OutHeader, [len, error, unique]);
no_padding!(
    Attr,
    [
        ino, size, blocks, atime, mtime, ctime, atimensec, mtimensec, ctimensec, mode, nlink, uid,
        gid, rdev, blksize, flags
    ]
);
no_padding!(
    EntryOut,
    [
        nodeid,
        generation,
        entry_valid,
        attr_valid,
        entry_valid_nsec,
        attr_valid_nsec,
        attr
    ]
);
no_padding!(AttrOut, [attr_valid, attr_valid_nsec, dummy, attr]);
no_padding!(InitIn, [major, minor, max_readahead, flags]);
no_padding!(
    InitOut,
    [
        major,
        minor,
        max_readahead,
        flags,
        max_background,
        congestion_threshold,
        max_write,
        time_gran,
        max_pages,
        map_alignment,
        flags2,
        unused
    ]
);
no_padding!(OpenIn, [flags, open_flags]);
no_padding!(OpenOut, [fh, open_flags, backing_id]);
no_padding!(
    ReadIn,
    [fh, offset, size, read_flags, lock_owner, flags, padding]
);
no_padding!(ReleaseIn, [fh, flags, release_flags, lock_owner]);
no_padding!(GetattrIn, [getattr_flags, dummy, fh]);
no_padding!(GetxattrIn, [size, padding]);
no_padding!(GetxattrOut, [size, padding]);
no_padding!(ForgetIn, [nlookup]);
no_padding!(AccessIn, [mask, padding]);
no_padding!(
    Kstatfs,
    [
        blocks, bfree, bavail, files, ffree, bsize, namelen, frsize, padding, spare
    ]
);
no_padding!(Dirent, [ino, off, namelen, ty]);
no_padding!(
    SetattrIn,
    [
        valid, padding, fh, size, lock_owner, atime, mtime, ctime, atimensec, mtimensec, ctimensec,
        mode, unused4, uid, gid, unused5
    ]
);
no_padding!(MknodIn, [mode, rdev, umask, padding]);
no_padding!(MkdirIn, [mode, umask]);
no_padding!(RenameIn, [newdir]);
no_padding!(Rename2In, [newdir, flags, padding]);
no_padding!(LinkIn, [oldnodeid]);
no_padding!(
    WriteIn,
    [fh, offset, size, write_flags, lock_owner, flags, padding]
);
no_padding!(WriteOut, [size, padding]);
no_padding!(CreateIn, [flags, mode, umask, padding]);
no_padding!(SetxattrIn, [size, flags]);
no_padding!(FallocateIn, [fh, offset, length, mode, padding]);
no_padding!(LseekIn, [fh, offset, whence, padding]);
no_padding!(StatxIn, [getattr_flags, reserved, fh, sx_flags, sx_mask]);
no_padding!(SxTime, [sec, nsec, reserved]);
no_padding!(
    Statx,
    [
        mask,
        blksize,
        attributes,
        nlink,
        uid,
        gid,
        mode,
        spare0,
        ino,
        size,
        blocks,
        attributes_mask,
        atime,
        btime,
        ctime,
        mtime,
        rdev_major,
        rdev_minor,
        dev_major,
        dev_minor,
        spare2
    ]
);
no_padding!(StatxOut, [attr_valid, attr_valid_nsec, flags, spare, stat]);
no_padding!(LseekOut, [offset]);
no_padding!(
    CopyFileRangeIn,
    [fh_in, off_in, nodeid_out, fh_out, off_out, len, flags]
);

#[inline]
pub fn read<T: Plain>(buf: &[u8]) -> Option<T> {
    if buf.len() < size_of::<T>() {
        return None;
    }
    // SAFETY: length checked; `T: Plain` accepts any bit pattern and the read
    // is explicitly unaligned.
    Some(unsafe { buf.as_ptr().cast::<T>().read_unaligned() })
}

/// A structure serialised onto the stack.
pub struct Bytes {
    buf: [u8; PROTOCOL_MAX],
    len: usize,
}

impl std::ops::Deref for Bytes {
    type Target = [u8];
    #[inline]
    fn deref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// The largest reply structure the protocol has. `fuse_statx_out` is 288
/// bytes, and every other one is far smaller.
pub const PROTOCOL_MAX: usize = 288;

/// Serialise a structure into a stack buffer.
#[inline]
pub fn bytes_of<T: Plain>(v: &T) -> Bytes {
    const {
        assert!(
            size_of::<T>() <= PROTOCOL_MAX,
            "protocol structure too large"
        )
    };
    let mut out = Bytes {
        buf: [0u8; PROTOCOL_MAX],
        len: size_of::<T>(),
    };
    // SAFETY: `T: Plain` has no padding, so all of its bytes are initialised,
    // and the const assertion above bounds the copy.
    unsafe {
        std::ptr::copy_nonoverlapping(
            (v as *const T).cast::<u8>(),
            out.buf.as_mut_ptr(),
            size_of::<T>(),
        );
    }
    out
}

/// Append a structure's bytes to `out`.
#[inline]
pub fn push<T: Plain>(out: &mut Vec<u8>, v: &T) {
    out.extend_from_slice(&bytes_of(v));
}
