// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Kernel error numbers, and the one place engine errors become them.
//!
//! Every exported function returns zero or a negative errno, the way kernel
//! functions do. Internally the calls return `KResult`, so that `?` turns an
//! engine error into the errno the VFS expects, and a few answers that are
//! the kernel's own (a buffer too small, a name too long) are spelt directly.

use apfuse_core::Error;
use apfuse_core::directory::NameError;

/// A positive kernel error number, as the UAPI headers number them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Errno(i32);

impl Errno {
    pub(crate) const PERM: Self = Self(1);
    pub(crate) const NOENT: Self = Self(2);
    pub(crate) const IO: Self = Self(5);
    pub(crate) const AGAIN: Self = Self(11);
    pub(crate) const ACCES: Self = Self(13);
    pub(crate) const EXIST: Self = Self(17);
    pub(crate) const NOTDIR: Self = Self(20);
    pub(crate) const ISDIR: Self = Self(21);
    pub(crate) const INVAL: Self = Self(22);
    pub(crate) const NOSPC: Self = Self(28);
    pub(crate) const ROFS: Self = Self(30);
    pub(crate) const RANGE: Self = Self(34);
    pub(crate) const NAMETOOLONG: Self = Self(36);
    pub(crate) const NOTEMPTY: Self = Self(39);
    pub(crate) const NODATA: Self = Self(61);
    pub(crate) const OVERFLOW: Self = Self(75);
    pub(crate) const ILSEQ: Self = Self(84);
    pub(crate) const OPNOTSUPP: Self = Self(95);
    /// `EFSCORRUPTED`, as the kernel's filesystems spell `EUCLEAN`.
    pub(crate) const FSCORRUPTED: Self = Self(117);
    pub(crate) const DQUOT: Self = Self(122);
    pub(crate) const NOKEY: Self = Self(126);
    pub(crate) const KEYREJECTED: Self = Self(129);
}

pub(crate) type KResult<T> = Result<T, Errno>;

impl From<Error> for Errno {
    /// A damaged volume or a failing device is worth a line in the log; the
    /// other errors are answers to the question asked and pass silently.
    fn from(e: Error) -> Self {
        let errno = match e {
            Error::BadMagic { .. }
            | Error::Checksum { .. }
            | Error::WrongType { .. }
            | Error::Truncated { .. }
            | Error::Malformed(_)
            | Error::NoMapping { .. }
            | Error::OutOfBounds { .. } => Errno::FSCORRUPTED,
            Error::Io => Errno::IO,
            Error::Unsupported { .. } => Errno::OPNOTSUPP,
            Error::NeedsKey => Errno::NOKEY,
            Error::FileName(NameError::TooLong) => Errno::NAMETOOLONG,
            Error::FileName(NameError::InvalidEncoding) => Errno::ILSEQ,
            Error::FileName(NameError::InvalidComponent) | Error::Invalid(_) => Errno::INVAL,
            Error::Exists => Errno::EXIST,
            Error::NotFound => Errno::NOENT,
            Error::NoAttribute => Errno::NODATA,
            Error::NotEmpty => Errno::NOTEMPTY,
            Error::NotDir => Errno::NOTDIR,
            Error::IsDir => Errno::ISDIR,
            Error::NotPermitted => Errno::PERM,
            Error::NoSpace => Errno::NOSPC,
            Error::QuotaExceeded => Errno::DQUOT,
            Error::ReadOnly => Errno::ROFS,
        };
        if errno == Errno::FSCORRUPTED || errno == Errno::IO {
            crate::kerr!("apfs: {e}");
        }
        errno
    }
}

/// What a C function that returns zero or a negative errno returned.
pub(crate) fn check(rc: i32) -> KResult<()> {
    if rc == 0 { Ok(()) } else { Err(Errno(-rc)) }
}

/// The return value of a call that produces nothing.
pub(crate) fn status(r: KResult<()>) -> i32 {
    match r {
        Ok(()) => 0,
        Err(Errno(n)) => -n,
    }
}

/// The return value of a call that produces a byte count.
pub(crate) fn count(r: KResult<usize>) -> isize {
    match r.and_then(|n| isize::try_from(n).map_err(|_| Errno::OVERFLOW)) {
        Ok(n) => n,
        Err(Errno(n)) => -(n as isize),
    }
}
