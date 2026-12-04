// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Errors surfaced by the format layer.

use crate::object::{ObjType, Oid, Paddr, Xid};
use core::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Block did not carry the expected magic number.
    BadMagic { expected: u32, found: u32 },
    /// Fletcher-64 mismatch; the block is torn or corrupt.
    Checksum { paddr: Paddr },
    /// Header said one thing, context expected another.
    WrongType {
        paddr: Paddr,
        expected: ObjType,
        found: ObjType,
    },
    /// Structure ran past the end of its block.
    Truncated { need: usize, have: usize },
    /// A field held a value outside its legal range.
    Malformed(&'static str),
    /// Virtual object had no mapping in the object map.
    NoMapping { oid: Oid, xid: Xid },
    /// Block address outside the container.
    OutOfBounds { paddr: Paddr },
    /// Container uses a feature this driver does not implement.
    Unsupported { feature: &'static str, bits: u64 },
    /// Volume is encrypted and no key is available.
    NeedsKey,
    /// Underlying storage failed.
    Io,

    // Conditions an operation reports back to a caller rather than a reader.
    /// The destination component cannot be stored on this volume.
    FileName(crate::directory::NameError),
    /// The name is already taken.
    Exists,
    /// The name does not exist.
    NotFound,
    /// The extended attribute does not exist, which callers are told apart
    /// from a missing file.
    NoAttribute,
    /// The directory still has entries in it.
    NotEmpty,
    /// A path component is not a directory.
    NotDir,
    /// The target is a directory and the operation is not for one.
    IsDir,
    /// The operation is not allowed on this object.
    NotPermitted,
    /// The container has no room left.
    NoSpace,
    /// The requested change exceeds the selected volume's allocation quota.
    QuotaExceeded,
    /// The volume is mounted read-only.
    ReadOnly,
    /// An argument was outside the range the format allows.
    Invalid(&'static str),
}

impl From<crate::xattr_stream::SetError> for Error {
    fn from(value: crate::xattr_stream::SetError) -> Self {
        use crate::xattr_stream::SetError;
        match value {
            SetError::InvalidFlags => Self::Invalid("setxattr flags"),
            SetError::Exists => Self::Exists,
            SetError::Missing => Self::NoAttribute,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic { expected, found } => {
                write!(
                    f,
                    "bad magic: expected {expected:#010x}, found {found:#010x}"
                )
            }
            Self::Checksum { paddr } => write!(f, "checksum mismatch at block {paddr}"),
            Self::WrongType {
                paddr,
                expected,
                found,
            } => write!(f, "block {paddr}: expected {expected:?}, found {found:?}"),
            Self::Truncated { need, have } => {
                write!(f, "structure needs {need} bytes, only {have} available")
            }
            Self::Malformed(what) => write!(f, "malformed: {what}"),
            Self::NoMapping { oid, xid } => {
                write!(f, "no object map entry for oid {oid:#x} at xid {xid}")
            }
            Self::OutOfBounds { paddr } => write!(f, "block {paddr} is outside the container"),
            Self::Unsupported { feature, bits } => {
                write!(f, "unsupported {feature} features: {bits:#x}")
            }
            Self::NeedsKey => f.write_str("volume is encrypted and locked"),
            Self::Io => f.write_str("i/o error"),
            Self::FileName(crate::directory::NameError::TooLong) => {
                f.write_str("file name too long")
            }
            Self::FileName(crate::directory::NameError::InvalidEncoding) => {
                f.write_str("file name has an invalid Unicode sequence")
            }
            Self::FileName(crate::directory::NameError::InvalidComponent) => {
                f.write_str("invalid path component")
            }
            Self::Exists => f.write_str("already exists"),
            Self::NotFound => f.write_str("no such file or directory"),
            Self::NoAttribute => f.write_str("no such attribute"),
            Self::NotEmpty => f.write_str("directory is not empty"),
            Self::NotDir => f.write_str("not a directory"),
            Self::IsDir => f.write_str("is a directory"),
            Self::NotPermitted => f.write_str("operation not permitted"),
            Self::QuotaExceeded => f.write_str("volume allocation quota exceeded"),
            Self::NoSpace => f.write_str("no space left on device"),
            Self::ReadOnly => f.write_str("read-only volume"),
            Self::Invalid(what) => write!(f, "invalid {what}"),
        }
    }
}

impl Error {
    /// Whether the error says the operation was refused rather than that it
    /// went wrong part-way. A refusal leaves nothing behind; a failure may
    /// have left half a change in an open transaction.
    pub fn is_transient(&self) -> bool {
        !matches!(
            self,
            Self::Exists
                | Self::NotFound
                | Self::NoAttribute
                | Self::NotEmpty
                | Self::NotDir
                | Self::IsDir
                | Self::NotPermitted
                | Self::ReadOnly
                | Self::FileName(_)
                | Self::Invalid(_)
        )
    }
}

#[cfg(feature = "std")]
impl std::error::Error for Error {}

pub type Result<T> = core::result::Result<T, Error>;
