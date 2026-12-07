// SPDX-License-Identifier: MIT OR GPL-2.0-only
use core::fmt;

#[derive(Debug)]
pub enum Error {
    /// The APFS engine refused or failed.
    Apfs(apfuse_core::Error),
    Io(std::io::Error),
    Image4(&'static str),
    Plist(&'static str),
    Zip(&'static str),
    /// A safety check failed. Nothing was written by the step that refused.
    Refused(String),
    /// A commit landed but reading it back did not show what was planned.
    Verify(String),
    Usage(String),
    /// Not a failure: a report finished and names its exit status.
    Exit(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Apfs(e) => write!(f, "APFS: {e}"),
            Error::Io(e) => write!(f, "{e}"),
            Error::Image4(what) => write!(f, "Image4: {what}"),
            Error::Plist(what) => write!(f, "property list: {what}"),
            Error::Zip(what) => write!(f, "zip: {what}"),
            Error::Refused(why) => write!(f, "refusing: {why}"),
            Error::Verify(what) => write!(f, "verification after commit failed: {what}"),
            Error::Usage(what) => f.write_str(what),
            Error::Exit(code) => write!(f, "exit status {code}"),
        }
    }
}

impl From<apfuse_core::Error> for Error {
    fn from(e: apfuse_core::Error) -> Self {
        Error::Apfs(e)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}

pub type Result<T, E = Error> = core::result::Result<T, E>;

/// Return a refusal from the enclosing function.
macro_rules! refuse {
    ($($arg:tt)*) => {
        return Err($crate::error::Error::Refused(format!($($arg)*)))
    };
}
pub(crate) use refuse;
