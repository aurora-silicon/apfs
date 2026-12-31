// SPDX-License-Identifier: MIT OR GPL-2.0-only
#[path = "format.rs"]
pub mod format;
#[path = "inflate.rs"]
pub mod inflate;
#[path = "lzbitmap.rs"]
pub mod lzbitmap;
#[path = "lzfse.rs"]
pub mod lzfse;
#[path = "lzvn.rs"]
pub mod lzvn;

/// Why a stream could not be decompressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The stream ended in the middle of something.
    Truncated,
    /// A code, length or distance the format does not allow.
    Malformed(&'static str),
    /// More output than the caller said the stream produces.
    TooLong,
}

pub type Result<T> = core::result::Result<T, Error>;

/// An overlapping match repeats the initial distance bytes. Double the span
/// that is already available instead of serializing one copy per byte.
fn copy_match(out: &mut [u8], at: &mut usize, back: usize, len: usize) -> Result<()> {
    if back == 0 || back > *at {
        return Err(Error::Malformed("invalid match distance"));
    }
    let end = at
        .checked_add(len)
        .filter(|&n| n <= out.len())
        .ok_or(Error::TooLong)?;
    if back == 1 {
        let byte = out[*at - 1];
        out[*at..end].fill(byte);
    } else {
        let mut n = back.min(len);
        out.copy_within(*at - back..*at - back + n, *at);
        while n < len {
            let take = n.min(len - n);
            out.copy_within(*at..*at + take, *at + n);
            n += take;
        }
    }
    *at = end;
    Ok(())
}
