// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! APFS symlink targets can be embedded or stored in a separate attribute stream.
pub const MAX_STORED: usize = 4096;

/// macOS includes a trailing NUL. Accept older unterminated values if the
/// visible target and a terminator still fit the Linux pathname limit.
pub fn visible_len(stored: u64, last: u8) -> Option<u64> {
    if stored == 0 || stored > MAX_STORED as u64 {
        return None;
    }
    let visible = stored - u64::from(last == 0);
    (visible != 0 && visible < MAX_STORED as u64).then_some(visible)
}

pub fn target(bytes: &[u8]) -> Option<&[u8]> {
    let len = visible_len(bytes.len() as u64, *bytes.last()?)? as usize;
    let path = &bytes[..len];
    (!path.contains(&0)).then_some(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_path_bytes_without_requiring_utf8() {
        assert_eq!(target(b"../\xff\0"), Some(&b"../\xff"[..]));
        assert_eq!(target(b"../\xff"), Some(&b"../\xff"[..]));
        for bad in [&b""[..], b"\0", b"prefix\0suffix", b"path\0\0"] {
            assert_eq!(target(bad), None);
        }
        assert_eq!(visible_len(4096, 0), Some(4095));
        assert_eq!(visible_len(4096, b'a'), None);
        assert_eq!(visible_len(4097, 0), None);
    }
}
