// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Allocation-free encoding and decoding of APFS directory records.
use crate::le::{U16, U32, U64};
use crate::pod;
use crate::unicode::J_DREC_LEN_MASK;

/// Largest UTF-8 component that fits the hashed key length, excluding its NUL.
pub const MAX_NAME_BYTES: usize = J_DREC_LEN_MASK as usize - 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameError {
    InvalidComponent,
    InvalidEncoding,
    TooLong,
}

/// Validate a new directory component. Plain keys have no packed word and
/// return zero. Hashed keys carry the hash and length used by the catalog.
pub fn new_name_word(name: &[u8], hashed: bool, fold: bool) -> Result<u32, NameError> {
    if name.len() > MAX_NAME_BYTES {
        return Err(NameError::TooLong);
    }
    if name.is_empty() || matches!(name, b"." | b"..") || name.iter().any(|&b| b == 0 || b == b'/')
    {
        return Err(NameError::InvalidComponent);
    }
    let text = core::str::from_utf8(name).map_err(|_| NameError::InvalidEncoding)?;
    if name.len() > 255 && text.encode_utf16().count() > 255 {
        return Err(NameError::TooLong);
    }
    if !hashed {
        return Ok(0);
    }
    if !name.is_ascii() && !crate::unicode::valid_new_text(text) {
        return Err(NameError::InvalidEncoding);
    }
    crate::unicode::drec_key_word(name, fold).ok_or(NameError::InvalidEncoding)
}

/// Emit one catalog key into the caller's storage. The header already
/// contains the parent object ID and directory record type.
pub fn encode_key(head: u64, name: &[u8], word: Option<u32>, mut append: impl FnMut(&[u8])) {
    append(&head.to_le_bytes());
    match word {
        Some(w) => append(&w.to_le_bytes()),
        None => append(&(name.len() as u16 + 1).to_le_bytes()),
    }
    append(name);
    append(&[0]);
}

/// Decode the name and its optional packed hash/length word from a directory key.
pub fn name_fields(key: &[u8], hashed: bool) -> Option<(Option<u32>, &[u8])> {
    let (word, offset, length): (Option<u32>, usize, usize) = if hashed {
        let word = pod::get_at::<U32>(key, 8)?.get();
        (Some(word), 12, (word & J_DREC_LEN_MASK) as usize)
    } else {
        (None, 10, pod::get_at::<U16>(key, 8)?.get() as usize)
    };
    let end = offset.checked_add(length)?;
    if end != key.len() {
        return None;
    }
    let name = key.get(offset..end)?.strip_suffix(&[0])?;
    if name.is_empty()
        || name.len() > MAX_NAME_BYTES
        || matches!(name, b"." | b"..")
        || name.iter().any(|&b| b == 0 || b == b'/')
    {
        return None;
    }
    Some((word, name))
}

/// File type stored in the low bits of a directory entry's flags; matches `DT_*`.
pub mod dt {
    pub const MASK: u16 = 0x000F;
    pub const UNKNOWN: u16 = 0;
    pub const FIFO: u16 = 1;
    pub const CHR: u16 = 2;
    pub const DIR: u16 = 4;
    pub const BLK: u16 = 6;
    pub const REG: u16 = 8;
    pub const LNK: u16 = 10;
    pub const SOCK: u16 = 12;
    pub const WHT: u16 = 14;
}

#[derive(Clone, Copy, Debug)]
pub struct DrecVal<'a> {
    pub file_id: u64,
    pub date_added: u64,
    pub flags: u16,
    pub xfields: &'a [u8],
}

pub const J_DREC_VAL_LEN: usize = 18;

impl<'a> DrecVal<'a> {
    /// Fixed value prefix. A sibling ID, when present, follows in the xfields.
    pub fn header(file_id: u64, date_added: u64, flags: u16) -> [u8; J_DREC_VAL_LEN] {
        let mut out = [0; J_DREC_VAL_LEN];
        out[..8].copy_from_slice(&file_id.to_le_bytes());
        out[8..16].copy_from_slice(&date_added.to_le_bytes());
        out[16..].copy_from_slice(&flags.to_le_bytes());
        out
    }

    pub fn parse(v: &'a [u8]) -> Option<Self> {
        Some(Self {
            file_id: pod::get::<U64>(v)?.get(),
            date_added: pod::get_at::<U64>(v, 8)?.get(),
            flags: pod::get_at::<U16>(v, 16)?.get(),
            xfields: v.get(J_DREC_VAL_LEN..)?,
        })
    }
    #[inline]
    pub fn file_type(&self) -> u16 {
        self.flags & dt::MASK
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jrec::DrecKey;

    #[test]
    fn record_encoders_preserve_plain_and_hashed_disk_bytes() {
        let head = [0x34, 0x12, 0, 0, 0, 0, 0, 0x90];
        let name = "é".as_bytes();
        let suffix = [0xc3, 0xa9, 0];
        for (word, prefix) in [
            (None, &[3, 0][..]),
            (Some(0x2468ac03), &[3, 0xac, 0x68, 0x24][..]),
        ] {
            assert_eq!(
                DrecKey::encode(0x1234, name, word),
                [head.as_slice(), prefix, &suffix].concat()
            );
        }
        assert_eq!(
            DrecVal::encode(0x1234, 0x1122334455667788, 0x0108, &[0x42]),
            [
                0x34, 0x12, 0, 0, 0, 0, 0, 0, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11, 8, 1,
                0x42
            ]
        );
    }

    #[test]
    fn validates_components_before_encoding_either_key_layout() {
        for hashed in [false, true] {
            for invalid in [
                &b""[..],
                b".",
                b"..",
                b"a/b",
                b"a\0b",
                b"\xff",
                &[b'a'; 256],
            ] {
                assert!(new_name_word(invalid, hashed, false).is_err());
            }
            assert!(new_name_word(&[b'a'; 255], hashed, false).is_ok());
        }
    }

    #[test]
    fn length_counts_utf16_units_in_the_original_spelling() {
        for hashed in [false, true] {
            for (ch, limit) in [("é", 255), ("界", 255), ("🍎", 127), ("e\u{301}", 127)] {
                assert!(new_name_word(ch.repeat(limit).as_bytes(), hashed, false).is_ok());
                assert_eq!(
                    new_name_word(ch.repeat(limit + 1).as_bytes(), hashed, false),
                    Err(NameError::TooLong)
                );
            }
        }
    }

    #[test]
    fn hashed_creation_checks_assigned_text_and_decomposed_runs() {
        for fold in [false, true] {
            for text in ["\u{0378}", "\u{fdd0}", "\u{10ffff}"] {
                assert_eq!(
                    new_name_word(text.as_bytes(), true, fold),
                    Err(NameError::InvalidEncoding)
                );
            }
            for text in ["\u{e123}", "\u{1fae9}"] {
                assert!(new_name_word(text.as_bytes(), true, fold).is_ok());
            }
            for (prefix, limit) in [("a", 31), ("á", 30), ("", 32)] {
                let accepted = alloc::format!("{prefix}{}", "\u{301}".repeat(limit));
                assert!(new_name_word(accepted.as_bytes(), true, fold).is_ok());
                let refused = alloc::format!("{accepted}\u{301}");
                assert_eq!(
                    new_name_word(refused.as_bytes(), true, fold),
                    Err(NameError::InvalidEncoding)
                );
            }
        }
    }

    #[test]
    fn both_key_layouts_require_one_terminated_name() {
        for word in [None, Some((0x12345 << 10) | 4)] {
            let key = DrecKey::encode(16, b"abc", word);
            let hashed = word.is_some();
            assert_eq!(name_fields(&key, hashed), Some((word, &b"abc"[..])));
            assert_eq!(name_fields(&key[..key.len() - 1], hashed), None);
            let mut embedded_nul = key;
            let second = embedded_nul.len() - 3;
            embedded_nul[second] = 0;
            assert_eq!(name_fields(&embedded_nul, hashed), None);
            let empty = DrecKey::encode(16, b"", word.map(|w| (w & !J_DREC_LEN_MASK) | 1));
            assert_eq!(name_fields(&empty, hashed), None);
            let mut trailing = DrecKey::encode(16, b"abc", word);
            trailing.push(0x55);
            assert_eq!(name_fields(&trailing, hashed), None);
        }
    }

    #[test]
    fn value_preserves_flags_and_trailing_xfields() {
        let bytes = DrecVal::encode(123, 456, 0x108, b"trailer");
        let value = DrecVal::parse(&bytes).unwrap();
        assert_eq!(value.file_id, 123);
        assert_eq!(value.date_added, 456);
        assert_eq!(value.flags, 0x108);
        assert_eq!(value.file_type(), dt::REG);
        assert_eq!(value.xfields, b"trailer");
        assert!(DrecVal::parse(&bytes[..J_DREC_VAL_LEN - 1]).is_none());
    }
}
