// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Extended attribute record fields and stream storage.
pub const DATA_STREAM: u16 = 1;
pub const DATA_EMBEDDED: u16 = 2;
const DESCRIPTOR_SIZE: usize = 48;
pub const MAX_EMBEDDED_SIZE: usize = 3804;

/// Conditions from the Linux setxattr syscall. These bits do not belong in
/// the APFS record's storage flags.
pub fn check_set_flags(flags: u32, exists: bool) -> Result<(), SetError> {
    const CREATE: u32 = 1;
    const REPLACE: u32 = 2;
    if flags & !(CREATE | REPLACE) != 0 {
        Err(SetError::InvalidFlags)
    } else if exists && flags & CREATE != 0 {
        Err(SetError::Exists)
    } else if !exists && flags & REPLACE != 0 {
        Err(SetError::Missing)
    } else {
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SetError {
    InvalidFlags,
    Exists,
    Missing,
}

/// The stored name length includes its single trailing NUL.
pub fn key_name(key: &[u8]) -> Option<&[u8]> {
    let length = u16::from_le_bytes(key.get(8..10)?.try_into().ok()?) as usize;
    let end = 10usize.checked_add(length)?;
    if end != key.len() {
        return None;
    }
    let name = key.get(10..end)?.strip_suffix(&[0])?;
    (!name.is_empty() && !name.contains(&0)).then_some(name)
}

/// Describe the value using only the header and (for streams) the object ID.
#[derive(Debug)]
pub struct ValueLayout {
    pub flags: u16,
    pub data_len: usize,
    pub stream_id: Option<u64>,
}

pub fn value_layout(owner: u64, prefix: &[u8], record_len: usize) -> Option<ValueLayout> {
    use crate::volume::{CATALOG_ID_MASK, FIRST_USER_ID};

    let header = prefix.get(..4)?;
    let flags = u16::from_le_bytes([header[0], header[1]]);
    let (data_len, stream_id) = match flags & (DATA_STREAM | DATA_EMBEDDED) {
        DATA_EMBEDDED => (u16::from_le_bytes([header[2], header[3]]) as usize, None),
        DATA_STREAM => {
            // APFS ignores xdata_len when xdata holds a j_xattr_dstream_t.
            let id = u64::from_le_bytes(prefix.get(4..12)?.try_into().ok()?);
            if id == owner || !(FIRST_USER_ID..=CATALOG_ID_MASK).contains(&id) {
                return None;
            }
            (DESCRIPTOR_SIZE, Some(id))
        }
        _ => return None,
    };
    (data_len <= record_len.checked_sub(4)?).then_some(ValueLayout {
        flags,
        data_len,
        stream_id,
    })
}

pub fn value_parts_for(owner: u64, record: &[u8]) -> Option<(u16, &[u8])> {
    let layout = value_layout(owner, record, record.len())?;
    Some((layout.flags, &record[4..4 + layout.data_len]))
}

pub fn value_parts(record: &[u8]) -> Option<(u16, &[u8])> {
    value_parts_for(0, record)
}

/// Replace the storage representation while retaining the record's other bits.
pub fn storage_flags(flags: u16, streamed: bool) -> u16 {
    (flags & !(DATA_STREAM | DATA_EMBEDDED)) | if streamed { DATA_STREAM } else { DATA_EMBEDDED }
}

pub fn requires_stream(name: &[u8], size: usize, max_inline: usize) -> bool {
    name == b"com.apple.ResourceFork" || size > max_inline
}

/// Expansion and a streamed value allocate separate runs. Each rounds up
/// independently, including when the source and value are both short.
pub fn data_blocks(decoded_bytes: u64, value_bytes: u64, streamed: bool, bs: u64) -> Option<u64> {
    if !bs.is_power_of_two() {
        return None;
    }
    let value_blocks = if streamed { value_bytes.div_ceil(bs) } else { 0 };
    decoded_bytes.div_ceil(bs).checked_add(value_blocks)
}

pub fn descriptor(id: u64, size: u64, allocated: u64, crypto: u64) -> [u8; 48] {
    let mut out = [0; 48];
    for (field, value) in out
        .chunks_exact_mut(8)
        .zip([id, size, allocated, crypto, size, 0])
    {
        field.copy_from_slice(&value.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn separate_xattr_streams_round_to_separate_blocks() {
        assert_eq!(data_blocks(1, 1, true, 4096), Some(2));
        assert_eq!(data_blocks(4097, 100, false, 4096), Some(2));
        assert_eq!(data_blocks(0, 0, true, 16384), Some(0));
        assert_eq!(data_blocks(u64::MAX, 1, true, 1), None);
    }

    #[test]
    fn linux_attribute_conditions_distinguish_empty_values_from_absence() {
        for (flags, missing, present) in [
            (0, Ok(()), Ok(())),
            (1, Ok(()), Err(SetError::Exists)),
            (2, Err(SetError::Missing), Ok(())),
            (3, Err(SetError::Missing), Err(SetError::Exists)),
            (4, Err(SetError::InvalidFlags), Err(SetError::InvalidFlags)),
        ] {
            assert_eq!(check_set_flags(flags, false), missing);
            assert_eq!(check_set_flags(flags, true), present);
        }
    }

    #[test]
    fn streamed_records_ignore_the_embedded_byte_count() {
        let data = descriptor(27, 4097, 8192, 0);
        let mut record = [0; 52];
        record[..2].copy_from_slice(&(DATA_STREAM | 4).to_le_bytes());
        record[4..].copy_from_slice(&data);
        for count in [0u16, 1, 47, 48, u16::MAX] {
            record[2..4].copy_from_slice(&count.to_le_bytes());
            assert_eq!(value_parts_for(16, &record), Some((5, &data[..])));
            assert_eq!(
                value_layout(16, &record[..12], 52).unwrap().stream_id,
                Some(27)
            );
        }
        assert!(value_layout(16, &record[..12], 51).is_none());
        assert!(value_layout(16, &record[..11], 52).is_none());
        assert!(value_layout(27, &record, 52).is_none());
        for id in [0u64, 15, 1 << 60] {
            record[4..12].copy_from_slice(&id.to_le_bytes());
            assert!(value_parts(&record).is_none());
        }
    }

    #[test]
    fn embedded_records_use_the_declared_length_and_one_storage_flag() {
        let mut record = [DATA_EMBEDDED as u8, 0, 2, 0, 10, 11, 12];
        assert_eq!(value_parts(&record), Some((DATA_EMBEDDED, &record[4..6])));
        assert_eq!(value_layout(16, &record[..4], 7).unwrap().stream_id, None);
        record[2] = 4;
        assert!(value_parts(&record).is_none());
        for flags in [0, DATA_STREAM | DATA_EMBEDDED] {
            record[0] = flags as u8;
            record[2] = 0;
            assert!(value_parts(&record).is_none());
        }
    }

    #[test]
    fn key_name_rejects_trailing_bytes() {
        let mut key = [0u8; 14];
        key[8..10].copy_from_slice(&4u16.to_le_bytes());
        key[10..14].copy_from_slice(b"foo\0");
        assert_eq!(key_name(&key), Some(&b"foo"[..]));
        let mut trailing = [0u8; 15];
        trailing[..14].copy_from_slice(&key);
        trailing[14] = b'x';
        assert_eq!(key_name(&trailing), None);
    }
}
