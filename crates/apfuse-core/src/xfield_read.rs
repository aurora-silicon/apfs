// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Extended fields: the optional, type-tagged trailer on inode and directory
//! entry records.

use crate::le::U16;
use crate::on_disk;
use crate::pod::{self};

/// Extended field types found on inodes.
pub mod ino_ext {
    pub const SNAP_XID: u8 = 1;
    pub const DELTA_TREE_OID: u8 = 2;
    pub const DOCUMENT_ID: u8 = 3;
    /// Name of the file's primary link, kept for hard-linked inodes.
    pub const NAME: u8 = 4;
    pub const PREV_FSIZE: u8 = 5;
    pub const RESERVED_6: u8 = 6;
    pub const FINDER_INFO: u8 = 7;
    /// The file's data stream. Absent for directories and empty files.
    pub const DSTREAM: u8 = 8;
    pub const RESERVED_9: u8 = 9;
    pub const DIR_STATS_KEY: u8 = 10;
    pub const FS_UUID: u8 = 11;
    pub const RESERVED_12: u8 = 12;
    pub const SPARSE_BYTES: u8 = 13;
    /// Device number for block and character specials.
    pub const RDEV: u8 = 14;
    pub const PURGEABLE_FLAGS: u8 = 15;
    pub const ORIG_SYNC_ROOT_ID: u8 = 16;
}

/// Extended field types found on directory entries.
pub mod drec_ext {
    pub const SIBLING_ID: u8 = 1;
}

pub mod xf_flag {
    pub const DATA_DEPENDENT: u8 = 0x01;
    pub const DO_NOT_COPY: u8 = 0x02;
    pub const RESERVED_4: u8 = 0x04;
    pub const CHILDREN_INHERIT: u8 = 0x08;
    pub const USER_FIELD: u8 = 0x10;
    pub const SYSTEM_FIELD: u8 = 0x20;
    pub const RESERVED_40: u8 = 0x40;
    pub const RESERVED_80: u8 = 0x80;

    /// Preserve reserved on-disk bits when changing a known field's value.
    pub fn replace(old: u8, flags: u8) -> u8 {
        flags | (old & (RESERVED_4 | RESERVED_40 | RESERVED_80))
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct XFieldHeader {
    pub ty: u8,
    pub flags: u8,
    pub size: U16,
}
on_disk!(XFieldHeader, 4, 2);

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct XFieldBlobHeader {
    pub num_exts: U16,
    pub used_data: U16,
}
on_disk!(XFieldBlobHeader, 4, 2);

/// Parsed view over an extended-field blob.
///
/// The blob trails a record inside a B-tree node and is therefore unaligned;
/// headers are read by value and payloads are handed back as slices.
#[derive(Clone, Copy, Debug)]
pub struct XFields<'a> {
    /// The `num_exts` fixed-size headers.
    headers: &'a [u8],
    count: usize,
    data: &'a [u8],
}

impl<'a> XFields<'a> {
    /// Parse the blob trailing a record. An empty trailer yields an empty set.
    pub fn parse(blob: &'a [u8]) -> Option<Self> {
        if blob.is_empty() {
            return Some(Self {
                headers: &[],
                count: 0,
                data: &[],
            });
        }
        let hdr = pod::get::<XFieldBlobHeader>(blob)?;
        let count = hdr.num_exts.get() as usize;
        let headers = blob.get(4..4 + count * 4)?;
        let data = blob.get(4 + count * 4..)?;
        // Apple-produced records count the padded payload area in used_data.
        if data.len() != usize::from(hdr.used_data.get()) || count > 256 {
            return None;
        }
        let mut seen = [0u64; 4];
        let mut used = 0usize;
        for desc in headers.as_chunks::<4>().0 {
            let ty = usize::from(desc[0]);
            let mask = 1 << (ty % 64);
            if seen[ty / 64] & mask != 0 {
                return None;
            }
            seen[ty / 64] |= mask;
            used += usize::from(u16::from_le_bytes([desc[2], desc[3]])).next_multiple_of(8);
        }
        if used != data.len() {
            return None;
        }
        Some(Self {
            headers,
            count,
            data,
        })
    }

    #[inline]
    fn header(&self, i: usize) -> Option<XFieldHeader> {
        pod::get_at::<XFieldHeader>(self.headers, i * 4)
    }

    /// Value of the first field of type `ty`.
    ///
    /// Payloads sit back to back in the data area, each padded so the next one
    /// starts eight-byte aligned.
    pub fn get(&self, ty: u8) -> Option<&'a [u8]> {
        let mut off = 0usize;
        for i in 0..self.count {
            let h = self.header(i)?;
            let size = h.size.get() as usize;
            if h.ty == ty {
                return self.data.get(off..off.checked_add(size)?);
            }
            off = off.checked_add(size)?.next_multiple_of(8);
        }
        None
    }

    pub fn iter(&self) -> impl Iterator<Item = (u8, u8, &'a [u8])> + Clone + '_ {
        let mut off = 0usize;
        (0..self.count).map_while(move |i| {
            let h = self.header(i)?;
            let size = h.size.get() as usize;
            let v = self.data.get(off..off.checked_add(size)?)?;
            off = off.checked_add(size)?.next_multiple_of(8);
            Some((h.ty, h.flags, v))
        })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.count
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// The APFS RDEV field stores Darwin's eight-bit major and 24-bit minor.
/// Linux's new_encode_dev (also used by FUSE) stores 12 and 20 bits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApfsDevice(pub u32);

impl ApfsDevice {
    pub fn from_linux(encoded: u32) -> Option<Self> {
        let major = (encoded >> 8) & 0xfff;
        let minor = (encoded & 0xff) | ((encoded >> 12) & 0xfff00);
        (major <= 0xff).then_some(Self(major << 24 | minor))
    }

    pub fn major(self) -> u32 {
        self.0 >> 24
    }
    pub fn minor(self) -> u32 {
        self.0 & 0xffffff
    }

    pub fn to_linux(self) -> Option<u32> {
        let minor = self.minor();
        (minor <= 0xfffff)
            .then_some((minor & 255) | (self.major() << 8) | ((minor & 0xfff00) << 12))
    }
}

/// Typed fields needed to instantiate a Linux inode. Keep references to the
/// original node, including the full data stream used by writeback.
#[derive(Debug, Default)]
pub struct InodeFields<'a> {
    pub name: Option<&'a [u8]>,
    pub stream: Option<&'a [u8; 40]>,
    pub sparse: u64,
    pub rdev: u32,
}

impl<'a> InodeFields<'a> {
    pub fn decode(blob: &'a [u8]) -> Option<Self> {
        let mut out = InodeFields::default();
        for (ty, _, value) in XFields::parse(blob)?.iter() {
            match ty {
                ino_ext::NAME => {
                    let name = value.strip_suffix(&[0])?;
                    if name.contains(&0) {
                        return None;
                    }
                    out.name = Some(name);
                }
                ino_ext::DSTREAM => out.stream = Some(value.try_into().ok()?),
                ino_ext::SPARSE_BYTES => out.sparse = u64::from_le_bytes(value.try_into().ok()?),
                ino_ext::RDEV => out.rdev = u32::from_le_bytes(value.try_into().ok()?),
                _ => {}
            }
        }
        Some(out)
    }
}

/// An edit to one field. A missing value removes it. Callers order edits
/// by type, so additions to a sorted source remain sorted.
#[derive(Debug, Clone, Copy)]
pub struct FieldEdit<'a> {
    pub ty: u8,
    pub flags: u8,
    pub value: Option<&'a [u8]>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum FieldError {
    Invalid,
    NoSpace,
}

type Field<'a> = (u8, u8, &'a [u8]);

/// Validate the disk widths and field identities before touching the output.
fn layout<'a>(fields: impl Iterator<Item = Field<'a>>) -> Result<(usize, usize), FieldError> {
    let mut count = 0;
    let mut used = 0usize;
    let mut seen = [0u64; 4];
    for (ty, _, bytes) in fields {
        let word = &mut seen[usize::from(ty) / 64];
        let mask = 1 << (ty % 64);
        if *word & mask != 0 {
            return Err(FieldError::Invalid);
        }
        *word |= mask;
        let len = u16::try_from(bytes.len()).map_err(|_| FieldError::NoSpace)?;
        used += usize::from(len).next_multiple_of(8);
        count += 1;
    }
    let total = if count == 0 { 0 } else { 4 + count * 4 + used };
    u16::try_from(total)
        .map(|len| (count, usize::from(len)))
        .map_err(|_| FieldError::NoSpace)
}

pub fn encoded_size<'a>(fields: impl Iterator<Item = Field<'a>>) -> Result<usize, FieldError> {
    layout(fields).map(|(_, size)| size)
}

pub fn encode_into<'a>(
    fields: impl Iterator<Item = Field<'a>> + Clone,
    out: &mut [u8],
) -> Result<usize, FieldError> {
    let (count, size) = layout(fields.clone())?;
    if size == 0 {
        return Ok(0);
    }
    let out = out.get_mut(..size).ok_or(FieldError::NoSpace)?;
    let start = 4 + count * 4;
    out[..2].copy_from_slice(&(count as u16).to_le_bytes());
    out[2..4].copy_from_slice(&((size - start) as u16).to_le_bytes());
    let (headers, data) = out[4..].split_at_mut(count * 4);
    let mut at = 0;
    for (desc, (ty, flags, value)) in headers.as_chunks_mut::<4>().0.iter_mut().zip(fields) {
        desc[..2].copy_from_slice(&[ty, flags]);
        desc[2..].copy_from_slice(&(value.len() as u16).to_le_bytes());
        let end = at + value.len();
        data[at..end].copy_from_slice(value);
        at = end.next_multiple_of(8);
        data[end..at].fill(0);
    }
    Ok(size)
}

impl<'a> XFields<'a> {
    /// Rewrite directly between distinct buffers. Unedited field payloads and
    /// flags are copied from their source slices without allocating.
    pub fn rewrite(&self, edits: &[FieldEdit<'a>], out: &mut [u8]) -> Result<usize, FieldError> {
        if edits.windows(2).any(|pair| pair[0].ty >= pair[1].ty) {
            return Err(FieldError::Invalid);
        }
        let mut existing = self
            .iter()
            .filter_map(|field| match edits.iter().find(|edit| edit.ty == field.0) {
                Some(edit) => edit
                    .value
                    .map(|v| (edit.ty, xf_flag::replace(field.1, edit.flags), v)),
                None => Some(field),
            })
            .peekable();
        let mut added = edits
            .iter()
            .filter_map(|edit| {
                let value = edit.value?;
                self.get(edit.ty)
                    .is_none()
                    .then_some((edit.ty, edit.flags, value))
            })
            .peekable();
        let fields = core::iter::from_fn(move || match (existing.peek(), added.peek()) {
            (Some(a), Some(b)) if b.0 < a.0 => added.next(),
            (Some(_), _) => existing.next(),
            _ => added.next(),
        });
        encode_into(fields, out)
    }
}

/// Add the sibling id to the original directory record, retaining the exact
/// date, type flags, and any other extended fields.
pub fn promote_drec(src: &[u8], id: u64, out: &mut [u8]) -> Result<usize, FieldError> {
    const FIXED: usize = 18;
    let trailer = src.get(FIXED..).ok_or(FieldError::Invalid)?;
    if !(16..1 << 60).contains(&id) {
        return Err(FieldError::Invalid);
    }
    let fields = XFields::parse(trailer).ok_or(FieldError::Invalid)?;
    if fields.get(drec_ext::SIBLING_ID).is_some() {
        return Err(FieldError::Invalid);
    }
    let edit = FieldEdit {
        ty: drec_ext::SIBLING_ID,
        flags: xf_flag::DO_NOT_COPY,
        value: Some(&id.to_le_bytes()),
    };
    let size = fields.rewrite(&[edit], out.get_mut(FIXED..).ok_or(FieldError::NoSpace)?)?;
    out[..FIXED].copy_from_slice(&src[..FIXED]);
    Ok(FIXED + size)
}

/// Directory entries with a sibling id carry this one-field trailer.
pub fn sibling_trailer(id: u64) -> [u8; 16] {
    let mut out = [0; 16];
    out[..8].copy_from_slice(&[1, 0, 8, 0, drec_ext::SIBLING_ID, xf_flag::DO_NOT_COPY, 8, 0]);
    out[8..].copy_from_slice(&id.to_le_bytes());
    out
}

/// Validate the trailer before using a sibling id to change another record.
pub fn sibling_id(blob: &[u8]) -> Option<Option<u64>> {
    let fields = XFields::parse(blob)?;
    let mut id = None;
    let mut seen = 0;
    for (ty, _, value) in fields.iter() {
        seen += 1;
        if ty == drec_ext::SIBLING_ID {
            let n = u64::from_le_bytes(value.try_into().ok()?);
            if !(16..(1 << 60)).contains(&n) || id.replace(n).is_some() {
                return None;
            }
        }
    }
    (seen == fields.len()).then_some(id)
}

#[cfg(test)]
mod sibling_tests {
    use super::*;
    #[test]
    fn sibling_ids_round_trip_and_require_the_whole_field() {
        assert_eq!(sibling_id(&[]), Some(None));
        let field = sibling_trailer(37);
        assert_eq!(sibling_id(&field), Some(Some(37)));
        for n in 1..field.len() {
            assert_eq!(sibling_id(&field[..n]), None);
        }
        assert_eq!(sibling_id(&sibling_trailer(3)), None);
    }
}

#[cfg(test)]
mod edit_tests {
    use super::*;

    #[test]
    fn preserves_unknown_fields_when_growing_and_removing_fields() {
        let payload = [0xab; 1200];
        let mut src = [0; 1800];
        let mut entries = [(0u8, 0u8, &[][..]); 21];
        for (i, f) in entries.iter_mut().enumerate() {
            *f = (40 + i as u8, 0x20, &[0x79][..]);
        }
        entries[7].2 = &payload;
        let n = encode_into(entries.into_iter(), &mut src).unwrap();
        let fields = XFields::parse(&src[..n]).unwrap();
        let changes = [
            FieldEdit {
                ty: 4,
                flags: 2,
                value: Some(b"renamed\0"),
            },
            FieldEdit {
                ty: 45,
                flags: 0,
                value: None,
            },
        ];
        let mut dst = [0xcc; 1800];
        assert_eq!(
            fields.rewrite(&changes, &mut dst[..16]),
            Err(FieldError::NoSpace)
        );
        assert!(dst.iter().all(|b| *b == 0xcc));
        let len = fields.rewrite(&changes, &mut dst).unwrap();
        let changed = XFields::parse(&dst[..len]).unwrap();
        assert_eq!(changed.get(4), Some(&b"renamed\0"[..]));
        assert_eq!(changed.get(45), None);
        assert!(
            changed
                .iter()
                .filter(|(t, _, _)| *t != 4)
                .eq(entries.into_iter().filter(|f| f.0 != 45))
        );
    }

    #[test]
    fn validates_the_entire_record_including_duplicates_and_alignment() {
        let mut out = [0; 40];
        let len = encode_into(
            [(4, 2, &b"A\0"[..]), (7, 0, &b"12345678"[..])].into_iter(),
            &mut out,
        )
        .unwrap();
        assert!(XFields::parse(&out[..len]).is_some());
        for n in 1..len {
            assert!(XFields::parse(&out[..n]).is_none());
        }
        let mut wrong_used = out;
        wrong_used[2] -= 1;
        assert!(XFields::parse(&wrong_used[..len]).is_none());
        out[8] = out[4];
        assert!(XFields::parse(&out[..len]).is_none());
    }

    #[test]
    fn replacing_a_known_field_keeps_reserved_bits() {
        let mut old = [0; 24];
        let len = encode_into([(4, 0x46, &b"a\0"[..])].into_iter(), &mut old).unwrap();
        let mut new = [0; 32];
        let edit = FieldEdit {
            ty: 4,
            flags: 2,
            value: Some(b"longer\0"),
        };
        let n = XFields::parse(&old[..len])
            .unwrap()
            .rewrite(&[edit], &mut new)
            .unwrap();
        assert_eq!(
            XFields::parse(&new[..n]).unwrap().iter().next(),
            Some((4, 0x46, &b"longer\0"[..]))
        );
    }

    #[test]
    fn device_encodings_agree_with_native_major_minor() {
        let disk = ApfsDevice(0x2a00_1234);
        assert_eq!(disk.major(), 42);
        assert_eq!(disk.minor(), 0x1234);
        assert_eq!(disk.to_linux(), Some(0x0120_2a34));
        assert_eq!(ApfsDevice::from_linux(0x0120_2a34), Some(disk));
        assert_eq!(ApfsDevice::from_linux(0x0001_0000), None);
        assert_eq!(ApfsDevice(0x0010_0000).to_linux(), None);
    }

    #[test]
    fn promotion_preserves_the_directory_value_and_unrelated_field() {
        let mut old = [0x49; 64];
        let n = encode_into([(19, 0x42, &b"future"[..])].into_iter(), &mut old[18..]).unwrap();
        let mut new = [0; 80];
        let len = promote_drec(&old[..18 + n], 47, &mut new).unwrap();
        assert_eq!(&old[..18], &new[..18]);
        let fields = XFields::parse(&new[18..len]).unwrap();
        assert_eq!(fields.get(19), Some(&b"future"[..]));
        assert_eq!(sibling_id(&new[18..len]), Some(Some(47)));
    }
}
