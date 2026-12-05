// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Filesystem tree records.
//!
//! Every record in a volume's root tree is keyed by a 64-bit word packing an
//! object id with a record type, optionally followed by a type-specific
//! discriminator (a name, a logical offset, a sibling id).

use core::cmp::Ordering;

use crate::le::{U16, U32, U64};
use crate::on_disk;
use crate::pod::{self};

pub use crate::volume::CATALOG_ID_MASK as OBJ_ID_MASK;
pub const OBJ_TYPE_SHIFT: u32 = 60;

/// Record types stored in the top four bits of a filesystem key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct RecType(pub u8);

macro_rules! rec_types {
    ($($name:ident = $value:expr, $label:literal;)*) => {
        impl RecType {
            $(pub const $name: RecType = RecType($value);)*
            pub const fn label(self) -> &'static str {
                match self.0 {
                    $($value => $label,)*
                    _ => "unknown",
                }
            }
        }
    };
}

rec_types! {
    ANY           = 0,  "any";
    SNAP_METADATA = 1,  "snap_metadata";
    EXTENT        = 2,  "extent";
    INODE         = 3,  "inode";
    XATTR         = 4,  "xattr";
    SIBLING_LINK  = 5,  "sibling_link";
    DSTREAM_ID    = 6,  "dstream_id";
    CRYPTO_STATE  = 7,  "crypto_state";
    FILE_EXTENT   = 8,  "file_extent";
    DIR_REC       = 9,  "dir_rec";
    DIR_STATS     = 10, "dir_stats";
    SNAP_NAME     = 11, "snap_name";
    SIBLING_MAP   = 12, "sibling_map";
    FILE_INFO     = 13, "file_info";
    INVALID       = 15, "invalid";
}

impl RecType {
    pub const MAX_VALID: u8 = 13;
}

impl core::fmt::Debug for RecType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}({})", self.label(), self.0)
    }
}

/// Header shared by every filesystem key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct JKey {
    pub obj_id_and_type: U64,
}
on_disk!(JKey, 8, 8);
crate::assert_no_padding!(JKey, [obj_id_and_type]);

impl JKey {
    #[inline]
    pub fn new(obj_id: u64, ty: RecType) -> Self {
        Self {
            obj_id_and_type: U64::new((obj_id & OBJ_ID_MASK) | ((ty.0 as u64) << OBJ_TYPE_SHIFT)),
        }
    }
    #[inline]
    pub fn obj_id(&self) -> u64 {
        self.obj_id_and_type.get() & OBJ_ID_MASK
    }
    #[inline]
    pub fn rec_type(&self) -> RecType {
        RecType((self.obj_id_and_type.get() >> OBJ_TYPE_SHIFT) as u8)
    }
}

/// Order two filesystem keys by `(obj_id, type)`.
///
/// The packed word cannot be compared directly: the type occupies the high
/// bits but sorts *after* the object id.
#[inline]
pub fn cmp_jkey_head(a: &JKey, b: &JKey) -> Ordering {
    a.obj_id()
        .cmp(&b.obj_id())
        .then_with(|| a.rec_type().cmp(&b.rec_type()))
}

// ---------------------------------------------------------------- inodes

/// Reserved inode numbers.
pub mod ino {
    pub const INVALID: u64 = 0;
    pub const ROOT_DIR_PARENT: u64 = 1;
    pub const ROOT_DIR: u64 = 2;
    /// Holds open-but-unlinked files and hard-link targets.
    pub const PRIV_DIR: u64 = crate::orphan::PRIVATE_DIR;
    pub const SNAP_DIR: u64 = 6;
    pub const PURGEABLE_DIR: u64 = 7;
    pub use crate::volume::FIRST_USER_ID as MIN_USER;
    /// Set on inode numbers belonging to the system volume of a volume group.
    pub use crate::volume::UNIFIED_ID_MARK as UNIFIED_ID_SPACE_MARK;
}

pub use crate::inode_record::{InodeVal, J_INODE_VAL_LEN, inode_flag};

impl<'a> InodeVal<'a> {
    pub fn parse(v: &'a [u8]) -> Option<Self> {
        if v.len() < J_INODE_VAL_LEN {
            return None;
        }
        Some(Self {
            parent_id: u64_at(v, 0)?,
            private_id: u64_at(v, 8)?,
            create_time: u64_at(v, 16)?,
            mod_time: u64_at(v, 24)?,
            change_time: u64_at(v, 32)?,
            access_time: u64_at(v, 40)?,
            internal_flags: u64_at(v, 48)?,
            nchildren_or_nlink: i32_at(v, 56)?,
            default_protection_class: u32_at(v, 60)?,
            write_generation_counter: u32_at(v, 64)?,
            bsd_flags: u32_at(v, 68)?,
            owner: u32_at(v, 72)?,
            group: u32_at(v, 76)?,
            mode: u16_at(v, 80)?,
            pad1: u16_at(v, 82)?,
            uncompressed_size: u64_at(v, 84)?,
            xfields: v.get(J_INODE_VAL_LEN..).unwrap_or_default(),
        })
    }

    #[inline]
    pub fn file_type(&self) -> u16 {
        self.mode & 0xF000
    }
    #[inline]
    pub fn is_dir(&self) -> bool {
        self.file_type() == 0x4000
    }
    #[inline]
    pub fn is_reg(&self) -> bool {
        self.file_type() == 0x8000
    }
    #[inline]
    pub fn is_symlink(&self) -> bool {
        self.file_type() == 0xA000
    }
    #[inline]
    pub fn nlink(&self) -> u32 {
        self.nchildren_or_nlink.max(0) as u32
    }
    #[inline]
    pub fn nchildren(&self) -> u32 {
        self.nchildren_or_nlink.max(0) as u32
    }
    #[inline]
    pub fn has_uncompressed_size(&self) -> bool {
        self.internal_flags & inode_flag::HAS_UNCOMPRESSED_SIZE != 0
    }
    /// True for inodes APFS keeps for its own bookkeeping, which must not be
    /// exposed through the filesystem interface.
    #[inline]
    pub fn is_private(&self) -> bool {
        self.internal_flags & inode_flag::IS_APFS_PRIVATE != 0
    }
    pub fn xfields(&self) -> Option<crate::xfield::XFields<'a>> {
        crate::xfield::XFields::parse(self.xfields)
    }

    /// Serialise the record, with `xfields` as its trailer.
    pub fn encode(&self, xfields: &[u8]) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::with_capacity(J_INODE_VAL_LEN + xfields.len());
        out.extend_from_slice(&self.fixed_bytes());
        out.extend_from_slice(xfields);
        out
    }
}

// ------------------------------------------------------- unaligned readers

/// Records with trailing variable-length data are not naturally aligned, so
/// they are read field by field rather than reinterpreted whole.
#[inline(always)]
fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}
#[inline(always)]
fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}
#[inline(always)]
fn u64_at(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}
#[inline(always)]
fn i32_at(b: &[u8], off: usize) -> Option<i32> {
    Some(i32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

/// A name stored as `len`-prefixed bytes where `len` counts the trailing NUL,
/// spanning exactly the remainder of `b` with no embedded NULs.
#[inline]
fn nul_name(b: &[u8], off: usize, len_with_nul: usize) -> Option<&[u8]> {
    let n = len_with_nul.checked_sub(1)?;
    if n == 0 || off.checked_add(len_with_nul)? != b.len() {
        return None;
    }
    let s = b.get(off..off + n)?;
    // macOS always writes the terminator; reject records that omit it or embed
    // interior NULs rather than silently accepting malformed names.
    (b.get(off + n) == Some(&0) && !s.contains(&0)).then_some(s)
}

// ------------------------------------------------------------ directories

pub use crate::unicode::{J_DREC_HASH_SHIFT, J_DREC_LEN_MASK};
pub const J_DREC_HASH_MASK: u32 = 0xFFFF_FC00;

pub use crate::directory::{DrecVal, J_DREC_VAL_LEN, dt};

/// A directory entry key. Volumes formatted since 10.13 carry a hash of the
/// normalised name, which is also the tree's primary sort field.
#[derive(Clone, Copy, Debug)]
pub struct DrecKey<'a> {
    pub hdr: JKey,
    /// The packed `hash | length` word, present only on hashed volumes. Kept
    /// whole rather than split, because it is the field the tree sorts by.
    pub key_word: Option<u32>,
    pub name: &'a [u8],
}

impl<'a> DrecKey<'a> {
    pub fn parse(key: &'a [u8], hashed: bool) -> Option<Self> {
        let hdr = pod::get::<JKey>(key)?;
        let (key_word, name) = crate::directory::name_fields(key, hashed)?;
        Some(Self {
            hdr,
            key_word,
            name,
        })
    }

    /// Hash of the normalised name, on a hashed volume.
    #[inline]
    pub fn hash(&self) -> Option<u32> {
        self.key_word
            .map(|w| (w & J_DREC_HASH_MASK) >> J_DREC_HASH_SHIFT)
    }

    /// Serialise a directory entry key.
    ///
    /// `word` is the packed hash and length for a hashed volume; without one
    /// the key carries a plain length instead.
    pub fn encode(parent: u64, name: &[u8], word: Option<u32>) -> alloc::vec::Vec<u8> {
        let hdr = JKey::new(parent, RecType::DIR_REC);
        let mut out = alloc::vec::Vec::with_capacity(12 + name.len() + 1);
        crate::directory::encode_key(hdr.obj_id_and_type.get(), name, word, |bytes| {
            out.extend_from_slice(bytes);
        });
        out
    }

    /// Byte length this key occupies on disk.
    #[inline]
    pub fn encoded_len(&self) -> usize {
        (if self.key_word.is_some() { 12 } else { 10 }) + self.name.len() + 1
    }
}

impl<'a> DrecVal<'a> {
    /// Serialise a directory entry's value, with `xfields` as its trailer.
    pub fn encode(
        file_id: u64,
        date_added: u64,
        flags: u16,
        xfields: &[u8],
    ) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::with_capacity(J_DREC_VAL_LEN + xfields.len());
        out.extend_from_slice(&Self::header(file_id, date_added, flags));
        out.extend_from_slice(xfields);
        out
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct JDirStatsVal {
    pub num_children: U64,
    pub total_size: U64,
    pub chained_key: U64,
    pub gen_count: U64,
}
on_disk!(JDirStatsVal, 32, 8);

// ---------------------------------------------------------------- xattrs

pub mod xattr_flag {
    /// Value is a `JDstream` naming a separate data stream.
    pub use crate::xattr_stream::DATA_STREAM;
    /// Value bytes follow inline.
    pub use crate::xattr_stream::DATA_EMBEDDED;
    pub const FILE_SYSTEM_OWNED: u16 = 0x4;
    pub const RESERVED_8: u16 = 0x8;
}

/// Largest inline extended attribute macOS will write.
pub use crate::xattr_stream::MAX_EMBEDDED_SIZE as XATTR_MAX_EMBEDDED_SIZE;

#[derive(Clone, Copy, Debug)]
pub struct XattrKey<'a> {
    pub hdr: JKey,
    pub name: &'a [u8],
}

impl<'a> XattrKey<'a> {
    pub fn parse(key: &'a [u8]) -> Option<Self> {
        Some(Self {
            hdr: pod::get::<JKey>(key)?,
            name: crate::xattr_stream::key_name(key)?,
        })
    }
    #[inline]
    pub fn encoded_len(&self) -> usize {
        10 + self.name.len() + 1
    }

    /// Serialise a key for `name`, which is stored NUL-terminated.
    pub fn encode(obj_id: u64, name: &[u8]) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::with_capacity(11 + name.len());
        out.extend_from_slice(pod::as_bytes(&JKey::new(obj_id, RecType::XATTR)));
        out.extend_from_slice(&((name.len() + 1) as u16).to_le_bytes());
        out.extend_from_slice(name);
        out.push(0);
        out
    }
}

#[derive(Clone, Copy, Debug)]
pub struct XattrVal<'a> {
    pub flags: u16,
    /// Inline bytes, or the encoded `JDstream` for stream-backed attributes.
    pub data: &'a [u8],
}

impl XattrVal<'_> {
    pub fn encode(flags: u16, data: &[u8]) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::with_capacity(4 + data.len());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(data);
        out
    }
}

impl<'a> XattrVal<'a> {
    pub fn parse(v: &'a [u8]) -> Option<Self> {
        Self::parse_for(0, v)
    }

    pub fn parse_for(owner: u64, v: &'a [u8]) -> Option<Self> {
        let (flags, data) = crate::xattr_stream::value_parts_for(owner, v)?;
        Some(Self { flags, data })
    }
    #[inline]
    pub fn is_stream(&self) -> bool {
        self.flags & xattr_flag::DATA_STREAM != 0
    }
    /// Data stream describing an attribute too large to inline. The value is
    /// the stream's object id followed by its `JDstream`.
    pub fn stream(&self) -> Option<(u64, JDstream)> {
        if !self.is_stream() {
            return None;
        }
        let id = u64_at(self.data, 0)?;
        Some((id, pod::get_at::<JDstream>(self.data, 8)?))
    }
}

/// The crypto state a file on a volume with one key refers to.
pub const CRYPTO_SW_ID: u64 = 4;

pub const CP_MAX_WRAPPED_KEY_SIZE: usize = 128;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
struct JCryptoStateValHeader {
    refcnt: U32,
    major_version: U16,
    minor_version: U16,
    cpflags: U32,
    persistent_class: U32,
    key_os_version: U32,
    key_revision: U16,
    key_len: U16,
}
on_disk!(JCryptoStateValHeader, 24, 4);
crate::assert_no_padding!(
    JCryptoStateValHeader,
    [
        refcnt,
        major_version,
        minor_version,
        cpflags,
        persistent_class,
        key_os_version,
        key_revision,
        key_len
    ]
);

#[derive(Clone, Copy, Debug)]
pub struct JCryptoStateVal<'a> {
    pub refcnt: u32,
    pub major_version: u16,
    pub minor_version: u16,
    pub cpflags: u32,
    pub persistent_class: u32,
    pub key_os_version: u32,
    pub key_revision: u16,
    pub wrapped_ekwk: &'a [u8],
    pub wrapped_ek: &'a [u8],
}

impl<'a> JCryptoStateVal<'a> {
    /// The record as it is stored: the header, then the two wrapped keys,
    /// their lengths packed into `key_len` (the first in the low byte).
    /// `None` when a key is empty or longer than a record holds.
    pub fn encode(&self) -> Option<alloc::vec::Vec<u8>> {
        let (ekwk, ek) = (self.wrapped_ekwk.len(), self.wrapped_ek.len());
        if ekwk == 0 || ek == 0 || ekwk > CP_MAX_WRAPPED_KEY_SIZE || ek > CP_MAX_WRAPPED_KEY_SIZE {
            return None;
        }
        let head = JCryptoStateValHeader {
            refcnt: U32::new(self.refcnt),
            major_version: U16::new(self.major_version),
            minor_version: U16::new(self.minor_version),
            cpflags: U32::new(self.cpflags),
            persistent_class: U32::new(self.persistent_class),
            key_os_version: U32::new(self.key_os_version),
            key_revision: U16::new(self.key_revision),
            key_len: U16::new((ekwk as u16) | ((ek as u16) << 8)),
        };
        let mut out = alloc::vec::Vec::with_capacity(size_of::<JCryptoStateValHeader>() + ekwk + ek);
        out.extend_from_slice(pod::as_bytes(&head));
        out.extend_from_slice(self.wrapped_ekwk);
        out.extend_from_slice(self.wrapped_ek);
        Some(out)
    }

    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        let head = pod::get::<JCryptoStateValHeader>(buf)?;
        let lengths = head.key_len.get();
        let ekwk_len = (lengths & 0xff) as usize;
        let ek_len = (lengths >> 8) as usize;
        let data = buf.get(size_of::<JCryptoStateValHeader>()..)?;
        if ekwk_len == 0
            || ek_len == 0
            || ekwk_len > CP_MAX_WRAPPED_KEY_SIZE
            || ek_len > CP_MAX_WRAPPED_KEY_SIZE
            || data.len() != ekwk_len.checked_add(ek_len)?
        {
            return None;
        }
        Some(Self {
            refcnt: head.refcnt.get(),
            major_version: head.major_version.get(),
            minor_version: head.minor_version.get(),
            cpflags: head.cpflags.get(),
            persistent_class: head.persistent_class.get(),
            key_os_version: head.key_os_version.get(),
            key_revision: head.key_revision.get(),
            wrapped_ekwk: data.get(..ekwk_len)?,
            wrapped_ek: data.get(ekwk_len..ekwk_len.checked_add(ek_len)?)?,
        })
    }
}

#[cfg(test)]
mod crypto_state_tests {
    use super::{CP_MAX_WRAPPED_KEY_SIZE, JCryptoStateVal};

    fn record(ekwk: &[u8], ek: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + ekwk.len() + ek.len());
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&6u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&6u32.to_le_bytes());
        out.extend_from_slice(&0x1600_0000u32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        let lengths = (ekwk.len() as u16) | ((ek.len() as u16) << 8);
        out.extend_from_slice(&lengths.to_le_bytes());
        out.extend_from_slice(ekwk);
        out.extend_from_slice(ek);
        out
    }

    #[test]
    fn parses_file_crypto_state() {
        let ekwk = [0x5a; 72];
        let ek = [0xa5; 40];
        let bytes = record(&ekwk, &ek);
        let state = JCryptoStateVal::parse(&bytes).unwrap();
        assert_eq!(state.refcnt, 3);
        assert_eq!(state.major_version, 6);
        assert_eq!(state.cpflags, 1);
        assert_eq!(state.persistent_class, 6);
        assert_eq!(state.key_revision, 2);
        assert_eq!(state.wrapped_ekwk, ekwk);
        assert_eq!(state.wrapped_ek, ek);
    }

    #[test]
    fn rejects_invalid_file_crypto_key_lengths() {
        assert!(JCryptoStateVal::parse(&record(&[], &[0x5a; 40])).is_none());
        assert!(JCryptoStateVal::parse(&record(&[0x5a; 72], &[])).is_none());
        assert!(
            JCryptoStateVal::parse(&record(&[0; CP_MAX_WRAPPED_KEY_SIZE + 1], &[0x5a; 40],))
                .is_none()
        );
        let mut truncated = record(&[0x5a; 72], &[0xa5; 40]);
        truncated.pop();
        assert!(JCryptoStateVal::parse(&truncated).is_none());
    }
}

// ----------------------------------------------------------- data streams

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct JDstream {
    pub size: U64,
    pub alloced_size: U64,
    pub default_crypto_id: U64,
    pub total_bytes_written: U64,
    pub total_bytes_read: U64,
}
on_disk!(JDstream, 40, 8);
crate::assert_no_padding!(
    JDstream,
    [
        size,
        alloced_size,
        default_crypto_id,
        total_bytes_written,
        total_bytes_read
    ]
);

/// Reference count of a data stream shared between clones.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct JDstreamIdVal {
    pub refcnt: U32,
}
on_disk!(JDstreamIdVal, 4, 4);
crate::assert_no_padding!(JDstreamIdVal, [refcnt]);

// --------------------------------------------------------------- extents

pub use crate::extent::{J_FILE_EXTENT_FLAG_SHIFT, J_FILE_EXTENT_LEN_MASK};

/// The extent uses the volume key, with `crypto_id` as its first block's DUN.
pub use crate::extent::FEXT_CRYPTO_FLAG;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct JFileExtentKey {
    pub hdr: JKey,
    pub logical_addr: U64,
}
on_disk!(JFileExtentKey, 16, 8);
crate::assert_no_padding!(JFileExtentKey, [hdr, logical_addr]);

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct JFileExtentVal {
    pub len_and_flags: U64,
    /// Zero marks a hole in a sparse file.
    pub phys_block_num: U64,
    pub crypto_id: U64,
}
on_disk!(JFileExtentVal, 24, 8);
crate::assert_no_padding!(JFileExtentVal, [len_and_flags, phys_block_num, crypto_id]);

impl JFileExtentVal {
    #[inline]
    pub fn len(&self) -> u64 {
        self.len_and_flags.get() & J_FILE_EXTENT_LEN_MASK
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    #[inline]
    pub fn flags(&self) -> u8 {
        (self.len_and_flags.get() >> J_FILE_EXTENT_FLAG_SHIFT) as u8
    }
    #[inline]
    pub fn is_hole(&self) -> bool {
        self.phys_block_num.get() == 0
    }
}

pub const PEXT_LEN_MASK: u64 = 0x0FFF_FFFF_FFFF_FFFF;
pub const PEXT_KIND_SHIFT: u32 = 60;

pub mod pext_kind {
    pub const ANY: u8 = 0;
    pub const NEW: u8 = 1;
    pub const UPDATE: u8 = 2;
}

/// Marks an extent owner that refers to a snapshot rather than a live inode.
pub const PEXT_TO_UNMAP: u64 = 1 << 63;

/// Value of the extent-reference tree; the key's object id is the first
/// physical block of the run.
#[derive(Clone, Copy, Debug)]
pub struct PhysExtVal {
    pub len: u64,
    pub kind: u8,
    pub owning_obj_id: u64,
    pub refcnt: i32,
}

pub const J_PHYS_EXT_VAL_LEN: usize = 20;

impl PhysExtVal {
    pub fn encode(&self) -> [u8; J_PHYS_EXT_VAL_LEN] {
        debug_assert!(self.len <= PEXT_LEN_MASK);
        let mut out = [0u8; J_PHYS_EXT_VAL_LEN];
        out[..8].copy_from_slice(
            &((self.len & PEXT_LEN_MASK) | ((self.kind as u64) << PEXT_KIND_SHIFT)).to_le_bytes(),
        );
        out[8..16].copy_from_slice(&self.owning_obj_id.to_le_bytes());
        out[16..].copy_from_slice(&self.refcnt.to_le_bytes());
        out
    }

    pub fn parse(v: &[u8]) -> Option<Self> {
        if v.len() != J_PHYS_EXT_VAL_LEN {
            return None;
        }
        let lk = u64_at(v, 0)?;
        let len = lk & PEXT_LEN_MASK;
        if len == 0 {
            return None;
        }
        Some(Self {
            len,
            kind: (lk >> PEXT_KIND_SHIFT) as u8,
            owning_obj_id: u64_at(v, 8)?,
            refcnt: i32_at(v, 16)?,
        })
    }
}

// -------------------------------------------------- fext tree (sealed vols)

/// Key of the volume-wide file-extent tree used by sealed volumes, whose
/// filesystem tree stores no extent records.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct FextTreeKey {
    pub private_id: U64,
    pub logical_addr: U64,
}
on_disk!(FextTreeKey, 16, 8);

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct FextTreeVal {
    pub len_and_flags: U64,
    pub phys_block_num: U64,
}
on_disk!(FextTreeVal, 16, 8);

impl FextTreeVal {
    #[inline]
    pub fn len(&self) -> u64 {
        self.len_and_flags.get() & J_FILE_EXTENT_LEN_MASK
    }
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// -------------------------------------------------------------- siblings

/// Maps a hard link's identifier to its parent directory and name.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct JSiblingKey {
    pub hdr: JKey,
    pub sibling_id: U64,
}
on_disk!(JSiblingKey, 16, 8);
crate::assert_no_padding!(JSiblingKey, [hdr, sibling_id]);

#[derive(Clone, Copy, Debug)]
pub struct SiblingVal<'a> {
    pub parent_id: u64,
    pub name: &'a [u8],
}

impl SiblingVal<'_> {
    /// Serialise the parent and name a hard link is known by.
    pub fn encode(parent_id: u64, name: &[u8]) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::with_capacity(11 + name.len());
        out.extend_from_slice(&parent_id.to_le_bytes());
        out.extend_from_slice(&((name.len() + 1) as u16).to_le_bytes());
        out.extend_from_slice(name);
        out.push(0);
        out
    }
}

impl<'a> SiblingVal<'a> {
    pub fn parse(v: &'a [u8]) -> Option<Self> {
        let name = nul_name(v, 10, u16_at(v, 8)? as usize)?;
        if name.len() > crate::directory::MAX_NAME_BYTES
            || matches!(name, b"." | b"..")
            || name.contains(&b'/')
        {
            return None;
        }
        Some(Self {
            parent_id: u64_at(v, 0)?,
            name,
        })
    }
}

/// Maps a sibling identifier back to the inode that owns it.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct JSiblingMapVal {
    pub file_id: U64,
}
on_disk!(JSiblingMapVal, 8, 8);
crate::assert_no_padding!(JSiblingMapVal, [file_id]);

// ------------------------------------------------------------- snapshots

pub mod snap_meta_flag {
    pub const PENDING_DATALESS: u32 = 0x1;
    pub const MERGE_IN_PROGRESS: u32 = 0x2;
}

pub use crate::snapshot::{J_SNAP_METADATA_VAL_HEAD_LEN, SnapMetadataVal};

#[derive(Clone, Copy, Debug)]
pub struct SnapNameKey<'a> {
    pub hdr: JKey,
    pub name: &'a [u8],
}

impl<'a> SnapNameKey<'a> {
    pub fn parse(key: &'a [u8]) -> Option<Self> {
        Some(Self {
            hdr: pod::get::<JKey>(key)?,
            name: nul_name(key, 10, u16_at(key, 8)? as usize)?,
        })
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct JSnapNameVal {
    pub snap_xid: U64,
}
on_disk!(JSnapNameVal, 8, 8);

// ------------------------------------------------------------- file info

pub const J_FILE_INFO_LBA_MASK: u64 = 0x00FF_FFFF_FFFF_FFFF;
pub const J_FILE_INFO_TYPE_SHIFT: u32 = 56;
pub const APFS_FILE_INFO_DATA_HASH: u8 = 1;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct JFileInfoKey {
    pub hdr: JKey,
    pub info_and_lba: U64,
}
on_disk!(JFileInfoKey, 16, 8);

impl JFileInfoKey {
    #[inline]
    pub fn lba(&self) -> u64 {
        self.info_and_lba.get() & J_FILE_INFO_LBA_MASK
    }
    #[inline]
    pub fn info_type(&self) -> u8 {
        (self.info_and_lba.get() >> J_FILE_INFO_TYPE_SHIFT) as u8
    }
}

/// Content hash of one logical block of a sealed volume's file.
#[derive(Clone, Copy, Debug)]
pub struct FileDataHash<'a> {
    pub hashed_len: u16,
    pub hash: &'a [u8],
}

impl<'a> FileDataHash<'a> {
    pub fn parse(v: &'a [u8]) -> Option<Self> {
        let hashed_len = u16_at(v, 0)?;
        let size = *v.get(2)? as usize;
        Some(Self {
            hashed_len,
            hash: v.get(3..3 + size)?,
        })
    }
}

/// Read the `JKey` header from a raw filesystem key.
#[inline]
pub fn key_header(key: &[u8]) -> Option<JKey> {
    pod::get(key)
}

#[cfg(test)]
mod codec_validation_tests {
    use super::*;

    #[test]
    fn sibling_and_snap_name_reject_empty_embedded_nul_trailing_and_bad_components() {
        let ok = SiblingVal::encode(2, b"linkname");
        let parsed = SiblingVal::parse(&ok).unwrap();
        assert_eq!(parsed.parent_id, 2);
        assert_eq!(parsed.name, b"linkname");

        // Trailing garbage rejected.
        let mut trailing = ok.clone();
        trailing.push(0x41);
        assert!(SiblingVal::parse(&trailing).is_none());

        // Empty, embedded NUL, slash, dot, dotdot rejected.
        assert!(SiblingVal::parse(&SiblingVal::encode(2, b"")).is_none());
        assert!(SiblingVal::parse(&SiblingVal::encode(2, b"a\0b")).is_none());
        assert!(SiblingVal::parse(&SiblingVal::encode(2, b"a/b")).is_none());
        assert!(SiblingVal::parse(&SiblingVal::encode(2, b".")).is_none());
        assert!(SiblingVal::parse(&SiblingVal::encode(2, b"..")).is_none());

        // SnapNameKey: valid vs empty, embedded NUL, trailing bytes.
        let make_snap = |name: &[u8], extra: &[u8]| {
            let mut buf = alloc::vec::Vec::new();
            buf.extend_from_slice(&0u64.to_le_bytes());
            buf.extend_from_slice(&((name.len() + 1) as u16).to_le_bytes());
            buf.extend_from_slice(name);
            buf.push(0);
            buf.extend_from_slice(extra);
            buf
        };
        assert_eq!(SnapNameKey::parse(&make_snap(b"snap1", b"")).unwrap().name, b"snap1");
        assert!(SnapNameKey::parse(&make_snap(b"", b"")).is_none());
        assert!(SnapNameKey::parse(&make_snap(b"a\0b", b"")).is_none());
        assert!(SnapNameKey::parse(&make_snap(b"snap1", b"X")).is_none());
    }

    #[test]
    fn phys_ext_val_checks_exact_len_nonzero_and_masks_kind_bits() {
        let p = PhysExtVal {
            len: 4,
            kind: pext_kind::NEW,
            owning_obj_id: 16,
            refcnt: 1,
        };
        let encoded = p.encode();
        let parsed = PhysExtVal::parse(&encoded).unwrap();
        assert_eq!(parsed.len, 4);
        assert_eq!(parsed.kind, pext_kind::NEW);

        // Trailing bytes rejected.
        let mut with_extra = encoded.to_vec();
        with_extra.push(0);
        assert!(PhysExtVal::parse(&with_extra).is_none());

        // Zero-length extent rejected.
        let zero = PhysExtVal { len: 0, ..p }.encode();
        assert!(PhysExtVal::parse(&zero).is_none());
    }
}
