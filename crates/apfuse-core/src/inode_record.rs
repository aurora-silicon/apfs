// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Fixed fields shared by APFS catalog inode writers.
pub mod inode_flag {
    pub const IS_APFS_PRIVATE: u64 = 0x1;
    pub const MAINTAIN_DIR_STATS: u64 = 0x2;
    pub const DIR_STATS_ORIGIN: u64 = 0x4;
    pub const PROT_CLASS_EXPLICIT: u64 = 0x8;
    pub const WAS_CLONED: u64 = 0x10;
    pub const FLAG_UNUSED: u64 = 0x20;
    pub const HAS_SECURITY_EA: u64 = 0x40;
    pub const BEING_TRUNCATED: u64 = 0x80;
    pub const HAS_FINDER_INFO: u64 = 0x100;
    pub const IS_SPARSE: u64 = 0x200;
    pub const WAS_EVER_CLONED: u64 = 0x400;
    pub const ACTIVE_FILE_TRIMMED: u64 = 0x800;
    pub const PINNED_TO_MAIN: u64 = 0x1000;
    pub const PINNED_TO_TIER2: u64 = 0x2000;
    pub const HAS_RSRC_FORK: u64 = 0x4000;
    pub const NO_RSRC_FORK: u64 = 0x8000;
    pub const ALLOCATION_SPILLEDOVER: u64 = 0x10000;
    pub const FAST_PROMOTE: u64 = 0x20000;
    /// `uncompressed_size` is meaningful.
    pub const HAS_UNCOMPRESSED_SIZE: u64 = 0x40000;
    pub const IS_PURGEABLE: u64 = 0x80000;
    pub const WANTS_TO_BE_PURGEABLE: u64 = 0x100000;
    pub const IS_SYNC_ROOT: u64 = 0x200000;
    pub const SNAPSHOT_COW_EXEMPTION: u64 = 0x400000;
    /// File has an active entry in the volume's key-upgrade rolling B-tree.
    pub const KEY_UPGRADE_IN_PROGRESS: u64 = 0x800000;
    /// Cleared when an inode is cloned into a new file.
    pub const INHERITED: u64 =
        MAINTAIN_DIR_STATS | IS_SPARSE | HAS_RSRC_FORK | NO_RSRC_FORK | HAS_FINDER_INFO;
}

/// An inode record.
///
/// The fixed part is 92 bytes and packed: `uncompressed_size` starts at offset
/// 84 with no alignment padding, which is four bytes earlier than a naively
/// laid out C structure would put it. Extended fields follow.
#[derive(Clone, Copy, Debug)]
pub struct InodeVal<'a> {
    pub parent_id: u64,
    /// Identifier of this file's data stream and extent owner. Hard links to
    /// the same file all share one `private_id`.
    pub private_id: u64,
    pub create_time: u64,
    pub mod_time: u64,
    pub change_time: u64,
    pub access_time: u64,
    pub internal_flags: u64,
    /// Child count for directories, link count for everything else.
    pub nchildren_or_nlink: i32,
    pub default_protection_class: u32,
    pub write_generation_counter: u32,
    pub bsd_flags: u32,
    pub owner: u32,
    pub group: u32,
    pub mode: u16,
    /// Reserved on disk. New inodes start at zero.
    pub pad1: u16,
    /// Logical size before compression, when `HAS_UNCOMPRESSED_SIZE` is set.
    pub uncompressed_size: u64,
    pub xfields: &'a [u8],
}

/// Size of the fixed part of an inode record.
pub const J_INODE_VAL_LEN: usize = 92;

impl InodeVal<'static> {
    pub fn new(parent: u64, id: u64, now: u64, owner: u32, group: u32, mode: u16) -> Self {
        Self {
            parent_id: parent,
            private_id: id,
            create_time: now,
            mod_time: now,
            change_time: now,
            access_time: now,
            internal_flags: inode_flag::NO_RSRC_FORK,
            nchildren_or_nlink: i32::from(mode & 0xf000 != 0x4000),
            default_protection_class: 0,
            write_generation_counter: 1,
            bsd_flags: 0,
            owner,
            group,
            mode,
            pad1: 0,
            uncompressed_size: 0,
            xfields: &[],
        }
    }
}

impl InodeVal<'_> {
    pub fn fixed_bytes(&self) -> [u8; J_INODE_VAL_LEN] {
        let mut out = [0; J_INODE_VAL_LEN];
        out[0..8].copy_from_slice(&self.parent_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.private_id.to_le_bytes());
        out[16..24].copy_from_slice(&self.create_time.to_le_bytes());
        out[24..32].copy_from_slice(&self.mod_time.to_le_bytes());
        out[32..40].copy_from_slice(&self.change_time.to_le_bytes());
        out[40..48].copy_from_slice(&self.access_time.to_le_bytes());
        out[48..56].copy_from_slice(&self.internal_flags.to_le_bytes());
        out[56..60].copy_from_slice(&self.nchildren_or_nlink.to_le_bytes());
        out[60..64].copy_from_slice(&self.default_protection_class.to_le_bytes());
        out[64..68].copy_from_slice(&self.write_generation_counter.to_le_bytes());
        out[68..72].copy_from_slice(&self.bsd_flags.to_le_bytes());
        out[72..76].copy_from_slice(&self.owner.to_le_bytes());
        out[76..80].copy_from_slice(&self.group.to_le_bytes());
        out[80..82].copy_from_slice(&self.mode.to_le_bytes());
        out[82..84].copy_from_slice(&self.pad1.to_le_bytes());
        out[84..92].copy_from_slice(&self.uncompressed_size.to_le_bytes());
        out
    }
}

/// APFS permits its 32-bit inode generation to wrap to zero. A batched
/// directory update can represent more than one change to the same inode.
pub fn advance_generation(record: &mut [u8], changes: u32) -> Option<()> {
    let fixed = record.get_mut(..J_INODE_VAL_LEN)?;
    let generation = u32::from_le_bytes(fixed[64..68].try_into().ok()?);
    fixed[64..68].copy_from_slice(&generation.wrapping_add(changes).to_le_bytes());
    Some(())
}

/// Update the owner of a changed xattr in place. Data-stream descriptors and
/// unknown extended fields belong to the original inode and pass through.
pub fn update_xattr(record: &mut [u8], ctime: u64, resource_fork: Option<bool>) -> Option<u64> {
    let fixed = record.get_mut(..J_INODE_VAL_LEN)?;
    let mut flags = u64::from_le_bytes(fixed[48..56].try_into().ok()?);
    if let Some(present) = resource_fork {
        flags &= !(inode_flag::HAS_RSRC_FORK | inode_flag::NO_RSRC_FORK);
        flags |= if present {
            inode_flag::HAS_RSRC_FORK
        } else {
            inode_flag::NO_RSRC_FORK
        };
        fixed[48..56].copy_from_slice(&flags.to_le_bytes());
    }
    fixed[32..40].copy_from_slice(&ctime.to_le_bytes());
    Some(flags)
}

/// Apply a pending directory delta within APFS's signed 32-bit child count.
/// Give a directory's inode record `change` more children and the time
/// `stamp` as its modification and change times, in place, advancing its
/// write generation as any rewrite of it does. `None`, with the record left
/// as it was, when it is not a directory's or its count would not be valid.
pub fn touch_directory(record: &mut [u8], change: i64, stamp: u64) -> Option<()> {
    let fixed = record.get_mut(..J_INODE_VAL_LEN)?;
    let mode = u16::from_le_bytes(fixed[80..82].try_into().ok()?);
    if mode & 0xF000 != 0x4000 {
        return None;
    }
    let count = i32::from_le_bytes(fixed[56..60].try_into().ok()?);
    let count = directory_child_count(count, change)?;
    let generation = u32::from_le_bytes(fixed[64..68].try_into().ok()?);
    fixed[24..32].copy_from_slice(&stamp.to_le_bytes());
    fixed[32..40].copy_from_slice(&stamp.to_le_bytes());
    fixed[56..60].copy_from_slice(&count.to_le_bytes());
    fixed[64..68].copy_from_slice(&generation.wrapping_add(1).to_le_bytes());
    Some(())
}

pub fn directory_child_count(count: i32, change: i64) -> Option<i32> {
    if count < 0 {
        return None;
    }
    let next = i32::try_from(i64::from(count).checked_add(change)?).ok()?;
    (next >= 0).then_some(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attribute_edits_preserve_unrelated_bytes_and_wrap_the_generation() {
        let mut original = [0xa5; J_INODE_VAL_LEN + 32];
        original[64..68].copy_from_slice(&u32::MAX.to_le_bytes());
        for fork in [None, Some(true), Some(false)] {
            let mut record = original;
            let flags = update_xattr(&mut record, 1234, fork).unwrap();
            advance_generation(&mut record, 1).unwrap();
            let val = InodeVal::parse(&record).unwrap();
            assert_eq!(val.internal_flags, flags);
            assert_eq!(val.change_time, 1234);
            assert_eq!(val.write_generation_counter, 0);
            if let Some(present) = fork {
                assert_eq!(flags & inode_flag::HAS_RSRC_FORK != 0, present);
                assert_eq!(flags & inode_flag::NO_RSRC_FORK != 0, !present);
            }
            assert_eq!(val.fixed_bytes().as_slice(), &record[..J_INODE_VAL_LEN]);
            record[32..40].copy_from_slice(&original[32..40]);
            record[64..68].copy_from_slice(&original[64..68]);
            let mask = if fork.is_some() {
                inode_flag::HAS_RSRC_FORK | inode_flag::NO_RSRC_FORK
            } else {
                0
            };
            let old = u64::from_le_bytes(original[48..56].try_into().unwrap());
            record[48..56].copy_from_slice(&((flags & !mask) | (old & mask)).to_le_bytes());
            assert_eq!(record, original);
        }
        assert!(update_xattr(&mut original[..91], 0, None).is_none());
        advance_generation(&mut original, 3).unwrap();
        assert_eq!(InodeVal::parse(&original).unwrap().write_generation_counter, 2);
    }

    #[test]
    fn directory_counts_stay_in_the_signed_catalog_range() {
        assert_eq!(directory_child_count(7, -7), Some(0));
        assert_eq!(directory_child_count(0, i32::MAX.into()), Some(i32::MAX));
        for (count, change) in [(-1, 1), (0, -1), (i32::MAX, 1), (1, i64::MAX)] {
            assert_eq!(directory_child_count(count, change), None);
        }
    }

    #[test]
    fn fresh_records_round_trip_ownership_times_and_initial_counts() {
        for mode in [0o100640, 0o42750, 0o120777, 0o10640] {
            let mut inode = InodeVal::new(42, 88, 12345, 1001, 8002, mode);
            inode.default_protection_class = 4;
            let bytes = inode.fixed_bytes();
            let read = InodeVal::parse(&bytes).unwrap();
            assert_eq!((read.parent_id, read.private_id), (42, 88));
            assert_eq!((read.owner, read.group, read.mode), (1001, 8002, mode));
            assert_eq!(read.nchildren_or_nlink, i32::from(!read.is_dir()));
            assert_eq!(read.default_protection_class, 4);
            assert_eq!(read.write_generation_counter, 1);
            assert_eq!(read.internal_flags, inode_flag::NO_RSRC_FORK);
            assert_eq!(
                [
                    read.create_time,
                    read.mod_time,
                    read.change_time,
                    read.access_time
                ],
                [12345; 4]
            );
            assert_eq!(read.encode(&[]), bytes);
        }
    }
}
