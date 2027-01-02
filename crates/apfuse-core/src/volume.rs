// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Volume superblock (`APSB`) and the flags that govern volume behaviour.

use crate::le::{U16, U32, U64};
use crate::object::ObjPhys;
use crate::on_disk;

/// `APSB` as stored on disk.
pub const APFS_MAGIC: u32 = 0x4253_5041;
pub const APFS_MAX_HIST: usize = 8;
pub const APFS_VOLNAME_LEN: usize = 256;
pub const APFS_MODIFIED_NAMELEN: usize = 32;

/// Protection class of a file's keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtectionClass(pub u32);

impl ProtectionClass {
    pub const DIR_NONE: Self = Self(0);
    pub const A: Self = Self(1);
    pub const B: Self = Self(2);
    pub const C: Self = Self(3);
    pub const D: Self = Self(4);
    pub const F: Self = Self(6);
    pub const M: Self = Self(14);
    pub const MASK: u32 = 0x1F;
}

/// Key state recorded for a volume's metadata, mirroring the per-file form.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct WrappedMetaCryptoState {
    pub major_version: U16,
    pub minor_version: U16,
    pub cpflags: U32,
    pub persistent_class: U32,
    pub key_os_version: U32,
    pub key_revision: U16,
    pub unused: U16,
}
on_disk!(WrappedMetaCryptoState, 20, 4);
crate::assert_no_padding!(
    WrappedMetaCryptoState,
    [
        major_version,
        minor_version,
        cpflags,
        persistent_class,
        key_os_version,
        key_revision,
        unused
    ]
);

/// Provenance record: which implementation touched the volume, and when.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct ApfsModifiedBy {
    pub id: [u8; APFS_MODIFIED_NAMELEN],
    pub timestamp: U64,
    pub last_xid: U64,
}
on_disk!(ApfsModifiedBy, 48, 8);
crate::assert_no_padding!(ApfsModifiedBy, [id, timestamp, last_xid]);

impl ApfsModifiedBy {
    /// The `id` field up to its NUL terminator.
    pub fn name(&self) -> &[u8] {
        let end = self
            .id
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.id.len());
        &self.id[..end]
    }
}

pub mod feature {
    /// Pre-release defragmentation; volumes carrying it are not mountable.
    pub const DEFRAG_PRERELEASE: u64 = 0x1;
    /// Hard links are tracked with sibling records.
    pub const HARDLINK_MAP_RECORDS: u64 = 0x2;
    pub const DEFRAG: u64 = 0x4;
    pub const STRICTATIME: u64 = 0x8;
    /// System and data volumes of a group share one inode number space.
    pub const VOLGRP_SYSTEM_INO_SPACE: u64 = 0x10;
    pub const SUPPORTED: u64 =
        HARDLINK_MAP_RECORDS | DEFRAG | STRICTATIME | VOLGRP_SYSTEM_INO_SPACE;
}

pub mod rocompat {
    pub const SUPPORTED: u64 = 0;
}

pub mod incompat {
    pub const CASE_INSENSITIVE: u64 = 0x1;
    /// Snapshots may omit file data.
    pub const DATALESS_SNAPS: u64 = 0x2;
    /// Encryption rolling has completed with a new key.
    pub const ENC_ROLLED: u64 = 0x4;
    /// Filenames are compared without Unicode normalisation.
    pub const NORMALIZATION_INSENSITIVE: u64 = 0x8;
    pub const INCOMPLETE_RESTORE: u64 = 0x10;
    /// Volume carries integrity metadata and a hashed filesystem tree.
    pub const SEALED_VOLUME: u64 = 0x20;
    /// Volume owns a physical per-file-key upgrade rolling B-tree (`key_upgrade_tree_oid`).
    pub const KEY_UPGRADE_TREE: u64 = 0x40;
    pub const SUPPORTED: u64 = CASE_INSENSITIVE
        | DATALESS_SNAPS
        | ENC_ROLLED
        | NORMALIZATION_INSENSITIVE
        | INCOMPLETE_RESTORE
        | SEALED_VOLUME
        | KEY_UPGRADE_TREE;
}

pub mod fs_flag {
    pub const UNENCRYPTED: u64 = 0x1;
    pub const RESERVED_2: u64 = 0x2;
    pub const RESERVED_4: u64 = 0x4;
    /// Whole volume is encrypted with a single key (FileVault on the boot volume).
    pub const ONEKEY: u64 = 0x8;
    pub const SPILLEDOVER: u64 = 0x10;
    pub const RUN_SPILLOVER_CLEANER: u64 = 0x20;
    pub const ALWAYS_CHECK_EXTENTREF: u64 = 0x40;
    pub const RESERVED_80: u64 = 0x80;
    /// Hybrid volume-key and scalable per-file-key encryption mode.
    pub const HYBRID_PFK: u64 = 0x100;
    /// Volume is marked bootable.
    pub const BOOTABLE: u64 = 0x200;
    pub const CRYPTO_FLAGS: u64 = UNENCRYPTED | ONEKEY | HYBRID_PFK;
}

/// The purpose macOS assigns to a volume.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VolumeRole(pub u16);

macro_rules! roles {
    ($($name:ident = $value:expr, $label:literal;)*) => {
        impl VolumeRole {
            $(pub const $name: VolumeRole = VolumeRole($value);)*
            pub const fn label(self) -> &'static str {
                match self.0 {
                    $($value => $label,)*
                    _ => "reserved",
                }
            }
        }
    };
}

roles! {
    NONE       = 0x0000, "none";
    SYSTEM     = 0x0001, "system";
    USER       = 0x0002, "user";
    RECOVERY   = 0x0004, "recovery";
    VM         = 0x0008, "vm";
    PREBOOT    = 0x0010, "preboot";
    INSTALLER  = 0x0020, "installer";
    DATA       = 0x0040, "data";
    BASEBAND   = 0x0080, "baseband";
    UPDATE     = 0x00C0, "update";
    XART       = 0x0100, "xart";
    HARDWARE   = 0x0140, "hardware";
    BACKUP     = 0x0180, "backup";
    ENTERPRISE = 0x0240, "enterprise";
    PRELOGIN   = 0x02C0, "prelogin";
}

impl core::fmt::Debug for VolumeRole {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}({:#06x})", self.label(), self.0)
    }
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct ApfsSuperblock {
    pub o: ObjPhys,
    pub magic: U32,
    /// Index of this volume's slot in `nx_fs_oid`.
    pub fs_index: U32,
    pub features: U64,
    pub readonly_compatible_features: U64,
    pub incompatible_features: U64,
    pub unmount_time: U64,
    pub fs_reserve_block_count: U64,
    pub fs_quota_block_count: U64,
    pub fs_alloc_count: U64,
    pub meta_crypto: WrappedMetaCryptoState,
    pub root_tree_type: U32,
    pub extentref_tree_type: U32,
    pub snap_meta_tree_type: U32,
    pub omap_oid: U64,
    pub root_tree_oid: U64,
    pub extentref_tree_oid: U64,
    pub snap_meta_tree_oid: U64,
    pub revert_to_xid: U64,
    pub revert_to_sblock_oid: U64,
    pub next_obj_id: U64,
    pub num_files: U64,
    pub num_directories: U64,
    pub num_symlinks: U64,
    pub num_other_fsobjects: U64,
    pub num_snapshots: U64,
    pub total_blocks_alloced: U64,
    pub total_blocks_freed: U64,
    pub vol_uuid: [u8; 16],
    pub last_mod_time: U64,
    pub fs_flags: U64,
    pub formatted_by: ApfsModifiedBy,
    pub modified_by: [ApfsModifiedBy; APFS_MAX_HIST],
    pub volname: [u8; APFS_VOLNAME_LEN],
    pub next_doc_id: U32,
    pub role: U16,
    pub reserved: U16,
    pub root_to_xid: U64,
    pub er_state_oid: U64,
    pub cloneinfo_id_epoch: U64,
    pub cloneinfo_xid: U64,
    pub snap_meta_ext_oid: U64,
    pub volume_group_id: [u8; 16],
    pub integrity_meta_oid: U64,
    pub fext_tree_oid: U64,
    pub fext_tree_type: U32,
    pub key_upgrade_tree_type: U32,
    pub key_upgrade_tree_oid: U64,
}
on_disk!(ApfsSuperblock, 1056, 8);
crate::assert_no_padding!(
    ApfsSuperblock,
    [
        o,
        magic,
        fs_index,
        features,
        readonly_compatible_features,
        incompatible_features,
        unmount_time,
        fs_reserve_block_count,
        fs_quota_block_count,
        fs_alloc_count,
        meta_crypto,
        root_tree_type,
        extentref_tree_type,
        snap_meta_tree_type,
        omap_oid,
        root_tree_oid,
        extentref_tree_oid,
        snap_meta_tree_oid,
        revert_to_xid,
        revert_to_sblock_oid,
        next_obj_id,
        num_files,
        num_directories,
        num_symlinks,
        num_other_fsobjects,
        num_snapshots,
        total_blocks_alloced,
        total_blocks_freed,
        vol_uuid,
        last_mod_time,
        fs_flags,
        formatted_by,
        modified_by,
        volname,
        next_doc_id,
        role,
        reserved,
        root_to_xid,
        er_state_oid,
        cloneinfo_id_epoch,
        cloneinfo_xid,
        snap_meta_ext_oid,
        volume_group_id,
        integrity_meta_oid,
        fext_tree_oid,
        fext_tree_type,
        key_upgrade_tree_type,
        key_upgrade_tree_oid,
    ]
);

/// Filesystem catalog keys devote their high four bits to the record type.
pub const CATALOG_ID_MASK: u64 = (1u64 << 60) - 1;
pub const FIRST_USER_ID: u64 = 16;
pub const UNIFIED_ID_MARK: u64 = 1u64 << 59;

pub use crate::object::IdRangeError as CatalogIdError;

impl ApfsSuperblock {
    pub fn space_policy(&self) -> crate::space_budget::VolumeSpace {
        crate::space_budget::VolumeSpace {
            used: self.fs_alloc_count.get(),
            reserve: self.fs_reserve_block_count.get(),
            quota: self.fs_quota_block_count.get(),
        }
    }

    /// Apply the net change in blocks owned by this volume before publication.
    pub fn account_owned_blocks(&mut self, delta: i64) -> Option<()> {
        self.fs_alloc_count = self.fs_alloc_count.get().checked_add_signed(delta)?.into();
        Some(())
    }

    /// A writable catalog must not reuse an existing key, including a
    /// stream or sibling key whose ID is newer than the last inode.
    pub fn catalog_counter_follows(&self, highest_used: u64) -> bool {
        let next = self.next_obj_id.get();
        (FIRST_USER_ID..=CATALOG_ID_MASK + 1).contains(&next) && next > highest_used
    }

    /// Compute the next free counter for a contiguous reservation without
    /// modifying the volume. The first ID may be an inode and later IDs in
    /// the same reservation may identify its streams.
    pub fn catalog_after(&self, count: u64, first_is_inode: bool) -> Result<u64, CatalogIdError> {
        let first = self.next_obj_id.get();
        let end = CATALOG_ID_MASK + 1;
        if count == 0 || !(FIRST_USER_ID..=end).contains(&first) {
            return Err(CatalogIdError::InvalidCounter);
        }
        if first_is_inode && self.features.get() & feature::VOLGRP_SYSTEM_INO_SPACE != 0 {
            if self.role() == VolumeRole::SYSTEM && first < UNIFIED_ID_MARK + FIRST_USER_ID {
                return Err(CatalogIdError::InvalidCounter);
            }
            if self.role() == VolumeRole::DATA && first >= UNIFIED_ID_MARK {
                return Err(CatalogIdError::Exhausted);
            }
        }
        first
            .checked_add(count)
            .filter(|&next| next <= end)
            .ok_or(CatalogIdError::Exhausted)
    }

    /// Account for physical file-data and attribute-stream blocks. A clone
    /// that retains an existing extent does not allocate it a second time.
    pub fn record_data_blocks(&mut self, allocated: u64, freed: u64) -> Option<()> {
        let allocations = self.total_blocks_alloced.get().checked_add(allocated)?;
        let releases = self.total_blocks_freed.get().checked_add(freed)?;
        if releases > allocations {
            return None;
        }
        self.total_blocks_alloced = U64::new(allocations);
        self.total_blocks_freed = U64::new(releases);
        Some(())
    }

    #[inline]
    pub fn is_valid_magic(&self) -> bool {
        self.magic.get() == APFS_MAGIC
    }

    /// Volume name as stored: UTF-8, NUL-terminated.
    pub fn name(&self) -> &[u8] {
        let end = self
            .volname
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(APFS_VOLNAME_LEN);
        &self.volname[..end]
    }

    #[inline]
    pub fn role(&self) -> VolumeRole {
        VolumeRole(self.role.get())
    }

    #[inline]
    pub fn is_case_insensitive(&self) -> bool {
        self.incompatible_features.get() & incompat::CASE_INSENSITIVE != 0
    }

    /// Filenames are hashed and compared after NFD normalisation and, when
    /// case-insensitive, case folding.
    #[inline]
    pub fn is_normalization_insensitive(&self) -> bool {
        self.incompatible_features.get() & incompat::NORMALIZATION_INSENSITIVE != 0
    }

    #[inline]
    pub fn is_sealed(&self) -> bool {
        self.incompatible_features.get() & incompat::SEALED_VOLUME != 0
    }

    #[inline]
    pub fn has_key_upgrade_tree(&self) -> bool {
        self.incompatible_features.get() & incompat::KEY_UPGRADE_TREE != 0
    }

    #[inline]
    pub fn is_hybrid_pfk(&self) -> bool {
        (self.fs_flags.get() & fs_flag::CRYPTO_FLAGS) == fs_flag::HYBRID_PFK
    }

    /// At most one bit of the 3-bit encryption mode (`UNENCRYPTED`, `ONEKEY`,
    /// `HYBRID_PFK`) may be set.
    #[inline]
    pub fn valid_crypto_flags(&self) -> bool {
        (self.fs_flags.get() & fs_flag::CRYPTO_FLAGS).count_ones() <= 1
    }

    /// Whether the volume's encryption mode and key-upgrade-tree fields satisfy
    /// the on-disk coupling invariants.
    pub fn valid_key_upgrade_layout(&self) -> bool {
        use crate::object::{ObjType, Storage};

        if !self.valid_crypto_flags() {
            return false;
        }
        // Compact-footprint mode (`rocompat & 0x2`) allows `HYBRID_PFK`
        // without creating a key-upgrade tree.
        let compact = self.readonly_compatible_features.get() & 0x2 != 0;
        if !compact && self.is_hybrid_pfk() != self.has_key_upgrade_tree() {
            return false;
        }
        if self.has_key_upgrade_tree() {
            let ty = self.key_upgrade_tree_type.get();
            self.key_upgrade_tree_oid.get() != 0
                && (ty & Storage::MASK) == Storage::PHYSICAL
                && (ty & ObjType::MASK) == ObjType::BTREE.0
        } else {
            self.key_upgrade_tree_oid.get() == 0
        }
    }

    /// Whether this is the superblock that snapshot `xid` of the volume `live`
    /// froze at block `physical`. A snapshot is read with the live volume's
    /// keys, so both have to be encrypted, or not, in the same way.
    pub fn is_snapshot_of(&self, live: &Self, physical: u64, xid: u64) -> bool {
        let keys = |sb: &Self| sb.fs_flags.get() & fs_flag::CRYPTO_FLAGS;
        self.is_valid_magic()
            && self.o.kind() == crate::object::ObjType::FS
            && self.o.storage().is_physical()
            && self.o.oid.get() == physical
            && self.o.xid.get() == xid
            && self.vol_uuid == live.vol_uuid
            && self.fs_index == live.fs_index
            && keys(self) == keys(live)
    }

    pub fn valid_seal_layout(&self) -> bool {
        if self.is_sealed() {
            self.role() == VolumeRole::SYSTEM
                && self.integrity_meta_oid.get() != 0
                && self.fext_tree_oid.get() != 0
        } else {
            self.integrity_meta_oid.get() == 0 && self.fext_tree_oid.get() == 0
        }
    }

    #[inline]
    pub fn is_encrypted(&self) -> bool {
        self.fs_flags.get() & fs_flag::UNENCRYPTED == 0
    }

    /// Directory entry keys carry a name hash.
    ///
    /// macOS writes hashed keys whenever names are compared in a form other
    /// than their raw bytes, which covers both case folding and normalisation.
    /// A case-insensitive volume with only `CASE_INSENSITIVE` set still uses
    /// them, so testing for normalisation insensitivity alone is not enough.
    #[inline]
    pub fn has_hashed_drec(&self) -> bool {
        self.incompatible_features.get()
            & (incompat::CASE_INSENSITIVE | incompat::NORMALIZATION_INSENSITIVE)
            != 0
    }

    #[inline]
    pub fn unsupported_incompat(&self) -> u64 {
        self.incompatible_features.get() & !incompat::SUPPORTED
    }

    #[inline]
    pub fn unsupported_features(&self) -> u64 {
        self.features.get() & !feature::SUPPORTED
    }

    #[inline]
    pub fn unsupported_rocompat(&self) -> u64 {
        self.readonly_compatible_features.get() & !rocompat::SUPPORTED
    }

    /// Volume group membership, if any.
    pub fn group_id(&self) -> Option<&[u8; 16]> {
        (self.volume_group_id != [0u8; 16]).then_some(&self.volume_group_id)
    }
}

#[cfg(test)]
mod catalog_tests {
    use super::*;

    fn volume(cursor: u64, role: VolumeRole, grouped: bool) -> ApfsSuperblock {
        let mut sb: ApfsSuperblock =
            crate::pod::get(&[0; core::mem::size_of::<ApfsSuperblock>()]).unwrap();
        sb.next_obj_id = U64::new(cursor);
        sb.role = U16::new(role.0);
        if grouped {
            sb.features = U64::new(feature::VOLGRP_SYSTEM_INO_SPACE);
            sb.volume_group_id[0] = 1;
        }
        sb
    }

    #[test]
    fn publication_checks_owned_blocks_without_clamping_the_counter() {
        let mut sb = volume(FIRST_USER_ID, VolumeRole(0), false);
        sb.fs_alloc_count = 3.into();
        assert_eq!(sb.account_owned_blocks(-4), None);
        assert_eq!(sb.fs_alloc_count.get(), 3);
        assert_eq!(sb.account_owned_blocks(-3), Some(()));
        sb.fs_alloc_count = u64::MAX.into();
        assert_eq!(sb.account_owned_blocks(1), None);
        assert_eq!(sb.fs_alloc_count.get(), u64::MAX);
        assert_eq!(sb.account_owned_blocks(i64::MIN), Some(()));
        assert_eq!(sb.fs_alloc_count.get(), i64::MAX as u64);
    }

    #[test]
    fn catalog_reservations_keep_every_id_in_the_key() {
        use CatalogIdError::{Exhausted, InvalidCounter};
        let after = |first, count| volume(first, VolumeRole(0), false).catalog_after(count, false);
        assert_eq!(after(FIRST_USER_ID - 1, 1), Err(InvalidCounter));
        assert_eq!(after(FIRST_USER_ID, 2), Ok(FIRST_USER_ID + 2));
        assert_eq!(after(CATALOG_ID_MASK - 1, 2), Ok(CATALOG_ID_MASK + 1));
        assert_eq!(after(CATALOG_ID_MASK, 2), Err(Exhausted));
        assert_eq!(after(CATALOG_ID_MASK + 1, 1), Err(Exhausted));
        assert_eq!(after(CATALOG_ID_MASK + 2, 1), Err(InvalidCounter));
        assert_eq!(after(FIRST_USER_ID, u64::MAX), Err(Exhausted));
    }

    #[test]
    fn writer_rejects_a_cursor_at_or_below_an_existing_key() {
        let fits = |first, used| volume(first, VolumeRole(0), false).catalog_counter_follows(used);
        assert!(!fits(16, 16));
        assert!(!fits(17, 30));
        assert!(!fits(0, 0));
        assert!(fits(31, 30));
        assert!(fits(CATALOG_ID_MASK + 1, CATALOG_ID_MASK));
        assert!(!fits(CATALOG_ID_MASK + 2, CATALOG_ID_MASK));
    }

    #[test]
    fn unified_volume_inode_numbers_stay_in_their_role_range() {
        use CatalogIdError::{Exhausted, InvalidCounter};
        let after = |first, role, grouped| volume(first, role, grouped).catalog_after(1, true);
        assert_eq!(
            after(UNIFIED_ID_MARK - 1, VolumeRole::DATA, true),
            Ok(UNIFIED_ID_MARK)
        );
        assert_eq!(
            after(UNIFIED_ID_MARK, VolumeRole::DATA, true),
            Err(Exhausted)
        );
        assert_eq!(
            after(UNIFIED_ID_MARK, VolumeRole::DATA, false),
            Ok(UNIFIED_ID_MARK + 1)
        );
        assert_eq!(
            after(UNIFIED_ID_MARK + 15, VolumeRole::SYSTEM, true),
            Err(InvalidCounter)
        );
        assert_eq!(
            after(UNIFIED_ID_MARK + 16, VolumeRole::SYSTEM, true),
            Ok(UNIFIED_ID_MARK + 17)
        );
    }
}
