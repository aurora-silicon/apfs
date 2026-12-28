// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Object header shared by every checksummed APFS block.

use crate::le::{U32, U64};
use crate::on_disk;

/// Object identifier. Meaning depends on the object's storage class: a virtual
/// object's oid is looked up through an object map, a physical object's oid is
/// its block address, an ephemeral object's oid indexes the checkpoint data.
pub type Oid = u64;
/// Transaction identifier.
pub type Xid = u64;
/// Physical block address. Negative values are reserved by Apple and unused.
pub type Paddr = i64;

/// IDs below this boundary are reserved for Apple-defined container objects.
pub const OID_RESERVED_COUNT: Oid = 1024;
pub const OID_INVALID: Oid = 0;
pub const OID_NX_SUPERBLOCK: Oid = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdRangeError {
    InvalidCounter,
    Exhausted,
}

/// Reserve virtual or ephemeral object IDs and retain a representable next ID.
pub fn take_container_ids(next: &mut U64, count: u64) -> Result<Oid, IdRangeError> {
    let first = next.get();
    if count == 0 || first < OID_RESERVED_COUNT {
        return Err(IdRangeError::InvalidCounter);
    }
    let after = first.checked_add(count).ok_or(IdRangeError::Exhausted)?;
    *next = after.into();
    Ok(first)
}

pub const XID_INVALID: Xid = 0;

/// Header prefixing every block that carries a checksum.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct ObjPhys {
    pub cksum: U64,
    pub oid: U64,
    pub xid: U64,
    pub ty: U32,
    pub subtype: U32,
}
on_disk!(ObjPhys, 32, 8);
crate::assert_no_padding!(ObjPhys, [cksum, oid, xid, ty, subtype]);

impl ObjPhys {
    #[inline]
    pub fn kind(&self) -> ObjType {
        ObjType(self.ty.get() & ObjType::MASK)
    }

    #[inline]
    pub fn subkind(&self) -> ObjType {
        ObjType(self.subtype.get() & ObjType::MASK)
    }

    #[inline]
    pub fn storage(&self) -> Storage {
        Storage(self.ty.get() & Storage::MASK)
    }

    #[inline]
    pub fn flags(&self) -> u32 {
        self.ty.get() & 0xFFFF_0000
    }

    /// True when the block carries no `ObjPhys` prefix at all; such objects are
    /// identified purely by context and have no checksum of their own.
    #[inline]
    pub fn is_headerless(&self) -> bool {
        self.flags() & Storage::NOHEADER != 0
    }

    #[inline]
    pub fn is_encrypted(&self) -> bool {
        self.flags() & Storage::ENCRYPTED != 0
    }
}

/// Storage class encoded in the high bits of `ObjPhys::ty`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Storage(pub u32);

impl Storage {
    pub const MASK: u32 = 0xC000_0000;
    pub const VIRTUAL: u32 = 0x0000_0000;
    pub const EPHEMERAL: u32 = 0x8000_0000;
    pub const PHYSICAL: u32 = 0x4000_0000;

    pub const NOHEADER: u32 = 0x2000_0000;
    pub const ENCRYPTED: u32 = 0x1000_0000;
    pub const NONPERSISTENT: u32 = 0x0800_0000;

    #[inline]
    pub const fn is_virtual(self) -> bool {
        self.0 == Self::VIRTUAL
    }
    #[inline]
    pub const fn is_physical(self) -> bool {
        self.0 == Self::PHYSICAL
    }
    #[inline]
    pub const fn is_ephemeral(self) -> bool {
        self.0 == Self::EPHEMERAL
    }
}

impl core::fmt::Debug for Storage {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self.0 {
            Self::VIRTUAL => "virtual",
            Self::EPHEMERAL => "ephemeral",
            Self::PHYSICAL => "physical",
            _ => "reserved",
        })
    }
}

/// The low 16 bits of `ObjPhys::ty` (or the whole of `subtype`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ObjType(pub u32);

macro_rules! obj_types {
    ($($name:ident = $value:expr, $label:literal;)*) => {
        impl ObjType {
            pub const MASK: u32 = 0x0000_FFFF;
            $(pub const $name: ObjType = ObjType($value);)*

            pub const fn name(self) -> &'static str {
                match self.0 {
                    $($value => $label,)*
                    _ => "unknown",
                }
            }
        }
    };
}

obj_types! {
    INVALID            = 0x00, "invalid";
    NX_SUPERBLOCK      = 0x01, "nx_superblock";
    BTREE              = 0x02, "btree_root";
    BTREE_NODE         = 0x03, "btree_node";
    SPACEMAN           = 0x05, "spaceman";
    SPACEMAN_CAB       = 0x06, "spaceman_cab";
    SPACEMAN_CIB       = 0x07, "spaceman_cib";
    SPACEMAN_BITMAP    = 0x08, "spaceman_bitmap";
    SPACEMAN_FREE_QUEUE= 0x09, "spaceman_free_queue";
    EXTENT_LIST_TREE   = 0x0a, "extent_list_tree";
    OMAP               = 0x0b, "omap";
    CHECKPOINT_MAP     = 0x0c, "checkpoint_map";
    FS                 = 0x0d, "apfs_superblock";
    FSTREE             = 0x0e, "fstree";
    BLOCKREFTREE       = 0x0f, "blockreftree";
    SNAPMETATREE       = 0x10, "snapmetatree";
    NX_REAPER          = 0x11, "nx_reaper";
    NX_REAP_LIST       = 0x12, "nx_reap_list";
    OMAP_SNAPSHOT      = 0x13, "omap_snapshot";
    EFI_JUMPSTART      = 0x14, "efi_jumpstart";
    FUSION_MIDDLE_TREE = 0x15, "fusion_middle_tree";
    NX_FUSION_WBC      = 0x16, "nx_fusion_wbc";
    NX_FUSION_WBC_LIST = 0x17, "nx_fusion_wbc_list";
    ER_STATE           = 0x18, "er_state";
    GBITMAP            = 0x19, "gbitmap";
    GBITMAP_TREE       = 0x1a, "gbitmap_tree";
    GBITMAP_BLOCK      = 0x1b, "gbitmap_block";
    ER_RECOVERY_BLOCK  = 0x1c, "er_recovery_block";
    SNAP_META_EXT      = 0x1d, "snap_meta_ext";
    INTEGRITY_META     = 0x1e, "integrity_meta";
    FEXT_TREE          = 0x1f, "fext_tree";
    KEY_UPGRADE_TREE   = 0x20, "key_upgrade_tree";
    TEST               = 0xff, "test";
}

impl core::fmt::Debug for ObjType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}({:#04x})", self.name(), self.0)
    }
}

#[cfg(test)]
mod id_tests {
    use super::*;

    #[test]
    fn whole_container_id_reservations_succeed_or_leave_the_counter_alone() {
        let mut next = U64::new(u64::MAX - 3);
        assert_eq!(
            take_container_ids(&mut next, 4),
            Err(IdRangeError::Exhausted)
        );
        assert_eq!(next.get(), u64::MAX - 3);
        assert_eq!(take_container_ids(&mut next, 3), Ok(u64::MAX - 3));
        assert_eq!(
            take_container_ids(&mut next, 1),
            Err(IdRangeError::Exhausted)
        );
        assert_eq!(next.get(), u64::MAX);
        for (first, count) in [(OID_RESERVED_COUNT - 1, 1), (OID_RESERVED_COUNT, 0)] {
            let mut next = U64::new(first);
            assert_eq!(
                take_container_ids(&mut next, count),
                Err(IdRangeError::InvalidCounter)
            );
            assert_eq!(next.get(), first);
        }
    }
}
