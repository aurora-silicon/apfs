// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Key comparators for the trees APFS uses.
//!
//! Each tree sorts by its own rule; passing the right comparator to a tree walk
//! is what makes a generic B-tree usable across all of them.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use core::cmp::Ordering;

use apfuse_core::jrec::{self, JKey, RecType};
use apfuse_core::omap::OmapKey;
use apfuse_core::pod;

/// Object map: ordered by object id, then transaction id.
///
/// A lookup wants the newest version not newer than the reader's transaction,
/// so the comparator targets `(oid, xid)` and the search takes the last entry
/// at or below it.
#[inline]
pub fn omap(target_oid: u64, target_xid: u64) -> impl FnMut(&[u8]) -> Ordering {
    move |stored: &[u8]| {
        let Some(k) = pod::get::<OmapKey>(stored) else {
            return Ordering::Greater;
        };
        k.oid
            .get()
            .cmp(&target_oid)
            .then_with(|| k.xid.get().cmp(&target_xid))
    }
}

/// Filesystem tree, comparing only the shared `(obj_id, type)` head.
#[inline]
pub fn fs_head(obj_id: u64, ty: RecType) -> impl FnMut(&[u8]) -> Ordering {
    let target = JKey::new(obj_id, ty);
    move |stored: &[u8]| match pod::get::<JKey>(stored) {
        Some(k) => jrec::cmp_jkey_head(&k, &target),
        None => Ordering::Greater,
    }
}

/// File extent records, ordered by inode then logical offset.
///
/// The filesystem tree holds records of every type, and most have keys shorter
/// than an extent key. The head must be compared on its own before the tail is
/// read, or an eight-byte inode key would compare as greater than everything
/// and send the descent down the wrong subtree.
#[inline]
pub fn file_extent(obj_id: u64, logical: u64) -> impl FnMut(&[u8]) -> Ordering {
    numbered(obj_id,RecType::FILE_EXTENT,logical)
}

pub(crate) fn numbered(obj_id:u64,ty:RecType,logical:u64)->impl FnMut(&[u8])->Ordering {
    let target = JKey::new(obj_id, ty);
    move |stored: &[u8]| {
        let Some(k) = pod::get::<JKey>(stored) else {
            return Ordering::Greater;
        };
        let head = jrec::cmp_jkey_head(&k, &target);
        if head != Ordering::Equal {
            return head;
        }
        match pod::get_at::<apfuse_core::le::U64>(stored, 8) {
            Some(l) => l.get().cmp(&logical),
            None => Ordering::Greater,
        }
    }
}

/// Sealed-volume extent tree, keyed by data stream id and logical offset.
#[inline]
pub fn fext(private_id: u64, logical: u64) -> impl FnMut(&[u8]) -> Ordering {
    move |stored: &[u8]| {
        let Some(k) = pod::get::<jrec::FextTreeKey>(stored) else {
            return Ordering::Greater;
        };
        k.private_id
            .get()
            .cmp(&private_id)
            .then_with(|| k.logical_addr.get().cmp(&logical))
    }
}

/// Extent reference tree, keyed by the first physical block of a run.
#[inline]
pub fn phys_ext(paddr: u64) -> impl FnMut(&[u8]) -> Ordering {
    let target = JKey::new(paddr, RecType::EXTENT);
    move |stored: &[u8]| match pod::get::<JKey>(stored) {
        Some(k) => jrec::cmp_jkey_head(&k, &target),
        None => Ordering::Greater,
    }
}

/// Directory entries on a volume formatted without name hashing.
#[inline]
pub fn dir_rec_plain(parent: u64, name: &[u8], fold: bool) -> impl FnMut(&[u8]) -> Ordering + '_ {
    let target = JKey::new(parent, RecType::DIR_REC);
    move |stored: &[u8]| {
        let Some(k) = pod::get::<JKey>(stored) else {
            return Ordering::Greater;
        };
        let head = jrec::cmp_jkey_head(&k, &target);
        if head != Ordering::Equal {
            return head;
        }
        let Some(len) = stored
            .get(8..10)
            .and_then(|b| b.try_into().ok())
            .map(u16::from_le_bytes)
        else {
            return Ordering::Greater;
        };
        let n = (len as usize).saturating_sub(1);
        match stored.get(10..10 + n) {
            Some(s) if fold => cmp_ascii_fold(s, name),
            Some(s) => s.cmp(name),
            None => Ordering::Greater,
        }
    }
}

/// Extended attributes, ordered by inode then attribute name.
#[inline]
pub fn xattr(obj_id: u64, name: &[u8]) -> impl FnMut(&[u8]) -> Ordering + '_ {
    let target = JKey::new(obj_id, RecType::XATTR);
    move |stored: &[u8]| {
        let Some(k) = pod::get::<JKey>(stored) else {
            return Ordering::Greater;
        };
        let head = jrec::cmp_jkey_head(&k, &target);
        if head != Ordering::Equal {
            return head;
        }
        let Some(len) = stored
            .get(8..10)
            .and_then(|b| b.try_into().ok())
            .map(u16::from_le_bytes)
        else {
            return Ordering::Greater;
        };
        let n = (len as usize).saturating_sub(1);
        match stored.get(10..10 + n) {
            Some(s) => s.cmp(name),
            None => Ordering::Greater,
        }
    }
}

/// Snapshot metadata and the object map's snapshot tree, both keyed by a bare
/// transaction id.
#[inline]
pub fn u64_key(target: u64) -> impl FnMut(&[u8]) -> Ordering {
    move |stored: &[u8]| match pod::get::<apfuse_core::le::U64>(stored) {
        Some(k) => k.get().cmp(&target),
        None => Ordering::Greater,
    }
}

#[inline]
fn cmp_ascii_fold(a: &[u8], b: &[u8]) -> Ordering {
    let n = a.len().min(b.len());
    for i in 0..n {
        let x = a[i].to_ascii_lowercase();
        let y = b[i].to_ascii_lowercase();
        if x != y {
            return x.cmp(&y);
        }
    }
    a.len().cmp(&b.len())
}

/// Directory entries, matching on the packed `hash | length` word.
///
/// Within one hash, APFS orders entries by name rather than by this word, so a
/// search is only valid when the target's length field is zero: the comparison
/// is then equivalent to comparing hashes, which does follow the tree's order.
#[inline]
pub fn dir_rec_word(parent: u64, name_len_and_hash: u32) -> impl FnMut(&[u8]) -> Ordering {
    let target = JKey::new(parent, RecType::DIR_REC);
    move |stored: &[u8]| {
        let Some(k) = pod::get::<JKey>(stored) else {
            return Ordering::Greater;
        };
        let head = jrec::cmp_jkey_head(&k, &target);
        if head != Ordering::Equal {
            return head;
        }
        match stored
            .get(8..12)
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
        {
            Some(w) => w.cmp(&name_len_and_hash),
            None => Ordering::Greater,
        }
    }
}

/// Order two whole filesystem keys the way the tree does.
///
/// Beyond the shared header each record type has its own tie-breaker, and
/// none of them is a raw byte comparison: the fields are little-endian, so
/// comparing bytes would order by the least significant one. A hashed
/// directory entry sorts by the hash and then by the name, ignoring the length
/// packed beside the hash; an extent by its logical offset; a hard link by its
/// sibling identifier.
pub fn fs_key_cmp(a: &[u8], b: &[u8]) -> Ordering {
    fs_key_cmp_with(a, b, true)
}

/// As [`fs_key_cmp`], for a volume whose directory entry keys carry no hash.
///
/// The two forms put different things after the header — a four-byte word of
/// hash and length, or a two-byte length — so a comparator that guessed wrong
/// would order inserts by a garbage hash made of the first two bytes of the
/// name.
pub fn fs_key_cmp_with(a: &[u8], b: &[u8], hashed: bool) -> Ordering {
    let (Some(ka), Some(kb)) = (pod::get::<JKey>(a), pod::get::<JKey>(b)) else {
        return a.len().cmp(&b.len());
    };
    let head = jrec::cmp_jkey_head(&ka, &kb);
    if head != Ordering::Equal {
        return head;
    }
    match ka.rec_type() {
        RecType::DIR_REC if hashed => {
            // The hashed form is the only one that puts anything before the
            // name, and the length it packs alongside is not part of the order.
            match (drec_parts(a), drec_parts(b)) {
                (Some((ha, na)), Some((hb, nb))) => ha.cmp(&hb).then_with(|| na.cmp(nb)),
                _ => Ordering::Equal,
            }
        }
        RecType::DIR_REC => match (named_tail(a), named_tail(b)) {
            (Some(na), Some(nb)) => na.cmp(nb),
            _ => Ordering::Equal,
        },
        RecType::XATTR | RecType::SNAP_NAME => {
            let (Some(na), Some(nb)) = (named_tail(a), named_tail(b)) else {
                return Ordering::Equal;
            };
            na.cmp(nb)
        }
        RecType::FILE_EXTENT | RecType::SIBLING_LINK | RecType::FILE_INFO => {
            let at = tail_u64(a);
            let bt = tail_u64(b);
            at.cmp(&bt)
        }
        // Everything else is identified by its header alone.
        _ => Ordering::Equal,
    }
}

/// Hash and name of a directory entry key, in whichever form it takes.
fn drec_parts(key: &[u8]) -> Option<(u32, &[u8])> {
    // A hashed key carries a four-byte word; a plain one a two-byte length.
    // They never appear on the same volume, and the hashed form is the only
    // one where the leading field participates in the order.
    let word = pod::get_at::<apfuse_core::le::U32>(key, 8)?.get();
    let len = (word & jrec::J_DREC_LEN_MASK) as usize;
    let name = key.get(12..12 + len.checked_sub(1)?)?;
    Some((
        (word & jrec::J_DREC_HASH_MASK) >> jrec::J_DREC_HASH_SHIFT,
        name,
    ))
}

/// The name a two-byte-length key carries.
fn named_tail(key: &[u8]) -> Option<&[u8]> {
    let len = pod::get_at::<apfuse_core::le::U16>(key, 8)?.get() as usize;
    key.get(10..10 + len.checked_sub(1)?)
}

fn tail_u64(key: &[u8]) -> u64 {
    pod::get_at::<apfuse_core::le::U64>(key, 8).map_or(0, |v| v.get())
}

/// A comparator that orders stored keys against one held by the caller.
pub fn fs_record(key: Vec<u8>) -> impl FnMut(&[u8]) -> Ordering {
    move |stored: &[u8]| fs_key_cmp(stored, &key)
}

/// As [`fs_record`], told which form the volume's directory entry keys take.
pub fn fs_record_with(key: Vec<u8>, hashed: bool) -> impl FnMut(&[u8]) -> Ordering {
    move |stored: &[u8]| fs_key_cmp_with(stored, &key, hashed)
}
