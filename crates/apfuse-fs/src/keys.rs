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

/// An inode lookup needs the full ID. JKey reserves the high bits for
/// the record type, so an ID using any of those bits has no catalog key.
#[inline]
pub(crate) fn inode_head(id: u64) -> Option<impl FnMut(&[u8]) -> Ordering> {
    (id <= jrec::OBJ_ID_MASK).then(|| fs_head(id, RecType::INODE))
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
            .map(usize::from)
        else {
            return Ordering::Greater;
        };
        if len == 0 || stored.len() != 10 + len || stored[10 + len - 1] != 0 {
            return Ordering::Greater;
        }
        let s = &stored[10..10 + len - 1];
        if fold {
            cmp_ascii_fold(s, name)
        } else {
            s.cmp(name)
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
            .map(usize::from)
        else {
            return Ordering::Greater;
        };
        if len == 0 || stored.len() != 10 + len || stored[10 + len - 1] != 0 {
            return Ordering::Greater;
        }
        stored[10..10 + len - 1].cmp(name)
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
    let (ka, kb) = match (pod::get::<JKey>(a), pod::get::<JKey>(b)) {
        (Some(ka), Some(kb)) => (ka, kb),
        (None, None) => return a.cmp(b),
        (None, Some(_)) => return Ordering::Less,
        (Some(_), None) => return Ordering::Greater,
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
                (None, None) => a.cmp(b),
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
            }
        }
        RecType::DIR_REC | RecType::XATTR | RecType::SNAP_NAME => {
            match (named_tail(a), named_tail(b)) {
                (Some(na), Some(nb)) => na.cmp(nb),
                (None, None) => a.cmp(b),
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
            }
        }
        RecType::FILE_EXTENT | RecType::SIBLING_LINK | RecType::FILE_INFO => {
            match (tail_u64(a), tail_u64(b)) {
                (Some(at), Some(bt)) => at.cmp(&bt),
                (None, None) => a.cmp(b),
                (None, Some(_)) => Ordering::Less,
                (Some(_), None) => Ordering::Greater,
            }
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
    if len == 0 || key.len() != 12 + len {
        return None;
    }
    let name = key.get(12..12 + len)?.strip_suffix(&[0])?;
    Some((
        (word & jrec::J_DREC_HASH_MASK) >> jrec::J_DREC_HASH_SHIFT,
        name,
    ))
}

/// The name a two-byte-length key carries.
fn named_tail(key: &[u8]) -> Option<&[u8]> {
    let len = pod::get_at::<apfuse_core::le::U16>(key, 8)?.get() as usize;
    if len == 0 || key.len() != 10 + len {
        return None;
    }
    key.get(10..10 + len)?.strip_suffix(&[0])
}

fn tail_u64(key: &[u8]) -> Option<u64> {
    (key.len() == 16)
        .then(|| pod::get_at::<apfuse_core::le::U64>(key, 8))
        .flatten()
        .map(|v| v.get())
}

/// A comparator that orders stored keys against one held by the caller.
pub fn fs_record(key: Vec<u8>) -> impl FnMut(&[u8]) -> Ordering {
    move |stored: &[u8]| fs_key_cmp(stored, &key)
}

/// As [`fs_record`], told which form the volume's directory entry keys take.
pub fn fs_record_with(key: Vec<u8>, hashed: bool) -> impl FnMut(&[u8]) -> Ordering {
    move |stored: &[u8]| fs_key_cmp_with(stored, &key, hashed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apfuse_core::jrec::{DrecKey, JFileExtentKey, XattrKey};
    use apfuse_core::le::U64;

    #[test]
    fn inode_key_accepts_the_last_catalog_id() {
        let last = jrec::OBJ_ID_MASK;
        let key = JKey::new(last, RecType::INODE);
        let mut compare = inode_head(last).unwrap();
        assert_eq!(compare(pod::as_bytes(&key)), Ordering::Equal);
        assert!(inode_head(last + 1).is_none());
        assert!(inode_head(u64::MAX).is_none());
    }

    fn assert_strict_total_order(keys: &[Vec<u8>], hashed: bool) {
        for a in keys {
            assert_eq!(fs_key_cmp_with(a, a, hashed), Ordering::Equal);
            for b in keys {
                let ab = fs_key_cmp_with(a, b, hashed);
                let ba = fs_key_cmp_with(b, a, hashed);
                assert_eq!(ab, ba.reverse(), "antisymmetry failed for {a:?} vs {b:?}");
                for c in keys {
                    let bc = fs_key_cmp_with(b, c, hashed);
                    let ac = fs_key_cmp_with(a, c, hashed);
                    if ab != Ordering::Greater && bc != Ordering::Greater {
                        assert_ne!(
                            ac,
                            Ordering::Greater,
                            "transitivity failed for {a:?} <= {b:?} <= {c:?}"
                        );
                    }
                    if ab == Ordering::Equal && bc == Ordering::Equal {
                        assert_eq!(
                            ac,
                            Ordering::Equal,
                            "equivalence transitivity failed for {a:?} == {b:?} == {c:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn fs_key_cmp_with_strict_total_order_on_malformed_keys() {
        // Hashed DIR_REC: valid keys + truncated + zero-len + trailing-byte + non-NUL.
        let hdr_drec = pod::as_bytes(&JKey::new(2, RecType::DIR_REC)).to_vec();
        let mut zero_len_hashed = hdr_drec.clone();
        zero_len_hashed.extend_from_slice(&0u32.to_le_bytes());
        let mut trailing_hashed = DrecKey::encode(2, b"alpha", Some((1 << 10) | 6));
        trailing_hashed.push(0xFF);
        let mut non_nul_hashed = DrecKey::encode(2, b"alpha", Some((1 << 10) | 6));
        *non_nul_hashed.last_mut().unwrap() = b'z';
        assert_strict_total_order(
            &[
                vec![1, 2],
                hdr_drec.clone(),
                zero_len_hashed,
                trailing_hashed,
                non_nul_hashed,
                DrecKey::encode(2, b"alpha", Some((1 << 10) | 6)),
                DrecKey::encode(2, b"beta", Some((2 << 10) | 5)),
            ],
            true,
        );

        // Plain DIR_REC + XATTR: valid + truncated + zero-len + trailing-byte + non-NUL.
        let hdr_xattr = pod::as_bytes(&JKey::new(5, RecType::XATTR)).to_vec();
        let mut zero_xattr = hdr_xattr.clone();
        zero_xattr.extend_from_slice(&0u16.to_le_bytes());
        let mut trailing_xattr = XattrKey::encode(5, b"user.a");
        trailing_xattr.push(0xAA);
        let mut non_nul_xattr = XattrKey::encode(5, b"user.a");
        *non_nul_xattr.last_mut().unwrap() = b'!';
        assert_strict_total_order(
            &[
                hdr_xattr.clone(),
                zero_xattr.clone(),
                trailing_xattr.clone(),
                non_nul_xattr.clone(),
                XattrKey::encode(5, b"user.a"),
                XattrKey::encode(5, b"user.b"),
            ],
            false,
        );

        // keys::xattr and keys::dir_rec_plain must never match malformed stored keys.
        let mut xcmp = xattr(5, b"user.a");
        assert_eq!(xcmp(&XattrKey::encode(5, b"user.a")), Ordering::Equal);
        assert_eq!(xcmp(&zero_xattr), Ordering::Greater);
        assert_eq!(xcmp(&trailing_xattr), Ordering::Greater);
        assert_eq!(xcmp(&non_nul_xattr), Ordering::Greater);

        let mut dcmp = dir_rec_plain(2, b"a", false);
        let valid_plain = DrecKey::encode(2, b"a", None);
        let mut trailing_plain = valid_plain.clone();
        trailing_plain.push(0);
        let mut non_nul_plain = valid_plain.clone();
        *non_nul_plain.last_mut().unwrap() = b'x';
        let mut zero_plain = hdr_drec.clone();
        zero_plain.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(dcmp(&valid_plain), Ordering::Equal);
        assert_eq!(dcmp(&zero_plain), Ordering::Greater);
        assert_eq!(dcmp(&trailing_plain), Ordering::Greater);
        assert_eq!(dcmp(&non_nul_plain), Ordering::Greater);

        // FILE_EXTENT: short (< 16B) and oversized (> 16B) must not compare equal to logical=0.
        let ext0 = pod::as_bytes(&JFileExtentKey {
            hdr: JKey::new(9, RecType::FILE_EXTENT),
            logical_addr: U64::new(0),
        })
        .to_vec();
        let ext1 = pod::as_bytes(&JFileExtentKey {
            hdr: JKey::new(9, RecType::FILE_EXTENT),
            logical_addr: U64::new(4096),
        })
        .to_vec();
        let short_ext = ext0[..12].to_vec();
        let mut long_ext = ext0.clone();
        long_ext.push(0);
        assert_ne!(fs_key_cmp_with(&short_ext, &ext0, true), Ordering::Equal);
        assert_ne!(fs_key_cmp_with(&long_ext, &ext0, true), Ordering::Equal);
        assert_strict_total_order(&[short_ext, long_ext, ext0, ext1], true);
    }
}
