// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Directory lookup and enumeration.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::sync::Arc;

use apfuse_core::jrec::{self, DrecKey, DrecVal, RecType};
use apfuse_core::unicode;
use apfuse_core::xfield::{XFields, drec_ext};
use apfuse_core::{Error, Result};

use crate::block::Block;
use crate::keys;
use crate::tree::{Cursor, NodeSource, Tree, slice_of};
use crate::volume::{Reader, View};

/// One directory entry, borrowed from the cached node that holds it.
#[derive(Clone)]
pub struct DirEntry {
    block: Arc<Block>,
    key: (usize, usize),
    val: (usize, usize),
    hashed: bool,
}

impl DirEntry {
    /// Adopt a record, rejecting one whose key or value does not parse.
    ///
    /// The accessors below re-parse the same bytes and assume success, so the
    /// check has to happen here rather than at each use.
    fn new(block: Arc<Block>, kv: crate::tree::KeyVal, hashed: bool) -> Result<Self> {
        let entry = Self {
            block,
            key: kv.key,
            val: kv.val,
            hashed,
        };
        let key = slice_of(&entry.block, entry.key);
        let val = slice_of(&entry.block, entry.val);
        if DrecKey::parse(key, hashed).is_none() || DrecVal::parse(val).is_none() {
            return Err(Error::Malformed("malformed directory entry"));
        }
        Ok(entry)
    }

    #[inline]
    pub fn name(&self) -> &[u8] {
        DrecKey::parse(slice_of(&self.block, self.key), self.hashed)
            .expect("entry validated on load")
            .name
    }

    #[inline]
    fn value(&self) -> DrecVal<'_> {
        DrecVal::parse(slice_of(&self.block, self.val)).expect("entry validated on load")
    }

    #[inline]
    pub fn file_id(&self) -> u64 {
        self.value().file_id
    }

    /// `DT_*` file type, which lets `readdir` answer without loading the inode.
    #[inline]
    pub fn file_type(&self) -> u16 {
        self.value().file_type()
    }

    #[inline]
    pub fn date_added(&self) -> u64 {
        self.value().date_added
    }

    /// Identifier distinguishing this hard link from the file's other links.
    pub fn sibling_id(&self) -> Option<u64> {
        let xf = XFields::parse(self.value().xfields)?;
        apfuse_core::pod::get::<apfuse_core::le::U64>(xf.get(drec_ext::SIBLING_ID)?)
            .map(|v| v.get())
    }
}

impl core::fmt::Debug for DirEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DirEntry")
            .field("name", &String::from_utf8_lossy(self.name()))
            .field("file_id", &self.file_id())
            .field("type", &self.file_type())
            .finish()
    }
}

/// Where a `readdir` scan should resume. `Cookie::START` begins at the first
/// entry.
///
/// A cookie must increase along the tree's own order, and resuming from one
/// must be cheap. It therefore carries a prefix of the sort order plus a
/// counter of the entries sharing that prefix, so a resume seeks to the group
/// and steps over the few entries already reported.
///
/// The prefix is the name hash on a hashed volume and the leading name bytes
/// otherwise. It is deliberately *not* the packed `hash | length` word: within
/// one hash, APFS orders entries by name, so the length bits do not follow the
/// tree's order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cookie(pub u64);

/// Counter width for entries sharing a hash. Twenty-two hash bits leave forty,
/// far more than a directory can hold, so the counter cannot saturate.
const HASHED_DUP_BITS: u32 = 40;
/// Counter width for entries sharing a name prefix on an unhashed volume.
const PLAIN_DUP_BITS: u32 = 23;
/// Bytes of the name an unhashed cookie records.
const NAME_KEY_LEN: usize = 5;

/// A private entry whose inode has no reachable name in the scanned volume.
#[cfg(feature = "rw")]
pub struct RecoveryCandidate(apfuse_core::orphan::Orphan);
#[cfg(feature = "rw")]
impl RecoveryCandidate {
    pub(crate) fn orphan(&self) -> apfuse_core::orphan::Orphan {
        self.0
    }
}

impl Cookie {
    pub const START: Cookie = Cookie(0);

    #[inline]
    fn encode(group: u64, dup: u64, hashed: bool) -> Option<Self> {
        let bits = if hashed {
            HASHED_DUP_BITS
        } else {
            PLAIN_DUP_BITS
        };
        // Wrapping the counter would hand back a cookie that resumes at the
        // wrong entry, so refuse instead.
        (dup >> bits == 0).then(|| Cookie(((group << bits) | dup) + 1))
    }
    #[inline]
    fn decode(self, hashed: bool) -> Option<(u64, u64)> {
        let bits = if hashed {
            HASHED_DUP_BITS
        } else {
            PLAIN_DUP_BITS
        };
        let v = self.0.checked_sub(1)?;
        Some((v >> bits, v & ((1 << bits) - 1)))
    }
}

/// The part of a directory entry's ordering a cookie records.
#[inline]
fn group_of(dk: &DrecKey<'_>) -> u64 {
    match dk.hash() {
        Some(h) => h as u64,
        None => {
            // Unhashed keys sort by name bytes. Zero padding preserves that
            // order for short names, since a name can never contain NUL.
            let mut k = [0u8; 8];
            let n = dk.name.len().min(NAME_KEY_LEN);
            k[8 - NAME_KEY_LEN..8 - NAME_KEY_LEN + n].copy_from_slice(&dk.name[..n]);
            u64::from_be_bytes(k)
        }
    }
}

/// Find the stored spelling using the volume's on-disk directory key order.
pub(crate) fn find_entry<'s, S: NodeSource + ?Sized>(
    tree: &Tree<'s, S>,
    parent: u64,
    name: &[u8],
    sb: &apfuse_core::volume::ApfsSuperblock,
) -> Result<Option<Cursor<'s, S>>> {
    if !sb.has_hashed_drec() {
        return Ok(tree
            .seek(keys::dir_rec_plain(parent, name, false))?
            .filter(|cur| cur.matched_exactly()));
    }

    let fold = sb.is_case_insensitive();
    let Some(hash) = unicode::name_hash(name, fold) else {
        return Ok(None);
    };
    let floor = hash << jrec::J_DREC_HASH_SHIFT;
    let Some(mut cur) = tree.seek_ge(keys::dir_rec_word(parent, floor))? else {
        return Ok(None);
    };
    while let Some((key, _)) = cur.entry()? {
        let hdr = jrec::key_header(key).ok_or(Error::Malformed("short directory key"))?;
        if hdr.obj_id() != parent || hdr.rec_type() != RecType::DIR_REC {
            break;
        }
        let dk = DrecKey::parse(key, true).ok_or(Error::Malformed("invalid directory key"))?;
        if dk.hash() != Some(hash) {
            break;
        }
        if unicode::canonical_eq(dk.name, name, fold) {
            return Ok(Some(cur));
        }
        if !cur.next()? {
            break;
        }
    }
    Ok(None)
}

impl<V: View> Reader<V> {
    /// Resolve `name` within directory `parent`.
    pub fn lookup(&self, parent: u64, name: &[u8]) -> Result<Option<DirEntry>> {
        let sb = self.superblock();
        let Some(cur) = find_entry(&self.fs_tree()?, parent, name, sb)? else {
            return Ok(None);
        };
        let (block, kv) = cur
            .current_raw()
            .ok_or(Error::Malformed("missing directory entry"))?;
        DirEntry::new(block, kv, sb.has_hashed_drec()).map(Some)
    }

    /// Enumerate `dir`'s entries starting at `from`.
    ///
    /// `f` receives each entry and the cookie that resumes after it; returning
    /// `false` stops the scan.
    pub fn readdir(
        &self,
        dir: u64,
        from: Cookie,
        mut f: impl FnMut(&[u8], &DrecVal<'_>, Cookie) -> bool,
    ) -> Result<()> {
        let hashed = self.superblock().has_hashed_drec();
        let tree = self.fs_tree()?;
        let (resume_group, resume_dup) = from.decode(hashed).unwrap_or((0, 0));

        let seek = if hashed {
            // Searching with a zero length field makes the packed-word
            // comparison a pure hash comparison, which does follow tree order.
            let floor = (resume_group as u32) << jrec::J_DREC_HASH_SHIFT;
            tree.seek_ge(keys::dir_rec_word(dir, floor))?
        } else {
            let mut prefix = [0u8; NAME_KEY_LEN];
            prefix.copy_from_slice(&resume_group.to_be_bytes()[8 - NAME_KEY_LEN..]);
            let n = prefix.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
            tree.seek_ge(keys::dir_rec_plain(
                dir,
                &prefix[..n],
                self.superblock().is_case_insensitive(),
            ))?
        };
        let Some(mut cur) = seek else {
            return Ok(());
        };

        let mut group_seen: Option<u64> = None;
        let mut dup = 0u64;
        let mut skipping = from != Cookie::START;
        loop {
            let Some((k, v)) = cur.entry()? else {
                return Ok(());
            };
            let hdr = jrec::key_header(k).ok_or(Error::Malformed("short directory key"))?;
            if hdr.obj_id() != dir || hdr.rec_type() != RecType::DIR_REC {
                return Ok(());
            }
            let dk = DrecKey::parse(k, hashed).ok_or(Error::Malformed("invalid directory key"))?;
            let dv = DrecVal::parse(v).ok_or(Error::Malformed("invalid directory value"))?;
            let group = group_of(&dk);
            if group_seen == Some(group) {
                dup += 1;
            } else {
                group_seen = Some(group);
                dup = 0;
            }

            let mut resumed_here = false;
            if skipping {
                // The scan resumes on the cookie's own entry, which the caller
                // has already seen; skip up to and including it.
                if group < resume_group || (group == resume_group && dup <= resume_dup) {
                    resumed_here = true;
                } else {
                    skipping = false;
                }
            }

            let cookie = Cookie::encode(group, dup, hashed)
                .ok_or(Error::Malformed("too many directory entries share a key"))?;
            if !resumed_here && !f(dk.name, &dv, cookie) {
                return Ok(());
            }
            if !cur.next()? {
                return Ok(());
            }
        }
    }

    /// Validate private orphan names against their directory records before recovery.
    #[cfg(feature = "rw")]
    pub fn recovery_candidates(&self) -> Result<alloc::vec::Vec<RecoveryCandidate>> {
        use apfuse_core::orphan::{Orphan, PRIVATE_DIR};
        let mut ids = alloc::collections::BTreeMap::new();
        let bad = Error::Malformed("invalid private directory orphan");
        let tree = self.fs_tree()?;
        let mut remaining = None;
        let mut cur = tree
            .seek_ge(keys::fs_head(PRIVATE_DIR, RecType::INODE))?
            .ok_or(bad)?;
        while let Some((k, v)) = cur.entry()? {
            let h = jrec::key_header(k).ok_or(bad)?;
            if h.obj_id() != PRIVATE_DIR {
                break;
            }
            if h.rec_type() == RecType::INODE {
                let inode = jrec::InodeVal::parse(v).ok_or(bad)?;
                if !inode.is_dir() || remaining.replace(inode.nchildren_or_nlink).is_some() {
                    return Err(bad);
                }
            }
            if h.rec_type() != RecType::DIR_REC {
                if !cur.next()? {
                    break;
                }
                continue;
            }
            let count = remaining.as_mut().ok_or(bad)?;
            if *count <= 0 {
                return Err(bad);
            }
            *count -= 1;
            let key = DrecKey::parse(k, self.superblock().has_hashed_drec()).ok_or(bad)?;
            let val = DrecVal::parse(v).ok_or(bad)?;
            if let Some(o) =
                Orphan::classify(key.name, val.file_id, val.file_type()).map_err(|_| bad)?
                && ids.insert(o.id(), o).is_some()
            {
                return Err(bad);
            }
            if !cur.next()? {
                break;
            }
        }
        if remaining != Some(0) {
            return Err(bad);
        }
        if !ids.is_empty() {
            let mut iter = tree.iter()?;
            while let Some(result) = iter.next_with(|k, v| -> Result<()> {
                let h = jrec::key_header(k).ok_or(bad)?;
                match h.rec_type() {
                    RecType::DIR_REC => {
                        let d = DrecVal::parse(v).ok_or(bad)?;
                        if let Some(o) = ids.get(&d.file_id) {
                            let key = DrecKey::parse(k, self.superblock().has_hashed_drec())
                                .ok_or(bad)?;
                            if h.obj_id() != PRIVATE_DIR
                                || Orphan::classify(key.name, d.file_id, d.file_type())
                                    != Ok(Some(*o))
                            {
                                return Err(bad);
                            }
                        }
                    }
                    RecType::SIBLING_LINK if ids.contains_key(&h.obj_id()) => return Err(bad),
                    RecType::SIBLING_MAP => {
                        let target = u64::from_le_bytes(v.try_into().map_err(|_| bad)?);
                        if ids.contains_key(&target) {
                            return Err(bad);
                        }
                    }
                    _ => {}
                }
                Ok(())
            })? {
                result?;
            }
        }
        Ok(ids.into_values().map(RecoveryCandidate).collect())
    }

    /// Count of entries in a directory, from its inode rather than a scan.
    pub fn dir_entry_count(&self, dir: u64) -> Result<u32> {
        Ok(self.inode_required(dir)?.val().nchildren())
    }
}
