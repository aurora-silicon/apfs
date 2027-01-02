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
    let mut order = crate::data::Ascending::new(true);
    while let Some((key, _)) = cur.entry()? {
        order.check(key)?;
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
        f: impl FnMut(&[u8], &DrecVal<'_>, Cookie) -> bool,
    ) -> Result<()> {
        self.readdir_after(dir, from, None, f)
    }

    /// [`Reader::readdir`] for a caller that still has the name `from` was
    /// handed out with. The scan then resumes after that name, so entries
    /// removed since cannot make it step over ones it has not reported.
    pub fn readdir_after(
        &self,
        dir: u64,
        from: Cookie,
        after: Option<&[u8]>,
        mut f: impl FnMut(&[u8], &DrecVal<'_>, Cookie) -> bool,
    ) -> Result<()> {
        let hashed = self.superblock().has_hashed_drec();
        let tree = self.fs_tree()?;
        let (resume_group, resume_dup) = from.decode(hashed).unwrap_or((0, 0));
        if hashed
            && resume_group > u64::from(jrec::J_DREC_HASH_MASK >> jrec::J_DREC_HASH_SHIFT)
        {
            return Ok(());
        }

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
                after.unwrap_or(&prefix[..n]),
                self.superblock().is_case_insensitive(),
            ))?
        };
        let Some(mut cur) = seek else {
            return Ok(());
        };

        let mut group_seen: Option<u64> = None;
        let mut dup = 0u64;
        let mut skipping = from != Cookie::START;
        let mut order = crate::data::Ascending::new(hashed);
        loop {
            let Some((k, v)) = cur.entry()? else {
                return Ok(());
            };
            order.check(k)?;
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
                let seen = after.map_or(dup <= resume_dup, |name| dk.name <= name);
                if group < resume_group || (group == resume_group && seen) {
                    resumed_here = true;
                } else {
                    skipping = false;
                    if after.is_some() && group == resume_group {
                        // Keep counting from the cookie, so that cookies go on
                        // increasing whatever was removed before this entry.
                        dup = resume_dup + 1;
                    }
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
        let hashed = self.superblock().has_hashed_drec();
        let mut remaining = None;
        let mut cur = tree
            .seek_ge(keys::fs_head(PRIVATE_DIR, RecType::INODE))?
            .ok_or(bad)?;
        let mut order = crate::data::Ascending::new(hashed);
        while let Some((k, v)) = cur.entry()? {
            order.check(k)?;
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
            let mut scan_order = crate::data::Ascending::new(hashed);
            while let Some(result) = iter.next_with(|k, v| -> Result<()> {
                scan_order.check(k)?;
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

#[cfg(all(test, feature = "rw"))]
mod tests {
    use super::*;
    use crate::manage::{FormatOptions, VolumeOptions, format_container};
    use crate::session::{Edit as SessionEdit, Session};
    use apfuse_core::btree::{BtreeInfo, tree_flag};
    use apfuse_core::btree_build::{Layout, NodeSpec, build};
    use apfuse_core::jrec::ino::ROOT_DIR;
    use apfuse_core::le::{U32, U64};
    use apfuse_core::object::{ObjType, Storage};

    struct Mem(std::sync::Mutex<Vec<u8>>);
    impl crate::device::Device for Mem {
        fn size(&self) -> Option<u64> {
            Some(self.0.lock().unwrap().len() as u64)
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            let g = self.0.lock().unwrap();
            buf.copy_from_slice(&g[offset as usize..offset as usize + buf.len()]);
            Ok(())
        }
        fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
            let mut g = self.0.lock().unwrap();
            g[offset as usize..offset as usize + buf.len()].copy_from_slice(buf);
            Ok(())
        }
        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Remove every entry a listing reports before asking for the next batch,
    /// and return the names it reached.
    fn list_and_remove(case_sensitive: bool, names: &[String], batch: usize) -> Vec<String> {
        let dev = crate::sync::Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 16 * 1024 * 1024])));
        let mut volume = VolumeOptions::new("ListRemove");
        volume.case_sensitive = case_sensitive;
        let cx = format_container(
            dev as crate::sync::Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(volume),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let vol_oid = cx.volume_slots()[0].1;
        let session = Session::open(cx, vol_oid, None, false).expect("open");
        let file = crate::ops::NewFile {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        session
            .change(SessionEdit::Namespace, |w, txn| {
                for name in names {
                    w.create(txn, ROOT_DIR, name.as_bytes(), file)?;
                }
                Ok(())
            })
            .expect("create files");

        let mut reached: Vec<String> = Vec::new();
        let mut cookie = Cookie::START;
        loop {
            let start = reached.len();
            let last = reached.last().cloned();
            session
                .read()
                .volume()
                .readdir_after(
                    ROOT_DIR,
                    cookie,
                    last.as_ref().map(|name| name.as_bytes()),
                    |name, _, next| {
                        assert!(next > cookie, "cookies must increase");
                        cookie = next;
                        reached.push(String::from_utf8(name.to_vec()).unwrap());
                        reached.len() - start < batch
                    },
                )
                .expect("readdir");
            if reached.len() == start {
                return reached;
            }
            session
                .change(SessionEdit::Unlink, |w, txn| {
                    for name in &reached[start..] {
                        w.unlink(txn, ROOT_DIR, name.as_bytes())?;
                    }
                    Ok(())
                })
                .expect("unlink");
        }
    }

    #[test]
    fn listing_survives_removal_of_names_sharing_a_prefix() {
        let names: Vec<String> = (0..100).map(|i| format!("file-{i:03}")).collect();
        assert_eq!(list_and_remove(true, &names, 10), names);
    }

    #[test]
    fn listing_survives_removal_of_names_sharing_a_hash() {
        let mut by_hash = alloc::collections::BTreeMap::new();
        let pair = (0u32..)
            .find_map(|i| {
                let name = format!("file-{i}");
                let hash = unicode::name_hash(name.as_bytes(), true).unwrap();
                by_hash
                    .insert(hash, name.clone())
                    .map(|other| [other, name])
            })
            .unwrap();
        let mut reached = list_and_remove(false, &pair, 1);
        reached.sort();
        let mut pair = pair.to_vec();
        pair.sort();
        assert_eq!(reached, pair);
    }

    #[test]
    fn readdir_overflow_cookie_and_dag_walks_rejected() {
        let dev = crate::sync::Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 16 * 1024 * 1024])));
        let cx = format_container(
            crate::sync::Arc::clone(&dev) as crate::sync::Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("DirDag")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let vol_oid = cx.volume_slots()[0].1;
        let session = Session::open(cx, vol_oid, None, false).expect("open");
        let file = crate::ops::NewFile {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        session
            .change(SessionEdit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, b"alpha", file)?;
                w.create(txn, ROOT_DIR, b"beta", file)?;
                Ok(())
            })
            .expect("create files");
        session.sync().expect("sync");

        // 1. A cookie with resume_group >= (1 << 22) must return empty rather than wrap to 0.
        {
            let held = session.read();
            let mut seen = 0usize;
            held.volume()
                .readdir(ROOT_DIR, Cookie(1u64 << 62), |_, _, _| {
                    seen += 1;
                    true
                })
                .expect("readdir overflow cookie");
            assert_eq!(seen, 0);
        }

        // 2. Replace fs_tree with a 2-level DAG duplicating both a ROOT_DIR leaf
        // and a PRIVATE_DIR leaf so readdir, lookup (hash-colliding miss), and
        // recovery_candidates each step across duplicate leaves.
        session
            .change(SessionEdit::Metadata, |w, txn| {
                use apfuse_core::orphan::PRIVATE_DIR;

                let fold = w.sb.is_case_insensitive();
                let miss_hash = unicode::name_hash(b"miss", fold).expect("hash");
                let mut root_recs = Vec::new();
                let mut priv_recs = Vec::new();
                {
                    let reader = w.reader(txn);
                    let tree = reader.fs_tree()?;
                    let mut iter = tree.iter()?;
                    while let Some((k, v)) = iter.next_with(|k, v| (k.to_vec(), v.to_vec()))? {
                        let h = jrec::key_header(&k).unwrap();
                        if h.obj_id() == ROOT_DIR && h.rec_type() == RecType::INODE {
                            root_recs.push((k, v));
                        } else if h.obj_id() == PRIVATE_DIR {
                            priv_recs.push((k, v));
                        }
                    }
                }
                // Put one colliding DREC in ROOT_DIR with hash(b"miss") and name b"other"
                // as the last entry in root_recs, so both readdir and lookup(b"miss")
                // cross from slot 0 into the duplicated slot 1 leaf.
                let word = (miss_hash << jrec::J_DREC_HASH_SHIFT) | (b"other".len() as u32 + 1);
                let col_k = DrecKey::encode(ROOT_DIR, b"other", Some(word));
                let mut col_v = alloc::vec::Vec::new();
                col_v.extend_from_slice(&999u64.to_le_bytes());
                col_v.extend_from_slice(&0u64.to_le_bytes());
                col_v.extend_from_slice(&8u16.to_le_bytes());
                root_recs.push((col_k, col_v));
                root_recs.sort_by(|(a, _), (b, _)| crate::keys::fs_key_cmp_with(a, b, true));

                let vol_xid = txn.xid();
                let make_leaf = |txn: &mut crate::txn::Transaction,
                                 recs: &[(Vec<u8>, Vec<u8>)]|
                 -> Result<(u64, apfuse_core::Paddr)> {
                    let oid = txn.next_oid()?;
                    let paddr = txn.alloc(1)?;
                    let mut leaf = txn.take_block();
                    let spec = NodeSpec {
                        oid,
                        xid: vol_xid,
                        storage: Storage::VIRTUAL,
                        subtype: ObjType::FSTREE,
                        level: 0,
                        is_root: false,
                        is_leaf: true,
                        hashed: false,
                        noheader: false,
                        layout: Layout::Variable,
                    };
                    build(
                        &mut leaf,
                        &spec,
                        recs.iter().map(|(k, v)| (&k[..], &v[..])),
                        None,
                    )
                    .expect("build leaf");
                    txn.stage(paddr, leaf)?;
                    Ok((oid, paddr))
                };

                let (root_leaf_oid, root_leaf_paddr) = make_leaf(txn, &root_recs)?;
                let (priv_leaf_oid, priv_leaf_paddr) = make_leaf(txn, &priv_recs)?;

                let root_oid = w.sb.root_tree_oid.get();
                let root_paddr = txn.alloc(1)?;
                let mut root = txn.take_block();
                let mut info = BtreeInfo::default();
                info.fixed.flags = U32::new(tree_flag::KV_NONALIGNED);
                info.fixed.node_size = U32::new(4096);
                let root_leaf_ref = U64::new(root_leaf_oid).raw().to_ne_bytes().to_vec();
                let priv_leaf_ref = U64::new(priv_leaf_oid).raw().to_ne_bytes().to_vec();
                let sep_priv_hi =
                    apfuse_core::pod::as_bytes(&apfuse_core::jrec::JKey::new(PRIVATE_DIR, RecType::DIR_REC))
                        .to_vec();
                let idx = [
                    (root_recs[0].0.clone(), root_leaf_ref.clone()),
                    (root_recs.last().unwrap().0.clone(), root_leaf_ref),
                    (priv_recs[0].0.clone(), priv_leaf_ref.clone()),
                    (sep_priv_hi, priv_leaf_ref),
                ];
                let root_spec = NodeSpec {
                    oid: root_oid,
                    xid: vol_xid,
                    storage: Storage::VIRTUAL,
                    subtype: ObjType::FSTREE,
                    level: 1,
                    is_root: true,
                    is_leaf: false,
                    hashed: false,
                    noheader: false,
                    layout: Layout::Variable,
                };
                build(
                    &mut root,
                    &root_spec,
                    idx.iter().map(|(k, v)| (&k[..], &v[..])),
                    Some(&info),
                )
                .expect("build dag root");
                txn.stage(root_paddr, root)?;
                w.omap_put(txn, root_leaf_oid, root_leaf_paddr)?;
                w.omap_put(txn, priv_leaf_oid, priv_leaf_paddr)?;
                w.omap_put(txn, root_oid, root_paddr)?;
                Ok(())
            })
            .expect("install dag");
        session.sync().expect("sync dag");

        let held = session.read();
        let vol = held.volume();
        assert!(matches!(
            vol.readdir(ROOT_DIR, Cookie::START, |_, _, _| true),
            Err(Error::Malformed("tree keys out of order"))
        ));
        assert!(matches!(
            vol.lookup(ROOT_DIR, b"miss"),
            Err(Error::Malformed("tree keys out of order"))
        ));
        assert!(matches!(
            vol.recovery_candidates(),
            Err(Error::Malformed("tree keys out of order"))
        ));
    }
}
