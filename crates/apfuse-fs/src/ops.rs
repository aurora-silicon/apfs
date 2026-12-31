// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Filesystem operations.
//!
//! Each one is a set of record edits applied to the volume's tree, plus the
//! bookkeeping macOS keeps alongside: a directory's child count, the volume's
//! file and directory totals, and the identifier counters new objects draw
//! from. Everything a single call touches lands in one transaction, so the
//! volume never publishes a half-finished change.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use apfuse_core::jrec::{
    DrecKey, DrecVal, InodeVal, JKey, JSiblingKey, JSiblingMapVal, RecType, SiblingVal, XattrKey,
    XattrVal, dt, ino, inode_flag, xattr_flag,
};
use apfuse_core::le::U64;
use apfuse_core::orphan::{self, Orphan, PrivateDirectory};
use apfuse_core::pod;
use apfuse_core::xfield::{XFieldWriter, ino_ext, xf_flag};
use apfuse_core::{Error, Result};

use crate::btree_write::Edit;
use crate::data::Fields;
use crate::keys;
use crate::txn::Transaction;
use crate::write::VolumeWriter;

/// APFS timestamps are nanoseconds since the Unix epoch.
pub fn now() -> u64 {
    apfuse_core::timestamp::from_nanos(crate::clock::now_nanos())
}

/// Attributes a new file is created with.
#[derive(Clone, Copy, Debug)]
pub struct NewFile {
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    /// APFS-encoded device number, for a block or character special.
    pub rdev: u32,
}

const BAD_MARKER: Error = Error::Malformed("invalid private directory orphan");

struct OrphanTree<'a> {
    writer: &'a mut VolumeWriter,
    txn: &'a mut Transaction,
}

impl PrivateDirectory for OrphanTree<'_> {
    type Error = Error;
    fn invalid(&self) -> Error {
        BAD_MARKER
    }
    fn marker(&mut self, orphan: Orphan, name: &[u8]) -> Result<bool> {
        let Some((key, val)) = self.writer.stored_drec(self.txn, ino::PRIV_DIR, name)? else {
            return Ok(false);
        };
        let d = DrecVal::parse(&val).ok_or(BAD_MARKER)?;
        if self.writer.stored_name(&key) != Some(name)
            || !d.xfields.is_empty()
            || d.file_id != orphan.id()
            || d.file_type() != orphan.kind()
        {
            return Err(BAD_MARKER);
        }
        Ok(true)
    }
    fn inode(&mut self, id: u64) -> Result<(u16, u32)> {
        let (v, _) = self.writer.read_inode(self.txn, id)?;
        let kind = file_type_of(v.mode);
        if kind == dt::DIR && !self.writer.directory_is_empty(self.txn, id)? {
            return Err(BAD_MARKER);
        }
        Ok((
            kind,
            v.nchildren_or_nlink.try_into().map_err(|_| BAD_MARKER)?,
        ))
    }
    fn zero_links(&mut self, id: u64) -> Result<()> {
        let (mut v, fields) = self.writer.read_inode(self.txn, id)?;
        v.nchildren_or_nlink = 0;
        self.writer.put_inode(self.txn, id, &v, &fields)
    }
    fn edit_marker(&mut self, orphan: Orphan, name: &[u8], add: bool) -> Result<()> {
        if add {
            let key = self.writer.new_drec_key(self.txn, ino::PRIV_DIR, name)?;
            self.writer
                .put_drec(self.txn, key, orphan.id(), orphan.kind(), self.writer.now(), None)
        } else {
            self.writer.remove_drec(self.txn, ino::PRIV_DIR, name)
        }
    }
    fn remove_inode(&mut self, id: u64) -> Result<()> {
        let (v, xfields) = self.writer.read_inode(self.txn, id)?;
        self.writer.drop_inode_records(self.txn, id, &v, &xfields)
    }
    fn count_children(&mut self, change: i32) -> Result<()> {
        self.writer.touch_parent(self.txn, ino::PRIV_DIR, change)
    }
}

impl VolumeWriter {
    /// Whether directory entry keys on this volume carry a name hash.
    pub(crate) fn hashed(&self) -> bool {
        self.sb.has_hashed_drec()
    }

    pub(crate) fn fold(&self) -> bool {
        self.sb.is_case_insensitive()
    }

    /// Prepare the destination before allocating an object or changing links.
    fn new_drec_key(&self, txn: &Transaction, parent: u64, name: &[u8]) -> Result<Vec<u8>> {
        let hashed = self.hashed();
        let word = apfuse_core::directory::new_name_word(name, hashed, self.fold())
            .map_err(Error::FileName)?;

        // Check the current tree before allocating the child, which could
        // itself get this ID.
        let key = keys::inode_head(parent).ok_or(Error::NotFound)?;
        let is_dir = self.inspect_record(txn, key, |record| {
            let inode = InodeVal::parse(record).ok_or(Error::Malformed("short inode record"))?;
            Ok(inode.is_dir())
        })?;
        if !is_dir.ok_or(Error::NotFound)? {
            return Err(Error::NotDir);
        }
        Ok(DrecKey::encode(parent, name, hashed.then_some(word)))
    }

    /// A comparator for this volume's key form.
    ///
    /// It borrows nothing: the volume's form is a flag, and the comparator
    /// outlives the borrow that produced it.
    pub(crate) fn record_cmp(
        &self,
        key: Vec<u8>,
    ) -> impl FnMut(&[u8]) -> core::cmp::Ordering + use<> {
        keys::fs_record_with(key, self.hashed())
    }

    /// The directory entry stored for `name`, key and value both.
    ///
    /// A name is not a byte string as far as the tree is concerned: macOS
    /// treats two names as the same when their canonical forms match, so the
    /// stored key can differ byte for byte from the one a caller asks about —
    /// and editing a key that is not the stored one would leave two entries
    /// for what macOS calls one name.
    pub(crate) fn stored_drec(
        &self,
        txn: &Transaction,
        parent: u64,
        name: &[u8],
    ) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        self.find_drec(txn, parent, name, |k, v| (k.to_vec(), v.to_vec()))
    }

    /// The spelling a directory entry is actually stored under.
    ///
    /// A name the caller typed may differ from it in case or in normal form
    /// and still resolve to the same entry, so anything comparing against what
    /// the inode records has to compare against this rather than against what
    /// was asked for.
    pub(crate) fn stored_name<'a>(&self, key: &'a [u8]) -> Option<&'a [u8]> {
        apfuse_core::jrec::DrecKey::parse(key, self.hashed()).map(|k| k.name)
    }

    /// As [`stored_drec`], handing the entry to `f` where it lies.
    ///
    /// A caller that only wants to know what a name resolves to has no reason
    /// to copy the record out of the node holding it.
    pub(crate) fn find_drec<T>(
        &self,
        txn: &Transaction,
        parent: u64,
        name: &[u8],
        f: impl FnOnce(&[u8], &[u8]) -> T,
    ) -> Result<Option<T>> {
        let reader = self.reader(txn);
        match crate::dir::find_entry(&reader.fs_tree()?, parent, name, &self.sb)? {
            Some(cur) => cur.with_entry(f),
            None => Ok(None),
        }
    }

    /// Resolve a name in a directory as the transaction currently sees it.
    pub fn lookup(
        &self,
        txn: &Transaction,
        parent: u64,
        name: &[u8],
    ) -> Result<Option<(u64, u16)>> {
        match self.find_drec(txn, parent, name, |_, v| {
            DrecVal::parse(v).map(|e| (e.file_id, e.file_type()))
        })? {
            None => Ok(None),
            Some(None) => Err(Error::Malformed("short directory entry")),
            Some(entry) => Ok(entry),
        }
    }

    /// Read an inode, seeing changes this transaction has already made.
    pub(crate) fn read_inode(
        &self,
        txn: &Transaction,
        id: u64,
    ) -> Result<(InodeVal<'static>, Vec<u8>)> {
        let record = self.inode_record(txn, id)?;
        let val = InodeVal::parse(&record).ok_or(Error::Malformed("short inode record"))?;
        // The parsed view borrows the record, so hand both back together.
        let owned = InodeVal {
            xfields: &[],
            ..val
        };
        let xfields = val.xfields.to_vec();
        Ok((owned, xfields))
    }

    fn inode_record(&self, txn: &Transaction, id: u64) -> Result<Vec<u8>> {
        let key = keys::inode_head(id).ok_or(Error::NotFound)?;
        let record = self.find_record(txn, key)?.ok_or(Error::NotFound)?;
        let fields = record
            .get(apfuse_core::inode_record::J_INODE_VAL_LEN..)
            .ok_or(Error::Malformed("short inode record"))?;
        apfuse_core::xfield::InodeFields::decode(fields)
            .ok_or(Error::Malformed("invalid inode extended fields"))?;
        Ok(record)
    }

    fn update_xattr_inode(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        mut record: Vec<u8>,
        fork: Option<bool>,
    ) -> Result<()> {
        apfuse_core::inode_record::update_xattr(&mut record, self.now(), fork)
            .ok_or(Error::Malformed("short inode record"))?;
        self.store_inode_record(txn, id, record, 1)
    }

    fn store_inode_record(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        mut record: Vec<u8>,
        changes: u32,
    ) -> Result<()> {
        apfuse_core::inode_record::advance_generation(&mut record, changes)
            .ok_or(Error::Malformed("short inode record"))?;
        let key = JKey::new(id, RecType::INODE);
        self.edit_fs_tree(
            txn, pod::as_bytes(&key), Edit::Put(&record), keys::fs_head(id, RecType::INODE),
        )
    }

    /// Rewrite an existing inode and advance its write generation.
    pub(crate) fn put_inode(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        val: &InodeVal<'_>,
        xfields: &[u8],
    ) -> Result<()> {
        self.store_inode_record(txn, id, val.encode(xfields), 1)
    }

    /// Create a file, a directory, a device or a socket in `parent`.
    pub fn create(
        &mut self,
        txn: &mut Transaction,
        parent: u64,
        name: &[u8],
        attrs: NewFile,
    ) -> Result<u64> {
        let key = self.new_drec_key(txn, parent, name)?;
        if self.lookup(txn, parent, name)?.is_some() {
            return Err(Error::Exists);
        }
        self.create_with_key(txn, parent, name, key, attrs, false, None)
    }

    /// As [`create`](Self::create), for a caller that holds the directory and
    /// has just looked `name` up and found nothing under it or under any name
    /// the volume takes to be the same, as the kernel has before it asks to
    /// create: the check that it is new is the caller's, and is not made
    /// twice.
    ///
    /// The new inode comes back as it was written, so that describing it
    /// needs no second walk of the tree either.
    pub fn create_absent(
        &mut self,
        txn: &mut Transaction,
        parent: u64,
        name: &[u8],
        attrs: NewFile,
    ) -> Result<crate::inode::Inode> {
        self.create_absent_inner(txn, parent, name, attrs, false)
    }

    /// Like create_absent, but require a fresh key for a regular file.
    /// Use Edit::CreateKeyed so any error rolls back the entire creation,
    /// including initial attributes and the catalog ID reservation.
    #[cfg(feature = "encryption")]
    pub fn create_absent_with_file_key(
        &mut self,
        txn: &mut Transaction,
        parent: u64,
        name: &[u8],
        attrs: NewFile,
    ) -> Result<crate::inode::Inode> {
        if !self.file_keys() || attrs.mode & 0xf000 != 0x8000 {
            return Err(Error::Invalid("own key requires a regular file on a per-file-key volume"));
        }
        self.create_absent_inner(txn, parent, name, attrs, true)
    }

    fn create_absent_inner(
        &mut self,
        txn: &mut Transaction,
        parent: u64,
        name: &[u8],
        attrs: NewFile,
        own_key: bool,
    ) -> Result<crate::inode::Inode> {
        let key = self.new_drec_key(txn, parent, name)?;
        let mut record = Vec::new();
        let id = self.create_with_key(txn, parent, name, key, attrs, own_key, Some(&mut record))?;
        crate::inode::Inode::detached(id, &record)
    }

    #[allow(clippy::too_many_arguments)]
    fn create_with_key(
        &mut self,
        txn: &mut Transaction,
        parent: u64,
        name: &[u8],
        key: Vec<u8>,
        attrs: NewFile,
        own_key: bool,
        written: Option<&mut Vec<u8>>,
    ) -> Result<u64> {
        let device = matches!(attrs.mode & 0xf000, 0x2000 | 0x6000);
        if device && attrs.rdev == 0 {
            return Err(Error::Unsupported {
                feature: "zero APFS device number",
                bits: 0,
            });
        }
        let id = self.take_catalog_ids(1, true)?;
        let stamp = self.now();

        let mut xf = XFieldWriter::new();
        let mut named = name.to_vec();
        named.push(0);
        xf.push(ino_ext::NAME, xf_flag::DO_NOT_COPY, &named);
        if device {
            xf.push(
                ino_ext::RDEV,
                xf_flag::DO_NOT_COPY | xf_flag::SYSTEM_FIELD,
                &attrs.rdev.to_le_bytes(),
            );
        }

        let mut val = InodeVal::new(parent, id, stamp, attrs.uid, attrs.gid, attrs.mode);
        // Ordinary regular files on encrypted Apple silicon volumes default to
        // class C with volume-key encryption (`FEXT_CRYPTO_FLAG`,
        // `CRYPTO_SW_ID`), without `PROT_CLASS_EXPLICIT` or a per-file key.
        if self.file_keys() && attrs.mode & 0xF000 == 0x8000 {
            val.default_protection_class = crate::data::VOLUME_FILE_PROTECTION_CLASS;
        }
        if own_key {
            #[cfg(not(feature = "encryption"))]
            return Err(Error::NeedsKey);
            #[cfg(feature = "encryption")]
            {
                if matches!(val.default_protection_class & 0x1f, 3 | 4 | 7) {
                    val.internal_flags |= inode_flag::PROT_CLASS_EXPLICIT;
                }
                self.new_crypto_state_at(txn, val.default_protection_class, id)?;
                self.put_dstream_id(txn, id, 1)?;
                let stream = apfuse_core::jrec::JDstream {
                    default_crypto_id: U64::new(id),
                    ..Default::default()
                };
                xf.push(ino_ext::DSTREAM, xf_flag::SYSTEM_FIELD, pod::as_bytes(&stream));
            }
        }
        let fields = xf.try_finish().map_err(|_| Error::Invalid("inode fields"))?;
        let record = val.encode(&fields);
        if let Some(written) = written {
            written.clone_from(&record);
        }
        self.store_inode_record(txn, id, record, 0)?;

        self.put_drec(txn, key, id, file_type_of(attrs.mode), stamp, None)?;

        self.touch_parent(txn, parent, 1)?;
        self.count(attrs.mode, 1);
        Ok(id)
    }

    /// Adjust the volume's tally of what kind of object it now holds one more
    /// or one fewer of.
    fn count(&mut self, mode: u16, delta: i64) {
        let slot = match mode & 0xF000 {
            0x4000 => &mut self.sb.num_directories,
            0x8000 => &mut self.sb.num_files,
            0xA000 => &mut self.sb.num_symlinks,
            _ => &mut self.sb.num_other_fsobjects,
        };
        *slot = U64::new(slot.get().saturating_add_signed(delta));
    }

    /// Remove a directory entry, and the inode behind it when it was the last
    /// link.
    pub fn unlink(&mut self, txn: &mut Transaction, parent: u64, name: &[u8]) -> Result<()> {
        self.unlink_keeping(txn, parent, name, false).map(|_| ())
    }

    fn directory_is_empty(&self, txn: &Transaction, id: u64) -> Result<bool> {
        use apfuse_core::catalog_seek::{CatalogSeek, Step};

        let mut seek = CatalogSeek::new(self.sb.root_tree_oid.get(), crate::tree::MAX_DEPTH as u16);
        let mut compare = keys::fs_head(id, RecType::DIR_REC);
        loop {
            let block = txn.read(self.locate(txn, seek.oid())?)?;
            match seek.step(&block, &mut compare).map_err(Error::Malformed)? {
                Step::Next => {}
                Step::Found(key, _) => return Ok(compare(key) != core::cmp::Ordering::Equal),
                Step::End => return Ok(true),
            }
        }
    }

    /// As [`unlink`], keeping the file readable if something still holds it.
    ///
    /// A name can go while the file behind it is still open, and reads and
    /// writes through that handle have to keep working. macOS moves such a
    /// file into the volume's private directory under a name made from its
    /// identifier — `0x10-dead` for inode sixteen — and takes it away when
    /// the last hold on it goes; [`reap`] is that second half.
    pub fn unlink_keeping(
        &mut self,
        txn: &mut Transaction,
        parent: u64,
        name: &[u8],
        keep: bool,
    ) -> Result<Option<u64>> {
        let (key, record) = self
            .stored_drec(txn, parent, name)?
            .ok_or(Error::NotFound)?;
        let entry = DrecVal::parse(&record).ok_or(Error::Malformed("short directory entry"))?;
        let id = entry.file_id;
        let sibling = apfuse_core::xfield::sibling_id(entry.xfields)
            .ok_or(Error::Malformed("invalid directory sibling id"))?;

        let (mut val, xfields) = self.read_inode(txn, id)?;
        let is_dir = val.mode & 0xF000 == 0x4000;
        if !is_dir && val.nchildren_or_nlink <= 0 {
            return Err(BAD_MARKER);
        }
        if entry.file_type() != dt::UNKNOWN && entry.file_type() != file_type_of(val.mode) {
            return Err(Error::Malformed("directory entry type disagrees with inode"));
        }
        if is_dir {
            let empty = self.directory_is_empty(txn, id)?;
            if val.nchildren_or_nlink < 0 || empty != (val.nchildren_or_nlink == 0) {
                return Err(Error::Malformed("directory child count disagrees with catalog"));
            }
            if !empty {
                return Err(Error::NotEmpty);
            }
        } else if val.nchildren_or_nlink <= 1 {
            Self::refuse_key_upgrade(&val)?;
        }
        let cmp = self.record_cmp(key.clone());
        if let Some(stored) = self.stored_name(&key)
            && stored != name
        {
            self.vanished.push((parent, stored.to_vec()));
        }
        self.edit_fs_tree(txn, &key, Edit::Remove, cmp)?;

        if let Some(sibling) = sibling {
            self.remove_sibling(txn, id, sibling)?;
        }
        if !is_dir {
            val.nchildren_or_nlink -= 1;
        }
        if val.nchildren_or_nlink > 0 && !is_dir {
            // Another name still points here. If it was this one the inode was
            // named after, the inode takes the name of a link that remains.
            let mut fields = Fields::parse(&xfields)?;
            let removed = self.stored_name(&key).unwrap_or(name);
            if fields
                .get(ino_ext::NAME)
                .is_some_and(|n| n.strip_suffix(&[0]) == Some(removed))
                && let Some((other_parent, other_name)) = self.any_sibling(txn, id)?
            {
                let mut named = other_name;
                named.push(0);
                fields.set(ino_ext::NAME, xf_flag::DO_NOT_COPY, &named);
                val.parent_id = other_parent;
            }
            val.change_time = self.now();
            self.put_inode(txn, id, &val, &fields.encode()?)?;
            self.touch_parent(txn, parent, -1)?;
            return Ok(None);
        } else if keep && !is_dir {
            self.park(txn, id, &val)?;
            self.touch_parent(txn, parent, -1)?;
            return Ok(Some(id));
        } else {
            self.drop_inode(txn, id, &val, &xfields)?;
        }
        self.touch_parent(txn, parent, -1)?;
        Ok(None)
    }

    fn park(&mut self, txn: &mut Transaction, id: u64, val: &InodeVal<'_>) -> Result<()> {
        let orphan = Orphan::new(id, file_type_of(val.mode)).ok_or(BAD_MARKER)?;
        orphan::park(&mut OrphanTree { writer: self, txn }, orphan)?;
        self.count(val.mode, -1);
        Ok(())
    }

    pub fn reap(&mut self, txn: &mut Transaction, id: u64) -> Result<bool> {
        // The spelling depends only on the id. Read the type from the marker.
        let key = Orphan::new(id, dt::REG).ok_or(BAD_MARKER)?;
        let mut buf = [0; orphan::MAX_NAME];
        let Some((_, kind)) = self.lookup(txn, ino::PRIV_DIR, key.name(&mut buf))? else {
            return Ok(false);
        };
        let orphan = Orphan::new(id, kind).ok_or(BAD_MARKER)?;
        orphan::reap(&mut OrphanTree { writer: self, txn }, orphan, false)
    }

    /// Bounded variant of [`reap`](Self::reap) that peels tail extents off an
    /// exclusively owned regular orphan in checkpointable batches. Returns
    /// `Ok(None)` while extents remain to be retired, or `Ok(Some(reaped))`
    /// once the orphan has been completely removed (or was absent).
    pub fn reap_batch(&mut self, txn: &mut Transaction, id: u64) -> Result<Option<bool>> {
        let key = Orphan::new(id, dt::REG).ok_or(BAD_MARKER)?;
        let mut buf = [0; orphan::MAX_NAME];
        let Some((_, kind)) = self.lookup(txn, ino::PRIV_DIR, key.name(&mut buf))? else {
            return Ok(Some(false));
        };
        let orphan = Orphan::new(id, kind).ok_or(BAD_MARKER)?;
        self.reap_orphan_batch(txn, orphan, false)
    }

    /// List canonical private orphan records in the current transaction.
    pub fn orphans(&self, txn: &Transaction) -> Result<Vec<u64>> {
        let mut out = Vec::new();
        self.walk_type(txn, ino::PRIV_DIR, RecType::DIR_REC, |k, v| {
            let name = self.stored_name(k).ok_or(BAD_MARKER)?;
            let d = DrecVal::parse(v).ok_or(BAD_MARKER)?;
            if let Some(o) =
                Orphan::classify(name, d.file_id, d.file_type()).map_err(|_| BAD_MARKER)?
            {
                out.push(o.id());
            }
            Ok(true)
        })?;
        Ok(out)
    }

    /// Called under exclusive ownership after validating the committed namespace.
    pub fn reap_recovered(
        &mut self,
        txn: &mut Transaction,
        entry: crate::dir::RecoveryCandidate,
    ) -> Result<bool> {
        orphan::reap(&mut OrphanTree { writer: self, txn }, entry.orphan(), true)
    }

    /// Bounded variant of [`reap_recovered`](Self::reap_recovered) that retires
    /// tail extents in checkpointable batches before dropping the orphan.
    pub fn reap_recovered_batch(
        &mut self,
        txn: &mut Transaction,
        entry: &crate::dir::RecoveryCandidate,
    ) -> Result<Option<bool>> {
        self.reap_orphan_batch(txn, entry.orphan(), true)
    }

    fn reap_orphan_batch(
        &mut self,
        txn: &mut Transaction,
        orphan: Orphan,
        checked_namespace: bool,
    ) -> Result<Option<bool>> {
        let mut buf = [0; orphan::MAX_NAME];
        let name = orphan.name(&mut buf);
        if self.lookup(txn, ino::PRIV_DIR, name)?.is_none() {
            return Ok(Some(false));
        }
        let (val, _) = self.read_inode(txn, orphan.id())?;
        Self::refuse_key_upgrade(&val)?;
        let kind = file_type_of(val.mode);
        if kind != orphan.kind() {
            return Err(BAD_MARKER);
        }
        let count = u32::try_from(val.nchildren_or_nlink).map_err(|_| BAD_MARKER)?;
        if count != 0 && (kind == dt::DIR || count != 1 || !checked_namespace) {
            return Err(BAD_MARKER);
        }
        if self.drain_orphan_stream_batch(txn, orphan.id(), 128)? {
            return Ok(None);
        }
        orphan::reap(&mut OrphanTree { writer: self, txn }, orphan, checked_namespace).map(Some)
    }

    /// Erase an inode and everything hanging off it.
    ///
    /// The stream and the attributes are released first, because both own
    /// things outside the inode's own records; what is left is swept by
    /// identifier, so a record type this driver does not write — directory
    /// statistics, a crypto state — is not left behind for fsck to find.
    fn drop_inode(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        val: &InodeVal<'_>,
        xfields: &[u8],
    ) -> Result<()> {
        self.drop_inode_records(txn, id, val, xfields)?;
        self.count(val.mode, -1);
        Ok(())
    }

    pub(crate) fn refuse_key_upgrade(val: &InodeVal<'_>) -> Result<()> {
        if val.internal_flags & inode_flag::KEY_UPGRADE_IN_PROGRESS != 0 {
            return Err(Error::Unsupported {
                feature: "modifying a file undergoing key upgrade",
                bits: inode_flag::KEY_UPGRADE_IN_PROGRESS,
            });
        }
        Ok(())
    }

    fn drop_inode_records(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        val: &InodeVal<'_>,
        xfields: &[u8],
    ) -> Result<()> {
        Self::refuse_key_upgrade(val)?;
        self.drop_xattrs(txn, id)?;
        // Only drop_stream can retire a stream's extents and reference count.
        // After the original inode unshares, its old stream still has the
        // inode's ID but belongs to the clones. Dropping its new private_id
        // tells us nothing about the lifetime of that old stream.
        let shared = self.drop_stream(txn, val.private_id)?;
        let keep_stream_records = shared || val.private_id != id;
        if self.file_keys()
            && let Ok(fields) = Fields::parse(xfields)
            && let Some(dstream_bytes) = fields.get(ino_ext::DSTREAM)
            && let Some(ds) = pod::get::<apfuse_core::jrec::JDstream>(dstream_bytes)
        {
            self.release_crypto_state(txn, ds.default_crypto_id.get())?;
        }

        // Whatever is left under this identifier goes, however much there is:
        // a sweep that stopped early would leave records behind that nothing
        // names and nothing will ever remove.
        loop {
            let mut leftovers: Vec<Vec<u8>> = Vec::new();
            self.walk_object(txn, id, |key, value| {
                let keep = apfuse_core::jrec::key_header(key).is_some_and(|h| match h.rec_type() {
                    RecType::FILE_EXTENT | RecType::DSTREAM_ID => keep_stream_records,
                    // On per-file-key volumes, macOS stores CRYPTO_STATE under
                    // the original inode's id. `release_crypto_state` removes it
                    // once refcnt reaches 0; keep it whenever any clone or
                    // reflink extent still holds a reference.
                    RecType::CRYPTO_STATE => value
                        .get(..4)
                        .is_some_and(|b| u32::from_le_bytes(b.try_into().expect("four bytes")) > 0),
                    _ => false,
                });
                if !keep {
                    leftovers.push(key.to_vec());
                }
                leftovers.len() < 4096
            })?;
            if leftovers.is_empty() {
                break;
            }
            for key in leftovers {
                self.edit_fs_tree(txn, &key, Edit::Remove, self.record_cmp(key.clone()))?;
            }
        }
        Ok(())
    }

    fn collect_xattrs<T>(
        &self,
        txn: &Transaction,
        id: u64,
        mut collect: impl FnMut(XattrKey<'_>, XattrVal<'_>) -> T,
    ) -> Result<Vec<T>> {
        let mut attrs = Vec::new();
        self.walk_type(txn, id, RecType::XATTR, |k, v| {
            let key = XattrKey::parse(k).ok_or(Error::Malformed("invalid xattr key"))?;
            let value =
                XattrVal::parse_for(id, v).ok_or(Error::Malformed("invalid xattr record"))?;
            attrs.push(collect(key, value));
            Ok(true)
        })?;
        Ok(attrs)
    }

    /// Remove every attribute of an inode, freeing any that spilled into a
    /// stream of its own.
    fn drop_xattrs(&mut self, txn: &mut Transaction, id: u64) -> Result<()> {
        let found = self.collect_xattrs(txn, id, |key, val| {
            (
                key.name.to_vec(),
                val.stream().map(|(sid, ds)| (sid, ds.default_crypto_id.get())),
            )
        })?;
        for (name, stream) in found {
            if let Some((stream, crypto_id)) = stream {
                self.drop_xattr_stream(txn, stream, crypto_id)?;
            }
            let key = XattrKey::encode(id, &name);
            self.edit_fs_tree(txn, &key, Edit::Remove, self.record_cmp(key.clone()))?;
        }
        Ok(())
    }

    /// Where some other link to this inode lives, for when the primary one is
    /// being removed.
    fn any_sibling(&self, txn: &Transaction, id: u64) -> Result<Option<(u64, Vec<u8>)>> {
        let mut found = None;
        self.walk_type(txn, id, RecType::SIBLING_LINK, |_, v| {
            let sibling = SiblingVal::parse(v).ok_or(Error::Malformed("invalid sibling link"))?;
            found = Some((sibling.parent_id, sibling.name.to_vec()));
            Ok(false)
        })?;
        Ok(found)
    }

    fn remove_sibling(&mut self, txn: &mut Transaction, id: u64, sibling: u64) -> Result<()> {
        let map = pod::as_bytes(&JKey::new(sibling, RecType::SIBLING_MAP)).to_vec();
        let owner = self.find_record(txn, self.record_cmp(map.clone()))?;
        if owner.as_deref() != Some(&id.to_le_bytes()[..]) {
            return Err(Error::Malformed("inconsistent sibling map"));
        }
        let key = pod::as_bytes(&JSiblingKey {
            hdr: JKey::new(id, RecType::SIBLING_LINK),
            sibling_id: U64::new(sibling),
        })
        .to_vec();
        self.edit_fs_tree(txn, &key, Edit::Remove, self.record_cmp(key.clone()))?;
        self.edit_fs_tree(txn, &map, Edit::Remove, self.record_cmp(map.clone()))
    }

    /// Note that a directory gained or lost a child.
    /// Note that a directory gained or lost a child.
    ///
    /// This runs after the entry itself has been written, so a parent that
    /// cannot be read is a volume that has gone wrong mid-operation, not an
    /// operation to refuse: saying `NotFound` here would leave half a change
    /// in a batch that goes on to be published.
    pub(crate) fn touch_parent(
        &mut self,
        txn: &mut Transaction,
        parent: u64,
        delta: i32,
    ) -> Result<()> {
        // The times and the count are fixed fields of the record: changed
        // where the record lies, in one walk of the tree.
        let stamp = self.now();
        let touched = self.update_fs_record(txn, keys::fs_head(parent, RecType::INODE), &mut |value| {
            apfuse_core::inode_record::touch_directory(value, delta.into(), stamp)
                .ok_or(Error::Malformed("catalog parent is not a directory"))
        })?;
        if touched.is_some() {
            return Ok(());
        }
        let (mut val, xfields) = self.read_inode(txn, parent)?;
        if !val.is_dir() {
            return Err(Error::Malformed("catalog parent is not a directory"));
        }
        val.nchildren_or_nlink = apfuse_core::inode_record::directory_child_count(
            val.nchildren_or_nlink,
            delta.into(),
        )
        .ok_or(Error::Malformed("invalid directory child count"))?;
        let stamp = self.now();
        val.mod_time = stamp;
        val.change_time = stamp;
        self.put_inode(txn, parent, &val, &xfields)
    }

    /// The next identifier the volume has to give a new file.
    /// Drop set-user-ID and set-group-ID, as a write by anyone but the owner
    /// must.
    ///
    /// The kernel would otherwise ask for `security.capability` before every
    /// write; having said the filesystem does this itself, it has to.
    pub fn drop_setid(&mut self, txn: &mut Transaction, ino: u64) -> Result<()> {
        let (val, _) = self.read_inode(txn, ino)?;
        let mode = val.mode;
        // The set-group-ID bit on a file with no group execute is a mandatory
        // lock, not a privilege, and is left alone.
        let mut without = mode & !0o4000;
        if mode & 0o010 != 0 {
            without &= !0o2000;
        }
        if without == mode {
            return Ok(());
        }
        self.setattr(
            txn,
            ino,
            &SetAttr {
                mode: Some(without & 0o7777),
                ..Default::default()
            },
        )?;
        // Dropping the bits is a whole change of its own, and what follows it
        // — the write it was clearing the way for — may still be refused.
        txn.settle();
        Ok(())
    }

    pub(crate) fn check_catalog_ids(&self, count: u64, first_is_inode: bool) -> Result<u64> {
        use apfuse_core::volume::CatalogIdError;
        self.sb
            .catalog_after(count, first_is_inode)
            .map_err(|e| match e {
                CatalogIdError::InvalidCounter => {
                    Error::Malformed("invalid catalog object ID counter")
                }
                CatalogIdError::Exhausted => Error::NoSpace,
            })
    }

    pub(crate) fn take_catalog_ids(&mut self, count: u64, first_is_inode: bool) -> Result<u64> {
        let next = self.check_catalog_ids(count, first_is_inode)?;
        let first = self.sb.next_obj_id.get();
        self.sb.next_obj_id = U64::new(next);
        Ok(first)
    }
}

/// Directory entry helpers shared by the operations that move names around.
impl VolumeWriter {
    /// Put a directory entry in place, optionally tagged with a sibling id.
    fn put_drec(
        &mut self,
        txn: &mut Transaction,
        key: Vec<u8>,
        id: u64,
        ty: u16,
        added: u64,
        sibling: Option<u64>,
    ) -> Result<()> {
        let trailer = sibling.map(apfuse_core::xfield::sibling_trailer);
        let value = DrecVal::encode(id, added, ty, trailer.as_ref().map_or(&[], |b| &b[..]));
        let cmp = self.record_cmp(key.clone());
        self.edit_fs_tree(txn, &key, Edit::Put(&value), cmp)
    }

    fn remove_drec(&mut self, txn: &mut Transaction, parent: u64, name: &[u8]) -> Result<()> {
        let Some((key, _)) = self.stored_drec(txn, parent, name)? else {
            return Ok(());
        };
        let cmp = self.record_cmp(key.clone());
        self.edit_fs_tree(txn, &key, Edit::Remove, cmp)
    }

    fn put_sibling(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        sibling: u64,
        parent: u64,
        name: &[u8],
    ) -> Result<()> {
        let key = pod::as_bytes(&JSiblingKey {
            hdr: JKey::new(id, RecType::SIBLING_LINK),
            sibling_id: U64::new(sibling),
        })
        .to_vec();
        let value = SiblingVal::encode(parent, name);
        self.edit_fs_tree(txn, &key, Edit::Put(&value), self.record_cmp(key.clone()))?;

        let key = pod::as_bytes(&JKey::new(sibling, RecType::SIBLING_MAP)).to_vec();
        let value = JSiblingMapVal {
            file_id: U64::new(id),
        };
        self.edit_fs_tree(
            txn,
            &key,
            Edit::Put(pod::as_bytes(&value)),
            self.record_cmp(key.clone()),
        )
    }

    /// Create a symbolic link owned as `file` says, with its permission bits.
    /// macOS keeps the target in an attribute the filesystem owns rather than
    /// in the file's data. Its own links are made 0755 under the usual umask,
    /// and Linux's are always 0777; nothing reads the bits, so each host uses
    /// its own.
    pub fn symlink(
        &mut self,
        txn: &mut Transaction,
        parent: u64,
        name: &[u8],
        target: &[u8],
        file: NewFile,
    ) -> Result<u64> {
        // Darwin interprets the attribute bytes as the path even if the
        // attribute holds a stream descriptor. New targets must fit inline.
        if target.len() >= apfuse_core::xattr_stream::MAX_EMBEDDED_SIZE {
            return Err(Error::FileName(apfuse_core::directory::NameError::TooLong));
        }
        if target.is_empty() || target.contains(&0) {
            return Err(Error::Invalid("symlink target"));
        }
        let id = self.create(
            txn,
            parent,
            name,
            NewFile {
                mode: 0o120000 | (file.mode & 0o7777),
                rdev: 0,
                ..file
            },
        )?;
        let mut value = target.to_vec();
        value.push(0);
        self.set_xattr(
            txn,
            id,
            b"com.apple.fs.symlink",
            &value,
            xattr_flag::DATA_EMBEDDED | xattr_flag::FILE_SYSTEM_OWNED,
        )?;
        Ok(id)
    }

    /// Give an existing file another name.
    pub fn link(&mut self, txn: &mut Transaction, id: u64, parent: u64, name: &[u8]) -> Result<()> {
        let key = self.new_drec_key(txn, parent, name)?;
        if self.lookup(txn, parent, name)?.is_some() {
            return Err(Error::Exists);
        }
        let (mut val, xfields) = self.read_inode(txn, id)?;
        if val.mode & 0xF000 == 0x4000 {
            return Err(Error::NotPermitted);
        }
        if val.nchildren_or_nlink <= 0 {
            return Err(Error::NotFound);
        }

        // The first extra name is what makes the inode's original name a
        // sibling as well, so both are recorded together — unless it already
        // is one, which it stays after a second name has come and gone.
        let primary = Fields::parse(&xfields)?
            .get(ino_ext::NAME)
            .and_then(|n| n.strip_suffix(&[0]))
            .map(<[u8]>::to_vec);
        // The entry that name resolves to, if it is still there and still
        // points to `id`. Promoting works from the entry rather than from the
        // recorded name: writing the name back out would put a directory entry
        // where the volume has none, and promoting a name now owned by another
        // inode would corrupt that other inode's sibling map.
        let existing = match &primary {
            Some(name) => match self.stored_drec(txn, val.parent_id, name)? {
                Some((k, record)) => {
                    let drec = DrecVal::parse(&record)
                        .ok_or(Error::Malformed("short directory entry"))?;
                    (drec.file_id == id).then_some((k, record))
                }
                None => None,
            },
            None => None,
        };
        let already = match &existing {
            Some((_, record)) => apfuse_core::xfield::sibling_id(
                DrecVal::parse(record)
                    .ok_or(Error::Malformed("short directory entry"))?
                    .xfields,
            )
            .ok_or(Error::Malformed("invalid directory sibling id"))?
            .is_some(),
            None => false,
        };
        let promote = val.nchildren_or_nlink == 1 && !already && existing.is_some();
        let first = self.take_catalog_ids(1 + u64::from(promote), false)?;
        if promote && let Some((key, record)) = existing {
            let stored = self
                .stored_name(&key)
                .ok_or(Error::Malformed("short directory entry"))?
                .to_vec();
            let sibling = first;
            self.put_sibling(txn, id, sibling, val.parent_id, &stored)?;
            let mut promoted = vec![0; record.len() + 16];
            let size = apfuse_core::xfield::promote_drec(&record, sibling, &mut promoted)
                .map_err(|_| Error::Malformed("invalid directory entry fields"))?;
            self.edit_fs_tree(
                txn,
                &key,
                Edit::Put(&promoted[..size]),
                self.record_cmp(key.clone()),
            )?;
        }

        let sibling = first + u64::from(promote);
        let stamp = self.now();
        self.put_sibling(txn, id, sibling, parent, name)?;
        self.put_drec(txn, key, id, file_type_of(val.mode), stamp, Some(sibling))?;

        val.nchildren_or_nlink = val
            .nchildren_or_nlink
            .checked_add(1)
            .ok_or(Error::Invalid("link count overflow"))?;
        val.change_time = stamp;
        self.put_inode(txn, id, &val, &xfields)?;
        self.touch_parent(txn, parent, 1)
    }

    /// Give a file a second name that shares its blocks.
    ///
    /// This is what `clonefile` does, and what makes copying a large file on
    /// APFS instant: nothing is read or written but the records. The two files
    /// are independent from then on — writing to either copies only the blocks
    /// it touches, because the reference count on the rest says they are
    /// shared.
    pub fn clone_file(
        &mut self,
        txn: &mut Transaction,
        source: u64,
        parent: u64,
        name: &[u8],
    ) -> Result<u64> {
        if self.file_keys() {
            return Err(Error::Unsupported {
                feature: "cloning on a volume with a key for each file",
                bits: 0,
            });
        }
        let key = self.new_drec_key(txn, parent, name)?;
        if self.lookup(txn, parent, name)?.is_some() {
            return Err(Error::Exists);
        }
        let (mut src, src_fields) = self.read_inode(txn, source)?;
        Self::refuse_key_upgrade(&src)?;
        if src.is_dir() {
            return Err(Error::NotPermitted);
        }

        let mut fields = Fields::parse(&src_fields)?;
        let device = if matches!(src.mode & 0xf000, 0x2000 | 0x6000) {
            let rdev = fields
                .get(ino_ext::RDEV)
                .and_then(|v| <[u8; 4]>::try_from(v).ok())
                .filter(|r| *r != [0; 4])
                .ok_or(Error::Unsupported {
                    feature: "missing or zero APFS device number",
                    bits: 0,
                })?;
            Some(rdev)
        } else {
            None
        };
        // Attributes come with it, the same way macOS copies them — including
        // the ones whose value is a stream of its own, which is where a
        // compressed file keeps its data.
        let attrs = self.collect_xattrs(txn, source, |key, val| {
            (key.name.to_vec(), val.flags, val.data.to_vec())
        })?;
        let streams = attrs
            .iter()
            .filter(|(name, flags, data)| {
                flags & xattr_flag::DATA_STREAM != 0
                    || apfuse_core::xattr_stream::requires_stream(
                        name,
                        data.len(),
                        apfuse_core::jrec::XATTR_MAX_EMBEDDED_SIZE,
                    )
            })
            .count();
        self.check_catalog_ids(1 + streams as u64, true)?;
        let id = self.take_catalog_ids(1, true)?;
        let stream = if fields.get(ino_ext::DSTREAM).is_some() {
            self.retain_stream(txn, src.private_id)?;
            src.private_id
        } else {
            id
        };
        fields.drop_uncopyable();
        if let Some(raw) = device {
            fields.set(
                ino_ext::RDEV,
                xf_flag::SYSTEM_FIELD | xf_flag::DO_NOT_COPY,
                &raw,
            );
        }

        let stamp = self.now();
        let mut named = name.to_vec();
        named.push(0);
        fields.set(ino_ext::NAME, xf_flag::DO_NOT_COPY, &named);
        let clone = InodeVal {
            parent_id: parent,
            private_id: stream,
            create_time: stamp,
            mod_time: stamp,
            change_time: stamp,
            access_time: stamp,
            // Only the flags that describe the file itself carry over; the
            // rest — that it was cloned, that it is being truncated — belong
            // to the source's own history.
            internal_flags: (src.internal_flags
                & (inode_flag::INHERITED | inode_flag::HAS_UNCOMPRESSED_SIZE))
                | inode_flag::WAS_EVER_CLONED,
            nchildren_or_nlink: 1,
            write_generation_counter: 1,
            pad1: 0,
            uncompressed_size: if src.has_uncompressed_size() {
                src.uncompressed_size
            } else {
                0
            },
            xfields: &[],
            ..src
        };
        self.store_inode_record(txn, id, clone.encode(&fields.encode()?), 0)?;

        for (attr, flags, value) in attrs {
            let stream = XattrVal {
                flags,
                data: &value,
            }
            .stream();
            match stream {
                Some((from, dstream)) => {
                    let to = self.take_catalog_ids(1, false)?;
                    self.clone_stream(txn, from, to)?;
                    let mut blob = Vec::with_capacity(48);
                    blob.extend_from_slice(&to.to_le_bytes());
                    blob.extend_from_slice(pod::as_bytes(&dstream));
                    let key = XattrKey::encode(id, &attr);
                    let record = XattrVal::encode(flags, &blob);
                    let cmp = self.record_cmp(key.clone());
                    self.edit_fs_tree(txn, &key, Edit::Put(&record), cmp)?;
                }
                None => self.set_xattr(txn, id, &attr, &value, flags)?,
            }
        }

        // The source records that it has been cloned, so that a later write to
        // it knows to copy rather than to change what both files see.
        src.internal_flags |= inode_flag::WAS_CLONED | inode_flag::WAS_EVER_CLONED;
        src.change_time = stamp;
        self.put_inode(txn, source, &src, &src_fields)?;

        self.put_drec(txn, key, id, file_type_of(src.mode), stamp, None)?;
        self.touch_parent(txn, parent, 1)?;
        self.count(src.mode, 1);
        Ok(id)
    }

    /// Move a name, replacing whatever it lands on.
    pub fn rename(
        &mut self,
        txn: &mut Transaction,
        from: u64,
        from_name: &[u8],
        to: u64,
        to_name: &[u8],
    ) -> Result<()> {
        self.rename_keeping(txn, from, from_name, to, to_name, Rename::Replace, false)
            .map(|_| ())
    }

    fn check_directory_move(&self, txn: &Transaction, source: u64, mut parent: u64) -> Result<()> {
        let mut visited = alloc::collections::BTreeSet::new();
        while parent != ino::ROOT_DIR {
            if parent == source {
                return Err(Error::Invalid("move into the directory's own subtree"));
            }
            if !visited.insert(parent) {
                return Err(Error::Malformed("cycle in directory parent records"));
            }
            let (inode, _) = self.read_inode(txn, parent)?;
            if !inode.is_dir() {
                return Err(Error::NotDir);
            }
            parent = inode.parent_id;
        }
        Ok(())
    }

    /// As [`rename`], keeping a replaced file readable as [`unlink_keeping`]
    /// does, and returning it when it was kept.
    ///
    /// A name that resolves to the entry being moved is not a clash: renaming
    /// a file to another spelling of its own name, on a volume that takes the
    /// two for one, changes the spelling it is stored under.
    #[allow(clippy::too_many_arguments)]
    pub fn rename_keeping(
        &mut self,
        txn: &mut Transaction,
        from: u64,
        from_name: &[u8],
        to: u64,
        to_name: &[u8],
        how: Rename,
        keep: bool,
    ) -> Result<Option<u64>> {
        if how == Rename::Exchange {
            return self.exchange(txn, from, from_name, to, to_name).map(|_| None);
        }
        let destination = self.new_drec_key(txn, to, to_name)?;
        let (from_key, record) = self
            .stored_drec(txn, from, from_name)?
            .ok_or(Error::NotFound)?;
        let entry = DrecVal::parse(&record).ok_or(Error::Malformed("short directory entry"))?;
        let id = entry.file_id;
        let sibling = apfuse_core::xfield::sibling_id(entry.xfields)
            .ok_or(Error::Malformed("invalid directory sibling id"))?;
        // The spelling the entry is stored under, which is what the inode's
        // own name is compared against below.
        let stored_from = self.stored_name(&from_key).unwrap_or(from_name).to_vec();

        let (val, _) = self.read_inode(txn, id)?;
        let ty = file_type_of(val.mode);
        if entry.file_type() != dt::UNKNOWN && entry.file_type() != ty {
            return Err(Error::Malformed("directory entry type disagrees with inode"));
        }
        if val.is_dir() && from != to {
            self.check_directory_move(txn, id, to)?;
        }

        let parked = match self.stored_drec(txn, to, to_name)? {
            Some(_) if how == Rename::NoReplace => return Err(Error::Exists),
            Some((to_key, _)) if to_key == from_key => {
                if destination == from_key {
                    return Ok(None);
                }
                None
            }
            Some((_, record)) => {
                let victim =
                    DrecVal::parse(&record).ok_or(Error::Malformed("short directory entry"))?;
                if victim.file_id == id {
                    return Ok(None);
                }
                let victim_kind = if victim.file_type() == dt::UNKNOWN {
                    file_type_of(self.read_inode(txn, victim.file_id)?.0.mode)
                } else {
                    victim.file_type()
                };
                if ty == dt::DIR && victim_kind != dt::DIR {
                    return Err(Error::NotDir);
                }
                if ty != dt::DIR && victim_kind == dt::DIR {
                    return Err(Error::IsDir);
                }
                self.unlink_keeping(txn, to, to_name, keep)?
            }
            None => None,
        };

        if stored_from != from_name {
            self.vanished.push((from, stored_from.clone()));
        }
        self.edit_fs_tree(
            txn,
            &from_key,
            Edit::Remove,
            self.record_cmp(from_key.clone()),
        )?;
        self.edit_fs_tree(
            txn,
            &destination,
            Edit::Put(&record),
            self.record_cmp(destination.clone()),
        )?;
        if let Some(sibling) = sibling {
            self.put_sibling(txn, id, sibling, to, to_name)?;
        }
        self.follow_entry(txn, id, from, &stored_from, to, to_name)?;

        if from != to {
            self.touch_parent(txn, from, -1)?;
            self.touch_parent(txn, to, 1)?;
        } else {
            self.touch_parent(txn, to, 0)?;
        }
        Ok(parked)
    }

    /// Swap what two names refer to, as `RENAME_EXCHANGE` does.
    ///
    /// Each entry keeps its key, the spelling it is stored under, and takes
    /// the other's record. Both directories keep as many entries as they had.
    fn exchange(
        &mut self,
        txn: &mut Transaction,
        a_dir: u64,
        a_name: &[u8],
        b_dir: u64,
        b_name: &[u8],
    ) -> Result<()> {
        let (a_key, a_record) = self.stored_drec(txn, a_dir, a_name)?.ok_or(Error::NotFound)?;
        let (b_key, b_record) = self.stored_drec(txn, b_dir, b_name)?.ok_or(Error::NotFound)?;
        let short = || Error::Malformed("short directory entry");
        let a = DrecVal::parse(&a_record).ok_or_else(short)?;
        let b = DrecVal::parse(&b_record).ok_or_else(short)?;
        if a_key == b_key || a.file_id == b.file_id {
            return Ok(());
        }
        let a_stored = self.stored_name(&a_key).ok_or_else(short)?.to_vec();
        let b_stored = self.stored_name(&b_key).ok_or_else(short)?.to_vec();
        let bad_sibling = || Error::Malformed("invalid directory sibling id");
        let a_sibling = apfuse_core::xfield::sibling_id(a.xfields).ok_or_else(bad_sibling)?;
        let b_sibling = apfuse_core::xfield::sibling_id(b.xfields).ok_or_else(bad_sibling)?;
        let (a_id, b_id) = (a.file_id, b.file_id);
        if a_dir != b_dir {
            for (id, to) in [(a_id, b_dir), (b_id, a_dir)] {
                if self.read_inode(txn, id)?.0.is_dir() {
                    self.check_directory_move(txn, id, to)?;
                }
            }
        }

        self.edit_fs_tree(txn, &a_key, Edit::Put(&b_record), self.record_cmp(a_key.clone()))?;
        self.edit_fs_tree(txn, &b_key, Edit::Put(&a_record), self.record_cmp(b_key.clone()))?;
        if let Some(sibling) = a_sibling {
            self.put_sibling(txn, a_id, sibling, b_dir, &b_stored)?;
        }
        if let Some(sibling) = b_sibling {
            self.put_sibling(txn, b_id, sibling, a_dir, &a_stored)?;
        }
        self.follow_entry(txn, a_id, a_dir, &a_stored, b_dir, &b_stored)?;
        self.follow_entry(txn, b_id, b_dir, &b_stored, a_dir, &a_stored)?;
        self.touch_parent(txn, a_dir, 0)?;
        if b_dir != a_dir {
            self.touch_parent(txn, b_dir, 0)?;
        }
        Ok(())
    }

    /// Point an inode at the entry it is now found by, after one of its names
    /// moved from `stored_from` in `from` to `to_name` in `to`.
    ///
    /// Only the link the inode is named after moves the inode itself; the
    /// others are known by their sibling records. An inode with one name —
    /// every directory, and every file that has not been linked — moves
    /// whether or not it recorded that name.
    fn follow_entry(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        from: u64,
        stored_from: &[u8],
        to: u64,
        to_name: &[u8],
    ) -> Result<()> {
        let (mut val, xfields) = self.read_inode(txn, id)?;
        let mut fields = Fields::parse(&xfields)?;
        let primary = fields
            .get(ino_ext::NAME)
            .and_then(|n| n.strip_suffix(&[0]))
            .map(<[u8]>::to_vec);
        let single = val.mode & 0xF000 == 0x4000 || val.nchildren_or_nlink <= 1;
        if single || (primary.as_deref() == Some(stored_from) && val.parent_id == from) {
            let mut named = to_name.to_vec();
            named.push(0);
            fields.set(ino_ext::NAME, xf_flag::DO_NOT_COPY, &named);
            val.parent_id = to;
        }
        val.change_time = self.now();
        self.put_inode(txn, id, &val, &fields.encode()?)
    }

    /// Change ownership, mode, flags or timestamps, and report the result.
    pub fn setattr(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        attr: &SetAttr,
    ) -> Result<crate::inode::Stat> {
        let (mut val, xfields) = self.read_inode(txn, id)?;
        if let Some(mode) = attr.mode {
            val.mode = (val.mode & 0xF000) | (mode & 0x0FFF);
        }
        if let Some(uid) = attr.uid {
            val.owner = uid;
        }
        if let Some(gid) = attr.gid {
            val.group = gid;
        }
        if let Some(flags) = attr.bsd_flags {
            val.bsd_flags = flags;
        }
        if let Some(t) = attr.atime {
            val.access_time = t;
        }
        if let Some(t) = attr.mtime {
            val.mod_time = t;
        }
        if let Some(t) = attr.crtime {
            val.create_time = t;
        }
        val.change_time = attr.ctime.unwrap_or_else(|| self.now());
        self.put_inode(txn, id, &val, &xfields)?;

        let reader = self.reader(txn);
        reader.stat(&reader.inode_required(id)?)
    }

    /// Set an extended attribute, spilling it into its own stream when it is
    /// too large to keep beside the record.
    pub fn set_xattr(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        name: &[u8],
        value: &[u8],
        flags: u16,
    ) -> Result<()> {
        self.set_xattr_if(txn, id, name, value, flags, 0)
    }

    pub(crate) fn xattr_layout(
        &self,
        txn: &Transaction,
        id: u64,
        name: &[u8],
    ) -> Result<Option<apfuse_core::xattr_stream::ValueLayout>> {
        self.inspect_record(txn, keys::xattr(id, name), |bytes| {
            apfuse_core::xattr_stream::value_layout(id, bytes, bytes.len())
                .ok_or(Error::Malformed("invalid xattr record"))
        })
    }

    fn xattr_stream_ref(
        &self,
        txn: &Transaction,
        id: u64,
        name: &[u8],
    ) -> Result<Option<(u16, Option<(u64, u64)>)>> {
        self.inspect_record(txn, keys::xattr(id, name), |bytes| {
            let val =
                XattrVal::parse_for(id, bytes).ok_or(Error::Malformed("invalid xattr record"))?;
            Ok((
                val.flags,
                val.stream().map(|(sid, ds)| (sid, ds.default_crypto_id.get())),
            ))
        })
    }

    fn drop_xattr_stream(
        &mut self,
        txn: &mut Transaction,
        stream: u64,
        crypto_id: u64,
    ) -> Result<()> {
        self.drop_stream(txn, stream)?;
        self.release_crypto_state(txn, crypto_id)
    }

    pub(crate) fn set_xattr_if(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        name: &[u8],
        value: &[u8],
        storage_flags: u16,
        request_flags: u32,
    ) -> Result<()> {
        // macOS caps an attribute name at 127 bytes; Linux would allow 255,
        // and a key that long leaves no room for a value in a tree node.
        // XattrKey NUL-terminates names on disk, so reject interior NULs.
        if name.is_empty() || name.len() > crate::xattr::XATTR_NAME_MAX || name.contains(&0) {
            return Err(Error::Invalid("attribute name"));
        }
        if name == crate::xattr::XATTR_SYMLINK
            && value.len() > apfuse_core::xattr_stream::MAX_EMBEDDED_SIZE
        {
            return Err(Error::FileName(apfuse_core::directory::NameError::TooLong));
        }
        let previous = self.xattr_stream_ref(txn, id, name)?;
        apfuse_core::xattr_stream::check_set_flags(request_flags, previous.is_some())?;
        if name == crate::decmpfs::RESOURCE_FORK {
            let (val, _) = self.read_inode(txn, id)?;
            Self::refuse_key_upgrade(&val)?;
        }
        let previous_flags = previous.map_or(0, |(flags, _)| flags);
        let old_stream = previous.and_then(|(_, stream)| stream);
        let inode = self.inode_record(txn, id)?;
        let streamed = apfuse_core::xattr_stream::requires_stream(
            name,
            value.len(),
            apfuse_core::jrec::XATTR_MAX_EMBEDDED_SIZE,
        );
        let flags = apfuse_core::xattr_stream::storage_flags(previous_flags | storage_flags, streamed);
        let record = if streamed {
            let stream_id = self.take_catalog_ids(1, false)?;
            let crypto = old_stream.map_or(0, |(_, crypto)| crypto);
            let stream = self.write_stream(txn, stream_id, value, crypto)?;
            let descriptor = apfuse_core::xattr_stream::descriptor(
                stream_id,
                stream.size,
                stream.alloced,
                stream.crypto,
            );
            XattrVal::encode(flags, &descriptor)
        } else {
            XattrVal::encode(flags, value)
        };
        let key = XattrKey::encode(id, name);
        self.edit_fs_tree(txn, &key, Edit::Put(&record), keys::xattr(id, name))?;
        if let Some((old, old_crypto)) = old_stream {
            // A replacement stream inherits the descriptor's key reference.
            // Its extents have their own references, as did the old ones.
            if streamed {
                self.drop_stream(txn, old)?;
            } else {
                self.drop_xattr_stream(txn, old, old_crypto)?;
            }
        }
        let fork = (name == crate::decmpfs::RESOURCE_FORK).then_some(true);
        self.update_xattr_inode(txn, id, inode, fork)
    }

    /// Record a finished stream as the value of an attribute `id` lacks.
    pub(crate) fn link_xattr_stream(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        name: &[u8],
        stream_id: u64,
        stream: &crate::data::Stream,
    ) -> Result<()> {
        let inode = self.inode_record(txn, id)?;
        let flags = apfuse_core::xattr_stream::storage_flags(0, true);
        let descriptor = apfuse_core::xattr_stream::descriptor(
            stream_id,
            stream.size,
            stream.alloced,
            stream.crypto,
        );
        let record = XattrVal::encode(flags, &descriptor);
        let key = XattrKey::encode(id, name);
        self.edit_fs_tree(txn, &key, Edit::Put(&record), keys::xattr(id, name))?;
        let fork = (name == crate::decmpfs::RESOURCE_FORK).then_some(true);
        self.update_xattr_inode(txn, id, inode, fork)
    }

    /// Remove an extended attribute, freeing its stream if it had one.
    pub fn remove_xattr(&mut self, txn: &mut Transaction, id: u64, name: &[u8]) -> Result<()> {
        let (_, stream) = self
            .xattr_stream_ref(txn, id, name)?
            .ok_or(Error::NoAttribute)?;
        if name == crate::decmpfs::RESOURCE_FORK {
            let (val, _) = self.read_inode(txn, id)?;
            Self::refuse_key_upgrade(&val)?;
        }
        let inode = self.inode_record(txn, id)?;
        if let Some((stream, crypto_id)) = stream {
            self.drop_xattr_stream(txn, stream, crypto_id)?;
        }
        let key = XattrKey::encode(id, name);
        self.edit_fs_tree(txn, &key, Edit::Remove, keys::xattr(id, name))?;
        let fork = (name == crate::decmpfs::RESOURCE_FORK).then_some(false);
        self.update_xattr_inode(txn, id, inode, fork)
    }
}

/// What a rename does with a name already at its destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rename {
    /// Replace it, as `rename(2)` does.
    Replace,
    /// Refuse with [`Error::Exists`], as `RENAME_NOREPLACE` asks.
    NoReplace,
    /// Swap the two, as `RENAME_EXCHANGE` asks.
    Exchange,
}

/// The subset of an inode's attributes a caller wants changed.
#[derive(Clone, Copy, Debug, Default)]
pub struct SetAttr {
    pub mode: Option<u16>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub bsd_flags: Option<u32>,
    pub atime: Option<u64>,
    pub mtime: Option<u64>,
    pub ctime: Option<u64>,
    pub crtime: Option<u64>,
}

/// `DT_*` file type for a mode.
fn file_type_of(mode: u16) -> u16 {
    match mode & 0xF000 {
        0x4000 => dt::DIR,
        0x8000 => dt::REG,
        0xA000 => dt::LNK,
        0x6000 => dt::BLK,
        0x2000 => dt::CHR,
        0x1000 => dt::FIFO,
        0xC000 => dt::SOCK,
        _ => dt::UNKNOWN,
    }
}

#[cfg(all(test, feature = "std", feature = "rw", feature = "encryption"))]
mod xattr_crypto_tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use apfuse_core::jrec::ino::ROOT_DIR;
    use apfuse_core::volume::fs_flag;

    use crate::device::{FileCrypto, KeyedIo, NewFileKey};
    use crate::session::{Edit as SessionEdit, Session};
    use crate::{Container, Device};

    const BS: usize = 4096;

    struct MemDevice(Mutex<Vec<u8>>);

    impl Device for MemDevice {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            let image = self.0.lock().unwrap();
            let at = offset as usize;
            let src = image
                .get(at..at + buf.len())
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
            buf.copy_from_slice(src);
            Ok(())
        }
        fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
            let mut image = self.0.lock().unwrap();
            let at = offset as usize;
            image
                .get_mut(at..at + buf.len())
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?
                .copy_from_slice(buf);
            Ok(())
        }
        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }
        fn size(&self) -> Option<u64> {
            Some(self.0.lock().unwrap().len() as u64)
        }
    }

    struct DummyEnclave(Arc<dyn Device>);

    impl KeyedIo for DummyEnclave {
        fn read_block(&self, paddr: u64, block_size: usize, buf: &mut [u8]) -> std::io::Result<()> {
            self.0.read_at(paddr * block_size as u64, buf)
        }
        fn writes(&self) -> bool {
            true
        }
        fn write_volume_blocks(&self, paddr: u64, _tweak: u64, buf: &[u8]) -> std::io::Result<()> {
            self.0.write_at(paddr * BS as u64, buf)
        }
        fn read_volume_block(
            &self,
            paddr: u64,
            _dun: u64,
            block_size: usize,
            buf: &mut [u8],
        ) -> std::io::Result<()> {
            self.0.read_at(paddr * block_size as u64, buf)
        }
        fn read_file_block(
            &self,
            _crypto: FileCrypto<'_>,
            paddr: u64,
            _dun: u64,
            block_size: usize,
            buf: &mut [u8],
        ) -> std::io::Result<()> {
            self.0.read_at(paddr * block_size as u64, buf)
        }
        fn makes_file_keys(&self) -> bool {
            true
        }
        fn new_file_key(&self, protection_class: u32, crypto_id: u64) -> std::io::Result<NewFileKey> {
            Ok(NewFileKey {
                wrapped_ekwk: crypto_id.to_le_bytes().repeat(5),
                wrapped_ek: vec![protection_class as u8; 40],
            })
        }
        fn write_file_blocks(
            &self,
            _crypto: FileCrypto<'_>,
            paddr: u64,
            _dun: u64,
            buf: &[u8],
        ) -> std::io::Result<()> {
            self.0.write_at(paddr * BS as u64, buf)
        }
    }

    fn install_streamed_xattr(
        w: &mut VolumeWriter,
        txn: &mut crate::txn::Transaction,
        ino: u64,
        name: &[u8],
    ) -> Result<u64> {
        let (crypto_id, state) = w.new_crypto_state(txn, 4)?;
        let cipher = crate::data::DataCipher::File { crypto_id, state };
        let stream_id = w.take_catalog_ids(1, false)?;
        let paddr = txn.alloc_data(1)? as u64;
        w.note_blocks(1)?;
        let (crypto, flags) = cipher.extent(paddr);
        w.put_extent(
            txn,
            stream_id,
            &apfuse_core::extent::FileExtent {
                logical: 0,
                len: BS as u64,
                phys: paddr,
                crypto,
                flags,
            },
        )?;
        w.put_pext(txn, paddr, 1, stream_id, 1)?;
        let desc = apfuse_core::xattr_stream::descriptor(stream_id, BS as u64, BS as u64, crypto_id);
        let rec = XattrVal::encode(apfuse_core::xattr_stream::DATA_STREAM, &desc);
        let key = XattrKey::encode(ino, name);
        w.edit_fs_tree(txn, &key, Edit::Put(&rec), keys::xattr(ino, name))?;
        Ok(crypto_id)
    }

    #[test]
    fn removing_or_inlining_streamed_xattr_releases_descriptor_crypto_state() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../harness/corpus/written.img");
        let Ok(mut image) = std::fs::read(path) else {
            eprintln!("skipping: harness/corpus/written.img not built");
            return;
        };
        for block in image.chunks_exact_mut(BS) {
            if &block[32..36] != b"APSB" || !apfuse_core::checksum::verify(block) {
                continue;
            }
            let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block)
                .expect("volume superblock");
            let flags = sb.fs_flags.get() & !(fs_flag::UNENCRYPTED | fs_flag::ONEKEY);
            sb.fs_flags = apfuse_core::le::U64::new(flags);
            apfuse_core::checksum::seal(block);
        }
        let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
        let mut cx = Container::open(Arc::clone(&dev)).expect("open container");
        cx.unlock_external(Arc::new(DummyEnclave(Arc::clone(&dev))) as Arc<dyn KeyedIo>);
        let cx = Arc::new(cx);
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let session = Session::open(cx, oid, None, false).expect("open session");

        let file = NewFile {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        let ino = session
            .change(SessionEdit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"xattr-pfk", file))
            .expect("create");
        let (rm_key, inline_key, unlink_key) = session
            .change(SessionEdit::Write { offset: 0, len: 3 * BS }, |w, txn| {
                let k1 = install_streamed_xattr(w, txn, ino, b"user.stream.rm")?;
                let k2 = install_streamed_xattr(w, txn, ino, b"user.stream.inline")?;
                let k3 = install_streamed_xattr(w, txn, ino, b"user.stream.unlink")?;
                Ok((k1, k2, k3))
            })
            .expect("install streamed xattrs");
        session.sync().expect("sync installed");
        {
            let held = session.read();
            for key in [rm_key, inline_key, unlink_key] {
                assert_eq!(
                    held.volume().crypto_state(key).expect("present").refcnt,
                    2,
                    "descriptor plus one extent"
                );
            }
        }

        session
            .change(SessionEdit::Release, |w, txn| {
                w.remove_xattr(txn, ino, b"user.stream.rm")
            })
            .expect("remove_xattr");
        session
            .change(SessionEdit::Attribute { len: 12 }, |w, txn| {
                w.set_xattr(txn, ino, b"user.stream.inline", b"small-inline", 0)
            })
            .expect("replace streamed xattr with inline value");
        session.sync().expect("sync xattr updates");
        {
            let held = session.read();
            assert!(
                held.volume().crypto_state(rm_key).is_err(),
                "remove_xattr must release both extent and descriptor crypto refs"
            );
            assert!(
                held.volume().crypto_state(inline_key).is_err(),
                "set_xattr replacing streamed xattr with inline value must release descriptor crypto ref"
            );
            assert_eq!(
                held.volume().crypto_state(unlink_key).expect("still held").refcnt,
                2
            );
        }

        session
            .change(SessionEdit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"xattr-pfk"))
            .expect("unlink");
        session.sync().expect("sync unlink");
        for _ in 0..50 {
            if session.read().volume().crypto_state(unlink_key).is_err() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
            session.sync().expect("sync");
        }
        assert!(
            session.read().volume().crypto_state(unlink_key).is_err(),
            "unlink drop_xattrs must release descriptor crypto ref"
        );
    }

    /// A chunk or internal-pool bitmap whose allocated prefix is a multiple of
    /// 32 blocks (starting at bit 0) consists solely of 0xFFFF_FFFF and
    /// 0x0000_0000 u32 words. In Fletcher-64 mod 0xFFFF_FFFF both words fold to
    /// 0, so `fletcher64(&block[8..]) == 0xFFFF_FFFF_FFFF_FFFF == block[..8]`
    /// and bytes 24..28 are `0xFFFF_FFFF` (which has `Storage::ENCRYPTED` set).
    /// Commit must still write allocation bitmaps in the clear on encrypted
    /// containers.
    #[test]
    fn encrypted_commit_never_encrypts_allocation_bitmap_on_fletcher64_collision() {
        let mut bm = crate::block::Block::zeroed(BS);
        // 256 contiguous allocated blocks at the start of chunk 0: 32 bytes of
        // 0xFF followed by 0x00. Every 32-bit word is 0xFFFF_FFFF or 0x0000_0000.
        bm[..32].fill(0xFF);
        assert!(
            apfuse_core::checksum::verify(&bm),
            "all-0xFF prefix bitmap collides with Fletcher-64"
        );
        let hdr = apfuse_core::pod::read::<apfuse_core::object::ObjPhys>(&bm).unwrap();
        assert_ne!(
            hdr.ty.get() & apfuse_core::object::Storage::ENCRYPTED,
            0,
            "all-0xFF prefix bitmap sets Storage::ENCRYPTED in bytes 24..28"
        );

        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../harness/corpus/written.img");
        let Ok(mut image) = std::fs::read(path) else {
            eprintln!("skipping: harness/corpus/written.img not built");
            return;
        };
        for block in image.chunks_exact_mut(BS) {
            if &block[32..36] != b"APSB" || !apfuse_core::checksum::verify(block) {
                continue;
            }
            let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block)
                .expect("volume superblock");
            let flags = (sb.fs_flags.get() & !fs_flag::UNENCRYPTED) | fs_flag::ONEKEY;
            sb.fs_flags = apfuse_core::le::U64::new(flags);
            apfuse_core::checksum::seal(block);
        }
        let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
        let mut cx = Container::open(Arc::clone(&dev)).expect("open container");
        // Use a real software XTS key so any mistaken encryption visibly
        // scrambles the block on disk.
        cx.unlock(apfuse_crypto::Xts::new(&[0x42u8; 32]).expect("xts key"));
        let cx = Arc::new(cx);
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let session = Session::open(cx, oid, None, false).expect("open session");

        // Perform 40 single-block allocations/commits so we are guaranteed to
        // land on a chunk-0 allocated block count divisible by 32 (and past
        // bit 256 so bytes 0..32 of the bitmap are all 0xFF).
        let file = NewFile {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        let ino = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, b"bitmap-collide", file)
            })
            .expect("create");
        let mut off = 0u64;
        // First push chunk 0 past 256 allocated blocks so bytes 0..32 are 0xFF.
        let chunk = vec![0xA5u8; 256 * BS];
        session
            .change(SessionEdit::Write { offset: off, len: chunk.len() }, |w, txn| {
                w.write_at(txn, ino, off, &chunk)
            })
            .expect("seed write");
        off += chunk.len() as u64;
        session.sync().expect("seed sync");

        // Now step 1 block at a time for 40 transactions: check on every
        // commit whether the raw bitmap block on disk collided with Fletcher-64
        // AND remains valid plaintext when reopened from disk.
        let one = vec![0x5Au8; BS];
        let mut saw_collision = false;
        for _ in 0..40 {
            session
                .change(SessionEdit::Write { offset: off, len: BS }, |w, txn| {
                    w.write_at(txn, ino, off, &one)
                })
                .expect("step write");
            off += BS as u64;
            session.sync().expect("step sync");

            let mut reopened = Container::open(Arc::clone(&dev)).expect("reopen container");
            reopened.unlock(apfuse_crypto::Xts::new(&[0x42u8; 32]).expect("xts key"));
            let sm = reopened.spaceman().expect("spaceman");
            let cib_addr = sm.dev[apfuse_core::spaceman::SD_MAIN].addr_offset.get() as usize;
            let sm_block = reopened
                .ephemeral(reopened.superblock().spaceman_oid.get())
                .expect("sm block");
            let cib_paddr = i64::from_le_bytes(sm_block[cib_addr..cib_addr + 8].try_into().unwrap());
            let cib = reopened.read(cib_paddr).expect("cib");
            let bm_paddr = i64::from_le_bytes(cib[64..72].try_into().unwrap());
            let mut raw_bm = vec![0u8; BS];
            dev.read_at(bm_paddr as u64 * BS as u64, &mut raw_bm)
                .expect("read raw bitmap");
            if apfuse_core::checksum::verify(&raw_bm)
                && apfuse_core::pod::read::<apfuse_core::object::ObjPhys>(&raw_bm)
                    .is_some_and(|o| o.ty.get() & apfuse_core::object::Storage::ENCRYPTED != 0)
            {
                saw_collision = true;
            }
            // Verify allocator accepts the on-disk bitmap cleanly.
            let mut alloc = crate::allocator::Allocator::load(
                &reopened,
                reopened.superblock().next_xid.get(),
            )
            .expect("load allocator");
            let _ = alloc
                .alloc(&reopened, 1)
                .expect("materialise chunk 0 bitmap from disk");
        }
        assert!(
            saw_collision,
            "expected at least one commit whose plaintext bitmap collided with Fletcher-64"
        );
    }

    #[test]
    fn per_file_key_reflinks_same_offset_and_refuse_different_offset() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../harness/corpus/written.img");
        let Ok(mut image) = std::fs::read(path) else {
            eprintln!("skipping: harness/corpus/written.img not built");
            return;
        };
        for block in image.chunks_exact_mut(BS) {
            if &block[32..36] != b"APSB" || !apfuse_core::checksum::verify(block) {
                continue;
            }
            let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block)
                .expect("volume superblock");
            let flags = sb.fs_flags.get() & !(fs_flag::UNENCRYPTED | fs_flag::ONEKEY);
            sb.fs_flags = apfuse_core::le::U64::new(flags);
            apfuse_core::checksum::seal(block);
        }

        fn xor_block(key: u64, dun: u64, buf: &mut [u8]) {
            for (i, b) in buf.iter_mut().enumerate() {
                let x = key.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    ^ dun.wrapping_mul(0xD6E8_FEB8_6659_FD93);
                *b ^= (x >> ((i % 8) * 8)) as u8 ^ (i as u8);
            }
        }
        struct TweakPfkEnclave(Arc<dyn Device>);
        impl KeyedIo for TweakPfkEnclave {
            fn read_block(&self, paddr: u64, block_size: usize, buf: &mut [u8]) -> std::io::Result<()> {
                self.0.read_at(paddr * block_size as u64, buf)
            }
            fn writes(&self) -> bool {
                true
            }
            fn write_volume_blocks(&self, paddr: u64, tweak: u64, buf: &[u8]) -> std::io::Result<()> {
                for (i, chunk) in buf.chunks(BS).enumerate() {
                    let mut block = chunk.to_vec();
                    xor_block(0x1111_2222, tweak + i as u64, &mut block);
                    self.0.write_at((paddr + i as u64) * BS as u64, &block)?;
                }
                Ok(())
            }
            fn read_volume_block(
                &self,
                paddr: u64,
                dun: u64,
                block_size: usize,
                buf: &mut [u8],
            ) -> std::io::Result<()> {
                self.0.read_at(paddr * block_size as u64, buf)?;
                xor_block(0x1111_2222, dun, buf);
                Ok(())
            }
            fn read_file_block(
                &self,
                crypto: FileCrypto<'_>,
                paddr: u64,
                dun: u64,
                block_size: usize,
                buf: &mut [u8],
            ) -> std::io::Result<()> {
                self.0.read_at(paddr * block_size as u64, buf)?;
                xor_block(crypto.crypto_id, dun, buf);
                Ok(())
            }
            fn makes_file_keys(&self) -> bool {
                true
            }
            fn new_file_key(&self, protection_class: u32, crypto_id: u64) -> std::io::Result<NewFileKey> {
                Ok(NewFileKey {
                    wrapped_ekwk: crypto_id.to_le_bytes().repeat(5),
                    wrapped_ek: vec![protection_class as u8; 40],
                })
            }
            fn write_file_blocks(
                &self,
                crypto: FileCrypto<'_>,
                paddr: u64,
                dun: u64,
                buf: &[u8],
            ) -> std::io::Result<()> {
                for (i, chunk) in buf.chunks(BS).enumerate() {
                    let mut block = chunk.to_vec();
                    xor_block(crypto.crypto_id, dun + i as u64, &mut block);
                    self.0.write_at((paddr + i as u64) * BS as u64, &block)?;
                }
                Ok(())
            }
        }

        let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
        let mut cx = Container::open(Arc::clone(&dev)).expect("open container");
        cx.unlock_external(Arc::new(TweakPfkEnclave(Arc::clone(&dev))) as Arc<dyn KeyedIo>);
        let cx = Arc::new(cx);
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let session = Session::open(cx, oid, None, false).expect("open session");

        let file = NewFile { mode: 0o100644, uid: 0, gid: 0, rdev: 0 };
        let src = session
            .change(SessionEdit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"pfk-src", file))
            .expect("create src");
        let dst = session
            .change(SessionEdit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"pfk-dst", file))
            .expect("create dst");

        // Install a 3-block true per-file-key file on `src`.
        let orig: Vec<u8> = (0..(3 * BS)).map(|i| ((i * 29 + 3) % 251) as u8).collect();
        let crypto_id = session
            .change(SessionEdit::Write { offset: 0, len: orig.len() }, |w, txn| {
                let (cid, state) = w.new_crypto_state(txn, 4)?;
                let cipher = crate::data::DataCipher::File { crypto_id: cid, state };
                let (mut inode, blob) = w.read_inode(txn, src)?;
                let mut fields = super::Fields::parse(&blob)?;
                let paddr = txn.alloc_data(3)? as u64;
                cipher.write(txn, paddr, 0, &orig)?;
                w.note_blocks(3)?;
                let (ext_crypto, ext_flags) = cipher.extent(paddr);
                w.put_extent(
                    txn,
                    inode.private_id,
                    &apfuse_core::extent::FileExtent {
                        logical: 0,
                        len: 3 * BS as u64,
                        phys: paddr,
                        crypto: ext_crypto,
                        flags: ext_flags,
                    },
                )?;
                w.put_pext(txn, paddr, 3, inode.private_id, 1)?;
                w.put_dstream_id(txn, inode.private_id, 1)?;
                let ds = apfuse_core::jrec::JDstream {
                    size: apfuse_core::le::U64::new(3 * BS as u64),
                    alloced_size: apfuse_core::le::U64::new(3 * BS as u64),
                    default_crypto_id: apfuse_core::le::U64::new(cid),
                    total_bytes_written: apfuse_core::le::U64::new(3 * BS as u64),
                    total_bytes_read: apfuse_core::le::U64::new(0),
                };
                fields.set(
                    ino_ext::DSTREAM,
                    apfuse_core::xfield::xf_flag::SYSTEM_FIELD,
                    apfuse_core::pod::as_bytes(&ds),
                );
                inode.default_protection_class = 4;
                w.put_inode(txn, src, &inode, &fields.encode()?)?;
                Ok(cid)
            })
            .expect("seed PFK file");
        session.sync().expect("sync seed");

        // 1 (dstream) + 1 (extent) = 2.
        assert_eq!(session.read().volume().crypto_state(crypto_id).unwrap().refcnt, 2);

        // Different offset (src_off != dst_off) MUST be refused cleanly.
        let err = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.clone_range(txn, src, BS as u64, dst, 0, BS as u64)
            })
            .expect_err("PFK cross-offset clone must be refused");
        assert!(matches!(err, Error::Unsupported { .. }), "expected Unsupported, got {err:?}");

        // Same offset (src_off == dst_off) succeeds and retains CRYPTO_STATE.
        let cloned = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.clone_range(txn, src, 0, dst, 0, 3 * BS as u64)
            })
            .expect("same-offset PFK reflink");
        assert_eq!(cloned, 3 * BS as u64);
        session.sync().expect("sync clone");
        assert_eq!(session.read().volume().crypto_state(crypto_id).unwrap().refcnt, 3);

        // Readback of dst matches orig bit-for-bit.
        {
            let held = session.read();
            let vol = held.volume();
            let dst_ino = vol.inode(dst).unwrap().unwrap();
            let mut got = vec![0u8; orig.len()];
            assert_eq!(vol.read(&dst_ino, 0, &mut got).unwrap(), orig.len());
            assert_eq!(got, orig);
        }

        // Overwrite middle block of dst: splits dst's PFK extent into 2 PFK edges + 1 volume-key middle.
        let mid = vec![0xE7u8; BS];
        session
            .change(SessionEdit::Write { offset: BS as u64, len: BS }, |w, txn| {
                w.write_at(txn, dst, BS as u64, &mid)
            })
            .expect("cow split middle of cloned PFK");
        session.sync().expect("sync split");
        assert_eq!(session.read().volume().crypto_state(crypto_id).unwrap().refcnt, 4);

        // Unlink src: CRYPTO_STATE must remain alive (refcnt 2) and dst must still read cleanly.
        session
            .change(SessionEdit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"pfk-src"))
            .expect("unlink src");
        session.sync().expect("sync unlink src");
        {
            let held = session.read();
            let vol = held.volume();
            assert_eq!(vol.crypto_state(crypto_id).unwrap().refcnt, 2);
            let dst_ino = vol.inode(dst).unwrap().unwrap();
            let mut got = vec![0u8; orig.len()];
            assert_eq!(vol.read(&dst_ino, 0, &mut got).unwrap(), orig.len());
            assert_eq!(&got[0..BS], &orig[0..BS]);
            assert_eq!(&got[BS..2 * BS], &mid[..]);
            assert_eq!(&got[2 * BS..3 * BS], &orig[2 * BS..3 * BS]);
        }

        // Unlink dst: CRYPTO_STATE must be removed cleanly.
        session
            .change(SessionEdit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"pfk-dst"))
            .expect("unlink dst");
        session.sync().expect("sync unlink dst");
        assert!(
            matches!(
                session.read().volume().crypto_state(crypto_id),
                Err(Error::NoMapping { .. })
            ),
            "CRYPTO_STATE should be removed once all cloned PFK extents are gone"
        );
    }

    #[test]
    fn onekey_cross_offset_reflink_with_flag_clear_succeeds() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../harness/corpus/written.img");
        let Ok(mut image) = std::fs::read(path) else {
            eprintln!("skipping: harness/corpus/written.img not built");
            return;
        };
        for block in image.chunks_exact_mut(BS) {
            if &block[32..36] != b"APSB" || !apfuse_core::checksum::verify(block) {
                continue;
            }
            let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block)
                .expect("volume superblock");
            let flags = (sb.fs_flags.get() & !fs_flag::UNENCRYPTED) | fs_flag::ONEKEY;
            sb.fs_flags = apfuse_core::le::U64::new(flags);
            apfuse_core::checksum::seal(block);
        }

        fn xor_block(dun: u64, buf: &mut [u8]) {
            for (i, b) in buf.iter_mut().enumerate() {
                let x = 0x1111_2222u64.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    ^ dun.wrapping_mul(0xD6E8_FEB8_6659_FD93);
                *b ^= (x >> ((i % 8) * 8)) as u8 ^ (i as u8);
            }
        }
        struct OneKeyEnclave(Arc<dyn Device>);
        impl KeyedIo for OneKeyEnclave {
            fn read_block(&self, paddr: u64, block_size: usize, buf: &mut [u8]) -> std::io::Result<()> {
                self.0.read_at(paddr * block_size as u64, buf)?;
                xor_block(paddr, buf);
                Ok(())
            }
            fn writes(&self) -> bool {
                true
            }
            fn write_volume_blocks(&self, paddr: u64, tweak: u64, buf: &[u8]) -> std::io::Result<()> {
                for (i, chunk) in buf.chunks(BS).enumerate() {
                    let mut block = chunk.to_vec();
                    xor_block(tweak + i as u64, &mut block);
                    self.0.write_at((paddr + i as u64) * BS as u64, &block)?;
                }
                Ok(())
            }
            fn read_volume_block(
                &self,
                paddr: u64,
                dun: u64,
                block_size: usize,
                buf: &mut [u8],
            ) -> std::io::Result<()> {
                self.0.read_at(paddr * block_size as u64, buf)?;
                xor_block(dun, buf);
                Ok(())
            }
            fn read_file_block(
                &self,
                _crypto: FileCrypto<'_>,
                _paddr: u64,
                _dun: u64,
                _block_size: usize,
                _buf: &mut [u8],
            ) -> std::io::Result<()> {
                panic!("ONEKEY volume must not use per-file cipher")
            }
            fn write_file_blocks(
                &self,
                _crypto: FileCrypto<'_>,
                _paddr: u64,
                _tweak: u64,
                _buf: &[u8],
            ) -> std::io::Result<()> {
                panic!("ONEKEY volume must not use per-file cipher")
            }
        }

        let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
        let mut cx = Container::open(Arc::clone(&dev)).expect("open container");
        cx.unlock_external(Arc::new(OneKeyEnclave(Arc::clone(&dev))) as Arc<dyn KeyedIo>);
        let cx = Arc::new(cx);
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let session = Session::open(cx, oid, None, false).expect("open session");

        let file = NewFile { mode: 0o100644, uid: 0, gid: 0, rdev: 0 };
        let src = session
            .change(SessionEdit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"onekey-src", file))
            .expect("create src");
        let dst = session
            .change(SessionEdit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"onekey-dst", file))
            .expect("create dst");

        // Seed a ONEKEY extent with FEXT_CRYPTO_FLAG clear (crypto = 0, tweak = phys).
        let orig: Vec<u8> = (0..BS).map(|i| ((i * 29 + 11) & 0xff) as u8).collect();
        session
            .change(SessionEdit::Write { offset: 0, len: orig.len() }, |w, txn| {
                let (inode, blob) = w.read_inode(txn, src)?;
                let mut fields = super::Fields::parse(&blob)?;
                let phys = txn.alloc_data(1)? as u64;
                crate::data::DataCipher::Volume.write(txn, phys, 0, &orig)?;
                w.note_blocks(1)?;
                w.put_extent(
                    txn,
                    inode.private_id,
                    &apfuse_core::extent::FileExtent {
                        logical: 0,
                        len: BS as u64,
                        phys,
                        crypto: 0,
                        flags: 0,
                    },
                )?;
                w.put_pext(txn, phys, 1, inode.private_id, 1)?;
                w.put_dstream_id(txn, inode.private_id, 1)?;
                let ds = apfuse_core::jrec::JDstream {
                    size: apfuse_core::le::U64::new(BS as u64),
                    alloced_size: apfuse_core::le::U64::new(BS as u64),
                    default_crypto_id: apfuse_core::le::U64::new(apfuse_core::jrec::CRYPTO_SW_ID),
                    total_bytes_written: apfuse_core::le::U64::new(BS as u64),
                    total_bytes_read: apfuse_core::le::U64::new(0),
                };
                fields.set(
                    ino_ext::DSTREAM,
                    apfuse_core::xfield::xf_flag::SYSTEM_FIELD,
                    apfuse_core::pod::as_bytes(&ds),
                );
                w.put_inode(txn, src, &inode, &fields.encode()?)?;
                Ok(())
            })
            .expect("seed flag-clear ONEKEY extent");
        session.sync().expect("sync seed");

        // Cross-offset clone (src_off=0 -> dst_off=BS) must succeed on ONEKEY.
        let cloned = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.clone_range(txn, src, 0, dst, BS as u64, BS as u64)
            })
            .expect("ONEKEY cross-offset reflink with flag clear");
        assert_eq!(cloned, BS as u64);
        session.sync().expect("sync clone");

        let held = session.read();
        let vol = held.volume();
        let dst_ino = vol.inode(dst).unwrap().unwrap();
        let mut got = vec![0u8; 2 * BS];
        assert_eq!(vol.read(&dst_ino, 0, &mut got).unwrap(), 2 * BS);
        assert!(got[..BS].iter().all(|&b| b == 0));
        assert_eq!(&got[BS..], &orig[..]);
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn unlink_preserves_inode_keyed_crypto_state_for_reflink_and_shared_clone() {
        use crate::manage::{FormatOptions, VolumeOptions, format_container};

        fn xor_block(key: u64, dun: u64, buf: &mut [u8]) {
            for (i, b) in buf.iter_mut().enumerate() {
                let x = key.wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    ^ dun.wrapping_mul(0xD6E8_FEB8_6659_FD93);
                *b ^= (x >> ((i % 8) * 8)) as u8 ^ (i as u8);
            }
        }
        struct InodeKeyPfkEnclave(Arc<dyn Device>);
        impl KeyedIo for InodeKeyPfkEnclave {
            fn read_block(&self, paddr: u64, block_size: usize, buf: &mut [u8]) -> std::io::Result<()> {
                self.0.read_at(paddr * block_size as u64, buf)
            }
            fn writes(&self) -> bool {
                true
            }
            fn write_volume_blocks(&self, paddr: u64, tweak: u64, buf: &[u8]) -> std::io::Result<()> {
                for (i, chunk) in buf.chunks(BS).enumerate() {
                    let mut block = chunk.to_vec();
                    xor_block(0x1111_2222, tweak + i as u64, &mut block);
                    self.0.write_at((paddr + i as u64) * BS as u64, &block)?;
                }
                Ok(())
            }
            fn read_volume_block(
                &self,
                paddr: u64,
                dun: u64,
                block_size: usize,
                buf: &mut [u8],
            ) -> std::io::Result<()> {
                self.0.read_at(paddr * block_size as u64, buf)?;
                xor_block(0x1111_2222, dun, buf);
                Ok(())
            }
            fn read_file_block(
                &self,
                crypto: FileCrypto<'_>,
                paddr: u64,
                dun: u64,
                block_size: usize,
                buf: &mut [u8],
            ) -> std::io::Result<()> {
                self.0.read_at(paddr * block_size as u64, buf)?;
                xor_block(crypto.crypto_id, dun, buf);
                Ok(())
            }
            fn makes_file_keys(&self) -> bool {
                true
            }
            fn new_file_key(&self, protection_class: u32, crypto_id: u64) -> std::io::Result<NewFileKey> {
                Ok(NewFileKey {
                    wrapped_ekwk: crypto_id.to_le_bytes().repeat(5),
                    wrapped_ek: vec![protection_class as u8; 40],
                })
            }
            fn write_file_blocks(
                &self,
                crypto: FileCrypto<'_>,
                paddr: u64,
                dun: u64,
                buf: &[u8],
            ) -> std::io::Result<()> {
                for (i, chunk) in buf.chunks(BS).enumerate() {
                    let mut block = chunk.to_vec();
                    xor_block(crypto.crypto_id, dun + i as u64, &mut block);
                    self.0.write_at((paddr + i as u64) * BS as u64, &block)?;
                }
                Ok(())
            }
        }

        let backing = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 * 1024 * 1024])));
        let _ = format_container(
            Arc::clone(&backing) as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("PfkMacos")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        // Mark the volume superblock as per-file-key (neither UNENCRYPTED nor ONEKEY).
        {
            let mut img = backing.0.lock().unwrap();
            for block in img.chunks_exact_mut(BS) {
                if &block[32..36] != b"APSB" || !apfuse_core::checksum::verify(block) {
                    continue;
                }
                let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block)
                    .expect("volume superblock");
                let flags = sb.fs_flags.get() & !(fs_flag::UNENCRYPTED | fs_flag::ONEKEY);
                sb.fs_flags = apfuse_core::le::U64::new(flags);
                apfuse_core::checksum::seal(block);
            }
        }
        let dev = backing as Arc<dyn Device>;
        let mut cx = Container::open(Arc::clone(&dev)).expect("open container");
        cx.unlock_external(Arc::new(InodeKeyPfkEnclave(Arc::clone(&dev))) as Arc<dyn KeyedIo>);
        let cx = Arc::new(cx);
        let (_, vol_oid) = *cx.volume_slots().first().expect("volume");
        let session = Session::open(cx, vol_oid, None, false).expect("open session");
        let file = super::NewFile {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            rdev: 0,
        };

        // Helper: install a macOS-layout per-file-key file whose CRYPTO_STATE
        // record lives directly at obj_id == inode_id (default_crypto_id == src).
        let seed_macos_pfk = |session: &Session, name: &[u8], payload: &[u8]| -> u64 {
            let src = session
                .change(SessionEdit::Namespace, |w, txn| {
                    w.create(txn, ROOT_DIR, name, file)
                })
                .expect("create src");
            session
                .change(
                    SessionEdit::Write {
                        offset: 0,
                        len: payload.len(),
                    },
                    |w, txn| {
                        let (tmp_cid, state) = w.new_crypto_state(txn, 4)?;
                        // Move the CRYPTO_STATE record onto obj_id == src (macOS layout).
                        let record = apfuse_core::jrec::JCryptoStateVal {
                            refcnt: 1,
                            major_version: 6,
                            minor_version: 0,
                            cpflags: 0,
                            persistent_class: 4,
                            key_os_version: w.sb.meta_crypto.key_os_version.get(),
                            key_revision: 1,
                            wrapped_ekwk: &state.wrapped_ekwk,
                            wrapped_ek: &state.wrapped_ek,
                        }
                        .encode()
                        .expect("encode crypto state");
                        let old_head = apfuse_core::jrec::JKey::new(tmp_cid, RecType::CRYPTO_STATE);
                        w.edit_fs_tree(
                            txn,
                            apfuse_core::pod::as_bytes(&old_head),
                            crate::btree_write::Edit::Remove,
                            crate::keys::fs_head(tmp_cid, RecType::CRYPTO_STATE),
                        )?;
                        let src_head = apfuse_core::jrec::JKey::new(src, RecType::CRYPTO_STATE);
                        w.edit_fs_tree(
                            txn,
                            apfuse_core::pod::as_bytes(&src_head),
                            crate::btree_write::Edit::Put(&record),
                            crate::keys::fs_head(src, RecType::CRYPTO_STATE),
                        )?;

                        let cipher = crate::data::DataCipher::File {
                            crypto_id: src,
                            state,
                        };
                        let (mut inode, blob) = w.read_inode(txn, src)?;
                        let mut fields = super::Fields::parse(&blob)?;
                        let paddr = txn.alloc_data(1)? as u64;
                        cipher.write(txn, paddr, 0, payload)?;
                        w.note_blocks(1)?;
                        let (ext_crypto, ext_flags) = cipher.extent(paddr);
                        w.put_extent(
                            txn,
                            inode.private_id,
                            &apfuse_core::extent::FileExtent {
                                logical: 0,
                                len: BS as u64,
                                phys: paddr,
                                crypto: ext_crypto,
                                flags: ext_flags,
                            },
                        )?;
                        w.put_pext(txn, paddr, 1, inode.private_id, 1)?;
                        w.put_dstream_id(txn, inode.private_id, 1)?;
                        let ds = apfuse_core::jrec::JDstream {
                            size: apfuse_core::le::U64::new(BS as u64),
                            alloced_size: apfuse_core::le::U64::new(BS as u64),
                            default_crypto_id: apfuse_core::le::U64::new(src),
                            total_bytes_written: apfuse_core::le::U64::new(BS as u64),
                            total_bytes_read: apfuse_core::le::U64::new(0),
                        };
                        fields.set(
                            ino_ext::DSTREAM,
                            apfuse_core::xfield::xf_flag::SYSTEM_FIELD,
                            apfuse_core::pod::as_bytes(&ds),
                        );
                        inode.default_protection_class = 4;
                        w.put_inode(txn, src, &inode, &fields.encode()?)?;
                        Ok(())
                    },
                )
                .expect("seed macos-layout PFK file");
            session.sync().expect("sync seed");
            src
        };

        // Case 1: clone_range (distinct private_id, shared CRYPTO_STATE at obj_id == src).
        let payload1: Vec<u8> = (0..BS).map(|i| ((i * 19 + 7) % 251) as u8).collect();
        let src1 = seed_macos_pfk(&session, b"src1", &payload1);
        let dst1 = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, b"dst1", file)
            })
            .expect("create dst1");
        session
            .change(SessionEdit::Namespace, |w, txn| {
                w.clone_range(txn, src1, 0, dst1, 0, BS as u64)
            })
            .expect("clone_range");
        session.sync().expect("sync clone_range");
        assert_eq!(
            session
                .read()
                .volume()
                .crypto_state(src1)
                .expect("crypto_state present")
                .refcnt,
            3
        );

        session
            .change(SessionEdit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"src1"))
            .expect("unlink src1");
        session.sync().expect("sync unlink src1");
        {
            let held = session.read();
            let vol = held.volume();
            let st = vol
                .crypto_state(src1)
                .expect("CRYPTO_STATE(src1) must survive unlink while dst1 references it");
            assert_eq!(st.refcnt, 1);
            let dst1_ino = vol.inode(dst1).unwrap().unwrap();
            let mut got = vec![0u8; BS];
            assert_eq!(vol.read(&dst1_ino, 0, &mut got).unwrap(), BS);
            assert_eq!(got, payload1);
        }
        session
            .change(SessionEdit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"dst1"))
            .expect("unlink dst1");
        session.sync().expect("sync unlink dst1");
        assert!(session.read().volume().crypto_state(src1).is_err());

        // Case 2: macOS-style shared-stream clone (shared private_id == src2, shared CRYPTO_STATE == src2).
        let payload2: Vec<u8> = (0..BS).map(|i| ((i * 31 + 11) % 251) as u8).collect();
        let src2 = seed_macos_pfk(&session, b"src2", &payload2);
        let shared_clone = |src, name: &[u8]| session
            .change(SessionEdit::Namespace, |w, txn| {
                let dst = w.create(txn, ROOT_DIR, name, file)?;
                let (src_ino, src_blob) = w.read_inode(txn, src)?;
                let src_fields = super::Fields::parse(&src_blob)?;
                let ds_bytes = src_fields
                    .get(ino_ext::DSTREAM)
                    .expect("src dstream xfield")
                    .to_vec();
                let (mut dst_ino, dst_blob) = w.read_inode(txn, dst)?;
                let mut dst_fields = super::Fields::parse(&dst_blob)?;
                dst_ino.private_id = src_ino.private_id;
                dst_ino.default_protection_class = src_ino.default_protection_class;
                dst_fields.set(
                    ino_ext::DSTREAM,
                    apfuse_core::xfield::xf_flag::SYSTEM_FIELD,
                    &ds_bytes,
                );
                w.put_inode(txn, dst, &dst_ino, &dst_fields.encode()?)?;
                w.put_dstream_id(txn, src_ino.private_id, 2)?;
                w.retain_crypto_state(txn, src)?;
                Ok(dst)
            })
            .expect("seed macos shared-stream PFK clone");
        let dst2 = shared_clone(src2, b"dst2");
        session.sync().expect("sync shared-stream clone");
        assert_eq!(
            session
                .read()
                .volume()
                .crypto_state(src2)
                .expect("crypto_state present")
                .refcnt,
            3
        );

        session
            .change(SessionEdit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"src2"))
            .expect("unlink src2");
        session.sync().expect("sync unlink src2");
        {
            let held = session.read();
            let vol = held.volume();
            let st = vol
                .crypto_state(src2)
                .expect("CRYPTO_STATE(src2) must survive unlink while cloned file dst2 shares it");
            assert_eq!(st.refcnt, 2);
            let dst2_ino = vol.inode(dst2).unwrap().unwrap();
            let mut got = vec![0u8; BS];
            assert_eq!(vol.read(&dst2_ino, 0, &mut got).unwrap(), BS);
            assert_eq!(got, payload2);
        }
        session
            .change(SessionEdit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"dst2"))
            .expect("unlink dst2");
        session.sync().expect("sync unlink dst2");
        assert!(session.read().volume().crypto_state(src2).is_err());

        // The original leaves its stream behind when it shrinks. The clone
        // still owns that stream, including the extent under the original ID.
        let src3 = seed_macos_pfk(&session, b"src3", &payload2);
        let dst3 = shared_clone(src3, b"dst3");
        session.truncate(src3, 0).unwrap();
        session.sync().unwrap();
        let truncated = session.read().volume().inode(src3).unwrap().unwrap();
        assert_ne!(truncated.val().private_id, src3);
        session.unlink(ROOT_DIR, b"src3").unwrap();
        session.sync().unwrap();
        drop(session);

        let mut cx = Container::open(dev.clone()).unwrap();
        cx.unlock_external(Arc::new(InodeKeyPfkEnclave(dev)));
        let session = Session::open(Arc::new(cx), vol_oid, None, false).unwrap();
        {
            let held = session.read();
            let vol = held.volume();
            assert!(vol.inode(src3).unwrap().is_none());
            assert_eq!(vol.crypto_state(src3).unwrap().refcnt, 2);
            let clone = vol.inode(dst3).unwrap().unwrap();
            assert_eq!(clone.val().private_id, src3);
            assert_eq!(vol.extent_map(src3).unwrap().len(), 1);
            let mut got = vec![0; BS];
            assert_eq!(vol.read(&clone, 0, &mut got).unwrap(), BS);
            assert_eq!(got, payload2);
        }
        session.unlink(ROOT_DIR, b"dst3").unwrap();
        session.sync().unwrap();
        assert!(matches!(
            session.read().volume().crypto_state(src3),
            Err(Error::NoMapping { .. })
        ));
    }

    #[test]
    fn link_rejects_parked_orphan_and_mismatched_primary_drec() {
        use apfuse_core::jrec::ino::ROOT_DIR;
        use crate::manage::{FormatOptions, VolumeOptions, format_container};
        use crate::session::{Edit as SessionEdit, Session};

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

        let dev = crate::sync::Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 16 * 1024 * 1024])));
        let cx = format_container(
            dev as crate::sync::Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("LinkTest")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let vol_oid = cx.volume_slots()[0].1;
        let session = Session::open(cx, vol_oid, None, false).expect("open session");
        let file = super::NewFile {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            rdev: 0,
        };

        // 1. Linking a parked open-unlinked orphan (nlink == 0) must fail cleanly
        // without corrupting nlink or preventing reap().
        let orphan = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, b"orphan", file)
            })
            .expect("create orphan");
        session
            .change(SessionEdit::Unlink, |w, txn| {
                w.unlink_keeping(txn, ROOT_DIR, b"orphan", true)
            })
            .expect("park orphan");
        let err = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.link(txn, orphan, ROOT_DIR, b"revived")
            })
            .expect_err("link on parked orphan must fail");
        assert_eq!(err, Error::NotFound);
        session
            .change(SessionEdit::Unlink, |w, txn| w.reap(txn, orphan))
            .expect("reap parked orphan cleanly");
        session.sync().expect("sync orphan test");

        // 2. If inode A has a stale INO_EXT_TYPE_NAME naming file B, linking A must
        // NOT promote B's drec with a SIBLING_ID pointing to A.
        let a = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, b"a", file)
            })
            .expect("create a");
        let b = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, b"b", file)
            })
            .expect("create b");
        // Corrupt A's INO_EXT_TYPE_NAME to b"b\0" while "b" belongs to inode B.
        session
            .change(SessionEdit::Metadata, |w, txn| {
                let (val, blob) = w.read_inode(txn, a)?;
                let mut fields = super::Fields::parse(&blob)?;
                fields.set(
                    ino_ext::NAME,
                    apfuse_core::xfield::xf_flag::DO_NOT_COPY,
                    b"b\0",
                );
                w.put_inode(txn, a, &val, &fields.encode()?)
            })
            .expect("set stale primary name on a");
        session
            .change(SessionEdit::Namespace, |w, txn| {
                w.link(txn, a, ROOT_DIR, b"a2")
            })
            .expect("link a -> a2");
        // B must remain cleanly unlinked without hitting "inconsistent sibling map".
        session
            .change(SessionEdit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"b"))
            .expect("unlink b must succeed");
        session.sync().expect("sync link mismatch test");
        assert!(session.read().volume().inode(b).unwrap().is_none());
    }
}
