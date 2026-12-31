// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! File data.
//!
//! A file's bytes live in extents: runs of blocks named by a record keyed on
//! the logical offset they start at. Every allocated run is also recorded in
//! the volume's extent reference tree, which is what makes a run shareable
//! between clones and what tells the volume when a run may finally be freed.
//! Holes are extents too, with no address, so the gaps in a sparse file are
//! explicit rather than implied by what is missing.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

#[cfg(feature = "rw")]
use core::cmp::Ordering;

use apfuse_core::jrec::JDstream;
#[cfg(feature = "rw")]
use apfuse_core::jrec::{
    JDstreamIdVal, JFileExtentKey, JKey, PhysExtVal, RecType, cmp_jkey_head,
    inode_flag, pext_kind,
};
#[cfg(feature = "rw")]
use apfuse_core::le::U32;
use apfuse_core::le::U64;
#[cfg(feature = "rw")]
use apfuse_core::object::Paddr;
use apfuse_core::pod;
#[cfg(feature = "rw")]
use apfuse_core::xfield::{XFields, ino_ext, xf_flag};
#[cfg(feature = "rw")]
use apfuse_core::{Error, Result};

#[cfg(feature = "rw")]
use crate::block::Block;
#[cfg(feature = "rw")]
use crate::btree_write::Edit;
#[cfg(feature = "rw")]
use crate::keys;
#[cfg(feature = "rw")]
use crate::tree::{ChildKind, Tree};
#[cfg(feature = "rw")]
use crate::txn::Transaction;
#[cfg(feature = "rw")]
use crate::write::VolumeWriter;

#[cfg(feature = "rw")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteMode {
    User,
    Internal,
    KeepSize,
}

#[cfg(feature = "rw")]
enum AttributeData {
    Inline(Vec<u8>),
    Stream(u64, u64),
}

#[cfg(feature = "rw")]
impl AttributeData {
    fn len(&self) -> u64 {
        match self {
            Self::Inline(v) => v.len() as u64,
            Self::Stream(_, size) => *size,
        }
    }
    fn read(
        &self,
        writer: &VolumeWriter,
        txn: &Transaction,
        off: u64,
        out: &mut [u8],
    ) -> Result<()> {
        match self {
            Self::Inline(bytes) => {
                let range = usize::try_from(off)
                    .ok()
                    .and_then(|at| bytes.get(at..))
                    .and_then(|s| s.get(..out.len()))
                    .ok_or(Error::Malformed("short inline attribute"))?;
                out.copy_from_slice(range);
            }
            Self::Stream(id, size) => {
                if writer.reader(txn).read_stream(*id, *size, off, out)? != out.len() {
                    return Err(Error::Malformed("short attribute stream"));
                }
            }
        }
        Ok(())
    }
}

pub use apfuse_core::extent::FileExtent;

#[cfg(feature = "rw")]
struct CloneTree<'a> {
    writer: &'a mut VolumeWriter,
    txn: &'a mut Transaction,
    source: u64,
    destination: u64,
}

#[cfg(feature = "rw")]
impl apfuse_core::extent::PunchTree for CloneTree<'_> {
    fn remove_destination(&mut self, record: &FileExtent) -> Result<()> {
        self.writer
            .remove_extent(self.txn, self.destination, record.logical)
    }

    fn release_prefix(&mut self, at: u64, blocks: u64) -> Result<u64> {
        if let Some(p) = self.writer.pext_preceding(self.txn, at)?
            && let Some(span) = apfuse_core::extent::ExtentWindow::new(p.start, p.len, at, blocks)
        {
            return Ok(span.within);
        }
        if self.writer.retains_snapshots() {
            return self.writer.unheld_run(self.txn, at, blocks);
        }
        Err(Error::Malformed("blocks have no extent reference"))
    }
}

#[cfg(feature = "rw")]
impl CloneTree<'_> {
    fn zero_punch_edge(&mut self, id: u64, at: u64, bytes: u64) -> Result<()> {
        use apfuse_core::extent::ExtentTree;
        if bytes != 0 && !self.lookup(false, at, bytes)?.0.is_hole() {
            self.writer.zero_bytes(self.txn, id, at, bytes, WriteMode::Internal)?;
        }
        Ok(())
    }
}

#[cfg(feature = "rw")]
impl apfuse_core::extent::ExtentTree for CloneTree<'_> {
    type Error = Error;
    fn malformed(&self) -> Error {
        Error::Malformed("invalid clone extent")
    }
    fn lookup(&mut self, source: bool, at: u64, limit: u64) -> Result<(FileExtent, bool)> {
        let id = if source {
            self.source
        } else {
            self.destination
        };
        let mut rec = FileExtent {
            logical: at,
            len: limit,
            phys: 0,
            crypto: 0,
            flags: 0,
        };
        let mut recorded = false;
        self.writer.walk_extents(self.txn, id, at, |e| {
            if e.end() <= at {
                return true;
            }
            if e.logical > at {
                rec.len = limit.min(e.logical - at);
            } else {
                rec = e;
                recorded = true;
            }
            false
        })?;
        Ok((rec, recorded))
    }
    fn next_source(&mut self, at: u64) -> Result<Option<FileExtent>> {
        let mut next = None;
        self.writer.walk_extents(self.txn, self.source, at, |e| {
            if e.logical < at {
                return true;
            }
            next = Some(e);
            false
        })?;
        Ok(next)
    }
    fn put_destination(&mut self, record: &FileExtent) -> Result<()> {
        self.writer.put_extent(self.txn, self.destination, record)
    }
    fn retain(&mut self, physical: u64, blocks: u64) -> Result<()> {
        self.writer.pext_retain(self.txn, physical, blocks)
    }
    fn release(&mut self, physical: u64, blocks: u64) -> Result<()> {
        self.writer.pext_release(self.txn, physical, blocks)
    }
}

/// Where the page cache writes a run of a file's dirty blocks.
#[cfg(feature = "rw")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Target {
    /// The first logical block, and how many follow it.
    pub first: u64,
    pub count: u64,
    /// The first block on the device.
    pub paddr: u64,
    /// The blocks are held for the write, rather than the file's own blocks
    /// rewritten where they lie.
    pub held: bool,
    /// On a volume with a key for each file, the crypto id of the key the
    /// blocks are written with, each under the tweak of its place in the
    /// file (`first` onwards); zero where the volume's key or none is.
    pub crypto: u64,
    /// The starting XTS block tweak for encrypted writes: `first` for per-file
    /// keys (`crypto != 0`), `e.crypto + (first - base)` when rewriting a
    /// `FEXT_CRYPTO_FLAG` extent in place, or `paddr` for newly allocated
    /// volume-key blocks and flag-clear `ONEKEY` extents.
    pub tweak: u64,
}

/// The key revision a new file key's crypto state records, as the C module
/// wrote and macOS read back on hardware.
#[cfg(all(feature = "rw", feature = "encryption"))]
#[allow(dead_code)]
const NEW_KEY_REVISION: u16 = 1;

/// The protection class macOS assigns ordinary volume-key files on encrypted
/// volumes without `ONEKEY`: class C (`PROTECTION_CLASS_C`), using the volume
/// key (`CRYPTO_SW_ID` / `FEXT_CRYPTO_FLAG`) rather than a per-file key.
pub(crate) const VOLUME_FILE_PROTECTION_CLASS: u32 = 3;

/// Fallback protection class for an existing per-file-key stream whose inode
/// has no class recorded.
pub(crate) const NEW_FILE_PROTECTION_CLASS: u32 = 4;

/// How blocks of file data are encrypted: as a writer puts new ones down for
/// a stream, or as an extent already on the volume was written.
#[cfg(feature = "rw")]
#[derive(Clone, Debug)]
pub(crate) enum DataCipher {
    /// Not at all.
    Plain,
    /// The volume's one key, each block under the tweak of where it sits.
    Volume,
    /// A file's own key, each block under the tweak of its place in the
    /// file.
    #[cfg(feature = "encryption")]
    File {
        crypto_id: u64,
        state: crate::file::FileCryptoState,
    },
}

#[cfg(feature = "rw")]
impl DataCipher {
    /// The crypto id and flags of a new extent starting at `paddr`.
    pub(crate) fn extent(&self, paddr: u64) -> (u64, u8) {
        match self {
            DataCipher::Plain => (0, 0),
            DataCipher::Volume => (paddr, apfuse_core::jrec::FEXT_CRYPTO_FLAG),
            #[cfg(feature = "encryption")]
            DataCipher::File { crypto_id, .. } => (*crypto_id, 0),
        }
    }

    /// What a stream written with this cipher names as its default key.
    pub(crate) fn stream_crypto(&self) -> u64 {
        match self {
            DataCipher::Plain => 0,
            DataCipher::Volume => apfuse_core::jrec::CRYPTO_SW_ID,
            #[cfg(feature = "encryption")]
            DataCipher::File { crypto_id, .. } => *crypto_id,
        }
    }

    /// Whether an extent already there numbers its blocks the way a new one
    /// of this cipher would, so that the new one can extend it.
    pub(crate) fn continues(&self, e: &FileExtent) -> bool {
        match self {
            DataCipher::Plain => e.flags == 0,
            DataCipher::Volume => {
                e.flags == apfuse_core::jrec::FEXT_CRYPTO_FLAG && e.crypto == e.phys
            }
            #[cfg(feature = "encryption")]
            DataCipher::File { crypto_id, .. } => e.flags == 0 && e.crypto == *crypto_id,
        }
    }

    #[cfg(feature = "encryption")]
    fn file_crypto(crypto_id: u64, state: &crate::file::FileCryptoState) -> crate::device::FileCrypto<'_> {
        crate::device::FileCrypto {
            crypto_id,
            protection_class: state.protection_class,
            wrapped_ekwk: &state.wrapped_ekwk,
            wrapped_ek: &state.wrapped_ek,
        }
    }

    /// Write whole blocks of file data at `paddr`, the first being block
    /// `logical` of its file.
    pub(crate) fn write(
        &self,
        txn: &mut Transaction,
        paddr: u64,
        logical: u64,
        bytes: &[u8],
    ) -> Result<()> {
        let _ = logical;
        match self {
            DataCipher::Plain => txn.write_data(paddr as Paddr, bytes, false),
            DataCipher::Volume => txn.write_data(paddr as Paddr, bytes, true),
            #[cfg(feature = "encryption")]
            DataCipher::File { crypto_id, state } => {
                txn.write_file_data(paddr as Paddr, bytes, Self::file_crypto(*crypto_id, state), logical)
            }
        }
    }

    /// Read one block of file data at `paddr`, under volume tweak `tweak` or
    /// file block `logical`.
    pub(crate) fn read(
        &self,
        txn: &Transaction,
        paddr: u64,
        tweak: u64,
        logical: u64,
    ) -> Result<Block> {
        let _ = (tweak, logical);
        match self {
            DataCipher::Plain => txn.read_data(paddr as Paddr, false),
            #[cfg(feature = "encryption")]
            DataCipher::Volume => txn.read_volume_data(paddr as Paddr, tweak),
            #[cfg(not(feature = "encryption"))]
            DataCipher::Volume => txn.read_data(paddr as Paddr, true),
            #[cfg(feature = "encryption")]
            DataCipher::File { crypto_id, state } => {
                txn.read_file_data(paddr as Paddr, Self::file_crypto(*crypto_id, state), logical)
            }
        }
    }
}

/// The data stream description an inode carries in its extended fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stream {
    pub size: u64,
    /// Bytes the extents span, holes included.
    pub alloced: u64,
    pub crypto: u64,
    pub written: u64,
    pub read: u64,
    /// Bytes covered by holes, which macOS keeps in its own extended field.
    pub sparse: u64,
}

impl Stream {
    /// The 40 bytes an extended field or an attribute value carries.
    pub fn to_bytes(&self) -> [u8; 40] {
        self.encode()
    }

    fn encode(&self) -> [u8; 40] {
        let d = JDstream {
            size: U64::new(self.size),
            alloced_size: U64::new(self.alloced),
            default_crypto_id: U64::new(self.crypto),
            total_bytes_written: U64::new(self.written),
            total_bytes_read: U64::new(self.read),
        };
        let mut out = [0u8; 40];
        out.copy_from_slice(pod::as_bytes(&d));
        out
    }
}

/// An inode's extended fields, taken apart so one of them can be changed.
#[cfg(feature = "rw")]
pub(crate) struct Fields(Vec<(u8, u8, Vec<u8>)>);

#[cfg(feature = "rw")]
impl Fields {
    /// Drop the fields a copy of this inode must not inherit.
    ///
    /// macOS marks them itself: a document identifier or a sync root belongs
    /// to the file it was assigned to, not to a clone of it.
    pub(crate) fn drop_uncopyable(&mut self) {
        self.0
            .retain(|(_, flags, _)| flags & apfuse_core::xfield::xf_flag::DO_NOT_COPY == 0);
    }

    pub(crate) fn parse(blob: &[u8]) -> Result<Self> {
        let fields =
            XFields::parse(blob).ok_or(Error::Malformed("invalid inode extended fields"))?;
        Ok(Self(
            fields
                .iter()
                .map(|(t, fl, v)| (t, fl, v.to_vec()))
                .collect(),
        ))
    }

    pub(crate) fn get(&self, ty: u8) -> Option<&[u8]> {
        self.0
            .iter()
            .find(|(t, _, _)| *t == ty)
            .map(|(_, _, v)| &v[..])
    }

    /// Insert or replace a field, keeping the ascending type order macOS uses.
    pub(crate) fn set(&mut self, ty: u8, flags: u8, data: &[u8]) {
        match self.0.iter_mut().find(|(t, _, _)| *t == ty) {
            Some(slot) => {
                slot.1 = apfuse_core::xfield::xf_flag::replace(slot.1, flags);
                slot.2.clear();
                slot.2.extend_from_slice(data);
            }
            None => {
                let at = self.0.partition_point(|(t, _, _)| *t < ty);
                self.0.insert(at, (ty, flags, data.to_vec()));
            }
        }
    }

    pub(crate) fn remove(&mut self, ty: u8) {
        self.0.retain(|(t, _, _)| *t != ty);
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let fields = self
            .0
            .iter()
            .map(|(ty, flags, bytes)| (*ty, *flags, bytes.as_slice()));
        let bad = Error::Malformed("extended fields exceed inode record");
        let mut out = vec![0; apfuse_core::xfield::encoded_size(fields.clone()).map_err(|_| bad)?];
        apfuse_core::xfield::encode_into(fields, &mut out).map_err(|_| bad)?;
        Ok(out)
    }

    /// The data stream field, read where it lies.
    ///
    /// Re-encoding the whole blob to parse one field out of it again is two
    /// allocations and a walk of every field, on a path every write takes.
    fn stream(&self) -> Option<Stream> {
        let d = pod::get::<JDstream>(self.get(ino_ext::DSTREAM)?)?;
        Some(Stream {
            size: d.size.get(),
            alloced: d.alloced_size.get(),
            crypto: d.default_crypto_id.get(),
            written: d.total_bytes_written.get(),
            read: d.total_bytes_read.get(),
            sparse: self
                .get(ino_ext::SPARSE_BYTES)
                .and_then(pod::get::<U64>)
                .map_or(0, |v| v.get()),
        })
    }

    /// Write a stream back, adding or dropping the sparse count with it.
    fn set_stream(&mut self, st: &Stream) {
        self.set(ino_ext::DSTREAM, xf_flag::SYSTEM_FIELD, &st.encode());
        if st.sparse > 0 {
            self.set(
                ino_ext::SPARSE_BYTES,
                xf_flag::CHILDREN_INHERIT | xf_flag::SYSTEM_FIELD,
                &st.sparse.to_le_bytes(),
            );
        } else {
            self.remove(ino_ext::SPARSE_BYTES);
        }
    }
}

/// Add `[from, to)` to a list of ranges, joining it to the one before when
/// they meet, so that a run broken only by record boundaries stays one run.
#[cfg(feature = "rw")]
fn extend_run(runs: &mut Vec<(u64, u64)>, from: u64, to: u64) {
    if to <= from {
        return;
    }
    match runs.last_mut() {
        Some(last) if last.1 == from => last.1 = to,
        _ => runs.push((from, to)),
    }
}

/// How a piece cut from a run is numbered.
///
/// A run's number is where it starts, so a piece that starts further along
/// counts from there. A run with no number keeps none.
#[inline]
#[cfg(feature = "rw")]
fn shift_crypto(crypto: u64, flags: u8, blocks: u64) -> u64 {
    if flags & apfuse_core::jrec::FEXT_CRYPTO_FLAG == 0 {
        crypto
    } else {
        crypto + blocks
    }
}

#[cfg(feature = "rw")]
fn extent_key(id: u64, logical: u64) -> Vec<u8> {
    pod::as_bytes(&JFileExtentKey {
        hdr: JKey::new(id, RecType::FILE_EXTENT),
        logical_addr: U64::new(logical),
    })
    .to_vec()
}

/// A record of the extent reference tree, as read.
#[cfg(feature = "rw")]
pub(crate) struct Pext {
    pub(crate) start: u64,
    pub(crate) len: u64,
    pub(crate) owner: u64,
    pub(crate) refcnt: i32,
    pub(crate) kind: u8,
}

/// The BSD flag macOS sets on a compressed file.
#[cfg(feature = "rw")]
use crate::decmpfs::UF_COMPRESSED;

/// The longest a file may be.
///
/// Every length here is rounded up to a block somewhere, and offsets arrive
/// from a caller that may be hostile and from records that may be damaged.
/// One limit, checked where a length enters, keeps all of that arithmetic
/// inside a `u64` — and it is the same limit the kernel enforces on the calls
/// that reach this.
#[cfg(feature = "rw")]
const MAX_FILE_SIZE: u64 = i64::MAX as u64;

/// The stream an inode's fields describe, refusing a length no file can have.
///
/// The number comes off the disk, and everything downstream rounds it up to a
/// block. Checked where each operation first reads it.
#[cfg(feature = "rw")]
fn checked_stream(fields: &Fields) -> Result<Stream> {
    let st = fields.stream().unwrap_or_default();
    // The final partial block can end one byte beyond the largest valid EOF.
    if st.size > MAX_FILE_SIZE || st.alloced > MAX_FILE_SIZE + 1 {
        return Err(Error::Malformed("file longer than any file can be"));
    }
    Ok(st)
}

/// Main-device admission estimate for an ordinary write, including a tail
/// block and tree edits. Used before selecting a checkpoint and before COW.
#[cfg(feature = "rw")]
pub fn write_block_budget(offset: u64, len: usize, block_size: u64) -> u64 {
    if len == 0 {
        return 0;
    }
    let blocks = ((offset % block_size) + len as u64).div_ceil(block_size) + 2;
    blocks + blocks / 64
}

/// Check the entire requested range before a frontend splits its writes.
#[cfg(feature = "rw")]
pub fn check_zero_space(txn: &Transaction, offset: u64, len: u64) -> Result<()> {
    let end = extent_end(offset, len, "zero range")?;
    let bs = txn.block_size() as u64;
    let want = end.div_ceil(bs) - offset / bs;
    if !txn.can_afford(want + want / 64) {
        return Err(Error::NoSpace);
    }
    Ok(())
}

/// The end of `[offset, offset + len)`, if a file can reach that far.
#[cfg(feature = "rw")]
fn extent_end(offset: u64, len: u64, what: &'static str) -> Result<u64> {
    match offset.checked_add(len) {
        Some(end) if end <= MAX_FILE_SIZE => Ok(end),
        _ => Err(Error::Invalid(what)),
    }
}

/// Insists that a tree walk's keys strictly ascend.
///
/// A tree whose index nodes share a child hands that child's leaves to a walk
/// once for every path to them, and the paths multiply with depth: a few
/// shared nodes make a walk that never practically ends. A key that does not
/// come after the one before is how that shows.
pub(crate) struct Ascending {
    last: Vec<u8>,
    /// Which form directory entry keys take; see [`crate::keys::fs_key_cmp_with`].
    hashed: bool,
}

impl Ascending {
    pub(crate) fn new(hashed: bool) -> Self {
        Self {
            last: Vec::new(),
            hashed,
        }
    }

    pub(crate) fn check(&mut self, key: &[u8]) -> apfuse_core::Result<()> {
        if !self.last.is_empty()
            && crate::keys::fs_key_cmp_with(&self.last, key, self.hashed)
                != core::cmp::Ordering::Less
        {
            return Err(apfuse_core::Error::Malformed("tree keys out of order"));
        }
        self.last.clear();
        self.last.extend_from_slice(key);
        Ok(())
    }
}

#[cfg(feature = "rw")]
struct ZeroPlan {
    /// Block-aligned byte subranges of `[ns, ne)` requiring COW or new allocation.
    cow: Vec<(u64, u64)>,
    /// Block-aligned byte subranges of `[ns, ne)` backed by exclusive unshared
    /// extents that can be zeroed in place.
    inplace: Vec<(u64, u64, FileExtent)>,
    /// Unbacked blocks (holes or beyond existing extents) that count against quota.
    missing_blocks: u64,
    /// Total main-device free blocks required before modifying the stream.
    budget: u64,
}

#[cfg(feature = "rw")]
impl VolumeWriter {
    #[cfg(feature = "rw")]
    /// Visit this file's extents from `from` onwards, stopping when `f` says so.
    fn walk_extents(
        &self,
        txn: &Transaction,
        id: u64,
        from: u64,
        mut f: impl FnMut(FileExtent) -> bool,
    ) -> Result<()> {
        let reader = self.reader(txn);
        let tree = reader.fs_tree()?;
        let head = JKey::new(id, RecType::FILE_EXTENT);
        let Some(mut cur) = tree.seek(keys::file_extent(id, from))? else {
            return Ok(());
        };
        let mut previous_end = 0;
        let mut order = Ascending::new(self.hashed());
        while let Some((key, value)) = cur.entry()? {
            order.check(key)?;
            let stored = pod::get::<JKey>(key).ok_or(Error::Malformed("short catalog key"))?;
            match cmp_jkey_head(&stored, &head) {
                Ordering::Greater => break,
                Ordering::Less => {}
                Ordering::Equal => {
                    let extent = FileExtent::from_catalog(
                        key,
                        value,
                        txn.block_size() as u64,
                        txn.container().block_count(),
                    )
                    .ok_or(Error::Malformed("invalid file extent"))?;
                    if extent.logical < previous_end {
                        return Err(Error::Malformed("overlapping file extents"));
                    }
                    previous_end = extent.end();
                    if !f(extent) {
                        break;
                    }
                }
            }
            if !cur.next()? {
                break;
            }
        }
        Ok(())
    }

    /// Give a data stream the key state it belongs to.
    ///
    /// Every stream on an encrypted volume that does not already carry a
    /// per-file key names the volume key (`CRYPTO_SW_ID`), the way macOS does
    /// for ordinary files on Apple silicon.
    fn name_key_state(&self, stream: &mut Stream) {
        if self.sb.is_encrypted() && stream.crypto == 0 {
            stream.crypto = apfuse_core::jrec::CRYPTO_SW_ID;
        }
    }

    /// Whether the volume can hold per-file keys (`ONEKEY` clear), as on
    /// Apple silicon encrypted APFS volumes.
    #[inline]
    pub(crate) fn file_keys(&self) -> bool {
        self.sb.is_encrypted() && self.sb.fs_flags.get() & apfuse_core::volume::fs_flag::ONEKEY == 0
    }

    #[cfg(feature = "rw")]
    /// What new blocks of a stream are written with: nothing on an
    /// unencrypted volume, the stream's existing per-file key when it already
    /// carries one, or the volume key (`DataCipher::Volume`) for new and
    /// ordinary files.
    pub(crate) fn stream_cipher(
        &mut self,
        txn: &mut Transaction,
        st: &mut Stream,
        _class: u32,
    ) -> Result<DataCipher> {
        if !self.sb.is_encrypted() {
            return Ok(DataCipher::Plain);
        }
        #[cfg(feature = "encryption")]
        if self.file_keys() && Self::is_file_crypto_id(st.crypto) {
            let state = self.reader(txn).crypto_state(st.crypto)?;
            return Ok(DataCipher::File {
                crypto_id: st.crypto,
                state,
            });
        }
        if st.crypto == 0 {
            st.crypto = apfuse_core::jrec::CRYPTO_SW_ID;
        }
        Ok(DataCipher::Volume)
    }

    #[cfg(feature = "rw")]
    /// What the blocks of an extent already on the volume are read with.
    pub(crate) fn extent_cipher(&self, txn: &Transaction, e: &FileExtent) -> Result<DataCipher> {
        if !self.sb.is_encrypted() {
            return Ok(DataCipher::Plain);
        }
        if e.flags & apfuse_core::jrec::FEXT_CRYPTO_FLAG != 0 || !self.file_keys() {
            return Ok(DataCipher::Volume);
        }
        #[cfg(feature = "encryption")]
        {
            Ok(DataCipher::File {
                crypto_id: e.crypto,
                state: self.reader(txn).crypto_state(e.crypto)?,
            })
        }
        #[cfg(not(feature = "encryption"))]
        {
            let _ = txn;
            Err(Error::NeedsKey)
        }
    }

    #[cfg(all(test, feature = "rw", feature = "encryption"))]
    pub(crate) fn new_crypto_state(
        &mut self,
        txn: &mut Transaction,
        class: u32,
    ) -> Result<(u64, crate::file::FileCryptoState)> {
        let id = self.take_catalog_ids(1, false)?;
        Ok((id, self.new_crypto_state_at(txn, class, id)?))
    }

    /// The empty stream descriptor owns the first reference. Each real
    /// extent takes its own reference when put_extent adds its record.
    #[cfg(all(feature = "rw", feature = "encryption"))]
    pub(crate) fn new_crypto_state_at(
        &mut self,
        txn: &mut Transaction,
        class: u32,
        id: u64,
    ) -> Result<crate::file::FileCryptoState> {
        if !self.file_keys() || !Self::is_file_crypto_id(id) {
            return Err(Error::Invalid("per-file crypto state"));
        }
        // The new inode and stream share this ID. A stale catalog counter
        // could attach an old xattr or extent even without an inode, stream
        // count or key record. Stop at the first record in the staged tree.
        let mut occupied = false;
        self.walk_object(txn, id, |_, _| {
            occupied = true;
            false
        })?;
        if occupied {
            return Err(Error::Malformed("file key id already in use"));
        }
        let key = txn.container().new_file_key(class, id)?;
        let record = apfuse_core::jrec::JCryptoStateVal {
            refcnt: 1,
            major_version: 6,
            minor_version: 0,
            cpflags: 0,
            persistent_class: class,
            key_os_version: self.sb.meta_crypto.key_os_version.get(),
            key_revision: NEW_KEY_REVISION,
            wrapped_ekwk: &key.wrapped_ekwk,
            wrapped_ek: &key.wrapped_ek,
        }
        .encode()
        .ok_or(Error::Invalid("file key from the enclave"))?;
        let head = JKey::new(id, RecType::CRYPTO_STATE);
        self.edit_fs_tree(
            txn,
            pod::as_bytes(&head),
            Edit::Put(&record),
            crate::keys::fs_head(id, RecType::CRYPTO_STATE),
        )?;
        Ok(crate::file::FileCryptoState {
            refcnt: 1,
            protection_class: class,
            wrapped_ekwk: key.wrapped_ekwk,
            wrapped_ek: key.wrapped_ek,
        })
    }

    #[cfg(feature = "rw")]
    pub(crate) fn is_file_crypto_id(id: u64) -> bool {
        id != 0 && id != apfuse_core::jrec::CRYPTO_SW_ID
    }

    #[cfg(feature = "rw")]
    fn extent_file_crypto_id(val: &[u8]) -> Option<u64> {
        let ext = pod::get::<apfuse_core::jrec::JFileExtentVal>(val)?;
        let id = ext.crypto_id.get();
        if !ext.is_hole()
            && ext.flags() & apfuse_core::jrec::FEXT_CRYPTO_FLAG == 0
            && Self::is_file_crypto_id(id)
        {
            Some(id)
        } else {
            None
        }
    }

    #[cfg(feature = "rw")]
    /// Take one more reference to a file key's crypto state record.
    pub(crate) fn retain_crypto_state(&mut self, txn: &mut Transaction, id: u64) -> Result<()> {
        if !self.file_keys() || !Self::is_file_crypto_id(id) {
            return Ok(());
        }
        let found = self.update_fs_record(
            txn,
            crate::keys::fs_head(id, RecType::CRYPTO_STATE),
            &mut |value| {
                let count = value
                    .get(..4)
                    .map(|b| u32::from_le_bytes(b.try_into().expect("four bytes")))
                    .ok_or(Error::Malformed("short crypto state"))?;
                let count = count.checked_add(1).ok_or(Error::Malformed("crypto state count"))?;
                value[..4].copy_from_slice(&count.to_le_bytes());
                Ok(())
            },
        )?;
        if found.is_none() {
            return Err(Error::Malformed("extent names a file key with no crypto state"));
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Give up one reference to a file key's crypto state record, removing
    /// the record once nothing names it.
    pub(crate) fn release_crypto_state(&mut self, txn: &mut Transaction, id: u64) -> Result<()> {
        if !self.file_keys() || !Self::is_file_crypto_id(id) {
            return Ok(());
        }
        let mut last = false;
        let found = self.update_fs_record(
            txn,
            crate::keys::fs_head(id, RecType::CRYPTO_STATE),
            &mut |value| {
                let count = value
                    .get(..4)
                    .map(|b| u32::from_le_bytes(b.try_into().expect("four bytes")))
                    .ok_or(Error::Malformed("short crypto state"))?;
                if count <= 1 {
                    last = true;
                    return Ok(());
                }
                value[..4].copy_from_slice(&(count - 1).to_le_bytes());
                Ok(())
            },
        )?;
        if found.is_none() {
            // macOS removes a key's record with its last reference; an extent
            // naming one already gone has nothing left to give up.
            return Ok(());
        }
        if last {
            let head = JKey::new(id, RecType::CRYPTO_STATE);
            self.edit_fs_tree(
                txn,
                pod::as_bytes(&head),
                Edit::Remove,
                crate::keys::fs_head(id, RecType::CRYPTO_STATE),
            )?;
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Visit every record of one type belonging to `id`.
    pub(crate) fn walk_type(
        &self,
        txn: &Transaction,
        id: u64,
        ty: RecType,
        mut f: impl FnMut(&[u8], &[u8]) -> Result<bool>,
    ) -> Result<()> {
        let reader = self.reader(txn);
        let tree = reader.fs_tree()?;
        let head = JKey::new(id, ty);
        let Some(mut cur) = tree.seek_ge(keys::fs_head(id, ty))? else {
            return Ok(());
        };
        let mut order = Ascending::new(self.hashed());
        while let Some((key, value)) = cur.entry()? {
            order.check(key)?;
            let stored = pod::get::<JKey>(key).ok_or(Error::Malformed("short catalog key"))?;
            if cmp_jkey_head(&stored, &head) != Ordering::Equal || !f(key, value)? || !cur.next()? {
                break;
            }
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Visit every record belonging to `id`, of whatever type.
    pub(crate) fn walk_object(
        &self,
        txn: &Transaction,
        id: u64,
        mut f: impl FnMut(&[u8], &[u8]) -> bool,
    ) -> Result<()> {
        let reader = self.reader(txn);
        let tree = reader.fs_tree()?;
        let Some(mut cur) = tree.seek_ge(keys::fs_head(id, RecType::ANY))? else {
            return Ok(());
        };
        let mut order = Ascending::new(self.hashed());
        while let Some((key, value)) = cur.entry()? {
            order.check(key)?;
            let stored = pod::get::<JKey>(key).ok_or(Error::Malformed("short catalog key"))?;
            if stored.obj_id() > id || (stored.obj_id() == id && !f(key, value)) || !cur.next()? {
                break;
            }
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Lay out a value as its own data stream, for an attribute too large to
    /// keep inline.
    pub(crate) fn write_stream(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        data: &[u8],
        crypto: u64,
    ) -> Result<Stream> {
        let bs = txn.block_size() as u64;
        let mut replacement = Stream {
            crypto,
            ..Stream::default()
        };
        let cipher = self.stream_cipher(txn, &mut replacement, NEW_FILE_PROTECTION_CLASS)?;
        self.allocate_stream(
            txn,
            id,
            data.len() as u64,
            &cipher,
            |_, txn, first, paddr, blocks| {
                let at = (first * bs) as usize;
                let whole = data.len().saturating_sub(at) as u64 / bs;
                let full = whole.min(blocks);
                if full > 0 {
                    cipher.write(txn, paddr, first, &data[at..at + (full * bs) as usize])?;
                }
                if full < blocks {
                    // The last block is padded rather than left holding whatever
                    // was on the device before.
                    let mut block = Block::zeroed(bs as usize);
                    let rest = &data[(at + (full * bs) as usize).min(data.len())..];
                    block[..rest.len()].copy_from_slice(rest);
                    cipher.write(txn, paddr + full, first + full, &block)?;
                }
                Ok(())
            },
        )
    }

    /// Install a new stream in allocator-sized runs. The producer writes
    /// only newly allocated blocks and the caller links the completed stream.
    #[cfg(feature = "rw")]
    fn allocate_stream(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        size: u64,
        cipher: &DataCipher,
        mut fill: impl FnMut(&Self, &mut Transaction, u64, u64, u64) -> Result<()>,
    ) -> Result<Stream> {
        txn.select_volume_space(&self.sb)?;
        let bs = txn.block_size() as u64;
        let count = size.div_ceil(bs);
        if self.sb.fs_quota_block_count.get() != 0 {
            self.check_quota_growth(count)?;
        }
        if !txn.can_afford(count + count / 64 + 1) {
            return Err(Error::NoSpace);
        }
        let mut first = 0;
        while first < count {
            let mut blocks = count - first;
            let paddr = loop {
                match txn.alloc_data(blocks) {
                    Ok(at) => break at as u64,
                    Err(Error::NoSpace) if blocks > 1 => blocks /= 2,
                    Err(e) => return Err(e),
                }
            };
            fill(self, txn, first, paddr, blocks)?;
            self.note_blocks(blocks as i64)?;
            self.put_extent(
                txn,
                id,
                &FileExtent {
                    logical: first * bs,
                    len: blocks * bs,
                    phys: paddr,
                    crypto: cipher.extent(paddr).0,
                    flags: cipher.extent(paddr).1,
                },
            )?;
            self.pext_add(txn, paddr, blocks, id)?;
            first += blocks;
        }
        Ok(Stream {
            size,
            alloced: count * bs,
            crypto: cipher.stream_crypto(),
            written: size,
            read: 0,
            sparse: 0,
        })
    }

    #[cfg(feature = "rw")]
    /// Extents overlapping `[from, to)`, in logical order.
    pub fn extents_in(
        &self,
        txn: &Transaction,
        id: u64,
        from: u64,
        to: u64,
    ) -> Result<Vec<FileExtent>> {
        let mut out = Vec::new();
        self.walk_extents(txn, id, from, |e| {
            if e.logical >= to {
                return false;
            }
            if e.end() > from {
                out.push(e);
            }
            true
        })?;
        Ok(out)
    }

    #[cfg(feature = "rw")]
    /// Record that `count` blocks at `paddr` are referenced by `owner`.
    ///
    /// A run that continues one already recorded for the same owner extends it
    /// rather than adding a second entry, which is how macOS leaves a
    /// sequentially written file with a single reference for its whole length.
    fn pext_add(
        &mut self,
        txn: &mut Transaction,
        paddr: u64,
        count: u64,
        owner: u64,
    ) -> Result<()> {
        // A file written straight through extends the run it just added, and
        // the transaction remembers that one rather than looking it up again.
        if let Some((start, len, ref_owner)) = self.last_pext
            && start.checked_add(len) == Some(paddr)
            && ref_owner == owner
            && let Some(merged) = len.checked_add(count)
            && merged <= apfuse_core::jrec::PEXT_LEN_MASK
        {
            self.put_pext(txn, start, merged, owner, 1)?;
            self.last_pext = Some((start, merged, owner));
            return Ok(());
        }
        if let Some(p) = self.pext_preceding(txn, paddr)?
            && p.start.checked_add(p.len) == Some(paddr)
            && p.owner == owner
            && p.refcnt == 1
            && p.kind == pext_kind::NEW
            && let Some(merged) = p.len.checked_add(count)
            && merged <= apfuse_core::jrec::PEXT_LEN_MASK
        {
            self.put_pext(txn, p.start, merged, owner, 1)?;
            self.last_pext = Some((p.start, merged, owner));
            return Ok(());
        }
        self.put_pext(txn, paddr, count, owner, 1)?;
        self.last_pext = Some((paddr, count, owner));
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Give up `count` blocks at `paddr`, splitting the run they belong to.
    ///
    /// The reference count is per run, so releasing part of one leaves the rest
    /// referenced: the surviving head and tail keep their count, and the middle
    /// either loses a reference or, at its last one, is freed outright.
    fn pext_release(&mut self, txn: &mut Transaction, paddr: u64, count: u64) -> Result<()> {
        self.change_refs(txn, paddr, count, -1)
    }

    #[cfg(feature = "rw")]
    pub(crate) fn pext_retain(
        &mut self,
        txn: &mut Transaction,
        paddr: u64,
        count: u64,
    ) -> Result<()> {
        self.change_refs(txn, paddr, count, 1)
    }

    #[cfg(feature = "rw")]
    fn change_refs(
        &mut self,
        txn: &mut Transaction,
        mut at: u64,
        mut left: u64,
        delta: i32,
    ) -> Result<()> {
        self.last_pext = None;
        while left != 0 {
            let found = self
                .pext_preceding(txn, at)?
                .filter(|p| at.checked_sub(p.start).is_some_and(|n| n < p.len));
            let Some(p) = found else {
                if !self.retains_snapshots() {
                    return Err(Error::Malformed("blocks have no extent reference"));
                }
                let taken = self.unheld_run(txn, at, left)?;
                let next_at = at
                    .checked_add(taken)
                    .ok_or(Error::Malformed("extent reference address overflow"))?;
                self.adjust_pext(txn, at, taken, delta)?;
                at = next_at;
                left -= taken;
                continue;
            };
            if !matches!(p.kind, pext_kind::NEW | pext_kind::UPDATE) {
                return Err(Error::Malformed("invalid extent reference kind"));
            }
            let edit = apfuse_core::extent::RefEdit::plan(
                p.start,
                p.len,
                p.refcnt,
                p.kind == pext_kind::UPDATE,
                at,
                left,
                delta,
            )
            .ok_or(Error::Malformed(
                "invalid physical extent or reference count",
            ))?;
            if edit.erase_original {
                self.remove_pext(txn, p.start)?;
            }
            for piece in &edit.pieces[..edit.nr as usize] {
                self.write_pext(txn, piece.start, piece.blocks, p.owner, piece.users, p.kind)?;
            }
            let next_at = at
                .checked_add(edit.taken)
                .ok_or(Error::Malformed("extent reference address overflow"))?;
            if edit.free_blocks {
                txn.free_owned(at as Paddr, edit.taken, self.volume_oid)?;
                self.note_blocks(-(edit.taken as i64))?;
            } else if delta < 0 {
                self.unshared_blocks.insert(at, next_at);
            }
            at = next_at;
            left -= edit.taken;
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Share a whole stream, giving the copy a stream identifier of its own.
    ///
    /// Used for an attribute whose value was too large to keep beside its
    /// record: the copy names the same blocks, as a cloned file does.
    pub(crate) fn clone_stream(
        &mut self,
        txn: &mut Transaction,
        source: u64,
        stream: u64,
    ) -> Result<()> {
        let bs = txn.block_size() as u64;
        apfuse_core::extent::copy_stream(
            &mut CloneTree {
                writer: self,
                txn,
                source,
                destination: stream,
            },
            bs,
        )
    }

    #[cfg(feature = "rw")]
    /// The reference record with the greatest start at or below `paddr`.
    pub(crate) fn pext_preceding(&self, txn: &Transaction, paddr: u64) -> Result<Option<Pext>> {
        if paddr > apfuse_core::jrec::OBJ_ID_MASK {
            return Err(Error::Malformed("extent reference address out of range"));
        }
        // No tree at all: nothing is shared, so nothing precedes.
        if self.extentref_root() == 0 {
            return Ok(None);
        }
        let src = self.source(txn);
        let root = txn.read(self.extentref_root())?;
        let tree = Tree::new(&src, root, ChildKind::Physical)?;
        let Some(cur) = tree.seek(keys::phys_ext(paddr))? else {
            return Ok(None);
        };
        let found = cur
            .with_entry(|k, v| -> Result<Pext> {
                if k.len() != 8 {
                    return Err(Error::Malformed("invalid extent reference key"));
                }
                let stored =
                    pod::get::<JKey>(k).ok_or(Error::Malformed("invalid extent reference key"))?;
                if stored.rec_type() != RecType::EXTENT {
                    return Err(Error::Malformed("unexpected extent reference record type"));
                }
                let val = PhysExtVal::parse(v)
                    .ok_or(Error::Malformed("invalid extent reference value"))?;
                Ok(Pext {
                    start: stored.obj_id(),
                    len: val.len,
                    owner: val.owning_obj_id,
                    refcnt: val.refcnt,
                    kind: val.kind,
                })
            })?
            .transpose()?;
        Ok(found.filter(|p| p.start <= paddr))
    }

    #[cfg(feature = "rw")]
    /// Every record of a physical extent tree, in order.
    ///
    /// Used when two of them have to be merged, which is what letting go of a
    /// snapshot comes down to.
    pub(crate) fn extentref_records(&self, txn: &Transaction, root: Paddr) -> Result<Vec<Pext>> {
        if root == 0 {
            return Ok(Vec::new());
        }
        let src = self.source(txn);
        let block = txn.read(root)?;
        let tree = Tree::new(&src, block, ChildKind::Physical)?;
        let mut out = Vec::new();
        let mut iter = tree.iter()?;
        let mut order = Ascending::new(false);
        while let Some(entry) = iter.next_with(|k, v| -> Result<Pext> {
            order.check(k)?;
            if k.len() != 8 {
                return Err(Error::Malformed("invalid extent reference key"));
            }
            let stored =
                pod::get::<JKey>(k).ok_or(Error::Malformed("invalid extent reference key"))?;
            if stored.rec_type() != RecType::EXTENT {
                return Err(Error::Malformed("unexpected extent reference record type"));
            }
            let val =
                PhysExtVal::parse(v).ok_or(Error::Malformed("invalid extent reference value"))?;
            Ok(Pext {
                start: stored.obj_id(),
                len: val.len,
                owner: val.owning_obj_id,
                refcnt: val.refcnt,
                kind: val.kind,
            })
        })? {
            out.push(entry?);
        }
        Ok(out)
    }

    #[cfg(feature = "rw")]
    /// Blocks from `at` that no record in this volume's tree covers.
    ///
    /// A range being released or cloned may run from blocks the snapshot holds
    /// into blocks the volume has a record for, and the two are written down
    /// differently, so the run stops where the next record begins.
    pub(crate) fn unheld_run(&self, txn: &Transaction, at: u64, left: u64) -> Result<u64> {
        if at > apfuse_core::jrec::OBJ_ID_MASK {
            return Err(Error::Malformed("extent reference address out of range"));
        }
        if self.extentref_root() == 0 || at == apfuse_core::jrec::OBJ_ID_MASK {
            return Ok(left);
        }
        let next_at = at + 1;
        let src = self.source(txn);
        let root = txn.read(self.extentref_root())?;
        let tree = Tree::new(&src, root, ChildKind::Physical)?;
        let Some(cur) = tree.seek_ge(keys::phys_ext(next_at))? else {
            return Ok(left);
        };
        let next = cur
            .with_entry(|k, _| -> Result<u64> {
                if k.len() != 8 {
                    return Err(Error::Malformed("invalid extent reference key"));
                }
                let stored =
                    pod::get::<JKey>(k).ok_or(Error::Malformed("invalid extent reference key"))?;
                if stored.rec_type() != RecType::EXTENT {
                    return Err(Error::Malformed("unexpected extent reference record type"));
                }
                Ok(stored.obj_id())
            })?
            .transpose()?;
        Ok(match next {
            Some(start) if start > at => left.min(start - at),
            _ => left,
        })
    }

    #[cfg(feature = "rw")]
    /// Rewrite the parts of a record that lie outside `[from, to)`, leaving
    /// that range for the caller to record however it needs to.
    pub(crate) fn split_pext(
        &mut self,
        txn: &mut Transaction,
        p: &Pext,
        from: u64,
        to: u64,
    ) -> Result<()> {
        let len = to
            .checked_sub(from)
            .ok_or(Error::Malformed("extent reference interval"))?;
        let window = apfuse_core::extent::ExtentWindow::new(p.start, p.len, from, len)
            .filter(|w| w.within == len)
            .ok_or(Error::Malformed("extent reference interval"))?;
        self.remove_pext(txn, p.start)?;
        if window.before != 0 {
            self.write_pext(txn, p.start, window.before, p.owner, p.refcnt, p.kind)?;
        }
        if window.after != 0 {
            self.write_pext(txn, to, window.after, p.owner, p.refcnt, p.kind)?;
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    pub(crate) fn put_pext(
        &mut self,
        txn: &mut Transaction,
        paddr: u64,
        count: u64,
        owner: u64,
        refcnt: i32,
    ) -> Result<()> {
        self.write_pext(txn, paddr, count, owner, refcnt, pext_kind::NEW)
    }

    #[cfg(feature = "rw")]
    /// Record that the volume's own count of an extent has changed, where the
    /// extent itself belongs to a snapshot.
    ///
    /// The record adjusts a count held in the snapshot's tree rather than
    /// claiming the blocks, so it is an update and names no owner: macOS
    /// refuses any object id here, the inode's and the snapshot's alike.
    pub(crate) fn adjust_pext(
        &mut self,
        txn: &mut Transaction,
        paddr: u64,
        count: u64,
        refcnt: i32,
    ) -> Result<()> {
        self.write_pext(txn, paddr, count, u64::MAX, refcnt, pext_kind::UPDATE)
    }

    #[cfg(feature = "rw")]
    pub(crate) fn write_pext(
        &mut self,
        txn: &mut Transaction,
        paddr: u64,
        count: u64,
        owner: u64,
        refcnt: i32,
        kind: u8,
    ) -> Result<()> {
        if count == 0 || count > apfuse_core::jrec::PEXT_LEN_MASK {
            return Err(Error::Malformed("extent reference length out of range"));
        }
        if paddr > apfuse_core::jrec::OBJ_ID_MASK
            || paddr
                .checked_add(count)
                .is_none_or(|end| end > apfuse_core::jrec::OBJ_ID_MASK + 1)
        {
            return Err(Error::Malformed("extent reference address out of range"));
        }
        let key = pod::as_bytes(&JKey::new(paddr, RecType::EXTENT)).to_vec();
        let bytes = PhysExtVal {
            len: count,
            kind,
            owning_obj_id: owner,
            refcnt,
        }
        .encode();
        let cmp = keys::phys_ext(paddr);
        self.edit_extentref(txn, &key, Edit::Put(&bytes), cmp)
    }

    #[cfg(feature = "rw")]
    pub(crate) fn remove_pext(&mut self, txn: &mut Transaction, paddr: u64) -> Result<()> {
        if paddr > apfuse_core::jrec::OBJ_ID_MASK {
            return Err(Error::Malformed("extent reference address out of range"));
        }
        let key = pod::as_bytes(&JKey::new(paddr, RecType::EXTENT)).to_vec();
        let cmp = keys::phys_ext(paddr);
        self.edit_extentref(txn, &key, Edit::Remove, cmp)
    }

    #[cfg(feature = "rw")]
    pub(crate) fn put_extent(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        e: &FileExtent,
    ) -> Result<()> {
        let records = e
            .disk_records(txn.block_size() as u64)
            .ok_or(Error::Malformed("invalid file extent range"))?;
        let track_keys = self.file_keys();
        for (logical, value) in records {
            let key = extent_key(id, logical);
            let old = if track_keys {
                self.find_record(txn, self.record_cmp(key.clone()))?
                    .and_then(|v| Self::extent_file_crypto_id(&v))
            } else {
                None
            };
            let new = if track_keys {
                Self::extent_file_crypto_id(&value)
            } else {
                None
            };
            let cmp = self.record_cmp(key.clone());
            self.edit_fs_tree(txn, &key, Edit::Put(&value), cmp)?;
            if old != new {
                if let Some(cid) = new {
                    self.retain_crypto_state(txn, cid)?;
                }
                if let Some(cid) = old {
                    self.release_crypto_state(txn, cid)?;
                }
            }
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    fn remove_extent(&mut self, txn: &mut Transaction, id: u64, logical: u64) -> Result<()> {
        let key = extent_key(id, logical);
        let old = if self.file_keys() {
            self.find_record(txn, self.record_cmp(key.clone()))?
                .and_then(|v| Self::extent_file_crypto_id(&v))
        } else {
            None
        };
        let cmp = self.record_cmp(key.clone());
        self.edit_fs_tree(txn, &key, Edit::Remove, cmp)?;
        if let Some(cid) = old {
            self.release_crypto_state(txn, cid)?;
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Clear whatever already lies under `[from, to)` before the file grows
    /// over it.
    ///
    /// A stream can hold extents past the end of its file. The ones this
    /// driver puts there are zeroed as it puts them, but a volume written by
    /// something else need not have done that, and those bytes were never this
    /// file's to show. Returns whether anything was written, since the caller's
    /// idea of the file is stale if so.
    fn zero_stale_gap(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        stream: u64,
        from: u64,
        to: u64,
    ) -> Result<bool> {
        let bs = txn.block_size() as u64;
        let stale = self.stale_gap(txn, stream, from, to)?;
        if stale.is_empty() {
            return Ok(false);
        }
        // Copying on write needs a block for every block it replaces, and
        // running out half way would take the whole batch with it.
        let want: u64 = stale.iter().map(|(a, b)| (b - a) / bs).sum();
        if !txn.can_afford(want + want / 64) {
            return Err(Error::NoSpace);
        }
        // Initialize the backing while retaining the original EOF until growth succeeds.
        for (lo, hi) in stale {
            self.zero_bytes(txn, id, lo, hi.min(MAX_FILE_SIZE) - lo, WriteMode::KeepSize)?;
        }
        Ok(true)
    }

    #[cfg(feature = "rw")]
    pub(crate) fn note_prealloc(&mut self, stream: u64, first: u64, end: u64) {
        if first < end {
            self.prealloc.entry(stream).or_default().insert(first, end);
        }
    }

    #[cfg(feature = "rw")]
    pub(crate) fn forget_prealloc(&mut self, stream: u64, first: u64, end: u64) {
        if first >= end {
            return;
        }
        if let Some(runs) = self.prealloc.get_mut(&stream) {
            runs.remove(first, end);
            if runs.is_empty() {
                self.prealloc.remove(&stream);
            }
        }
    }

    #[cfg(feature = "rw")]
    fn prealloc_span(&self, stream: u64, at: u64, end: u64) -> (bool, u64) {
        match self.prealloc.get(&stream) {
            Some(runs) => runs.span(at, end),
            None => (false, end.saturating_sub(at)),
        }
    }

    #[cfg(feature = "rw")]
    /// The parts of `[from, to)` that blocks already lie under and were not
    /// explicitly zero-initialized by this session's `KEEP_SIZE` preallocation,
    /// in order.
    ///
    /// Reading only: the caller has to know what the work would cost before it
    /// commits to any of it.
    fn stale_gap(
        &self,
        txn: &Transaction,
        stream: u64,
        from: u64,
        to: u64,
    ) -> Result<Vec<(u64, u64)>> {
        if to <= from {
            return Ok(Vec::new());
        }
        let bs = txn.block_size() as u64;
        let mut stale = Vec::new();
        for e in self.extents_in(txn, stream, from, to)? {
            if e.is_hole() {
                continue;
            }
            let lo = e.logical.max(from) / bs;
            let hi = e.end().min(to) / bs;
            let mut at = lo;
            while at < hi {
                let (known_zero, run) = self.prealloc_span(stream, at, hi);
                if !known_zero {
                    stale.push((at * bs, (at + run) * bs));
                }
                at += run;
            }
        }
        Ok(stale)
    }

    #[cfg(feature = "rw")]
    /// Record a hole over `[from, to)`, but only where nothing is recorded yet.
    ///
    /// A stream can already hold extents past the end of its file: that is what
    /// `F_PREALLOCATE` leaves behind, and macOS volumes carry them. A hole laid
    /// blindly across the gap would land on top of those, and two records for
    /// one offset read differently depending on which the tree hands back,
    /// while the blocks under the buried one are never given up again.
    fn punch_gap(
        &mut self,
        txn: &mut Transaction,
        stream: u64,
        from: u64,
        to: u64,
        st: &mut Stream,
    ) -> Result<()> {
        // Owned, so the walk is over before the tree is edited.
        let existing = self.extents_in(txn, stream, from, to)?;
        let mut at = from;
        for e in &existing {
            if e.logical > at {
                self.put_hole(txn, stream, at, e.logical, st)?;
            }
            at = at.max(e.end());
        }
        if to > at {
            self.put_hole(txn, stream, at, to, st)?;
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    fn put_hole(
        &mut self,
        txn: &mut Transaction,
        stream: u64,
        from: u64,
        to: u64,
        st: &mut Stream,
    ) -> Result<()> {
        self.put_extent(
            txn,
            stream,
            &FileExtent {
                logical: from,
                len: to - from,
                phys: 0,
                crypto: 0,
                flags: 0,
            },
        )?;
        st.alloced = st
            .alloced
            .checked_add(to - from)
            .ok_or(Error::Malformed("hole allocation overflow"))?;
        st.sparse = st
            .sparse
            .checked_add(to - from)
            .ok_or(Error::Malformed("hole sparse byte count"))?;
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Name newly written runs as `[ns, ne)` of a stream, in place of what
    /// covered it.
    ///
    /// `overlapping` is every extent reaching into the range, in order, and
    /// `previous` the one ending where it starts, if any. Each run is a first
    /// logical block, its first physical block and its length; together they
    /// tile the range. What the retired extents held outside the range stays,
    /// and their blocks inside it are given up, reference by reference. The
    /// first run extends `previous` when it continues it on the device.
    #[allow(clippy::too_many_arguments)]
    fn place_runs(
        &mut self,
        txn: &mut Transaction,
        stream: u64,
        ns: u64,
        ne: u64,
        overlapping: &[FileExtent],
        previous: Option<FileExtent>,
        runs: &[(u64, u64, u64)],
        st: &mut Stream,
        cipher: &DataCipher,
    ) -> Result<()> {
        let bs = txn.block_size() as u64;
        for e in overlapping {
            if e.end() > ne {
                let skipped = (ne - e.logical) / bs;
                self.put_extent(
                    txn,
                    stream,
                    &FileExtent {
                        logical: ne,
                        len: e.end() - ne,
                        phys: if e.is_hole() { 0 } else { e.phys + skipped },
                        // On an encrypted volume a run is numbered by where it
                        // starts, so a piece that starts further along is
                        // numbered from there. An unencrypted volume numbers
                        // nothing, and must keep it that way.
                        crypto: shift_crypto(e.crypto, e.flags, skipped),
                        ..*e
                    },
                )?;
            }
            if e.logical < ns {
                self.put_extent(
                    txn,
                    stream,
                    &FileExtent {
                        logical: e.logical,
                        len: ns - e.logical,
                        ..*e
                    },
                )?;
            } else {
                self.remove_extent(txn, stream, e.logical)?;
            }
            let from = e.logical.max(ns);
            let to = e.end().min(ne);
            st.alloced = st.alloced.saturating_sub(to - from);
            if e.is_hole() {
                st.sparse = st.sparse.saturating_sub(to - from);
            } else {
                self.pext_release(txn, e.phys + (from - e.logical) / bs, (to - from) / bs)?;
            }
        }

        // One extent per run, and the first extends the run before it when the
        // allocator happened to continue it.
        let mut placed = 0;
        for (i, &(first, paddr, blocks)) in runs.iter().enumerate() {
            let extend = match previous {
                Some(p) if i == 0 => {
                    !p.is_hole()
                        && p.phys + p.len / bs == paddr
                        // Blocks are numbered the way the run before them is:
                        // by where they sit, which the run continues only
                        // because what it takes in is physically the next
                        // block along, or by their place in the file under
                        // the same file key.
                        && cipher.continues(&p)
                }
                _ => false,
            };
            match (extend, previous) {
                (true, Some(p)) => self.put_extent(
                    txn,
                    stream,
                    &FileExtent {
                        len: p.len + blocks * bs,
                        ..p
                    },
                )?,
                _ => self.put_extent(
                    txn,
                    stream,
                    &FileExtent {
                        logical: first * bs,
                        len: blocks * bs,
                        phys: paddr,
                        // On a volume with one key every run is numbered by
                        // where it sits, which is what its blocks are
                        // encrypted under, and says so in its flags; macOS
                        // does the same. With a key for each file a run names
                        // the file's key and its blocks are numbered by their
                        // place in the file. Off an encrypted volume macOS
                        // numbers nothing: every extent carries a zero.
                        crypto: cipher.extent(paddr).0,
                        flags: cipher.extent(paddr).1,
                    },
                )?,
            }
            self.pext_add(txn, paddr, blocks, stream)?;
            placed += blocks;
        }
        st.alloced = st
            .alloced
            .checked_add(placed * bs)
            .ok_or(Error::Malformed("write allocation overflow"))?;
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Write `data` at `offset`, extending the file when it runs past the end.
    pub fn write_at(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        offset: u64,
        data: &[u8],
    ) -> Result<usize> {
        // A compressed file keeps its bytes somewhere the data stream is not;
        // it becomes an ordinary file before anything is written to it.
        let (inode, _) = self.read_inode(txn, id)?;
        Self::refuse_key_upgrade(&inode)?;
        self.inflate_compressed(txn, id)?;
        self.write_impl(txn, id, offset, data, WriteMode::User)
    }

    #[cfg(feature = "rw")]
    fn write_impl(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        offset: u64,
        data: &[u8],
        mode: WriteMode,
    ) -> Result<usize> {
        txn.select_volume_space(&self.sb)?;
        // Extents, the data stream record and the extent references are all
        // keyed by the stream's own identifier, which is the inode's for a
        // file created here but not for one cloned by macOS: a clone keeps its
        // own object id and shares the stream of the file it came from.
        if data.is_empty() {
            return Ok(0);
        }
        let bs = txn.block_size() as u64;
        let end = extent_end(offset, data.len() as u64, "write offset")?;

        // The room for all of it, before any of it is taken: what follows
        // this — copying a shared stream, clearing the tail of a block,
        // clearing what lies in the gap — all writes, and a refusal after
        // them is a refusal with the batch already holding their blocks.
        // Two blocks over for the tail and the tree above it.
        if !txn.can_afford(write_block_budget(offset, data.len(), bs)) {
            return Err(Error::NoSpace);
        }

        // A stream something else is also reading is copied before it is
        // changed, so the other reader goes on reading what it read.
        let stream = {
            let (inode, _) = self.read_inode(txn, id)?;
            self.unshare_stream(txn, id, inode.private_id)?
        };
        let (mut inode, blob) = self.read_inode(txn, id)?;
        let mut fields = Fields::parse(&blob)?;
        let had_stream = fields.get(ino_ext::DSTREAM).is_some();
        let mut st = checked_stream(&fields)?;
        self.name_key_state(&mut st);

        // Bytes between the old end of file and this write are about to become
        // readable; the tail of a partly used block has to be cleared before
        // they are, since nothing else will.
        // Whatever is already recorded in that gap is cleared first: it is the
        // one part of this that may still refuse for want of room, and a
        // refusal before anything is written costs the batch nothing.
        if mode != WriteMode::KeepSize
            && offset - offset % bs > st.size.next_multiple_of(bs)
            && self.zero_stale_gap(
                txn,
                id,
                stream,
                st.size.next_multiple_of(bs),
                offset - offset % bs,
            )?
        {
            let (again, blob) = self.read_inode(txn, id)?;
            inode = again;
            fields = Fields::parse(&blob)?;
            st = fields.stream().unwrap_or_default();
            self.name_key_state(&mut st);
            txn.settle();
        }
        // The tail of a partly used block has to be cleared before the bytes
        // after it become readable, since nothing else will.
        if mode != WriteMode::KeepSize
            && offset >= st.size.next_multiple_of(bs)
            && !st.size.is_multiple_of(bs)
        {
            self.pad_tail(txn, id, offset)?;
            let (again, blob) = self.read_inode(txn, id)?;
            inode = again;
            fields = Fields::parse(&blob)?;
            st = fields.stream().unwrap_or_default();
            self.name_key_state(&mut st);
            txn.settle();
        }

        let lo = offset / bs;
        let hi = end.div_ceil(bs);
        let count = hi - lo;
        let (ns, ne) = (lo * bs, hi * bs);

        // One block before the write so a run that ends where this one begins
        // can be extended rather than followed by a second record. A file with
        // no data stream has no extents at all, which is the common case for
        // the first write to a file just created.
        let touched = if had_stream {
            self.extents_in(txn, stream, ns.saturating_sub(bs), ne)?
        } else {
            Vec::new()
        };
        let previous = touched.iter().find(|e| e.end() == ns).copied();
        let overlapping: Vec<FileExtent> = touched.into_iter().filter(|e| e.end() > ns).collect();

        if self.sb.fs_quota_block_count.get() != 0 {
            // A mapped block may be replaced without net growth. Data going
            // into a hole always consumes quota, even with no COW snapshots.
            let backed: u64 = overlapping
                .iter()
                .filter(|e| !e.is_hole())
                .map(|e| (e.end().min(ne) - e.logical.max(ns)) / bs)
                .sum();
            self.check_quota_growth(
                count
                    .checked_sub(backed)
                    .ok_or(Error::Malformed("overlapping file extents"))?,
            )?;
        }

        // The middle of the write is whole blocks of the caller's own bytes,
        // which go to the device as they stand. Only the two edges have to be
        // assembled, since only they mix with what was there before.
        //
        // Assemble any partial edge blocks BEFORE allocating blocks, updating
        // block accounting, or creating per-file crypto state: a transient
        // device read error on an edge block then leaves the transaction
        // untouched so the mount stays healthy for retry instead of poisoning
        // the session.
        let head_partial = offset > ns;
        let tail_partial = end < ne;
        // A write that starts and ends inside the same block has one edge, and
        // assembling it twice would read, patch and stage that block twice.
        let tail_edge = tail_partial && !(head_partial && hi - lo == 1);

        let assemble_edge = |block_no: u64| -> Result<Block> {
            let at = block_no * bs;
            let mut block = Block::zeroed(bs as usize);
            if at < st.size
                && (offset > at || end < st.size.min(at + bs))
                && let Some(e) = overlapping
                    .iter()
                    .find(|e| e.logical <= at && e.end() > at && !e.is_hole())
            {
                let blk_off = (at - e.logical) / bs;
                let tweak = if e.flags & apfuse_core::jrec::FEXT_CRYPTO_FLAG != 0 {
                    e.crypto
                        .checked_add(blk_off)
                        .ok_or(Error::Malformed("volume crypto offset"))?
                } else {
                    e.phys + blk_off
                };
                let src = self.extent_cipher(txn, e)?.read(
                    txn,
                    e.phys + blk_off,
                    tweak,
                    at / bs,
                )?;
                block.copy_from_slice(&src);
                // Whatever the block held past the end of the file was never
                // part of it and must not become part of it now.
                let live = st.size.saturating_sub(at).min(bs) as usize;
                block[live..].fill(0);
            }
            let from = at.max(offset);
            let to = (at + bs).min(end);
            block[(from - at) as usize..(to - at) as usize]
                .copy_from_slice(&data[(from - offset) as usize..(to - offset) as usize]);
            Ok(block)
        };
        let head_block = head_partial.then(|| assemble_edge(lo)).transpose()?;
        let tail_block = tail_edge.then(|| assemble_edge(hi - 1)).transpose()?;

        // Take the range in as few runs as the volume can give. A fragmented
        // volume may have the blocks without having them together, and a write
        // that insisted on one run would fail where macOS would not.
        let mut runs: Vec<(u64, u64, u64)> = Vec::new();
        let mut placed = 0u64;
        while placed < count {
            let mut want = count - placed;
            let paddr = loop {
                match txn.alloc_data(want) {
                    Ok(paddr) => break paddr as u64,
                    Err(Error::NoSpace) if want > 1 => want /= 2,
                    Err(e) => return Err(e),
                }
            };
            runs.push((lo + placed, paddr, want));
            placed += want;
        }
        self.note_blocks(count as i64)?;
        // What the new blocks are written with: on a volume with a key for
        // each file, the file's own, which a file writing its first block is
        // given now and names in its stream.
        let class = match inode.default_protection_class {
            0 => NEW_FILE_PROTECTION_CLASS,
            class => class,
        };
        let had_crypto = st.crypto;
        let cipher = self.stream_cipher(txn, &mut st, class)?;
        if self.file_keys() && st.crypto != had_crypto && Self::is_file_crypto_id(st.crypto) {
            if inode.default_protection_class == 0 {
                inode.default_protection_class = class;
            }
            inode.internal_flags |= inode_flag::PROT_CLASS_EXPLICIT;
        }

        for &(first, paddr, blocks) in &runs {
            // Within a run, the blocks that are wholly the caller's bytes go
            // out in one write; an edge block was assembled before allocation.
            let mut from = first;
            let mut to = first + blocks;
            if let Some(ref block) = head_block
                && from == lo
            {
                cipher.write(txn, paddr, lo, block)?;
                from += 1;
            }
            if tail_partial && to == hi {
                to -= 1;
            }
            if to > from {
                let at = (from * bs - offset) as usize;
                let upto = (to * bs - offset) as usize;
                cipher.write(txn, paddr + from - first, from, &data[at..upto])?;
            }
            if let Some(ref block) = tail_block
                && first + blocks == hi
            {
                cipher.write(txn, paddr + blocks - 1, hi - 1, block)?;
            }
        }
        self.place_runs(txn, stream, ns, ne, &overlapping, previous, &runs, &mut st, &cipher)?;

        // A gap the write leaves behind it is a hole, recorded as its own run.
        let gap = st.size.next_multiple_of(bs);
        if ns > gap {
            self.punch_gap(txn, stream, gap, ns, &mut st)?;
        }

        if mode != WriteMode::KeepSize {
            st.size = st.size.max(end);
            self.forget_prealloc(stream, 0, st.size.div_ceil(bs));
        }
        if mode == WriteMode::User {
            st.written = st.written.saturating_add(data.len() as u64);
        }
        fields.set_stream(&st);
        if st.sparse > 0 {
            inode.internal_flags |= inode_flag::IS_SPARSE;
        } else {
            inode.internal_flags &= !inode_flag::IS_SPARSE;
        }
        let stamp = self.now();
        inode.mod_time = stamp;
        inode.change_time = stamp;
        // User data writes drop setuid and executable setgid bits; internal
        // zero/preallocate writes defer setid policy to the caller (e.g. VFS
        // file_modified() which honours CAP_FSETID).
        if mode == WriteMode::User {
            if inode.mode & 0o4000 != 0 {
                inode.mode &= !0o4000;
            }
            if inode.mode & 0o2010 == 0o2010 {
                inode.mode &= !0o2000;
            }
        }
        self.put_inode(txn, id, &inode, &fields.encode()?)?;
        if !had_stream {
            self.put_dstream_id(txn, stream, 1)?;
        }
        Ok(data.len())
    }

    #[cfg(feature = "rw")]
    /// Clear what the last block holds beyond the end of the file, as far as
    /// the file is about to grow.
    ///
    /// Those bytes were never part of the file — they are what a shrink left
    /// behind — and growing past them would make them readable.
    fn pad_tail(&mut self, txn: &mut Transaction, id: u64, upto: u64) -> Result<()> {
        let bs = txn.block_size() as u64;
        let (inode, blob) = self.read_inode(txn, id)?;
        let Some(st) = Fields::parse(&blob)?.stream() else {
            return Ok(());
        };
        let used = st.size % bs;
        if used == 0 || upto <= st.size {
            return Ok(());
        }
        let covered = self
            .extents_in(txn, inode.private_id, st.size - used, st.size)?
            .into_iter()
            .any(|e| !e.is_hole());
        if !covered {
            return Ok(());
        }
        let pad = vec![0u8; (upto.min(st.size.next_multiple_of(bs)) - st.size) as usize];
        self.write_impl(txn, id, st.size, &pad, WriteMode::KeepSize)?;
        Ok(())
    }

    #[cfg(feature = "rw")]
    fn xattr_storage(
        &self,
        txn: &Transaction,
        id: u64,
        name: &[u8],
    ) -> Result<Option<AttributeData>> {
        let Some(record) = self.find_record(txn, keys::xattr(id, name))? else {
            return Ok(None);
        };
        let value = apfuse_core::jrec::XattrVal::parse_for(id, &record)
            .ok_or(Error::Malformed("invalid xattr record"))?;
        Ok(Some(match value.stream() {
            Some((stream, ds)) => AttributeData::Stream(stream, ds.size.get()),
            None => AttributeData::Inline(value.data.to_vec()),
        }))
    }

    #[cfg(feature = "rw")]
    fn compressed_attribute(
        &self,
        txn: &Transaction,
        id: u64,
    ) -> Result<(crate::decmpfs::Compressed, AttributeData)> {
        let attr = self
            .xattr_storage(txn, id, crate::decmpfs::XATTR)?
            .ok_or(Error::Malformed(
                "compressed inode has no decmpfs attribute",
            ))?;
        let mut raw = [0; apfuse_compress::format::HEADER_LEN];
        attr.read(self, txn, 0, &mut raw)?;
        let header =
            crate::decmpfs::parse(&raw).ok_or(Error::Malformed("invalid decmpfs header"))?;
        Ok((header, attr))
    }

    #[cfg(feature = "rw")]
    fn compression_fork(
        &self,
        txn: &Transaction,
        id: u64,
        header: &crate::decmpfs::Compressed,
    ) -> Result<AttributeData> {
        let fork = self
            .xattr_storage(txn, id, crate::decmpfs::RESOURCE_FORK)?
            .ok_or(Error::Malformed("missing compressed resource fork"))?;
        let dedicated = apfuse_compress::format::dedicated_fork(header, fork.len(), |off, buf| {
            fork.read(self, txn, off, buf)
        })
        .map_err(crate::decmpfs::fork_error)?;
        if !dedicated {
            return Err(Error::Unsupported {
                feature: "replacing a mixed or unsupported resource fork",
                bits: header.kind() as u64,
            });
        }
        Ok(fork)
    }

    #[cfg(feature = "rw")]
    // Check the target before changing compression attributes, detaching a
    // shared stream or claiming blocks. Direct callers can supply any inode.
    fn read_regular_inode(
        &self,
        txn: &Transaction,
        id: u64,
    ) -> Result<(apfuse_core::jrec::InodeVal<'static>, Vec<u8>)> {
        let (inode, fields) = self.read_inode(txn, id)?;
        if !inode.is_reg() {
            return Err(Error::NotPermitted);
        }
        Ok((inode, fields))
    }

    /// Give a new, empty file its contents in the form macOS stores its own
    /// system files: `fork` holds the compressed data and becomes the
    /// resource fork, `header` is the decmpfs header that describes it.
    ///
    /// `read(at, buf)` supplies `fork_len` bytes in order. The caller answers
    /// for the fork's layout, so it must read the file back.
    #[cfg(feature = "rw")]
    pub fn store_compressed(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        header: &[u8; apfuse_compress::format::HEADER_LEN],
        fork_len: u64,
        mut read: impl FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<()> {
        use crate::decmpfs::{RESOURCE_FORK, XATTR, parse};

        let c = parse(header).ok_or(Error::Malformed("invalid decmpfs header"))?;
        if !c.in_fork() || !c.readable() || c.size == 0 || c.size > MAX_FILE_SIZE || fork_len == 0 {
            return Err(Error::Invalid("compressed contents"));
        }
        let (val, blob) = self.read_regular_inode(txn, id)?;
        if Fields::parse(&blob)?.stream().is_some_and(|st| st.size != 0)
            || val.bsd_flags & UF_COMPRESSED != 0
            || self.xattr_layout(txn, id, RESOURCE_FORK)?.is_some()
            || self.xattr_layout(txn, id, XATTR)?.is_some()
        {
            return Err(Error::Invalid("compressed contents need a new file"));
        }
        let bs = txn.block_size();
        let mut buf = vec![0u8; (1usize << 20).next_multiple_of(bs)];
        self.set_xattr_stream(txn, id, RESOURCE_FORK, fork_len, |_, cipher, txn, first, paddr, blocks| {
            let mut done = 0;
            while done < blocks {
                let n = (blocks - done).min((buf.len() / bs) as u64);
                let at = (first + done) * bs as u64;
                let piece = &mut buf[..n as usize * bs];
                let have = (fork_len - at).min(piece.len() as u64) as usize;
                read(at, &mut piece[..have])?;
                piece[have..].fill(0);
                cipher.write(txn, paddr + done, first + done, piece)?;
                done += n;
            }
            Ok(())
        })?;
        self.set_xattr(txn, id, XATTR, header, 0)?;
        let (mut val, blob) = self.read_inode(txn, id)?;
        val.bsd_flags |= UF_COMPRESSED;
        val.internal_flags |= inode_flag::HAS_UNCOMPRESSED_SIZE;
        val.uncompressed_size = c.size;
        self.put_inode(txn, id, &val, &blob)
    }

    /// Write a new streamed attribute from a producer of allocated runs.
    #[cfg(feature = "rw")]
    fn set_xattr_stream(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        name: &[u8],
        len: u64,
        mut fill: impl FnMut(&Self, &DataCipher, &mut Transaction, u64, u64, u64) -> Result<()>,
    ) -> Result<()> {
        let stream_id = self.take_catalog_ids(1, false)?;
        let cipher = self.stream_cipher(txn, &mut Stream::default(), NEW_FILE_PROTECTION_CLASS)?;
        let stream = self.allocate_stream(txn, stream_id, len, &cipher, |w, txn, first, paddr, blocks| {
            fill(w, &cipher, txn, first, paddr, blocks)
        })?;
        self.link_xattr_stream(txn, id, name, stream_id, &stream)
    }

    /// Maximum uncompressed file size accepted by synchronous [`Self::compress_file`].
    ///
    /// Keeping the bound at 256 MiB caps the `decmpfs` chunk offset table at
    /// 4,096 chunks (~16 KiB) and prevents huge sparse files from exhausting
    /// kernel memory or stalling under `inode_lock` / `GFP_NOFS`.
    #[cfg(feature = "rw")]
    pub const MAX_COMPRESS_FILE_SIZE: u64 = 256 << 20;

    /// Compress an ordinary regular file into APFS `decmpfs` LZVN form:
    /// inline type 7 when the entire file fits within one 64 KiB chunk and the
    /// 3802-byte `com.apple.decmpfs` inline limit, or resource-fork type 8
    /// otherwise.
    ///
    /// Refuses to overwrite or hide an existing `com.apple.ResourceFork`
    /// attribute (`Error::Exists`), refuses per-file-keyed files
    /// (`Error::Unsupported`) because `decmpfs` and `com.apple.ResourceFork`
    /// do not carry per-file encryption keys, refuses files larger than
    /// [`Self::MAX_COMPRESS_FILE_SIZE`] (`Error::Invalid`), and leaves
    /// already-compressed or zero-length files unchanged.
    #[cfg(feature = "rw")]
    pub fn compress_file(&mut self, txn: &mut Transaction, id: u64) -> Result<()> {
        use crate::decmpfs::{RESOURCE_FORK, XATTR};
        use apfuse_compress::format::{
            CHUNK, HEADER_LEN, MAX_INLINE_WRITE, compress_lzvn_chunk, encode_header,
        };
        use apfuse_compress::lzvn::CompressWorkspace;

        txn.select_volume_space(&self.sb)?;
        let (val, blob) = self.read_regular_inode(txn, id)?;
        Self::refuse_key_upgrade(&val)?;
        let fields = Fields::parse(&blob)?;
        let st = checked_stream(&fields)?;
        if val.bsd_flags & UF_COMPRESSED != 0 && st.size == 0 {
            return Ok(());
        }
        if self.file_keys() {
            let mut has_file_key = Self::is_file_crypto_id(st.crypto);
            if !has_file_key {
                self.walk_extents(txn, val.private_id, 0, |e| {
                    if !e.is_hole()
                        && e.flags & apfuse_core::jrec::FEXT_CRYPTO_FLAG == 0
                        && Self::is_file_crypto_id(e.crypto)
                    {
                        has_file_key = true;
                        return false;
                    }
                    true
                })?;
            }
            if has_file_key {
                return Err(Error::Unsupported {
                    feature: "compressing a file with its own encryption key",
                    bits: 0,
                });
            }
        }
        if st.size == 0 {
            return Ok(());
        }
        if self.xattr_layout(txn, id, RESOURCE_FORK)?.is_some() {
            return Err(Error::Exists);
        }

        let size = st.size;
        if size > Self::MAX_COMPRESS_FILE_SIZE {
            return Err(Error::Invalid("file too large to compress"));
        }
        let old_stream = val.private_id;
        let nchunks = size.div_ceil(CHUNK as u64);
        let table_bytes = nchunks
            .checked_add(1)
            .and_then(|n| n.checked_mul(4))
            .filter(|&b| b <= u32::MAX as u64)
            .ok_or(Error::Invalid("file too large to compress"))?;

        let bs = txn.block_size();
        let mut ws = CompressWorkspace::try_new()
            .map_err(|_| Error::Invalid("out of memory compressing file"))?;
        let chunk_buf_len = size.min(CHUNK as u64) as usize;
        let mut plain = Vec::new();
        plain
            .try_reserve_exact(chunk_buf_len)
            .map_err(|_| Error::Invalid("out of memory compressing file"))?;
        plain.resize(chunk_buf_len, 0);
        let mut comp = Vec::new();
        comp.try_reserve_exact(chunk_buf_len + 1)
            .map_err(|_| Error::Invalid("out of memory compressing file"))?;
        comp.resize(chunk_buf_len + 1, 0);

        if size <= CHUNK as u64 {
            if self.reader(txn).read_stream(old_stream, size, 0, &mut plain)? != plain.len() {
                return Err(Error::Malformed("short file stream"));
            }
            let comp_len = compress_lzvn_chunk(&plain, &mut comp, &mut ws);
            if HEADER_LEN + comp_len <= MAX_INLINE_WRITE {
                let mut attr = Vec::with_capacity(HEADER_LEN + comp_len);
                attr.extend_from_slice(&encode_header(7, size));
                attr.extend_from_slice(&comp[..comp_len]);
                self.set_xattr(txn, id, XATTR, &attr, 0)?;
            } else {
                let fork_len = 8u64 + comp_len as u64;
                let blocks = fork_len.div_ceil(bs as u64);
                if !txn.can_afford(blocks + blocks / 64 + 2) {
                    return Err(Error::NoSpace);
                }
                let mut tbl = [0u8; 8];
                tbl[0..4].copy_from_slice(&8u32.to_le_bytes());
                tbl[4..8].copy_from_slice(&(8u32 + comp_len as u32).to_le_bytes());
                let io_len = (fork_len.min(1 << 20) as usize).next_multiple_of(bs);
                let mut io_buf = Vec::new();
                io_buf
                    .try_reserve_exact(io_len)
                    .map_err(|_| Error::Invalid("out of memory compressing file"))?;
                io_buf.resize(io_len, 0);
                let payload = &comp[..comp_len];
                self.set_xattr_stream(
                    txn,
                    id,
                    RESOURCE_FORK,
                    fork_len,
                    |_, cipher, txn, first, paddr, run_blocks| {
                        let mut done = 0;
                        while done < run_blocks {
                            let n = (run_blocks - done).min((io_buf.len() / bs) as u64);
                            let at = (first + done) * bs as u64;
                            let piece = &mut io_buf[..n as usize * bs];
                            let have = (fork_len - at).min(piece.len() as u64) as usize;
                            let mut dst_at = 0usize;
                            let mut cur = at;
                            while dst_at < have {
                                if cur < 8 {
                                    let take = (8 - cur as usize).min(have - dst_at);
                                    piece[dst_at..dst_at + take]
                                        .copy_from_slice(&tbl[cur as usize..cur as usize + take]);
                                    dst_at += take;
                                    cur += take as u64;
                                } else {
                                    let off = (cur - 8) as usize;
                                    let take = (payload.len() - off).min(have - dst_at);
                                    piece[dst_at..dst_at + take]
                                        .copy_from_slice(&payload[off..off + take]);
                                    dst_at += take;
                                    cur += take as u64;
                                }
                            }
                            piece[have..].fill(0);
                            cipher.write(txn, paddr + done, first + done, piece)?;
                            done += n;
                        }
                        Ok(())
                    },
                )?;
                let hdr = encode_header(8, size);
                self.set_xattr(txn, id, XATTR, &hdr, 0)?;
            }
        } else {
            // Two-pass streaming for multi-chunk files so large files stay
            // bounded in memory; files whose compressed chunks fit under
            // CACHE_LIMIT avoid re-reading in pass 2.
            const CACHE_LIMIT: usize = 1 << 20;
            let nchunks_usize = usize::try_from(nchunks)
                .map_err(|_| Error::Invalid("file too large to compress"))?;
            let mut offsets = Vec::new();
            offsets
                .try_reserve_exact(nchunks_usize + 1)
                .map_err(|_| Error::Invalid("out of memory compressing file"))?;
            let mut running = table_bytes;
            offsets.push(running as u32);
            let mut cached: Option<Vec<u8>> = Some(Vec::new());

            for chunk_idx in 0..nchunks {
                let off = chunk_idx * CHUNK as u64;
                let want = (size - off).min(CHUNK as u64) as usize;
                if self
                    .reader(txn)
                    .read_stream(old_stream, size, off, &mut plain[..want])?
                    != want
                {
                    return Err(Error::Malformed("short file stream"));
                }
                let n = compress_lzvn_chunk(&plain[..want], &mut comp, &mut ws);
                running = running
                    .checked_add(n as u64)
                    .filter(|&r| r <= u32::MAX as u64)
                    .ok_or(Error::Invalid("compressed file exceeds decmpfs fork limit"))?;
                offsets.push(running as u32);
                if let Some(ref mut buf) = cached {
                    if buf.len() + n <= CACHE_LIMIT {
                        buf.extend_from_slice(&comp[..n]);
                    } else {
                        cached = None;
                    }
                }
            }

            let fork_len = running;
            let blocks = fork_len.div_ceil(bs as u64);
            if !txn.can_afford(blocks + blocks / 64 + 2) {
                return Err(Error::NoSpace);
            }

            let io_len = (fork_len.min(1 << 20) as usize).next_multiple_of(bs);
            let mut io_buf = Vec::new();
            io_buf
                .try_reserve_exact(io_len)
                .map_err(|_| Error::Invalid("out of memory compressing file"))?;
            io_buf.resize(io_len, 0);
            let mut loaded_chunk: Option<(usize, usize)> = None;
            let mut cursor_chunk = 0usize;

            self.set_xattr_stream(
                txn,
                id,
                RESOURCE_FORK,
                fork_len,
                |w, cipher, txn, first, paddr, run_blocks| {
                    let mut done = 0;
                    while done < run_blocks {
                        let n = (run_blocks - done).min((io_buf.len() / bs) as u64);
                        let at = (first + done) * bs as u64;
                        let piece = &mut io_buf[..n as usize * bs];
                        let have = (fork_len - at).min(piece.len() as u64) as usize;
                        let mut dst_at = 0usize;
                        let mut cur = at;
                        while dst_at < have {
                            if cur < table_bytes {
                                let idx = (cur / 4) as usize;
                                let within = (cur % 4) as usize;
                                let word = offsets[idx].to_le_bytes();
                                let take = (4 - within).min(have - dst_at);
                                piece[dst_at..dst_at + take]
                                    .copy_from_slice(&word[within..within + take]);
                                dst_at += take;
                                cur += take as u64;
                            } else if let Some(ref buf) = cached {
                                let off = (cur - table_bytes) as usize;
                                let take = (buf.len() - off).min(have - dst_at);
                                piece[dst_at..dst_at + take]
                                    .copy_from_slice(&buf[off..off + take]);
                                dst_at += take;
                                cur += take as u64;
                            } else {
                                while cursor_chunk + 1 < offsets.len()
                                    && u64::from(offsets[cursor_chunk + 1]) <= cur
                                {
                                    cursor_chunk += 1;
                                }
                                let cstart = u64::from(offsets[cursor_chunk]);
                                let cend = u64::from(offsets[cursor_chunk + 1]);
                                let expected = (cend - cstart) as usize;
                                if loaded_chunk != Some((cursor_chunk, expected)) {
                                    let file_off = cursor_chunk as u64 * CHUNK as u64;
                                    let want = (size - file_off).min(CHUNK as u64) as usize;
                                    if w.reader(txn).read_stream(
                                        old_stream,
                                        size,
                                        file_off,
                                        &mut plain[..want],
                                    )? != want
                                    {
                                        return Err(Error::Malformed("short file stream"));
                                    }
                                    let got =
                                        compress_lzvn_chunk(&plain[..want], &mut comp, &mut ws);
                                    if got != expected {
                                        return Err(Error::Malformed(
                                            "non-deterministic compressed chunk length",
                                        ));
                                    }
                                    loaded_chunk = Some((cursor_chunk, expected));
                                }
                                let within = (cur - cstart) as usize;
                                let take = (expected - within).min(have - dst_at);
                                piece[dst_at..dst_at + take]
                                    .copy_from_slice(&comp[within..within + take]);
                                dst_at += take;
                                cur += take as u64;
                            }
                        }
                        piece[have..].fill(0);
                        cipher.write(txn, paddr + done, first + done, piece)?;
                        done += n;
                    }
                    Ok(())
                },
            )?;
            let hdr = encode_header(8, size);
            self.set_xattr(txn, id, XATTR, &hdr, 0)?;
        }

        let shared = self.drop_stream(txn, old_stream)?;
        let (mut val, blob) = self.read_inode(txn, id)?;
        let mut fields = Fields::parse(&blob)?;
        let mut empty_stream = Stream::default();
        if self.file_keys() {
            empty_stream.crypto = st.crypto;
        }
        self.name_key_state(&mut empty_stream);
        fields.set_stream(&empty_stream);
        if shared {
            val.private_id = self.take_catalog_ids(1, false)?;
        }
        val.internal_flags &= !inode_flag::IS_SPARSE;
        val.bsd_flags |= UF_COMPRESSED;
        val.internal_flags |= inode_flag::HAS_UNCOMPRESSED_SIZE;
        val.uncompressed_size = size;
        if let Some(now) = self.time {
            val.change_time = now;
        }
        self.put_inode(txn, id, &val, &fields.encode()?)?;
        txn.settle();
        Ok(())
    }

    /// Expand a `decmpfs`-compressed regular file back into an ordinary data
    /// stream, stamping `change_time` when the caller supplied a time.
    #[cfg(feature = "rw")]
    pub fn decompress_file(&mut self, txn: &mut Transaction, id: u64) -> Result<()> {
        self.inflate_compressed(txn, id)?;
        if let Some(now) = self.time {
            let (mut val, blob) = self.read_inode(txn, id)?;
            val.change_time = now;
            self.put_inode(txn, id, &val, &blob)?;
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Truncation to zero only discards the storage used by the compression kind.
    fn discard_compression(&mut self, txn: &mut Transaction, id: u64) -> Result<()> {
        let (val, _) = self.read_regular_inode(txn, id)?;
        if val.bsd_flags & UF_COMPRESSED == 0 {
            return Ok(());
        }
        let (header, _) = self.compressed_attribute(txn, id)?;
        if header.in_fork() {
            self.compression_fork(txn, id, &header)?;
            self.remove_xattr(txn, id, crate::decmpfs::RESOURCE_FORK)?;
        }
        self.remove_xattr(txn, id, crate::decmpfs::XATTR)
            .or_else(|e| matches!(e, Error::NoAttribute).then_some(()).ok_or(e))?;
        let (mut val, blob) = self.read_inode(txn, id)?;
        if val.has_uncompressed_size() {
            val.uncompressed_size = 0;
            val.internal_flags &= !inode_flag::HAS_UNCOMPRESSED_SIZE;
        }
        val.bsd_flags &= !UF_COMPRESSED;
        self.put_inode(txn, id, &val, &blob)?;
        txn.settle();
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Make a file ready for a page cache to write its blocks: expanded, if
    /// macOS compressed it, and reading through a data stream of its own.
    pub fn make_writable(&mut self, txn: &mut Transaction, id: u64) -> Result<()> {
        self.inflate_compressed(txn, id)?;
        let (inode, _) = self.read_inode(txn, id)?;
        self.unshare_stream(txn, id, inode.private_id).map(|_| ())
    }

    /// Apply Linux create/replace conditions before an attribute operation
    /// can expand compressed data or allocate a new value stream.
    #[cfg(feature = "rw")]
    pub fn set_linux_xattr(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        name: &[u8],
        value: &[u8],
        flags: u32,
    ) -> Result<()> {
        txn.select_volume_space(&self.sb)?;
        if crate::decmpfs::holds_contents(name) && self.reader(txn).is_compressed(id)? {
            let (header, _) = self.compressed_attribute(txn, id)?;
            if flags != 0 {
                // Conversion removes decmpfs and its dedicated resource fork.
                // A separate user fork on an inline-compressed file survives.
                let retained = name == crate::decmpfs::RESOURCE_FORK
                    && !header.in_fork()
                    && self.xattr_layout(txn, id, name)?.is_some();
                apfuse_core::xattr_stream::check_set_flags(flags, retained)?;
            }
            if header.readable() && header.size <= MAX_FILE_SIZE {
                let streamed = apfuse_core::xattr_stream::requires_stream(
                    name, value.len(), apfuse_core::xattr_stream::MAX_EMBEDDED_SIZE,
                );
                let blocks = apfuse_core::xattr_stream::data_blocks(
                    header.size, value.len() as u64, streamed, txn.block_size() as u64,
                ).ok_or(Error::Invalid("attribute allocation"))?;
                if !txn.can_afford(blocks + blocks / 64 + 1) {
                    return Err(Error::NoSpace);
                }
            }
            self.inflate_compressed(txn, id)?;
        }
        self.set_xattr_if(txn, id, name, value, 0, flags)
    }

    #[cfg(feature = "rw")]
    fn inflate_compressed(&mut self, txn: &mut Transaction, id: u64) -> Result<()> {
        self.convert_compressed(txn, id, false)
    }

    #[cfg(feature = "rw")]
    fn convert_compressed(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        make_hole: bool,
    ) -> Result<()> {
        txn.select_volume_space(&self.sb)?;
        use crate::decmpfs;

        let (val, blob) = self.read_regular_inode(txn, id)?;
        let previous = Fields::parse(&blob)?.stream();
        if previous.is_some_and(|st| st.size != 0) || val.bsd_flags & UF_COMPRESSED == 0 {
            return Ok(());
        }
        let (header, attr) = self.compressed_attribute(txn, id)?;
        if !header.readable() {
            // Refusing is the only honest answer: the bytes are there and this
            // driver cannot read them, so it must not write over them either.
            return Err(Error::Unsupported {
                feature: "writing a file in this compression format",
                bits: header.kind() as u64,
            });
        }
        if header.size > MAX_FILE_SIZE {
            return Err(Error::Malformed("compressed file too large"));
        }
        if header.size == 0 {
            return self.discard_compression(txn, id);
        }
        // A whole-file punch still validates ownership of the compression
        // fork before replacing the stream, but needs no decoded data blocks.
        let source = if header.in_fork() {
            self.compression_fork(txn, id, &header)?
        } else {
            attr
        };
        let bs = txn.block_size();
        let stream = self.take_catalog_ids(1, false)?;
        // Compression moves the bytes out of the data stream, but the
        // empty descriptor can still own a file key. Carry just its key
        // into the replacement, including when it starts as a hole.
        let mut replacement = Stream::default();
        if self.file_keys() {
            replacement.crypto = previous.map_or(0, |st| st.crypto);
        }
        let st = if make_hole {
            let mut st = replacement;
            st.size = header.size;
            self.name_key_state(&mut st);
            self.put_hole(
                txn,
                stream,
                0,
                header.size.next_multiple_of(bs as u64),
                &mut st,
            )?;
            st
        } else {
            let mut pieces = decmpfs::Pieces::default();
            let mut block = vec![0u8; decmpfs::CHUNK];
            let class = match val.default_protection_class {
                0 => NEW_FILE_PROTECTION_CLASS,
                class => class,
            };
            let cipher = self.stream_cipher(txn, &mut replacement, class)?;
            self.allocate_stream(txn, stream, header.size, &cipher, |w, txn, first, phys, blocks| {
                let mut off = first * bs as u64;
                let mut paddr = phys;
                let mut left = blocks;
                while left != 0 {
                    let nblocks = left.min((block.len() / bs) as u64);
                    let n = nblocks as usize * bs;
                    let got =
                        pieces.read(&header, source.len(), off, &mut block[..n], |at, dst| {
                            source.read(w, txn, at, dst)
                        })?;
                    if got == 0 {
                        return Err(Error::Malformed("short decoded stream"));
                    }
                    block[got..n].fill(0);
                    cipher.write(txn, paddr, off / bs as u64, &block[..n])?;
                    left -= nblocks;
                    paddr += nblocks;
                    off += n as u64;
                }
                Ok(())
            })?
        };
        self.put_dstream_id(txn, stream, 1)?;
        self.drop_stream(txn, val.private_id)?;
        if header.in_fork() {
            self.remove_xattr(txn, id, decmpfs::RESOURCE_FORK)?;
        }
        self.remove_xattr(txn, id, decmpfs::XATTR)?;
        let (mut val, blob) = self.read_inode(txn, id)?;
        let mut fields = Fields::parse(&blob)?;
        let old_crypto = fields
            .get(ino_ext::DSTREAM)
            .and_then(pod::get::<apfuse_core::jrec::JDstream>)
            .map_or(0, |ds| ds.default_crypto_id.get());
        fields.set_stream(&st);
        if self.file_keys() && Self::is_file_crypto_id(st.crypto) {
            if val.default_protection_class == 0 {
                val.default_protection_class = NEW_FILE_PROTECTION_CLASS;
            }
            val.internal_flags |= inode_flag::PROT_CLASS_EXPLICIT;
        }
        if old_crypto != st.crypto {
            self.release_crypto_state(txn, old_crypto)?;
        }
        val.private_id = stream;
        if val.has_uncompressed_size() {
            val.uncompressed_size = 0;
            val.internal_flags &= !inode_flag::HAS_UNCOMPRESSED_SIZE;
        }
        val.internal_flags &= !inode_flag::IS_SPARSE;
        if st.sparse != 0 {
            val.internal_flags |= inode_flag::IS_SPARSE;
        }
        val.bsd_flags &= !UF_COMPRESSED;
        self.put_inode(txn, id, &val, &fields.encode()?)?;
        // An expanded file is a whole file, whether or not the write that
        // wanted it expanded can go ahead.
        txn.settle();
        Ok(())
    }

    #[cfg(feature = "rw")]
    fn reference_count(record: Option<&[u8]>) -> Result<u32> {
        let Some(record) = record else {
            return Ok(1);
        };
        record
            .try_into()
            .ok()
            .map(u32::from_le_bytes)
            .filter(|&n| n != 0)
            .ok_or(Error::Malformed("invalid stream reference count"))
    }

    /// How many inodes read through a data stream.
    #[cfg(feature = "rw")]
    fn stream_refcnt(&self, txn: &Transaction, stream: u64) -> Result<u32> {
        let key = pod::as_bytes(&JKey::new(stream, RecType::DSTREAM_ID)).to_vec();
        let record = self.find_record(txn, self.record_cmp(key))?;
        Self::reference_count(record.as_deref())
    }

    #[cfg(feature = "rw")]
    /// Whether one inode alone reads `stream`, in the published checkpoint as
    /// well as in this transaction.
    fn owns_stream(&self, txn: &Transaction, stream: u64) -> Result<bool> {
        let record = stream & apfuse_core::jrec::OBJ_ID_MASK;
        Ok(!self.unshared_streams.contains(&record) && self.stream_refcnt(txn, stream)? == 1)
    }

    #[cfg(feature = "rw")]
    /// Remember that `stream` lost a reader in this transaction. Kept by the
    /// identifier its record is stored under, which leaves out the top bits.
    fn note_unshared_stream(&mut self, stream: u64) {
        self.unshared_streams
            .insert(stream & apfuse_core::jrec::OBJ_ID_MASK);
    }

    #[cfg(feature = "rw")]
    /// Whether publishing this transaction makes more blocks rewritable in
    /// place: some lost a sharer that the published checkpoint still has.
    pub(crate) fn has_unshared(&self) -> bool {
        !self.unshared_blocks.is_empty() || !self.unshared_streams.is_empty()
    }

    #[cfg(feature = "rw")]
    /// Take another inode reference to an existing data stream.
    pub(crate) fn retain_stream(&mut self, txn: &mut Transaction, stream: u64) -> Result<()> {
        let users = self.stream_refcnt(txn, stream)?;
        let next = users
            .checked_add(1)
            .filter(|_| users != 0)
            .ok_or(Error::Malformed("invalid shared stream count"))?;
        self.put_dstream_id(txn, stream, next)
    }

    #[cfg(feature = "rw")]
    /// Give an inode a stream of its own before it changes one it shares.
    ///
    /// A file macOS cloned is two inodes reading one stream, counted by its
    /// `DSTREAM_ID` record; the blocks are shared, and so are the extent
    /// records that name them. Writing through one of those inodes has to
    /// leave the other reading what it read before, so the first change makes
    /// a copy of the extent map — the blocks stay shared, with a reference
    /// each — and the inode goes on through that.
    ///
    /// Returns the stream to use, which is the one passed in when nothing else
    /// was reading it.
    pub(crate) fn unshare_stream(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        stream: u64,
    ) -> Result<u64> {
        let refcnt = self.stream_refcnt(txn, stream)?;
        if refcnt <= 1 {
            return Ok(stream);
        }
        let mine = self.take_catalog_ids(1, false)?;
        self.clone_stream(txn, stream, mine)?;
        if let Some(runs) = self.prealloc.get(&stream).cloned() {
            self.prealloc.insert(mine, runs);
        }
        self.put_dstream_id(txn, mine, 1)?;
        self.put_dstream_id(txn, stream, refcnt - 1)?;
        self.note_unshared_stream(stream);

        let (mut val, xfields) = self.read_inode(txn, id)?;
        val.private_id = mine;
        self.put_inode(txn, id, &val, &xfields)?;
        // A stream of its own is a state the volume can be left in, whatever
        // the operation that asked for it goes on to do — or fail to do.
        txn.settle();
        Ok(mine)
    }

    #[cfg(feature = "rw")]
    pub(crate) fn put_dstream_id(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        refcnt: u32,
    ) -> Result<()> {
        let key = pod::as_bytes(&JKey::new(id, RecType::DSTREAM_ID)).to_vec();
        let val = JDstreamIdVal {
            refcnt: U32::new(refcnt),
        };
        let cmp = self.record_cmp(key.clone());
        self.edit_fs_tree(txn, &key, Edit::Put(pod::as_bytes(&val)), cmp)
    }

    /// Set a file's length, freeing or reserving what that implies.
    #[cfg(feature = "rw")]
    pub fn truncate(&mut self, txn: &mut Transaction, id: u64, size: u64) -> Result<()> {
        let _ = self.truncate_inner(txn, id, size, false)?;
        Ok(())
    }

    /// Shrink or grow a file, stopping after a bounded batch of extent-reference
    /// edits so large fragmented truncations can checkpoint and drain the free
    /// queue. Returns `Ok(true)` once the file has reached `size`, or `Ok(false)`
    /// when more tail extents remain to be retired.
    #[cfg(feature = "rw")]
    pub fn truncate_batch(&mut self, txn: &mut Transaction, id: u64, size: u64) -> Result<bool> {
        self.truncate_inner(txn, id, size, true)
    }

    #[cfg(feature = "rw")]
    fn truncate_inner(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        size: u64,
        batch: bool,
    ) -> Result<bool> {
        txn.select_volume_space(&self.sb)?;
        if size > MAX_FILE_SIZE {
            return Err(Error::Invalid("truncate length"));
        }
        let (inode, _) = self.read_inode(txn, id)?;
        Self::refuse_key_upgrade(&inode)?;
        // Cutting a compressed file to nothing throws its contents away, which
        // is the one thing that does not need them expanded first — and a file
        // too large to expand in one go can still be emptied, as it can on
        // macOS. `open(O_TRUNC)` and `cp` over one both come through here.
        if size == 0 {
            self.discard_compression(txn, id)?;
        }
        // Otherwise, as in `write_at`: the real contents have to be there, or
        // a compressed file's bytes stay readable behind a shorter length.
        self.inflate_compressed(txn, id)?;
        let bs = txn.block_size() as u64;
        // A stream something else is also reading is copied before it is
        // changed, so the other reader goes on reading what it read.
        let stream = {
            let (inode, _) = self.read_inode(txn, id)?;
            self.unshare_stream(txn, id, inode.private_id)?
        };
        let (mut inode, blob) = self.read_inode(txn, id)?;
        let mut fields = Fields::parse(&blob)?;
        let had_stream = fields.get(ino_ext::DSTREAM).is_some();
        let mut st = checked_stream(&fields)?;
        self.name_key_state(&mut st);
        let new_end = size.next_multiple_of(bs);
        let has_tail = if st.alloced == 0 {
            false
        } else {
            let mut last_end = 0u64;
            self.walk_extents(txn, stream, u64::MAX, |e| {
                last_end = e.end();
                false
            })?;
            last_end > new_end
        };
        if st.size == size && !has_tail {
            return Ok(true);
        }

        let mut done = true;
        if size <= st.size {
            // Everything past the new end goes, including any record that
            // reaches beyond the old size: a stream can be longer than its
            // file, and what a shrink leaves behind a later grow would bury.
            // Update `st.size` immediately on the first batch so a crash or
            // concurrent snapshot never observes an intermediate length.
            if batch {
                let (more, _) = self.shrink_stream_batch(txn, stream, new_end, &mut st, 128)?;
                done = !more;
            } else {
                self.cut_extents(txn, stream, new_end, u64::MAX, &mut st)?;
            }
            st.size = size;
        } else {
            // Growing leaves a hole, but only over whole blocks: the tail of
            // the block the file ended in is cleared instead. What is already
            // recorded past the end goes first, since clearing it is the part
            // that may still be refused for want of room.
            let to = size.next_multiple_of(bs);
            if to > st.size.next_multiple_of(bs)
                && self.zero_stale_gap(txn, id, stream, st.size.next_multiple_of(bs), to)?
            {
                let (again, blob) = self.read_inode(txn, id)?;
                inode = again;
                fields = Fields::parse(&blob)?;
                st = fields.stream().unwrap_or_default();
                self.name_key_state(&mut st);
            }
            self.pad_tail(txn, id, size)?;
            let (_, blob) = self.read_inode(txn, id)?;
            fields = Fields::parse(&blob)?;
            st = fields.stream().unwrap_or_default();
            self.name_key_state(&mut st);
            let from = st.size.next_multiple_of(bs);
            if to > from {
                self.punch_gap(txn, stream, from, to, &mut st)?;
            }
            st.size = size;
            self.forget_prealloc(stream, 0, size.div_ceil(bs));
        }

        fields.set_stream(&st);
        if st.sparse > 0 {
            inode.internal_flags |= inode_flag::IS_SPARSE;
        } else {
            inode.internal_flags &= !inode_flag::IS_SPARSE;
        }
        let stamp = self.now();
        inode.mod_time = stamp;
        inode.change_time = stamp;
        self.put_inode(txn, id, &inode, &fields.encode()?)?;
        if !had_stream {
            self.put_dstream_id(txn, stream, 1)?;
        }
        Ok(done)
    }

    /// Peel off at most `max_steps` physical extent-reference spans (or until
    /// free-queue pressure) from the tail of `stream` down to `target_end`.
    /// Returns `(more_remaining, remaining_end)`.
    #[cfg(feature = "rw")]
    pub(crate) fn shrink_stream_batch(
        &mut self,
        txn: &mut Transaction,
        stream: u64,
        target_end: u64,
        st: &mut Stream,
        max_steps: usize,
    ) -> Result<(bool, u64)> {
        let bs = txn.block_size() as u64;
        let mut steps = 0usize;
        while steps == 0 || (steps < max_steps && !txn.queue_pressure()) {
            let mut last = None;
            self.walk_extents(txn, stream, u64::MAX, |e| {
                last = Some(e);
                false
            })?;
            let Some(mut e) = last else {
                self.forget_prealloc(stream, target_end / bs, u64::MAX);
                return Ok((false, 0));
            };
            if e.end() <= target_end {
                self.forget_prealloc(stream, target_end / bs, u64::MAX);
                return Ok((false, e.end()));
            }
            let floor = e.logical.max(target_end);
            if e.is_hole() {
                let removed = e.end() - floor;
                if floor == e.logical {
                    self.remove_extent(txn, stream, e.logical)?;
                } else {
                    e.len = floor - e.logical;
                    self.put_extent(txn, stream, &e)?;
                }
                st.alloced = st.alloced.saturating_sub(removed);
                st.sparse = st.sparse.saturating_sub(removed);
                steps += 1;
            } else {
                let min_blocks = (floor - e.logical) / bs;
                let orig_blocks = e.len / bs;
                let mut cur_blocks = orig_blocks;
                while cur_blocks > min_blocks
                    && (steps == 0 || (steps < max_steps && !txn.queue_pressure()))
                {
                    let start_phys = e.phys + min_blocks;
                    let end_phys = e.phys + cur_blocks;
                    let last_phys = end_phys - 1;
                    let preceding = self.pext_preceding(txn, last_phys)?;
                    let take_start = match preceding {
                        Some(p) if last_phys < p.start + p.len => p.start.max(start_phys),
                        Some(p) => {
                            if !self.retains_snapshots() {
                                return Err(Error::Malformed("blocks have no extent reference"));
                            }
                            (p.start + p.len).max(start_phys)
                        }
                        None => {
                            if !self.retains_snapshots() {
                                return Err(Error::Malformed("blocks have no extent reference"));
                            }
                            start_phys
                        }
                    };
                    let take_blocks = end_phys - take_start;
                    self.pext_release(txn, take_start, take_blocks)?;
                    cur_blocks -= take_blocks;
                    steps += 1;
                }
                let removed = (orig_blocks - cur_blocks) * bs;
                if cur_blocks == 0 {
                    self.remove_extent(txn, stream, e.logical)?;
                } else {
                    e.len = cur_blocks * bs;
                    self.put_extent(txn, stream, &e)?;
                }
                st.alloced = st.alloced.saturating_sub(removed);
            }
        }
        let mut last = None;
        self.walk_extents(txn, stream, u64::MAX, |e| {
            last = Some(e);
            false
        })?;
        let remaining_end = last.map_or(0, |e| e.end());
        self.forget_prealloc(stream, remaining_end.max(target_end) / bs, u64::MAX);
        Ok((remaining_end > target_end, remaining_end))
    }

    /// Retire one bounded batch of tail extents from a regular inode whose
    /// stream is exclusively owned, leaving the inode accounting consistent
    /// for checkpointing. Returns `Ok(true)` if extents still remain.
    #[cfg(feature = "rw")]
    pub(crate) fn drain_orphan_stream_batch(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        max_steps: usize,
    ) -> Result<bool> {
        txn.select_volume_space(&self.sb)?;
        let (mut inode, blob) = self.read_inode(txn, id)?;
        if !inode.is_reg() || inode.bsd_flags & UF_COMPRESSED != 0 {
            return Ok(false);
        }
        let stream = inode.private_id;
        if self.stream_refcnt(txn, stream)? > 1 {
            return Ok(false);
        }
        let mut fields = Fields::parse(&blob)?;
        if fields.get(ino_ext::DSTREAM).is_none() {
            return Ok(false);
        }
        let mut st = checked_stream(&fields)?;
        self.name_key_state(&mut st);
        let (more, remaining_end) = self.shrink_stream_batch(txn, stream, 0, &mut st, max_steps)?;
        if more {
            st.size = st.size.min(remaining_end);
            self.store_stream(txn, id, &mut inode, &mut fields, &st)?;
        }
        Ok(more)
    }

    #[cfg(feature = "rw")]
    /// Take every extent out of `[from, to)` of a stream, keeping what they
    /// hold outside it and giving up their blocks inside it. Both ends are
    /// whole blocks.
    fn cut_extents(
        &mut self,
        txn: &mut Transaction,
        stream: u64,
        from: u64,
        to: u64,
        st: &mut Stream,
    ) -> Result<()> {
        let bs = txn.block_size() as u64;
        // Owned, so the walk is over before the tree is edited.
        let doomed = self.extents_in(txn, stream, from, to)?;
        for e in &doomed {
            if e.end() > to {
                let skipped = (to - e.logical) / bs;
                self.put_extent(
                    txn,
                    stream,
                    &FileExtent {
                        logical: to,
                        len: e.end() - to,
                        phys: if e.is_hole() { 0 } else { e.phys + skipped },
                        crypto: shift_crypto(e.crypto, e.flags, skipped),
                        ..*e
                    },
                )?;
            }
            if e.logical < from {
                self.put_extent(
                    txn,
                    stream,
                    &FileExtent {
                        logical: e.logical,
                        len: from - e.logical,
                        ..*e
                    },
                )?;
            } else {
                self.remove_extent(txn, stream, e.logical)?;
            }
            let (lo, hi) = (e.logical.max(from), e.end().min(to));
            st.alloced = st.alloced.saturating_sub(hi - lo);
            if e.is_hole() {
                st.sparse = st.sparse.saturating_sub(hi - lo);
            } else {
                self.pext_release(txn, e.phys + (lo - e.logical) / bs, (hi - lo) / bs)?;
            }
        }
        let end_blk = if to == u64::MAX {
            u64::MAX
        } else {
            to.div_ceil(bs)
        };
        self.forget_prealloc(stream, from / bs, end_blk);
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Clear only the subranges of `[from, to)` that were NOT explicitly
    /// zero-initialized by this session's `KEEP_SIZE` preallocation.
    ///
    /// Known-zero `KEEP_SIZE` extents stay intact without disk reads or
    /// allocations (so concurrent in-place writeback into them cannot race
    /// with gap clearing, and full-volume writeback completion cannot fail
    /// with `NoSpace`). Unknown post-EOF extents (such as macOS
    /// `F_PREALLOCATE` leftovers from before this mount) are cut and replaced
    /// with holes, releasing their blocks rather than allocating new ones.
    fn clear_unknown_gap(
        &mut self,
        txn: &mut Transaction,
        stream: u64,
        from: u64,
        to: u64,
        st: &mut Stream,
    ) -> Result<()> {
        if to <= from {
            return Ok(());
        }
        let bs = txn.block_size() as u64;
        let hi = to / bs;
        let mut at = from / bs;
        while at < hi {
            let (known_zero, run) = self.prealloc_span(stream, at, hi);
            if !known_zero {
                self.clear_gap(txn, stream, at * bs, (at + run) * bs, st)?;
            }
            at += run;
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Make `[from, to)` of a stream, whole blocks past the end of its file, a
    /// hole the file is about to grow over.
    ///
    /// Whatever is recorded there already was never part of the file: a
    /// stream can reach past its end, and macOS preallocates that way. Its
    /// blocks are given up rather than cleared, so growing a file writes
    /// nothing.
    fn clear_gap(
        &mut self,
        txn: &mut Transaction,
        stream: u64,
        from: u64,
        to: u64,
        st: &mut Stream,
    ) -> Result<()> {
        if to <= from {
            return Ok(());
        }
        self.cut_extents(txn, stream, from, to, st)?;
        self.put_hole(txn, stream, from, to, st)
    }

    #[cfg(feature = "rw")]
    /// Set a file's length and nothing else, for a kernel whose page cache
    /// holds the file's bytes.
    ///
    /// Unlike [`truncate`](Self::truncate) this writes no data: the page cache
    /// clears the tail of the block the file ends in. Shrinking gives up the
    /// blocks past the new end; growing leaves a hole.
    pub fn set_length(&mut self, txn: &mut Transaction, id: u64, size: u64) -> Result<()> {
        let _ = self.set_length_inner(txn, id, size, false)?;
        Ok(())
    }

    /// Bounded variant of [`set_length`](Self::set_length) that shrinks tail
    /// extents in checkpointable batches. Returns `Ok(true)` once `size` is
    /// reached, or `Ok(false)` when more extents past `size` remain.
    #[cfg(feature = "rw")]
    pub fn set_length_batch(&mut self, txn: &mut Transaction, id: u64, size: u64) -> Result<bool> {
        self.set_length_inner(txn, id, size, true)
    }

    #[cfg(feature = "rw")]
    fn set_length_inner(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        size: u64,
        batch: bool,
    ) -> Result<bool> {
        txn.select_volume_space(&self.sb)?;
        if size > MAX_FILE_SIZE {
            return Err(Error::Invalid("truncate length"));
        }
        // As in `truncate`: emptying a compressed file throws its contents
        // away, and any other length needs them expanded first.
        if size == 0 {
            self.discard_compression(txn, id)?;
        }
        self.inflate_compressed(txn, id)?;
        let bs = txn.block_size() as u64;
        let stream = {
            let (inode, _) = self.read_inode(txn, id)?;
            self.unshare_stream(txn, id, inode.private_id)?
        };
        let (mut inode, blob) = self.read_inode(txn, id)?;
        let mut fields = Fields::parse(&blob)?;
        let had_stream = fields.get(ino_ext::DSTREAM).is_some();
        let mut st = checked_stream(&fields)?;
        self.name_key_state(&mut st);
        let (old_end, new_end) = (st.size.next_multiple_of(bs), size.next_multiple_of(bs));
        let has_tail = if st.alloced == 0 {
            false
        } else {
            let mut last_end = 0u64;
            self.walk_extents(txn, stream, u64::MAX, |e| {
                last_end = e.end();
                false
            })?;
            last_end > new_end
        };
        if st.size == size && !has_tail {
            return Ok(true);
        }
        let mut done = true;
        if size <= st.size {
            if batch {
                let (more, _) = self.shrink_stream_batch(txn, stream, new_end, &mut st, 128)?;
                if !more {
                    self.forget_prealloc(stream, new_end / bs, u64::MAX);
                }
                done = !more;
            } else {
                self.cut_extents(txn, stream, new_end, u64::MAX, &mut st)?;
            }
            st.size = size;
        } else {
            self.clear_unknown_gap(txn, stream, old_end, new_end, &mut st)?;
            st.size = size;
            self.forget_prealloc(stream, 0, size.div_ceil(bs));
        }
        self.store_stream(txn, id, &mut inode, &mut fields, &st)?;
        if !had_stream {
            self.put_dstream_id(txn, stream, 1)?;
        }
        Ok(done)
    }

    #[cfg(feature = "rw")]
    /// Write an inode's stream back with the record that carries it.
    fn store_stream(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        inode: &mut apfuse_core::jrec::InodeVal<'_>,
        fields: &mut Fields,
        st: &Stream,
    ) -> Result<()> {
        fields.set_stream(st);
        if st.sparse > 0 {
            inode.internal_flags |= inode_flag::IS_SPARSE;
        } else {
            inode.internal_flags &= !inode_flag::IS_SPARSE;
        }
        self.put_inode(txn, id, inode, &fields.encode()?)
    }

    #[cfg(feature = "rw")]
    /// Where the page cache is to write dirty blocks of file `id`, starting
    /// at logical block `first` and running for at most `count` blocks.
    ///
    /// A block of the file's that nothing else references — no clone, no
    /// snapshot — is written again where it lies, as ext4 and XFS do:
    /// whichever checkpoint first named it, the tree goes on naming the same
    /// block, and only the bytes change. Every structure stays as APFS
    /// defines it; whether macOS does the same is what
    /// `harness/macos/oracle.pl` measures. A
    /// shared block, any block of a volume with snapshots, and a hole are
    /// copied on write, to blocks held for the purpose: see
    /// [`Transaction::hold`]. The answer runs as far as one of the two does,
    /// and as far as one run of held blocks reaches; the caller asks again
    /// for the rest.
    ///
    /// A write that has not been made durable may therefore reach a block a
    /// published checkpoint names, which is the guarantee POSIX gives for
    /// data and the one the crash suite holds the module to: a block written
    /// since the last fsync holds the old bytes or the new.
    pub fn writeback_target(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        first: u64,
        count: u64,
    ) -> Result<Target> {
        let bs = txn.block_size() as u64;
        let (inode, blob) = self.read_regular_inode(txn, id)?;
        Self::refuse_key_upgrade(&inode)?;
        let stream = inode.private_id;
        let fields = Fields::parse(&blob)?;
        let st = checked_stream(&fields)?;
        // Only blocks within the recorded size or explicitly zero-initialized
        // by this session's `KEEP_SIZE` preallocation may be rewritten in place.
        let end = st.size.div_ceil(bs);
        let exclusive = !self.retains_snapshots() && self.owns_stream(txn, stream)?;
        // Copy up to the first block that may be rewritten in place.
        let mut copy = count;
        let extents = if exclusive {
            self.extents_in(txn, stream, first * bs, (first + count) * bs)?
        } else {
            Vec::new()
        };
        'search: for e in extents.iter().filter(|e| !e.is_hole()) {
            let base = e.logical / bs;
            let hi = (e.end() / bs).min(first + count);
            let mut at = base.max(first);
            while at < hi {
                let sub_hi = if at < end {
                    hi.min(end)
                } else {
                    let (known_zero, prun) = self.prealloc_span(stream, at, hi);
                    if !known_zero {
                        at += prun;
                        continue;
                    }
                    at + prun
                };
                let phys = e.phys + (at - base);
                let (_, run) = txn.claimed_span(phys as Paddr, sub_hi - at);
                if txn.staged().get(phys as Paddr).is_some() {
                    at += 1;
                    continue;
                }
                let unstaged = (1..run)
                    .take_while(|&k| txn.staged().get((phys + k) as Paddr).is_none())
                    .count() as u64
                    + 1;
                let (mine, step) = self.pext_unshared_step(txn, phys, unstaged)?;
                if mine && at == first {
                    // Rewritten where they lie, the blocks keep the key and
                    // numbering their extent gave them: per-file keys tweak by
                    // logical block, `FEXT_CRYPTO_FLAG` extents tweak by
                    // `e.crypto + (at - base)` (which differs from `phys` on
                    // relocated extents), and flag-clear `ONEKEY` extents tweak
                    // by `phys`.
                    let (crypto, tweak) = if self.file_keys()
                        && e.flags & apfuse_core::jrec::FEXT_CRYPTO_FLAG == 0
                    {
                        (e.crypto, first)
                    } else if e.flags & apfuse_core::jrec::FEXT_CRYPTO_FLAG != 0 {
                        let tweak = e
                            .crypto
                            .checked_add(at - base)
                            .ok_or(Error::Malformed("volume crypto offset"))?;
                        (0, tweak)
                    } else {
                        (0, phys)
                    };
                    return Ok(Target {
                        first,
                        count: step,
                        paddr: phys,
                        held: false,
                        crypto,
                        tweak,
                    });
                }
                if mine {
                    copy = at - first;
                    break 'search;
                }
                at += step;
            }
        }
        // New blocks keep an existing per-file key when the stream already has
        // one; ordinary files use the volume key (`crypto = 0`), matching
        // macOS on Apple silicon.
        let paddr = loop {
            match txn.hold(copy) {
                Ok(paddr) => break paddr as u64,
                Err(Error::NoSpace) if copy > 1 => copy /= 2,
                Err(e) => return Err(e),
            }
        };
        let (crypto, tweak) = if self.file_keys() && Self::is_file_crypto_id(st.crypto) {
            (st.crypto, first)
        } else {
            (0, paddr)
        };
        Ok(Target {
            first,
            count: copy,
            paddr,
            held: true,
            crypto,
            tweak,
        })
    }

    #[cfg(feature = "rw")]
    /// Subranges of `[first, end)` that cannot be rewritten in place by
    /// [`writeback_target`](Self::writeback_target) and therefore need new
    /// blocks reserved before dirtying pages.
    pub(crate) fn unbacked_blocks(
        &self,
        txn: &Transaction,
        id: u64,
        first: u64,
        end: u64,
    ) -> Result<Vec<(u64, u64)>> {
        if first >= end {
            return Ok(Vec::new());
        }
        let bs = txn.block_size() as u64;
        let (inode, blob) = self.read_inode(txn, id)?;
        if !inode.is_reg() {
            return Ok(vec![(first, end)]);
        }
        let stream = inode.private_id;
        let fields = Fields::parse(&blob)?;
        let st = checked_stream(&fields)?;
        let eof_end = st.size.div_ceil(bs);
        let exclusive = !self.retains_snapshots() && self.owns_stream(txn, stream)?;
        if !exclusive {
            return Ok(vec![(first, end)]);
        }
        let extents = self.extents_in(txn, stream, first * bs, end * bs)?;
        let mut need: Vec<(u64, u64)> = Vec::new();
        let push_range = |out: &mut Vec<(u64, u64)>, a: u64, b: u64| {
            if a >= b {
                return;
            }
            if let Some(last) = out.last_mut()
                && last.1 == a
            {
                last.1 = b;
            } else {
                out.push((a, b));
            }
        };
        let mut cursor = first;
        for e in extents.iter().filter(|e| !e.is_hole()) {
            let base = e.logical / bs;
            let lo = base.max(cursor);
            let hi = (e.end() / bs).min(end);
            if lo >= hi {
                continue;
            }
            push_range(&mut need, cursor, lo);
            let mut at = lo;
            while at < hi {
                let sub_hi = if at < eof_end {
                    hi.min(eof_end)
                } else {
                    let (known_zero, prun) = self.prealloc_span(stream, at, hi);
                    if !known_zero {
                        push_range(&mut need, at, at + prun);
                        at += prun;
                        continue;
                    }
                    at + prun
                };
                let phys = e.phys + (at - base);
                let (_, run) = txn.claimed_span(phys as Paddr, sub_hi - at);
                if txn.staged().get(phys as Paddr).is_some() {
                    push_range(&mut need, at, at + 1);
                    at += 1;
                    continue;
                }
                let unstaged = (1..run)
                    .take_while(|&k| txn.staged().get((phys + k) as Paddr).is_none())
                    .count() as u64
                    + 1;
                let (mine, step) = self.pext_unshared_step(txn, phys, unstaged)?;
                if !mine {
                    push_range(&mut need, at, at + step);
                }
                at += step;
            }
            cursor = hi;
        }
        push_range(&mut need, cursor, end);
        Ok(need)
    }

    #[cfg(feature = "rw")]
    /// Classify the physical extent run starting at `paddr` (clamped to `count`):
    /// returns `(exclusive, step)` where `exclusive` is true iff one reference
    /// owns `[paddr, paddr + step)` alone, in the published checkpoint as well.
    fn pext_unshared_step(&self, txn: &Transaction, paddr: u64, count: u64) -> Result<(bool, u64)> {
        let (mine, step) = match self.pext_preceding(txn, paddr)? {
            Some(p) if p.start + p.len > paddr => (
                p.refcnt == 1 && p.kind == pext_kind::NEW,
                (p.start + p.len - paddr).min(count),
            ),
            _ => (false, 1),
        };
        if !mine {
            return Ok((false, step));
        }
        let (unshared, run) = self.unshared_blocks.span(paddr, paddr + step);
        Ok((!unshared, run))
    }

    #[cfg(feature = "rw")]
    /// Name what the page cache wrote: logical blocks `[first, first +
    /// count)` of file `id`, now on the device from block `paddr`.
    ///
    /// Blocks the write was given to hold are claimed and replace what the
    /// file had there; blocks it rewrote where they lay already are what the
    /// file has. The recorded length grows as far as the write reaches and
    /// `size`, the length the file has in the page cache, allows: never past
    /// data still on its way.
    pub fn record_written(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        first: u64,
        count: u64,
        paddr: u64,
        size: u64,
    ) -> Result<()> {
        txn.select_volume_space(&self.sb)?;
        if size > MAX_FILE_SIZE {
            txn.release_held(paddr as Paddr, count);
            return Err(Error::Invalid("written length"));
        }
        let bs = txn.block_size() as u64;
        // A concurrent truncate can lower the page cache's `size` while
        // writeback is in flight. Release any held blocks past the new end
        // rather than recording extents beyond the stream's EOF.
        let limit = size.div_ceil(bs);
        let keep = limit.saturating_sub(first).min(count);
        if keep < count {
            txn.release_held((paddr + keep) as Paddr, count - keep);
        }
        if keep == 0 {
            return Ok(());
        }
        let stream = self
            .read_regular_inode(txn, id)
            .and_then(|(inode, _)| self.unshare_stream(txn, id, inode.private_id))
            .inspect_err(|_| txn.release_held(paddr as Paddr, keep))?;
        let (mut inode, blob) = self.read_inode(txn, id)?;
        let mut fields = Fields::parse(&blob)?;
        let had_stream = fields.get(ino_ext::DSTREAM).is_some();
        let mut st = checked_stream(&fields)?;
        self.name_key_state(&mut st);
        let old_end = st.size.next_multiple_of(bs);

        // The page cache wrote held blocks through the key the target named:
        // the stream's existing per-file key when it already has one, or the
        // volume key for ordinary files.
        let cipher = if self.file_keys() && Self::is_file_crypto_id(st.crypto) {
            self.stream_cipher(txn, &mut st, NEW_FILE_PROTECTION_CLASS)?
        } else if self.sb.is_encrypted() {
            DataCipher::Volume
        } else {
            DataCipher::Plain
        };
        let mut at = 0;
        let mut claimed = 0;
        while at < keep {
            let (held, run) = txn.held_span((paddr + at) as Paddr, keep - at);
            if held {
                txn.claim((paddr + at) as Paddr, run)?;
                self.note_blocks(run as i64)?;
                let (ns, ne) = ((first + at) * bs, (first + at + run) * bs);
                let touched = self.extents_in(txn, stream, ns.saturating_sub(bs), ne)?;
                let previous = touched.iter().find(|e| e.end() == ns).copied();
                let overlapping: Vec<FileExtent> =
                    touched.into_iter().filter(|e| e.end() > ns).collect();
                let runs = [(first + at, paddr + at, run)];
                self.place_runs(txn, stream, ns, ne, &overlapping, previous, &runs, &mut st, &cipher)?;
                claimed += run;
            }
            at += run;
        }

        let (ns, ne) = (first * bs, (first + keep) * bs);
        let grown = st.size.max(size.min(ne));
        if grown == st.size && claimed == 0 {
            return Ok(());
        }
        if grown > st.size && ns > old_end {
            self.clear_unknown_gap(txn, stream, old_end, ns, &mut st)?;
        }
        if grown > st.size {
            self.forget_prealloc(stream, 0, grown.div_ceil(bs));
        }
        st.size = grown;
        st.written = st.written.saturating_add(keep * bs);
        self.store_stream(txn, id, &mut inode, &mut fields, &st)?;
        if !had_stream {
            self.put_dstream_id(txn, stream, 1)?;
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    /// Write zeros over `[offset, offset + len)`, a piece at a time.
    fn zero_bytes(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        offset: u64,
        len: u64,
        mode: WriteMode,
    ) -> Result<()> {
        /// Enough that the tree work per call is small beside the data, and
        /// small enough that a range of any size is a bounded allocation.
        const CHUNK: u64 = 1 << 20;
        let zeros = vec![0u8; len.min(CHUNK) as usize];
        let mut at = offset;
        while at < offset + len {
            let n = (offset + len - at).min(zeros.len() as u64) as usize;
            self.write_impl(txn, id, at, &zeros[..n], mode)?;
            at += n as u64;
            txn.settle();
        }
        Ok(())
    }

    #[cfg(feature = "rw")]
    fn allocation_plan(
        &self,
        txn: &Transaction,
        stream: u64,
        before: u64,
        offset: u64,
        end: u64,
        keep_size: bool,
    ) -> Result<(Vec<(u64, u64)>, u64, u64)> {
        // Missing extents and explicit holes need storage in either mode.
        let bs = txn.block_size() as u64;
        let ns = offset - offset % bs;
        let ne = end.next_multiple_of(bs);
        let mut missing: Vec<(u64, u64)> = Vec::new();
        let existing = self.extents_in(txn, stream, ns, ne)?;
        let mut at = ns;
        for e in &existing {
            if e.logical > at {
                extend_run(&mut missing, at, e.logical.min(ne));
            }
            if e.is_hole() {
                extend_run(&mut missing, e.logical.max(ns), e.end().min(ne));
            }
            at = at.max(e.end());
        }
        extend_run(&mut missing, at.max(ns), ne);

        // Anything already recorded past the end of the file is about to be
        // inside it. Those bytes were never this file's, so they are cleared —
        // and the blocks that takes are part of what has to be afforded.
        let stale = if keep_size {
            Vec::new()
        } else {
            self.stale_gap(txn, stream, before.next_multiple_of(bs), ne)?
        };

        let missing_blocks: u64 = missing.iter().map(|(a, b)| (b - a) / bs).sum();
        let stale_blocks: u64 = stale.iter().map(|(a, b)| (b - a) / bs).sum();
        let pad_tail = !keep_size
            && before < end
            && !before.is_multiple_of(bs)
            && self
                .extents_in(txn, stream, before - before % bs, before)?
                .iter()
                .any(|e| !e.is_hole());
        let want = missing_blocks + stale_blocks + u64::from(pad_tail);
        let budget = if want == 0 {
            0
        } else {
            want + 2 + (want + 2) / 64
        };
        Ok((stale.into_iter().chain(missing).collect(), missing_blocks, budget))
    }

    #[cfg(feature = "rw")]
    fn allocation_runs(
        &self,
        txn: &Transaction,
        stream: u64,
        before: u64,
        offset: u64,
        end: u64,
        keep_size: bool,
    ) -> Result<Vec<(u64, u64)>> {
        let (runs, missing_blocks, budget) =
            self.allocation_plan(txn, stream, before, offset, end, keep_size)?;

        // Refuse now if the room is not there. Discovering it half way through
        // would leave a batch that cannot be unpicked — this file's blocks and
        // every other operation's, all the way back to the last checkpoint.
        if self.sb.fs_quota_block_count.get() != 0 {
            self.check_quota_growth(missing_blocks)?;
        }
        if budget != 0 && !txn.can_afford(budget) {
            return Err(Error::NoSpace);
        }

        Ok(runs)
    }

    /// A decoded stream is dense. Preallocation can retain its blocks while
    /// the FUSE zero writer makes fresh COW replacements for the overlap.
    #[cfg(feature = "rw")]
    fn expansion_space_budget(
        &self,
        txn: &Transaction,
        id: u64,
        offset: u64,
        end: u64,
        keep_size: bool,
        reuse_decoded: bool,
    ) -> Result<(u64, u64)> {
        let (header, _) = self.compressed_attribute(txn, id)?;
        if !header.readable() {
            return Err(Error::Unsupported {
                feature: "writing a file in this compression format",
                bits: header.kind() as u64,
            });
        }
        if header.size > MAX_FILE_SIZE {
            return Err(Error::Malformed("compressed file too large"));
        }
        let bs = txn.block_size() as u64;
        let required =
            apfuse_core::extent::expanded_range_blocks(header.size, offset, end, bs, reuse_decoded)
                .ok_or(Error::Invalid("compressed allocation range"))?;
        // A growing ordinary allocation pads its previous EOF. The zero
        // writer pads it separately only when its write starts in a later block.
        let extends_tail = if reuse_decoded {
            end > header.size
        } else {
            offset >= header.size.next_multiple_of(bs)
        };
        let pad = !keep_size && !header.size.is_multiple_of(bs) && extends_tail;
        let needed = required + u64::from(pad);
        let budget = if needed == header.size.div_ceil(bs) {
            needed + needed / 64 + 1 // allocate_stream
        } else {
            needed + 2 + (needed + 2) / 64 // write_impl
        };
        Ok((budget, required))
    }

    #[cfg(feature = "rw")]
    fn check_expansion_space(
        &self,
        txn: &Transaction,
        id: u64,
        offset: u64,
        end: u64,
        keep_size: bool,
        reuse_decoded: bool,
    ) -> Result<()> {
        let (budget, required) =
            self.expansion_space_budget(txn, id, offset, end, keep_size, reuse_decoded)?;
        if self.sb.fs_quota_block_count.get() != 0 {
            self.check_quota_growth(required)?;
        }
        if !txn.can_afford(budget) {
            return Err(Error::NoSpace);
        }
        Ok(())
    }

    /// Main-device and quota admission budgets for `allocate` or `zero_range`,
    /// used before running the operation so queued freed blocks can be
    /// reclaimed first.
    #[cfg(feature = "rw")]
    pub fn fallocate_space_budget(
        &self,
        txn: &Transaction,
        id: u64,
        offset: u64,
        len: u64,
        keep_size: bool,
        zero: bool,
    ) -> Result<(u64, u64)> {
        if len == 0 {
            return Ok((0, 0));
        }
        let end = extent_end(offset, len, if zero { "zero range" } else { "allocate range" })?;
        let (inode, blob) = self.read_regular_inode(txn, id)?;
        let before = checked_stream(&Fields::parse(&blob)?)?.size;
        if before == 0 && inode.bsd_flags & UF_COMPRESSED != 0 {
            let reuse_decoded = !zero || !self.retains_snapshots();
            self.expansion_space_budget(txn, id, offset, end, keep_size, reuse_decoded)
        } else if zero {
            let plan =
                self.zero_range_plan(txn, inode.private_id, before, offset, end, keep_size)?;
            Ok((plan.budget, plan.missing_blocks))
        } else {
            let (_, missing_blocks, budget) =
                self.allocation_plan(txn, inode.private_id, before, offset, end, keep_size)?;
            Ok((budget, missing_blocks))
        }
    }

    #[cfg(feature = "rw")]
    fn can_zero_in_place(&self, e: &FileExtent) -> bool {
        !self.sb.is_encrypted()
            || e.flags & apfuse_core::jrec::FEXT_CRYPTO_FLAG == 0
            || e.crypto == e.phys
    }

    #[cfg(feature = "rw")]
    fn zero_range_plan(
        &self,
        txn: &Transaction,
        stream: u64,
        before: u64,
        offset: u64,
        end: u64,
        keep_size: bool,
    ) -> Result<ZeroPlan> {
        let bs = txn.block_size() as u64;
        let ns = offset - offset % bs;
        let ne = end.next_multiple_of(bs);
        // Quota-limited volumes may roll back the transaction after zero_range
        // returns (e.g. post-stage quota enforcement against promised blocks),
        // so direct in-place overwrites cannot be used there.
        let exclusive = !self.retains_snapshots()
            && self.owns_stream(txn, stream)?
            && self.sb.fs_quota_block_count.get() == 0;
        let existing = self.extents_in(txn, stream, ns, ne)?;

        let mut cow: Vec<(u64, u64)> = Vec::new();
        let mut inplace: Vec<(u64, u64, FileExtent)> = Vec::new();
        let mut missing_blocks = 0u64;
        let mut cow_blocks = 0u64;
        let mut at = ns;

        for e in &existing {
            let e_from = e.logical.max(ns);
            let e_to = e.end().min(ne);
            if e_from >= e_to {
                continue;
            }
            if e_from > at {
                let blks = (e_from - at) / bs;
                extend_run(&mut cow, at, e_from);
                missing_blocks += blks;
                cow_blocks += blks;
            }
            if e.is_hole() {
                let blks = (e_to - e_from) / bs;
                extend_run(&mut cow, e_from, e_to);
                missing_blocks += blks;
                cow_blocks += blks;
            } else if exclusive && self.can_zero_in_place(e) {
                let base_blk = e.logical / bs;
                let mut blk = e_from / bs;
                let end_blk = e_to / bs;
                while blk < end_blk {
                    let phys = e.phys + (blk - base_blk);
                    let rem = end_blk - blk;
                    let (unshared, step) = self.pext_unshared_step(txn, phys, rem)?;
                    let seg_from = blk * bs;
                    let seg_to = (blk + step) * bs;
                    if unshared {
                        inplace.push((seg_from, seg_to, *e));
                    } else {
                        extend_run(&mut cow, seg_from, seg_to);
                        cow_blocks += step;
                    }
                    blk += step;
                }
            } else {
                extend_run(&mut cow, e_from, e_to);
                cow_blocks += (e_to - e_from) / bs;
            }
            at = at.max(e_to);
        }
        if ne > at {
            let blks = (ne - at) / bs;
            extend_run(&mut cow, at, ne);
            missing_blocks += blks;
            cow_blocks += blks;
        }

        let stale = if !keep_size && ns > before.next_multiple_of(bs) {
            self.stale_gap(txn, stream, before.next_multiple_of(bs), ns)?
        } else {
            Vec::new()
        };
        let stale_blocks: u64 = stale.iter().map(|(a, b)| (b - a) / bs).sum();
        let pad_tail = !keep_size
            && offset >= before.next_multiple_of(bs)
            && !before.is_multiple_of(bs)
            && self
                .extents_in(txn, stream, before - before % bs, before)?
                .iter()
                .any(|e| !e.is_hole());
        let want = cow_blocks + stale_blocks + u64::from(pad_tail);
        let budget = if want == 0 {
            0
        } else {
            want + 2 + (want + 2) / 64
        };
        Ok(ZeroPlan {
            cow,
            inplace,
            missing_blocks,
            budget,
        })
    }

    #[cfg(feature = "rw")]
    #[allow(clippy::too_many_arguments)]
    fn prepare_partial_inplace(
        &self,
        txn: &Transaction,
        e: &FileExtent,
        cipher: &DataCipher,
        blk: u64,
        phys: u64,
        before: u64,
        from: u64,
        to: u64,
    ) -> Result<Block> {
        let bs = txn.block_size() as u64;
        let at = blk * bs;
        let mut block = Block::zeroed(bs as usize);
        if at < before && (from > at || to < before.min(at + bs)) {
            let blk_off = blk - e.logical / bs;
            let tweak = if e.flags & apfuse_core::jrec::FEXT_CRYPTO_FLAG != 0 {
                e.crypto
                    .checked_add(blk_off)
                    .ok_or(Error::Malformed("volume crypto offset"))?
            } else {
                e.phys + blk_off
            };
            let src = cipher.read(txn, phys, tweak, blk)?;
            block.copy_from_slice(&src);
            let live = before.saturating_sub(at).min(bs) as usize;
            block[live..].fill(0);
        }
        block[(from - at) as usize..(to - at) as usize].fill(0);
        Ok(block)
    }

    /// Large FUSE requests publish in batches. Check all missing and stale
    /// blocks before the first batch takes space from the volume.
    #[cfg(feature = "rw")]
    pub fn check_allocate_space(
        &self,
        txn: &Transaction,
        id: u64,
        offset: u64,
        len: u64,
        keep_size: bool,
    ) -> Result<()> {
        let (inode, blob) = self.read_inode(txn, id)?;
        let before = checked_stream(&Fields::parse(&blob)?)?.size;
        let end = extent_end(offset, len, "allocate range")?;
        if before == 0 && inode.bsd_flags & UF_COMPRESSED != 0 {
            return self.check_expansion_space(txn, id, offset, end, keep_size, true);
        }
        self.allocation_runs(txn, inode.private_id, before, offset, end, keep_size)
            .map(|_| ())
    }

    /// Put real blocks under `[offset, offset + len)`.
    ///
    /// Existing data remains intact. New blocks are initialized to zero and
    /// accounted to the volume. A later COW overwrite may still need free blocks.
    ///
    /// KEEP_SIZE keeps the visible EOF while storing initialized physical
    /// blocks. A descriptor close or a checkpoint does not release them.
    #[cfg(feature = "rw")]
    pub fn allocate(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        offset: u64,
        len: u64,
        keep_size: bool,
    ) -> Result<()> {
        txn.select_volume_space(&self.sb)?;
        if len == 0 {
            return Ok(());
        }
        let end = extent_end(offset, len, "allocate range")?;
        // Only a file has a data stream; a request for one against anything
        // else would put extents under a record that has no use for them.
        let (mut inode, mut blob) = self.read_regular_inode(txn, id)?;
        Self::refuse_key_upgrade(&inode)?;
        if inode.bsd_flags & UF_COMPRESSED != 0
            && checked_stream(&Fields::parse(&blob)?)?.size == 0
        {
            self.check_expansion_space(txn, id, offset, end, keep_size, true)?;
            self.inflate_compressed(txn, id)?;
            (inode, blob) = self.read_inode(txn, id)?;
        }
        let before = checked_stream(&Fields::parse(&blob)?)?.size;
        // Detaching a cloned stream is a persistent metadata change. Decide
        // whether its requested storage fits while the stream is still shared.
        let runs = self.allocation_runs(txn, inode.private_id, before, offset, end, keep_size)?;
        let stream = self.unshare_stream(txn, id, inode.private_id)?;

        // The tail of the block the file ended in was never part of it, and a
        // length that grows past it must not make it readable.
        if !keep_size && end > before {
            self.pad_tail(txn, id, end)?;
        }
        for &(from, to) in &runs {
            self.zero_bytes(txn, id, from, to.min(MAX_FILE_SIZE) - from, WriteMode::KeepSize)?;
        }

        // Publish the requested length once all the covered blocks exist.
        let (mut inode, blob) = self.read_inode(txn, id)?;
        let mut fields = Fields::parse(&blob)?;
        let had_stream = fields.get(ino_ext::DSTREAM).is_some();
        let mut st = checked_stream(&fields)?;
        self.name_key_state(&mut st);
        st.size = if keep_size { before } else { before.max(end) };
        fields.set_stream(&st);
        if st.sparse > 0 {
            inode.internal_flags |= inode_flag::IS_SPARSE;
        } else {
            inode.internal_flags &= !inode_flag::IS_SPARSE;
        }
        let stamp = self.now();
        inode.mod_time = stamp;
        inode.change_time = stamp;
        self.put_inode(txn, id, &inode, &fields.encode()?)?;
        if !had_stream {
            self.put_dstream_id(txn, stream, 1)?;
        }
        let bs = txn.block_size() as u64;
        if keep_size {
            let eof_blk = st.size.div_ceil(bs);
            for (from, to) in runs {
                self.note_prealloc(stream, (from / bs).max(eof_blk), to.div_ceil(bs));
            }
        } else {
            self.forget_prealloc(stream, 0, st.size.div_ceil(bs));
        }
        Ok(())
    }

    /// Check that the range can be zeroed within available container space and
    /// volume quota before modifying the stream or expanding a compressed file.
    #[cfg(feature = "rw")]
    pub fn check_zero_range_space(
        &self,
        txn: &Transaction,
        id: u64,
        offset: u64,
        len: u64,
        keep_size: bool,
    ) -> Result<()> {
        let end = extent_end(offset, len, "zero range")?;
        let (inode, blob) = self.read_regular_inode(txn, id)?;
        if len == 0 {
            return Ok(());
        }
        let before = checked_stream(&Fields::parse(&blob)?)?.size;
        if before == 0 && inode.bsd_flags & UF_COMPRESSED != 0 {
            return self.check_expansion_space(
                txn,
                id,
                offset,
                end,
                keep_size,
                !self.retains_snapshots(),
            );
        }
        let plan = self.zero_range_plan(txn, inode.private_id, before, offset, end, keep_size)?;
        if self.sb.fs_quota_block_count.get() != 0 {
            self.check_quota_growth(plan.missing_blocks)?;
        }
        if plan.budget != 0 && !txn.can_afford(plan.budget) {
            return Err(Error::NoSpace);
        }
        Ok(())
    }

    /// Make `[offset, offset + len)` read as zeros, keeping the room for it.
    ///
    /// Exclusive unshared extents on volumes without snapshots are zeroed in
    /// place; holes, unmapped ranges, shared extents and snapshot-pinned blocks
    /// are filled through the COW write path.
    #[cfg(feature = "rw")]
    pub fn zero_range(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        offset: u64,
        len: u64,
        keep_size: bool,
    ) -> Result<()> {
        txn.select_volume_space(&self.sb)?;
        if len == 0 {
            return Ok(());
        }
        let (inode, _) = self.read_regular_inode(txn, id)?;
        Self::refuse_key_upgrade(&inode)?;
        self.check_zero_range_space(txn, id, offset, len, keep_size)?;
        self.inflate_compressed(txn, id)?;

        let end = extent_end(offset, len, "zero range")?;
        let bs = txn.block_size() as u64;
        let ns = offset - offset % bs;
        let (inode, blob) = self.read_inode(txn, id)?;
        let before = checked_stream(&Fields::parse(&blob)?)?.size;
        let stream = inode.private_id;
        let plan = self.zero_range_plan(txn, stream, before, offset, end, keep_size)?;

        // Pre-read all partial edge blocks and resolve ciphers before any
        // metadata or COW mutation so a read EIO leaves the transaction clean
        // and the session healthy.
        struct PreparedInplace {
            cipher: DataCipher,
            ext_base: u64,
            ext_phys: u64,
            head: Option<(u64, u64, Block)>,
            mid_start: u64,
            mid_end: u64,
            tail: Option<(u64, u64, Block)>,
        }
        let mut prepared_inplace = Vec::with_capacity(plan.inplace.len());
        for &(run_from, run_to, ext) in &plan.inplace {
            let z_from = run_from.max(offset);
            let z_to = run_to.min(end);
            if z_from >= z_to {
                continue;
            }
            let ext_base = ext.logical / bs;
            let cipher = self.extent_cipher(txn, &ext)?;
            let mut blk = run_from / bs;
            let mut end_blk = run_to / bs;

            let head = if z_from > blk * bs {
                let at = blk * bs;
                let phys = ext.phys + (blk - ext_base);
                let blk_end = z_to.min(at + bs);
                let block = self.prepare_partial_inplace(
                    txn, &ext, &cipher, blk, phys, before, z_from, blk_end,
                )?;
                let item = (blk, phys, block);
                blk += 1;
                Some(item)
            } else {
                None
            };
            let tail = if blk < end_blk && z_to < end_blk * bs {
                end_blk -= 1;
                let at = end_blk * bs;
                let phys = ext.phys + (end_blk - ext_base);
                let block = self.prepare_partial_inplace(
                    txn, &ext, &cipher, end_blk, phys, before, at, z_to,
                )?;
                Some((end_blk, phys, block))
            } else {
                None
            };
            prepared_inplace.push(PreparedInplace {
                cipher,
                ext_base,
                ext_phys: ext.phys,
                head,
                mid_start: blk,
                mid_end: end_blk,
                tail,
            });
        }

        if !keep_size {
            if ns > before.next_multiple_of(bs)
                && self.zero_stale_gap(txn, id, stream, before.next_multiple_of(bs), ns)?
            {
                txn.settle();
            }
            if offset >= before.next_multiple_of(bs) && !before.is_multiple_of(bs) {
                self.pad_tail(txn, id, offset)?;
                txn.settle();
            }
        }

        for &(from, to) in &plan.cow {
            let z_from = from.max(offset);
            let z_to = to.min(end);
            if z_from < z_to {
                self.zero_bytes(txn, id, z_from, z_to - z_from, WriteMode::KeepSize)?;
            }
        }

        let (mut inode, blob) = self.read_inode(txn, id)?;
        let mut fields = Fields::parse(&blob)?;
        let had_stream = fields.get(ino_ext::DSTREAM).is_some();
        let mut st = checked_stream(&fields)?;
        self.name_key_state(&mut st);
        let gap = st.size.next_multiple_of(bs);
        if ns > gap {
            self.punch_gap(txn, inode.private_id, gap, ns, &mut st)?;
        }
        if !keep_size {
            st.size = before.max(end);
        }
        let stamp = self.now();
        inode.mod_time = stamp;
        inode.change_time = stamp;
        self.store_stream(txn, id, &mut inode, &mut fields, &st)?;
        if !had_stream {
            self.put_dstream_id(txn, inode.private_id, 1)?;
        }

        // Run direct in-place zeroing only after every fallible COW allocation,
        // edge read, and metadata edit in this operation has succeeded.
        const ZERO_CHUNK: u64 = 1 << 20;
        let mut zeros: Vec<u8> = Vec::new();
        for op in prepared_inplace {
            if let Some((blk, phys, block)) = op.head {
                op.cipher.write(txn, phys, blk, &block)?;
            }
            let mut blk = op.mid_start;
            while blk < op.mid_end {
                let chunk_blks = (op.mid_end - blk).min(ZERO_CHUNK / bs);
                let chunk_bytes = (chunk_blks * bs) as usize;
                if zeros.len() < chunk_bytes {
                    zeros.resize(chunk_bytes, 0);
                }
                let phys = op.ext_phys + (blk - op.ext_base);
                op.cipher.write(txn, phys, blk, &zeros[..chunk_bytes])?;
                blk += chunk_blks;
                txn.settle();
            }
            if let Some((t_blk, phys, block)) = op.tail {
                op.cipher.write(txn, phys, t_blk, &block)?;
            }
            txn.settle();
        }
        if keep_size {
            let start_blk = (offset / bs).max(st.size.div_ceil(bs));
            self.note_prealloc(inode.private_id, start_blk, end.div_ceil(bs));
        } else {
            self.forget_prealloc(inode.private_id, 0, st.size.div_ceil(bs));
        }
        Ok(())
    }

    /// Take the blocks under `[offset, offset + len)` back, leaving zeros.
    ///
    /// The file keeps its length and the range becomes a hole. Only whole
    /// blocks can be given back, so an edge sharing its block with bytes that
    /// stay is zeroed where it lies instead.
    #[cfg(feature = "rw")]
    pub fn punch_hole(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        offset: u64,
        len: u64,
    ) -> Result<()> {
        self.punch_range(txn, id, offset, len, false).map(|_| ())
    }

    /// Return a consistent resume offset so a fragmented punch can publish
    /// its inode accounting and retire queued physical references in batches.
    #[cfg(feature = "rw")]
    pub fn punch_hole_batch(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        offset: u64,
        len: u64,
    ) -> Result<u64> {
        self.punch_range(txn, id, offset, len, true)
    }

    #[cfg(feature = "rw")]
    fn punch_range(
        &mut self,
        txn: &mut Transaction,
        id: u64,
        offset: u64,
        len: u64,
        batch: bool,
    ) -> Result<u64> {
        use apfuse_core::extent::{PunchRange, punch_step};
        if len == 0 {
            return Ok(offset);
        }
        let requested_end = extent_end(offset, len, "hole range")?;
        let (inode, _) = self.read_regular_inode(txn, id)?;
        Self::refuse_key_upgrade(&inode)?;
        let reader = self.reader(txn);
        let size = reader.stat_size(&reader.inode_required(id)?)?;
        let bs = txn.block_size() as u64;
        let mut reach = 0;
        if requested_end > size && inode.bsd_flags & UF_COMPRESSED == 0 {
            self.walk_extents(txn, inode.private_id, u64::MAX, |extent| {
                reach = extent.end();
                false
            })?;
        }
        let plan = PunchRange::with_reach(offset, len, size, reach, bs)
            .ok_or(Error::Invalid("hole range"))?;
        if plan.head == 0 && plan.full_len == 0 && plan.tail == 0 {
            return Ok(requested_end);
        }
        self.convert_compressed(txn, id, offset == 0 && requested_end >= size)?;
        let (inode, _) = self.read_inode(txn, id)?;
        let stream = self.unshare_stream(txn, id, inode.private_id)?;
        let mut tree = CloneTree {
            writer: self,
            txn,
            source: stream,
            destination: stream,
        };
        tree.zero_punch_edge(id, offset, plan.head)?;
        let (mut inode, blob) = tree.writer.read_inode(tree.txn, id)?;
        let mut fields = Fields::parse(&blob)?;
        let mut st = checked_stream(&fields)?;
        tree.writer.name_key_state(&mut st);
        let mut at = plan.full_at;
        let end = at + plan.full_len;
        let mut steps = 0;
        while at < end {
            let step = punch_step(&mut tree, at, end - at, bs)?;
            st.alloced = st
                .alloced
                .checked_add(step.newly_recorded)
                .filter(|&n| n <= MAX_FILE_SIZE + 1)
                .ok_or(Error::Malformed("punch allocation overflow"))?;
            st.sparse = st
                .sparse
                .checked_add(step.newly_recorded + step.released)
                .filter(|&s| s <= st.alloced)
                .ok_or(Error::Malformed("punch sparse byte count"))?;
            at += step.len;
            steps += 1;
            if batch && (steps == 128 || tree.txn.queue_pressure()) {
                break;
            }
        }

        fields.set_stream(&st);
        if st.sparse > 0 {
            inode.internal_flags |= inode_flag::IS_SPARSE;
        } else {
            inode.internal_flags &= !inode_flag::IS_SPARSE;
        }
        let stamp = tree.writer.now();
        inode.mod_time = stamp;
        inode.change_time = stamp;
        tree.writer
            .put_inode(tree.txn, id, &inode, &fields.encode()?)?;
        if at < end {
            return Ok(at);
        }
        if plan.tail != 0 {
            // The released prefix and inode counts are now consistent even
            // if the tail's partial-block COW is refused for lack of space.
            tree.txn.settle();
            tree.zero_punch_edge(id, end, plan.tail)?;
        }
        Ok(requested_end)
    }

    #[cfg(feature = "rw")]
    /// Give up one reference to a data stream, for the last unlink of an inode.
    ///
    /// A stream can be shared: a clone keeps its own inode but points at the
    /// stream it came from, and the stream's own record counts how many do.
    /// Only the last of them releases the blocks.
    /// Let go of a data stream, returning whether anything still reads it.
    pub(crate) fn drop_stream(&mut self, txn: &mut Transaction, stream: u64) -> Result<bool> {
        let key = pod::as_bytes(&JKey::new(stream, RecType::DSTREAM_ID)).to_vec();
        let counted = self.find_record(txn, self.record_cmp(key.clone()))?;
        // Attribute streams have one owner. Earlier Linux writers emitted
        // an explicit count of one. Release either representation.
        let refcnt = Self::reference_count(counted.as_deref())?;
        if refcnt > 1 {
            self.put_dstream_id(txn, stream, refcnt - 1)?;
            self.note_unshared_stream(stream);
            return Ok(true);
        }

        let mut extents = Vec::new();
        self.walk_extents(txn, stream, 0, |e| {
            extents.push(e);
            true
        })?;
        for e in &extents {
            self.remove_extent(txn, stream, e.logical)?;
            if !e.is_hole() {
                self.pext_release(txn, e.phys, e.len / txn.block_size() as u64)?;
            }
        }
        if counted.is_some() {
            let cmp = self.record_cmp(key.clone());
            self.edit_fs_tree(txn, &key, Edit::Remove, cmp)?;
        }
        self.prealloc.remove(&stream);
        Ok(false)
    }

    /// Share a range of one file's blocks with another.
    ///
    /// This is `copy_file_range` done the way APFS can do it: the destination
    /// records the same blocks and the reference count on them goes up, so
    /// nothing is read or written but the records. Offsets and length must be
    /// whole blocks — a partial block has no block to share — and the caller
    /// copies whatever is left over.
    #[cfg(feature = "rw")]
    pub fn clone_range(
        &mut self,
        txn: &mut Transaction,
        src: u64,
        src_off: u64,
        dst: u64,
        dst_off: u64,
        len: u64,
    ) -> Result<u64> {
        self.clone_range_inner(txn, src, src_off, dst, dst_off, len, false)
    }

    /// Share a bounded prefix of `[src_off, src_off + len)` into `dst`, stopping
    /// on a whole-block extent boundary once 128 records have been edited or the
    /// free queue comes under pressure.
    #[cfg(feature = "rw")]
    pub fn clone_range_batch(
        &mut self,
        txn: &mut Transaction,
        src: u64,
        src_off: u64,
        dst: u64,
        dst_off: u64,
        len: u64,
    ) -> Result<u64> {
        self.clone_range_inner(txn, src, src_off, dst, dst_off, len, true)
    }

    #[cfg(feature = "rw")]
    #[allow(clippy::too_many_arguments)]
    fn clone_range_inner(
        &mut self,
        txn: &mut Transaction,
        src: u64,
        src_off: u64,
        dst: u64,
        dst_off: u64,
        len: u64,
        batch: bool,
    ) -> Result<u64> {
        txn.select_volume_space(&self.sb)?;
        let bs = txn.block_size() as u64;
        if !src_off.is_multiple_of(bs) || !dst_off.is_multiple_of(bs) || !len.is_multiple_of(bs) {
            return Err(Error::Invalid("clone range alignment"));
        }
        if len == 0 {
            return Ok(0);
        }

        // A file macOS compressed keeps its bytes somewhere its data stream is
        // not. There are no blocks to share out of one, and sharing blocks
        // into one would leave two answers to what the file holds — with macOS
        // reading the older. So the source is refused, in the one way that
        // makes the kernel copy the bytes itself instead, and the destination
        // becomes an ordinary file first.
        let (mut source, src_fields) = self.read_inode(txn, src)?;
        let (dst_inode, _) = self.read_inode(txn, dst)?;
        Self::refuse_key_upgrade(&source)?;
        Self::refuse_key_upgrade(&dst_inode)?;
        if !source.is_reg() || !dst_inode.is_reg() {
            return Err(Error::NotPermitted);
        }
        if source.bsd_flags & UF_COMPRESSED != 0 {
            return Err(Error::Unsupported {
                feature: "sharing the blocks of a compressed file",
                bits: 0,
            });
        }
        let src_size = checked_stream(&Fields::parse(&src_fields)?)?.size;
        let visible = len.min(src_size.saturating_sub(src_off));
        if visible == 0 {
            return Ok(0);
        }
        let _ = extent_end(src_off, visible, "clone range source")?;
        let dst_end = extent_end(dst_off, visible, "clone range end")?;
        if src == dst && src_off < dst_end && dst_off < src_off + visible {
            return Err(Error::Invalid("overlapping clone ranges"));
        }
        // On per-file-key (!ONEKEY) encrypted volumes, extents with
        // FEXT_CRYPTO_FLAG clear derive their XTS tweak from the logical block
        // offset in the file, so they can only be shared at the same logical
        // offset. Volume-key extents (FEXT_CRYPTO_FLAG set, or any extent on a
        // ONEKEY volume, matching extent_cipher()) can be cloned to any
        // block-aligned offset.
        if self.file_keys() && src_off != dst_off {
            let mut offset_bound = false;
            self.walk_extents(txn, source.private_id, src_off, |e| {
                if e.logical >= src_off + visible {
                    return false;
                }
                if e.end() > src_off
                    && !e.is_hole()
                    && e.flags & apfuse_core::jrec::FEXT_CRYPTO_FLAG == 0
                {
                    offset_bound = true;
                    return false;
                }
                true
            })?;
            if offset_bound {
                return Err(Error::Unsupported {
                    feature: "cloning a per-file-key extent to a different file offset",
                    bits: 0,
                });
            }
        }

        self.inflate_compressed(txn, dst)?;
        let (inode, blob) = self.read_inode(txn, dst)?;
        // A partial EOF block may only be shared as the last block of the
        // destination. Otherwise it would overwrite bytes beyond the count
        // returned to the caller. Let the ordinary copy handle that tail.
        let len = if dst_end < checked_stream(&Fields::parse(&blob)?)?.size {
            visible / bs * bs
        } else {
            visible
                .checked_next_multiple_of(bs)
                .ok_or(Error::Invalid("clone range end"))?
        };
        if len == 0 {
            return Err(Error::Unsupported {
                feature: "partial clone block",
                bits: 0,
            });
        }
        let stream = self.unshare_stream(txn, dst, inode.private_id)?;
        let src_stream = if src == dst {
            stream
        } else {
            source.private_id
        };
        if src != dst && src_stream == stream {
            return Err(Error::Malformed("unseparated destination stream"));
        }
        let (mut inode, blob) = self.read_inode(txn, dst)?;
        let mut fields = Fields::parse(&blob)?;
        let had_stream = fields.get(ino_ext::DSTREAM).is_some();
        let mut st = checked_stream(&fields)?;
        self.name_key_state(&mut st);
        let ns = dst_off;

        // The destination's length is about to reach past where it ended, so
        // the same two things a write does first are done here: clear the tail
        // of the block it ended in, and clear anything already recorded in the
        // gap. Both may still refuse for want of room, which is why they come
        // before the records are touched.
        if ns > st.size.next_multiple_of(bs)
            && self.zero_stale_gap(txn, dst, stream, st.size.next_multiple_of(bs), ns)?
        {
            let (again, blob) = self.read_inode(txn, dst)?;
            inode = again;
            fields = Fields::parse(&blob)?;
            st = fields.stream().unwrap_or_default();
            self.name_key_state(&mut st);
        }
        if ns >= st.size.next_multiple_of(bs) && !st.size.is_multiple_of(bs) {
            self.pad_tail(txn, dst, ns)?;
            let (again, blob) = self.read_inode(txn, dst)?;
            inode = again;
            fields = Fields::parse(&blob)?;
            st = fields.stream().unwrap_or_default();
            self.name_key_state(&mut st);
        }

        let gap = st.size.next_multiple_of(bs);
        if ns > gap {
            self.punch_gap(txn, stream, gap, ns, &mut st)?;
        }
        let progress = apfuse_core::extent::share_bounded(
            &mut CloneTree {
                writer: self,
                txn,
                source: src_stream,
                destination: stream,
            },
            src_off,
            ns,
            len,
            bs,
            if batch { 128 } else { usize::MAX },
            |tree| batch && tree.txn.queue_pressure(),
        )?;
        let shared = progress.bytes;
        let usage = progress.usage;
        st.alloced = st
            .alloced
            .checked_sub(usage.recorded_before)
            .and_then(|v| v.checked_add(shared))
            .ok_or(Error::Malformed("cloned stream allocated size"))?;
        st.sparse = st
            .sparse
            .checked_sub(usage.recorded_before - usage.data_before)
            .and_then(|v| v.checked_add(shared - usage.data_after))
            .ok_or(Error::Malformed("cloned stream sparse size"))?;
        st.size = st
            .size
            .max((src_off + shared).min(src_size) - src_off + dst_off);
        self.forget_prealloc(stream, ns / bs, (ns + shared) / bs);
        self.forget_prealloc(stream, 0, st.size.div_ceil(bs));
        st.written = st.written.saturating_add(shared);
        fields.set_stream(&st);
        if st.sparse > 0 {
            inode.internal_flags |= inode_flag::IS_SPARSE;
        } else {
            inode.internal_flags &= !inode_flag::IS_SPARSE;
        }
        inode.internal_flags |= inode_flag::WAS_EVER_CLONED;
        if src == dst {
            inode.internal_flags |= inode_flag::WAS_CLONED;
        }
        let stamp = self.now();
        inode.mod_time = stamp;
        inode.change_time = stamp;
        self.put_inode(txn, dst, &inode, &fields.encode()?)?;
        if !had_stream {
            self.put_dstream_id(txn, stream, 1)?;
        }

        if src != dst {
            source.internal_flags |= inode_flag::WAS_CLONED | inode_flag::WAS_EVER_CLONED;
            source.change_time = stamp;
            self.put_inode(txn, src, &source, &src_fields)?;
        }
        Ok(shared.min(src_size.saturating_sub(src_off)))
    }
}

#[cfg(all(test, feature = "rw", feature = "encryption", feature = "std"))]
mod crypto_rmw_tests {
    use super::*;
    use crate::device::{Device, KeyedIo};
    use crate::ops::NewFile;
    use crate::session::{Edit as SessionEdit, Session};
    use crate::sync::{Arc, Mutex};
    use apfuse_core::jrec::{FEXT_CRYPTO_FLAG, ino::ROOT_DIR};
    use apfuse_core::volume::fs_flag;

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

    fn xor_tweak(tweak: u64, block: &mut [u8]) {
        for (i, b) in block.iter_mut().enumerate() {
            let x = tweak.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ (i as u64);
            *b ^= (x >> ((i % 8) * 8)) as u8;
        }
    }

    struct TweakCheckedEnclave(Arc<dyn Device>);

    impl KeyedIo for TweakCheckedEnclave {
        fn writes(&self) -> bool {
            true
        }
        fn read_block(&self, paddr: u64, block_size: usize, buf: &mut [u8]) -> std::io::Result<()> {
            assert_eq!(buf.as_ptr() as usize % 4096, 0);
            self.dev_read(paddr, paddr, block_size, buf)
        }
        fn read_volume_block(
            &self,
            paddr: u64,
            dun: u64,
            block_size: usize,
            buf: &mut [u8],
        ) -> std::io::Result<()> {
            assert_eq!(buf.as_ptr() as usize % 4096, 0);
            self.dev_read(paddr, dun, block_size, buf)
        }
        fn write_volume_blocks(&self, paddr: u64, tweak: u64, buf: &[u8]) -> std::io::Result<()> {
            let mut enc = buf.to_vec();
            for (i, chunk) in enc.chunks_mut(BS).enumerate() {
                xor_tweak(tweak + i as u64, chunk);
            }
            self.0.write_at(paddr * BS as u64, &enc)
        }
    }

    impl TweakCheckedEnclave {
        fn dev_read(
            &self,
            paddr: u64,
            tweak: u64,
            block_size: usize,
            buf: &mut [u8],
        ) -> std::io::Result<()> {
            self.0.read_at(paddr * block_size as u64, buf)?;
            xor_tweak(tweak, buf);
            Ok(())
        }
    }

    #[test]
    fn onekey_relocated_crypto_flag_extent_reads_and_rmws_with_crypto_tweak() {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../harness/corpus/written.img");
        let Ok(mut image) = std::fs::read(&path) else {
            eprintln!("skipping: harness/corpus/written.img not built");
            return;
        };

        // Mark volume encrypted + ONEKEY with plaintext metadata.
        for block in image.chunks_exact_mut(BS) {
            if &block[32..36] != b"APSB" || !apfuse_core::checksum::verify(block) {
                continue;
            }
            let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block)
                .expect("sb");
            let flags = (sb.fs_flags.get() & !fs_flag::UNENCRYPTED) | fs_flag::ONEKEY;
            sb.fs_flags = apfuse_core::le::U64::new(flags);
            apfuse_core::checksum::seal(block);
        }

        let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
        let enclave = Arc::new(TweakCheckedEnclave(Arc::clone(&dev)));
        let mut cx = crate::Container::open(Arc::clone(&dev)).expect("open encrypted");
        cx.unlock_external(Arc::clone(&enclave) as Arc<dyn KeyedIo>);
        let cx = Arc::new(cx);
        let (_, oid) = *cx.volume_slots().first().expect("vol");
        let session = Session::open(cx, oid, None, false).expect("session");

        let file = NewFile { mode: 0o100644, uid: 0, gid: 0, rdev: 0 };
        let ino = session
            .change(SessionEdit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"reloc", file))
            .expect("create");

        // Seed a relocated FEXT_CRYPTO_FLAG extent where crypto_id != phys.
        let orig: Vec<u8> = (0..BS).map(|i| ((i * 37 + 5) & 0xff) as u8).collect();
        let relocated_tweak = 9_999u64;
        session
            .change(SessionEdit::Write { offset: 0, len: orig.len() }, |w, txn| {
                let (inode, blob) = w.read_inode(txn, ino)?;
                let mut fields = Fields::parse(&blob)?;
                let phys = txn.alloc_data(1)? as u64;
                assert_ne!(phys, relocated_tweak);
                enclave
                    .write_volume_blocks(phys, relocated_tweak, &orig)
                    .map_err(|_| Error::Io)?;
                w.note_blocks(1)?;
                w.put_extent(
                    txn,
                    inode.private_id,
                    &FileExtent {
                        logical: 0,
                        len: BS as u64,
                        phys,
                        crypto: relocated_tweak,
                        flags: FEXT_CRYPTO_FLAG,
                    },
                )?;
                w.put_pext(txn, phys, 1, inode.private_id, 1)?;
                w.put_dstream_id(txn, inode.private_id, 1)?;
                let ds = JDstream {
                    size: U64::new(BS as u64),
                    alloced_size: U64::new(BS as u64),
                    default_crypto_id: U64::new(apfuse_core::jrec::CRYPTO_SW_ID),
                    total_bytes_written: U64::new(0),
                    total_bytes_read: U64::new(0),
                };
                fields.set(
                    ino_ext::DSTREAM,
                    apfuse_core::xfield::xf_flag::SYSTEM_FIELD,
                    pod::as_bytes(&ds),
                );
                w.put_inode(txn, ino, &inode, &fields.encode()?)?;
                Ok(())
            })
            .expect("seed relocated extent");
        session.sync().expect("sync seed");

        // Both read() and read_mapped() on ONEKEY must decrypt with relocated_tweak.
        {
            let held = session.read();
            let vol = held.volume();
            let inode = vol.inode(ino).unwrap().unwrap();
            let mut got = vec![0u8; BS];
            assert_eq!(vol.read(&inode, 0, &mut got).unwrap(), BS);
            assert_eq!(got, orig);

            let extents = vol.extent_map(inode.val().private_id).unwrap();
            let mut got_mapped = vec![0u8; BS];
            assert_eq!(
                vol.read_mapped(&extents, BS as u64, 0, &mut got_mapped).unwrap(),
                BS
            );
            assert_eq!(got_mapped, orig);
        }

        // Partial-block RMW must read the existing block under relocated_tweak,
        // preserving every untouched byte before and after the patch.
        let patch = b"PATCHED_MIDDLE_BYTES";
        let patch_off = 1234usize;
        session
            .change(SessionEdit::Write { offset: patch_off as u64, len: patch.len() }, |w, txn| {
                w.write_at(txn, ino, patch_off as u64, patch)
            })
            .expect("partial-block RMW");
        session.sync().expect("sync RMW");

        let mut expected = orig.clone();
        expected[patch_off..patch_off + patch.len()].copy_from_slice(patch);

        let held = session.read();
        let vol = held.volume();
        let inode = vol.inode(ino).unwrap().unwrap();
        let mut after = vec![0u8; BS];
        assert_eq!(vol.read(&inode, 0, &mut after).unwrap(), BS);
        assert_eq!(after, expected);
    }

    struct FaultOnReadDevice {
        inner: MemDevice,
        fail_paddr: Mutex<Option<u64>>,
    }

    impl FaultOnReadDevice {
        fn new(size: usize) -> Self {
            Self {
                inner: MemDevice(Mutex::new(vec![0u8; size])),
                fail_paddr: Mutex::new(None),
            }
        }
        fn fail_read_block(&self, paddr: Option<u64>) {
            *self.fail_paddr.lock().unwrap() = paddr;
        }
    }

    impl Device for FaultOnReadDevice {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            if let Some(bad) = *self.fail_paddr.lock().unwrap() {
                let bad_off = bad * BS as u64;
                if offset <= bad_off && bad_off < offset + buf.len() as u64 {
                    return Err(std::io::Error::from_raw_os_error(5));
                }
            }
            self.inner.read_at(offset, buf)
        }
        fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
            self.inner.write_at(offset, buf)
        }
        fn flush(&self) -> std::io::Result<()> {
            self.inner.flush()
        }
        fn size(&self) -> Option<u64> {
            self.inner.size()
        }
    }

    #[test]
    fn partial_edge_read_eio_leaves_session_healthy_for_write_punch_and_zero() {
        use crate::manage::{FormatOptions, VolumeOptions, format_container};

        let dev = Arc::new(FaultOnReadDevice::new(8 * 1024 * 1024));
        let cx = format_container(
            Arc::clone(&dev) as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("EdgeEio")),
                ..FormatOptions::default()
            },
        )
        .expect("format container");
        let (_, oid) = *cx.volume_slots().first().expect("vol");
        let session = Session::open(cx, oid, None, false).expect("session");

        let file = NewFile { mode: 0o100644, uid: 0, gid: 0, rdev: 0 };
        let ino = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, b"edge-eio", file)
            })
            .expect("create");

        // Populate 3 blocks (12 KiB) and sync so every data extent sits on disk.
        let mut expected: Vec<u8> = (0..3 * BS).map(|i| ((i * 29 + 7) & 0xff) as u8).collect();
        session
            .change(SessionEdit::Write { offset: 0, len: expected.len() }, |w, txn| {
                w.write_at(txn, ino, 0, &expected)
            })
            .expect("seed write");
        session.sync().expect("sync seed");

        let phys_of = |logical_block: u64| -> u64 {
            let held = session.read();
            let vol = held.volume();
            let inode = vol.inode(ino).unwrap().unwrap();
            let extents = vol.extent_map(inode.val().private_id).unwrap();
            let off = logical_block * BS as u64;
            let e = extents
                .iter()
                .find(|e| e.logical <= off && e.end() > off && !e.is_hole())
                .expect("backed block");
            e.phys + (off - e.logical) / BS as u64
        };

        let read_all = || -> Vec<u8> {
            let held = session.read();
            let vol = held.volume();
            let inode = vol.inode(ino).unwrap().unwrap();
            let mut got = vec![0u8; 3 * BS];
            assert_eq!(vol.read(&inode, 0, &mut got).unwrap(), 3 * BS);
            got
        };

        // 1. Sub-block partial write hitting head-edge read EIO must fail cleanly
        //    without breaking the session, then succeed on retry.
        dev.fail_read_block(Some(phys_of(0)));
        let patch_head = [0xAAu8; 1024];
        let err = session
            .change(SessionEdit::Write { offset: 512, len: patch_head.len() }, |w, txn| {
                w.write_at(txn, ino, 512, &patch_head)
            })
            .unwrap_err();
        assert!(matches!(err, Error::Io), "expected Error::Io, got {err:?}");
        dev.fail_read_block(None);
        assert_eq!(read_all(), expected);

        session
            .change(SessionEdit::Write { offset: 512, len: patch_head.len() }, |w, txn| {
                w.write_at(txn, ino, 512, &patch_head)
            })
            .expect("retry head partial write after EIO");
        expected[512..512 + patch_head.len()].copy_from_slice(&patch_head);
        session.sync().expect("sync after head retry");
        assert_eq!(read_all(), expected);

        // 2. Multi-block write spanning head + middle + tail where the tail edge
        //    read hits EIO must leave the session healthy (no leaked allocation)
        //    and succeed on retry.
        dev.fail_read_block(Some(phys_of(2)));
        let span_off = 2048usize;
        let span_data = vec![0x55u8; 2 * BS]; // [2048, 2*BS + 2048) -> touches blocks 0, 1, 2
        let err = session
            .change(SessionEdit::Write { offset: span_off as u64, len: span_data.len() }, |w, txn| {
                w.write_at(txn, ino, span_off as u64, &span_data)
            })
            .unwrap_err();
        assert!(matches!(err, Error::Io), "expected Error::Io, got {err:?}");
        dev.fail_read_block(None);
        assert_eq!(read_all(), expected);

        session
            .change(SessionEdit::Write { offset: span_off as u64, len: span_data.len() }, |w, txn| {
                w.write_at(txn, ino, span_off as u64, &span_data)
            })
            .expect("retry multi-block tail-edge write");
        expected[span_off..span_off + span_data.len()].copy_from_slice(&span_data);
        session.sync().expect("sync after tail retry");
        assert_eq!(read_all(), expected);

        // 3. Sub-block punch_hole edge read EIO must leave session healthy and
        //    succeed cleanly on retry.
        dev.fail_read_block(Some(phys_of(0)));
        let err = session
            .change(SessionEdit::Write { offset: 1024, len: 1024 }, |w, txn| {
                w.punch_hole(txn, ino, 1024, 1024)
            })
            .unwrap_err();
        assert!(matches!(err, Error::Io), "expected Error::Io, got {err:?}");
        dev.fail_read_block(None);
        assert_eq!(read_all(), expected);

        session
            .change(SessionEdit::Write { offset: 1024, len: 1024 }, |w, txn| {
                w.punch_hole(txn, ino, 1024, 1024)
            })
            .expect("retry punch_hole after edge EIO");
        expected[1024..2048].fill(0);
        session.sync().expect("sync after punch retry");
        assert_eq!(read_all(), expected);

        // 4. Sub-block zero_range edge read EIO must leave session healthy and
        //    succeed cleanly on retry.
        dev.fail_read_block(Some(phys_of(2)));
        let zero_off = (2 * BS + 512) as u64;
        let err = session
            .change(SessionEdit::Write { offset: zero_off, len: 1024 }, |w, txn| {
                w.zero_range(txn, ino, zero_off, 1024, false)
            })
            .unwrap_err();
        assert!(matches!(err, Error::Io), "expected Error::Io, got {err:?}");
        dev.fail_read_block(None);
        assert_eq!(read_all(), expected);

        session
            .change(SessionEdit::Write { offset: zero_off, len: 1024 }, |w, txn| {
                w.zero_range(txn, ino, zero_off, 1024, false)
            })
            .expect("retry zero_range after edge EIO");
        expected[2 * BS + 512..2 * BS + 1536].fill(0);
        session.sync().expect("sync after zero_range retry");
        assert_eq!(read_all(), expected);

        // Verify allocation bitmap and derived metadata remain completely consistent.
        let cx_check = crate::Container::open(Arc::clone(&dev) as Arc<dyn Device>)
            .expect("reopen container");
        crate::allocator::Allocator::check_allocation(&cx_check).expect("check allocation");
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn pfk_sole_ref_extent_split_and_cut_preserve_crypto_state() {
        use crate::device::{FileCrypto, NewFileKey};
        use crate::manage::{FormatOptions, VolumeOptions, format_container};
        use apfuse_core::jrec::ino::ROOT_DIR;
        use apfuse_core::volume::fs_flag;

        struct PfkEnclave(Arc<dyn Device>);

        impl KeyedIo for PfkEnclave {
            fn writes(&self) -> bool {
                true
            }
            fn makes_file_keys(&self) -> bool {
                true
            }
            fn new_file_key(&self, class: u32, crypto_id: u64) -> std::io::Result<NewFileKey> {
                Ok(NewFileKey {
                    wrapped_ekwk: crypto_id.to_le_bytes().repeat(5),
                    wrapped_ek: vec![class as u8; 40],
                })
            }
            fn read_block(&self, paddr: u64, block_size: usize, buf: &mut [u8]) -> std::io::Result<()> {
                self.0.read_at(paddr * block_size as u64, buf)
            }
            fn read_volume_block(
                &self,
                paddr: u64,
                dun: u64,
                block_size: usize,
                buf: &mut [u8],
            ) -> std::io::Result<()> {
                self.0.read_at(paddr * block_size as u64, buf)?;
                xor_tweak(dun, buf);
                Ok(())
            }
            fn write_volume_blocks(&self, paddr: u64, tweak: u64, buf: &[u8]) -> std::io::Result<()> {
                let mut enc = buf.to_vec();
                for (i, chunk) in enc.chunks_mut(BS).enumerate() {
                    xor_tweak(tweak + i as u64, chunk);
                }
                self.0.write_at(paddr * BS as u64, &enc)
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
                xor_tweak(crypto.crypto_id ^ dun, buf);
                Ok(())
            }
            fn write_file_blocks(
                &self,
                crypto: FileCrypto<'_>,
                paddr: u64,
                dun: u64,
                buf: &[u8],
            ) -> std::io::Result<()> {
                let mut enc = buf.to_vec();
                for (i, chunk) in enc.chunks_mut(BS).enumerate() {
                    xor_tweak(crypto.crypto_id ^ (dun + i as u64), chunk);
                }
                self.0.write_at(paddr * BS as u64, &enc)
            }
        }

        let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 8 * 1024 * 1024])));
        let cx = format_container(
            Arc::clone(&dev) as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("PfkSplit")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        drop(cx);

        // Mark the formatted volume encrypted + per-file-key (!ONEKEY).
        {
            let mut img = dev.0.lock().unwrap();
            for block in img.chunks_exact_mut(BS) {
                if &block[32..36] != b"APSB" || !apfuse_core::checksum::verify(block) {
                    continue;
                }
                let sb = pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block).unwrap();
                let flags = sb.fs_flags.get() & !(fs_flag::UNENCRYPTED | fs_flag::ONEKEY);
                sb.fs_flags = U64::new(flags);
                apfuse_core::checksum::seal(block);
            }
        }

        let enclave = Arc::new(PfkEnclave(Arc::clone(&dev) as Arc<dyn Device>));
        let mut cx = crate::Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open");
        cx.unlock_external(Arc::clone(&enclave) as Arc<dyn KeyedIo>);
        let cx = Arc::new(cx);
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let session = Session::open(cx, oid, None, false).expect("session");
        let file = crate::ops::NewFile {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        let src = session
            .change(SessionEdit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"src", file))
            .expect("create src");
        let dst = session
            .change(SessionEdit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"dst", file))
            .expect("create dst");

        // Seed a 5-block true per-file-key extent on `src`.
        let orig: Vec<u8> = (0..(5 * BS)).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let cid = session
            .change(SessionEdit::Write { offset: 0, len: orig.len() }, |w, txn| {
                let (cid, state) = w.new_crypto_state(txn, 4)?;
                let cipher = DataCipher::File { crypto_id: cid, state };
                let (mut inode, blob) = w.read_inode(txn, src)?;
                let mut fields = Fields::parse(&blob)?;
                let paddr = txn.alloc_data(5)? as u64;
                cipher.write(txn, paddr, 0, &orig)?;
                w.note_blocks(5)?;
                let (ext_crypto, ext_flags) = cipher.extent(paddr);
                w.put_extent(
                    txn,
                    inode.private_id,
                    &FileExtent {
                        logical: 0,
                        len: 5 * BS as u64,
                        phys: paddr,
                        crypto: ext_crypto,
                        flags: ext_flags,
                    },
                )?;
                w.put_pext(txn, paddr, 5, inode.private_id, 1)?;
                w.put_dstream_id(txn, inode.private_id, 1)?;
                let ds = JDstream {
                    size: U64::new(5 * BS as u64),
                    alloced_size: U64::new(5 * BS as u64),
                    default_crypto_id: U64::new(cid),
                    total_bytes_written: U64::new(5 * BS as u64),
                    total_bytes_read: U64::new(0),
                };
                fields.set(
                    ino_ext::DSTREAM,
                    apfuse_core::xfield::xf_flag::SYSTEM_FIELD,
                    pod::as_bytes(&ds),
                );
                inode.default_protection_class = 4;
                w.put_inode(txn, src, &inode, &fields.encode()?)?;
                Ok(cid)
            })
            .expect("seed PFK file");

        // Clone [0, 5*BS) to `dst` (whose default_crypto_id is CRYPTO_SW_ID) and unlink `src`.
        session
            .change(SessionEdit::Namespace, |w, txn| {
                w.clone_range(txn, src, 0, dst, 0, 5 * BS as u64)
            })
            .expect("clone_range");
        session
            .change(SessionEdit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"src"))
            .expect("unlink src");
        session.sync().expect("sync after unlink");

        // Now `dst`'s extent is the SOLE reference (refcnt == 1) to `cid`.
        assert_eq!(session.read().volume().crypto_state(cid).unwrap().refcnt, 1);

        // 1. place_runs middle split: overwrite block 1 -> keeps head [0, BS) and tail [2*BS, 5*BS).
        let mid = vec![0xA5u8; BS];
        session
            .change(SessionEdit::Write { offset: BS as u64, len: BS }, |w, txn| {
                w.write_at(txn, dst, BS as u64, &mid)
            })
            .expect("middle overwrite on sole-ref PFK extent");
        assert_eq!(session.read().volume().crypto_state(cid).unwrap().refcnt, 2);

        // 2. place_runs head-cut / tail-only survival: overwrite [2*BS, 3*BS) inside [2*BS, 5*BS).
        let head_cut = vec![0x5Au8; BS];
        session
            .change(
                SessionEdit::Write {
                    offset: 2 * BS as u64,
                    len: BS,
                },
                |w, txn| w.write_at(txn, dst, 2 * BS as u64, &head_cut),
            )
            .expect("head-cut overwrite on PFK tail extent");
        assert_eq!(session.read().volume().crypto_state(cid).unwrap().refcnt, 2);

        // 3. cut_extents head-only survival: punch [0, BS) is complete removal;
        //    first remove block 0 so [3*BS, 5*BS) is again the SOLE ref (refcnt == 1).
        session
            .change(SessionEdit::Write { offset: 0, len: BS }, |w, txn| {
                w.punch_hole(txn, dst, 0, BS as u64)
            })
            .expect("punch block 0");
        assert_eq!(session.read().volume().crypto_state(cid).unwrap().refcnt, 1);

        // 4. cut_extents head-only survival via truncate(4*BS) on sole-ref [3*BS, 5*BS).
        session
            .change(
                SessionEdit::SetSize {
                    inode: dst,
                    size: 4 * BS as u64,
                },
                |w, txn| w.truncate(txn, dst, 4 * BS as u64),
            )
            .expect("truncate shortening sole-ref PFK extent");
        session.sync().expect("sync final");
        assert_eq!(session.read().volume().crypto_state(cid).unwrap().refcnt, 1);

        let held = session.read();
        let vol = held.volume();
        let inode = vol.inode(dst).unwrap().unwrap();
        let mut got = vec![0u8; 4 * BS];
        assert_eq!(vol.read(&inode, 0, &mut got).expect("read dst"), 4 * BS);
        assert_eq!(&got[..BS], &vec![0u8; BS][..]);
        assert_eq!(&got[BS..2 * BS], &mid[..]);
        assert_eq!(&got[2 * BS..3 * BS], &head_cut[..]);
        assert_eq!(&got[3 * BS..4 * BS], &orig[3 * BS..4 * BS]);
    }

    #[test]
    fn truncate_batch_clears_keep_size_prealloc_spans() {
        use crate::manage::{FormatOptions, VolumeOptions, format_container};
        use apfuse_core::jrec::ino::ROOT_DIR;

        let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 8 * 1024 * 1024])));
        let cx = format_container(
            Arc::clone(&dev) as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("TruncPrealloc")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let session = Session::open(cx, oid, None, false).expect("open");
        let bs = session.block_size() as u64;
        let file = crate::ops::NewFile {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        let id = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, b"f", file)
            })
            .expect("create");
        session
            .change(
                SessionEdit::Fallocate {
                    inode: id,
                    offset: 0,
                    len: 4 * bs,
                    keep_size: true,
                    zero: false,
                },
                |w, txn| {
                    w.allocate(txn, id, 0, 4 * bs, true)?;
                    let (inode, _) = w.read_inode(txn, id)?;
                    assert_eq!(w.prealloc_span(inode.private_id, 0, 4), (true, 4));
                    while !w.truncate_batch(txn, id, 0)? {}
                    assert_eq!(
                        w.prealloc_span(inode.private_id, 0, 4),
                        (false, 4),
                        "truncate_batch must clear retired KEEP_SIZE prealloc spans"
                    );
                    Ok(())
                },
            )
            .expect("allocate + truncate_batch");
    }
}
