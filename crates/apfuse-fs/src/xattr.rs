// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Extended attributes.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::sync::Arc;

use apfuse_core::jrec::{self, JDstream, RecType, XattrKey, XattrVal, xattr_flag};
use apfuse_core::{Error, Result};

use crate::block::Block;
use crate::keys;
use crate::tree::slice_of;
use crate::volume::{Reader, View};

/// Largest attribute value this driver will materialise in memory.
///
/// macOS caps an extended attribute at 64 MiB; anything claiming more is a
/// corrupt record, and reading it would mean trusting an on-disk size to size
/// an allocation.
pub const XATTR_MAX_SIZE: u64 = 64 << 20;

const BAD_LINK: Error = Error::Malformed("invalid symlink attribute");

pub(crate) fn fork_allocation(attr: XattrVal<'_>) -> Result<u64> {
    if !attr.is_stream() {
        return Ok(0);
    }
    let (_, ds) = attr
        .stream()
        .ok_or(Error::Malformed("short resource fork descriptor"))?;
    Ok(ds.alloced_size.get())
}

fn link_stream(attr: XattrVal<'_>) -> Result<(u64, u64)> {
    let (id, stream) = attr.stream().ok_or(BAD_LINK)?;
    let size = stream.size.get();
    if size == 0 || size > apfuse_core::symlink::MAX_STORED as u64 {
        return Err(BAD_LINK);
    }
    Ok((id, size))
}

pub(crate) fn link_len(
    attr: XattrVal<'_>,
    read: impl FnOnce(u64, u64, u64, &mut [u8]) -> Result<usize>,
) -> Result<u64> {
    if attr.flags & xattr_flag::DATA_EMBEDDED != 0 {
        return apfuse_core::symlink::target(attr.data)
            .map(|path| path.len() as u64)
            .ok_or(BAD_LINK);
    }
    let (id, size) = link_stream(attr)?;
    let mut last = [0];
    if read(id, size, size - 1, &mut last)? != 1 {
        return Err(Error::Io);
    }
    apfuse_core::symlink::visible_len(size, last[0]).ok_or(BAD_LINK)
}

/// Attribute macOS uses to store a symbolic link's target.
/// The longest attribute name, in bytes: macOS's `XATTR_MAXNAMELEN`, past
/// which it can neither read nor remove one. Linux allows 255, and refuses a
/// longer name with `ERANGE`, which is what a frontend answers past this.
pub const XATTR_NAME_MAX: usize = 127;

pub const XATTR_SYMLINK: &[u8] = b"com.apple.fs.symlink";
/// Attribute holding a file's decmpfs compression header.
pub const XATTR_DECMPFS: &[u8] = b"com.apple.decmpfs";
/// Attribute holding a file's resource fork.
pub const XATTR_RESOURCE_FORK: &[u8] = b"com.apple.ResourceFork";
/// Attribute holding a file's 32-byte Finder info.
pub const XATTR_FINDER_INFO: &[u8] = b"com.apple.FinderInfo";

/// How macOS exposes an attribute through the extended attribute interface.
///
/// Two families never reach userspace: the attribute holding a symbolic link's
/// target, which `readlink` covers instead, and the `com.apple.system.*`
/// attributes that carry access control lists, which have their own API.
/// macOS reports the first as absent and refuses the second outright.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Visibility {
    /// Listed and readable.
    Public,
    /// Present on disk but reported as having no such attribute.
    Hidden,
    /// Present on disk; reads are refused.
    Denied,
}

/// Classify an attribute name the way macOS does.
///
/// Linux keeps things in namespaces macOS never writes — a file's
/// capabilities in `security.capability`, an access control list in
/// `system.posix_acl_access`, an overlay's state in `trusted.` — and a volume
/// Linux is living on has to be able to hold them. They were once answered as
/// absent without looking, which is right for reading a macOS disk and wrong
/// for being a filesystem: `setcap` and `setfacl` both fail against a volume
/// that will not store what they are for, and a root filesystem needs both.
///
/// Answering them properly costs a descent through the tree to find nothing,
/// which is a quarter of a microsecond against the twenty a request already
/// spent getting here.
pub fn visibility(name: &[u8]) -> Visibility {
    if name == XATTR_SYMLINK {
        return Visibility::Hidden;
    }
    if name.starts_with(b"com.apple.system.") {
        return Visibility::Denied;
    }
    Visibility::Public
}

/// The unit `st_blocks` counts in, and the length below which nothing treats
/// a file as sparse.
const SECTOR: u64 = 512;

/// An attribute value, still resident in the tree node that holds it.
#[derive(Clone)]
pub struct Xattr {
    block: Arc<Block>,
    val: (usize, usize),
}

impl Xattr {
    #[inline]
    fn parsed(&self) -> XattrVal<'_> {
        XattrVal::parse(slice_of(&self.block, self.val)).expect("record validated on load")
    }

    #[inline]
    pub fn flags(&self) -> u16 {
        self.parsed().flags
    }

    /// Bytes of an attribute small enough to live in the record.
    pub fn inline(&self) -> Option<&[u8]> {
        let v = self.parsed();
        (v.flags & xattr_flag::DATA_EMBEDDED != 0).then_some(v.data)
    }

    /// Stream id and description for an attribute stored out of line.
    pub fn stream(&self) -> Option<(u64, JDstream)> {
        self.parsed().stream()
    }

    /// Size of the value in bytes, inline or not.
    pub fn len(&self) -> u64 {
        match self.stream() {
            Some((_, ds)) => ds.size.get(),
            None => self.inline().map_or(0, |b| b.len() as u64),
        }
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl core::fmt::Debug for Xattr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Xattr")
            .field("flags", &format_args!("{:#x}", self.flags()))
            .field("len", &self.len())
            .finish()
    }
}

impl<V: View> Reader<V> {
    /// Enumerate the attribute names macOS would report for an inode.
    pub fn xattr_list(&self, ino: u64, f: impl FnMut(&[u8]) -> bool) -> Result<()> {
        // On a file macOS compressed, the two attributes holding the contents
        // are macOS's own business: it lists neither and answers ENOATTR for
        // both. A driver that hands them out instead has `cp -a` copy a stale
        // header and a second copy of the whole payload onto every
        // destination file, and leave it there.
        let hidden = self.is_compressed(ino)?;
        self.xattr_list_known(ino, hidden, f)
    }

    /// As [`xattr_list`](Self::xattr_list), for a caller that already knows
    /// whether the inode is compressed (`UF_COMPRESSED`), as a kernel holding
    /// the inode does: one walk of the tree instead of two.
    pub fn xattr_list_known(
        &self,
        ino: u64,
        hidden: bool,
        mut f: impl FnMut(&[u8]) -> bool,
    ) -> Result<()> {
        self.xattr_list_raw(ino, |name| {
            if hidden && crate::decmpfs::holds_contents(name) {
                return true;
            }
            visibility(name) != Visibility::Public || f(name)
        })
    }

    /// Whether this inode is a file macOS compressed.
    pub fn is_compressed(&self, ino: u64) -> Result<bool> {
        Ok(self
            .inode(ino)?
            .is_some_and(|i| i.val().bsd_flags & crate::decmpfs::UF_COMPRESSED != 0))
    }

    /// Enumerate every attribute stored on an inode, including the ones macOS
    /// keeps to itself.
    pub fn xattr_list_raw(&self, ino: u64, mut f: impl FnMut(&[u8]) -> bool) -> Result<()> {
        let tree = self.fs_tree()?;
        let Some(mut cur) = tree.seek_ge(keys::fs_head(ino, RecType::XATTR))? else {
            return Ok(());
        };
        let mut order = crate::data::Ascending::new(false);
        loop {
            let Some((k, _)) = cur.entry()? else {
                return Ok(());
            };
            let hdr = jrec::key_header(k).ok_or(Error::Malformed("short xattr key"))?;
            order.check(k)?;
            if hdr.obj_id() != ino || hdr.rec_type() != RecType::XATTR {
                return Ok(());
            }
            let xk = XattrKey::parse(k).ok_or(Error::Malformed("invalid xattr name"))?;
            if !f(xk.name) {
                return Ok(());
            }
            if !cur.next()? {
                return Ok(());
            }
        }
    }

    /// Fetch one attribute by name.
    pub fn xattr(&self, ino: u64, name: &[u8]) -> Result<Option<Xattr>> {
        let tree = self.fs_tree()?;
        let Some((block, kv)) = tree.lookup(keys::xattr(ino, name))? else {
            return Ok(None);
        };
        if XattrKey::parse(slice_of(&block, kv.key)).is_none()
            || XattrVal::parse_for(ino, slice_of(&block, kv.val)).is_none()
        {
            return Err(Error::Malformed("invalid xattr record"));
        }
        Ok(Some(Xattr { block, val: kv.val }))
    }

    /// Read an attribute's bytes, following a data stream when it has one.
    pub fn xattr_read(&self, ino: u64, name: &[u8], out: &mut Vec<u8>) -> Result<bool> {
        let Some(x) = self.xattr(ino, name)? else {
            return Ok(false);
        };
        if let Some(bytes) = x.inline() {
            out.extend_from_slice(bytes);
            return Ok(true);
        }
        let Some((id, ds)) = x.stream() else {
            return Ok(false);
        };
        let size = ds.size.get();
        if size > XATTR_MAX_SIZE {
            return Err(Error::Malformed(
                "extended attribute larger than the maximum",
            ));
        }
        let start = out.len();
        out.resize(start + size as usize, 0);
        let n = if self.hashed_as_expanded(ino, name)? {
            self.read_stream_raw(id, size, 0, &mut out[start..])?
        } else {
            self.read_stream(id, size, 0, &mut out[start..])?
        };
        out.truncate(start + n);
        Ok(true)
    }

    /// Whether attribute `name` of `ino` is a stream whose seal describes not
    /// its own bytes but what they expand to: a compressed file's resource
    /// fork on a sealed volume, whose hash records are filed under the fork
    /// and cover the file's contents (see `decmpfs`). Such a stream is read as
    /// it lies, and checked when it is expanded.
    fn hashed_as_expanded(&self, ino: u64, name: &[u8]) -> Result<bool> {
        Ok(self.superblock().is_sealed()
            && name == XATTR_RESOURCE_FORK
            && self.is_compressed(ino)?)
    }

    /// How long an attribute's value is, without reading it.
    pub fn xattr_len(&self, ino: u64, name: &[u8]) -> Result<Option<u64>> {
        let Some(x) = self.xattr(ino, name)? else {
            return Ok(None);
        };
        if let Some(bytes) = x.inline() {
            return Ok(Some(bytes.len() as u64));
        }
        Ok(x.stream().map(|(_, ds)| ds.size.get()))
    }

    /// Read part of an attribute's value.
    ///
    /// A compressed file's contents are a resource fork of megabytes, read one
    /// sixty-four-kilobyte piece at a time; reading the whole value for each
    /// piece would make the file quadratic in its own length.
    pub fn xattr_read_at(
        &self,
        ino: u64,
        name: &[u8],
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize> {
        self.attr_bytes(ino, name, offset, out, false)
    }

    pub(crate) fn compression_xattr_at(
        &self,
        id: u64,
        name: &[u8],
        off: u64,
        out: &mut [u8],
    ) -> Result<usize> {
        self.attr_bytes(id, name, off, out, true)
    }

    fn attr_bytes(
        &self,
        ino: u64,
        name: &[u8],
        offset: u64,
        out: &mut [u8],
        decoder: bool,
    ) -> Result<usize> {
        let Some(x) = self.xattr(ino, name)? else {
            return Ok(0);
        };
        if let Some(bytes) = x.inline() {
            let from = offset.min(bytes.len() as u64) as usize;
            let n = out.len().min(bytes.len() - from);
            out[..n].copy_from_slice(&bytes[from..from + n]);
            return Ok(n);
        }
        let Some((id, ds)) = x.stream() else {
            return Ok(0);
        };
        if decoder || self.hashed_as_expanded(ino, name)? {
            self.read_stream_raw(id, ds.size.get(), offset, out)
        } else {
            self.read_stream(id, ds.size.get(), offset, out)
        }
    }

    /// Size `stat` should report for an inode.
    ///
    /// A symbolic link stores its target in an extended attribute rather than
    /// a data stream, and macOS reports the target's length.
    pub fn stat_size(&self, inode: &crate::inode::Inode) -> Result<u64> {
        if inode.val().is_symlink() {
            let attr = self.xattr(inode.id, XATTR_SYMLINK)?.ok_or(BAD_LINK)?;
            return link_len(attr.parsed(), |id, size, off, buf| {
                self.read_stream(id, size, off, buf)
            });
        }
        // A compressed file's stream is empty. macOS records what it reads as
        // in the inode, so the attribute holding the contents need not be
        // looked up at all — which matters, because this is what `ls -l` asks
        // of every file it lists.
        if let Some(size) = inode.uncompressed_size() {
            return Ok(size);
        }
        if inode.size() == 0
            && let Some(c) = self.compression(inode)?
        {
            return Ok(c.size);
        }
        Ok(inode.size())
    }

    /// Everything `stat(2)` reports about an inode.
    pub fn stat(&self, inode: &crate::inode::Inode) -> Result<crate::inode::Stat> {
        let val = inode.val();
        let mut stat = crate::inode::Stat::from_record(inode.id, &val, &inode.xfields());
        if val.is_symlink() {
            stat.size = self.readlink(inode.id)?.map_or(0, |t| t.len() as u64);
            return Ok(stat);
        }
        let compressed = if let Some(size) = inode.uncompressed_size() {
            stat.size = size;
            true
        } else if stat.size == 0
            && let Some(c) = self.compression(inode)?
        {
            stat.size = c.size;
            true
        } else {
            false
        };
        // The data fork and resource fork both contribute to allocation.
        if val.internal_flags & apfuse_core::jrec::inode_flag::NO_RSRC_FORK == 0 {
            stat.allocated = stat
                .allocated
                .checked_add(self.compressed_blocks(inode.id)?)
                .ok_or(Error::Malformed("inode allocation overflow"))?;
        }
        if compressed && stat.size >= SECTOR {
            // A payload small enough to sit beside its record occupies no
            // blocks at all, and macOS reports none. One block is reported
            // instead, because `tar -S` takes a file with no blocks to be one
            // long hole and writes it out as zeros without reading it. Below
            // one sector nothing does that — tar's own rule — so the smallest
            // files keep macOS's answer exactly.
            stat.allocated = stat.allocated.max(self.container().block_size() as u64);
        }
        Ok(stat)
    }

    /// The space an inode's resource fork takes.
    ///
    /// macOS counts it in `st_blocks` along with the data fork, which matters
    /// most for a compressed file: its data stream is empty and the fork is
    /// where its contents are, so without this such a file reports no blocks
    /// at all — and GNU tar's sparse mode takes a file with no blocks to be
    /// one long hole and writes out zeros without reading it.
    fn compressed_blocks(&self, ino: u64) -> Result<u64> {
        let Some(x) = self.xattr(ino, crate::decmpfs::RESOURCE_FORK)? else {
            return Ok(0);
        };
        fork_allocation(x.parsed())
    }

    /// Target of a symbolic link.
    pub fn readlink(&self, ino: u64) -> Result<Option<Vec<u8>>> {
        let Some(x) = self.xattr(ino, XATTR_SYMLINK)? else {
            return Ok(None);
        };
        if let Some(bytes) = x.inline() {
            return Ok(Some(
                apfuse_core::symlink::target(bytes)
                    .ok_or(BAD_LINK)?
                    .to_vec(),
            ));
        }
        let (id, size) = link_stream(x.parsed())?;
        let mut bytes = vec![0; size as usize];
        if self.read_stream(id, size, 0, &mut bytes)? != bytes.len() {
            return Err(Error::Io);
        }
        let len = apfuse_core::symlink::target(&bytes).ok_or(BAD_LINK)?.len();
        bytes.truncate(len);
        Ok(Some(bytes))
    }
}

#[cfg(test)]
mod symlink_tests {
    use super::*;

    #[test]
    fn streamed_stat_uses_the_last_payload_byte() {
        for last in [0, b'x'] {
            let descriptor = apfuse_core::xattr_stream::descriptor(42, 3805, 4096, 0);
            let record = XattrVal::encode(xattr_flag::DATA_STREAM, &descriptor);
            let val = XattrVal::parse(&record).unwrap();
            let got = link_len(val, |id, size, off, buf| {
                assert_eq!((id, size, off, buf.len()), (42, 3805, 3804, 1));
                buf[0] = last;
                Ok(1)
            })
            .unwrap();
            assert_eq!(got, 3805 - u64::from(last == 0));
            assert_eq!(link_len(val, |_, _, _, _| Ok(0)), Err(Error::Io));
        }
    }

    #[test]
    fn invalid_symlink_sizes_are_rejected_before_data_io() {
        for size in [0, 4097, u64::MAX] {
            let descriptor = apfuse_core::xattr_stream::descriptor(42, size, 4096, 0);
            let record = XattrVal::encode(xattr_flag::DATA_STREAM, &descriptor);
            assert!(
                link_len(XattrVal::parse(&record).unwrap(), |_, _, _, _| panic!(
                    "unexpected read"
                ))
                .is_err()
            );
        }
    }

    #[cfg(feature = "rw")]
    #[test]
    fn xattr_list_raw_and_open_file_reject_dag_duplicate_leaf() {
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

        let dev = crate::sync::Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 16 * 1024 * 1024])));
        let cx = format_container(
            crate::sync::Arc::clone(&dev) as crate::sync::Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("DagTest")),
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
        let ino = session
            .change(SessionEdit::Namespace, |w, txn| {
                let id = w.create(txn, ROOT_DIR, b"f", file)?;
                w.set_xattr(txn, id, b"user.a", b"1", 0)?;
                w.set_xattr(txn, id, b"user.b", b"2", 0)?;
                Ok(id)
            })
            .expect("create file with xattrs");
        session.sync().expect("sync");

        // Replace the volume's fs_tree root with a 2-level DAG where two index
        // entries point to the same child leaf containing `ino`'s records.
        session
            .change(SessionEdit::Metadata, |w, txn| {
                // Collect existing fs_tree records and build a 2-level DAG:
                // root (level 1) with two index entries both naming the same
                // newly-mapped leaf oid (level 0).
                let vol_xid = txn.xid();
                let recs = {
                    let reader = w.reader(txn);
                    let tree = reader.fs_tree()?;
                    let mut recs = Vec::new();
                    let mut iter = tree.iter()?;
                    while let Some((k, v)) = iter.next_with(|k, v| (k.to_vec(), v.to_vec()))? {
                        recs.push((k, v));
                    }
                    recs
                };
                let leaf_oid = txn.next_oid()?;
                let leaf_paddr = txn.alloc(1)?;
                let mut leaf = txn.take_block();
                let leaf_spec = NodeSpec {
                    oid: leaf_oid,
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
                    &leaf_spec,
                    recs.iter().map(|(k, v)| (&k[..], &v[..])),
                    None,
                )
                .expect("build leaf");
                txn.stage(leaf_paddr, leaf)?;

                let root_oid = w.sb.root_tree_oid.get();
                let root_paddr = txn.alloc(1)?;
                let mut root = txn.take_block();
                let mut info = BtreeInfo::default();
                info.fixed.flags = U32::new(tree_flag::KV_NONALIGNED);
                info.fixed.node_size = U32::new(4096);
                let leaf_ref = U64::new(leaf_oid).raw().to_ne_bytes().to_vec();
                let sep1 = recs[0].0.clone();
                let sep2 = recs.last().unwrap().0.clone();
                let idx = [(sep1, leaf_ref.clone()), (sep2, leaf_ref)];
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

                w.omap_put(txn, leaf_oid, leaf_paddr)?;
                w.omap_put(txn, root_oid, root_paddr)?;
                Ok(())
            })
            .expect("install dag fs_tree");
        session.sync().expect("sync dag");

        let held = session.read();
        let vol = held.volume();
        let err = vol
            .xattr_list_raw(ino, |_| true)
            .expect_err("xattr_list_raw must reject DAG duplicate leaf");
        assert!(matches!(err, Error::Malformed("tree keys out of order")));
        let err = vol
            .open_file(ino)
            .expect_err("open_file must reject DAG duplicate leaf");
        assert!(matches!(err, Error::Malformed("tree keys out of order")));
    }
}
