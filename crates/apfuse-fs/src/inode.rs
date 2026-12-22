// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Inode records and the attributes derived from them.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::sync::Arc;

use apfuse_core::jrec::{self, InodeVal, RecType};
use apfuse_core::xfield::{XFields, ino_ext};
use apfuse_core::{Error, Result};

use crate::block::Block;
use crate::keys;
use crate::tree::slice_of;
use crate::volume::{Reader, View};

/// An inode record, kept as a reference into its cached tree node so that
/// reading attributes costs no allocation.
#[derive(Clone)]
pub struct Inode {
    pub id: u64,
    pub(crate) block: Arc<Block>,
    pub(crate) val: (usize, usize),
}

impl Inode {
    /// An inode from a record the caller holds rather than from a node of the
    /// tree: the record a change has just written, which there is no need to
    /// look up again to describe.
    pub fn detached(id: u64, record: &[u8]) -> Result<Self> {
        InodeVal::parse(record)
            .and_then(|v| apfuse_core::xfield::InodeFields::decode(v.xfields))
            .ok_or(Error::Malformed("invalid inode record"))?;
        let mut block = Block::zeroed(record.len().max(1).next_multiple_of(crate::block::BLOCK_ALIGN));
        block[..record.len()].copy_from_slice(record);
        Ok(Inode {
            id,
            block: Arc::new(block),
            val: (0, record.len()),
        })
    }

    #[inline]
    pub fn val(&self) -> InodeVal<'_> {
        InodeVal::parse(slice_of(&self.block, self.val)).expect("record validated on load")
    }

    #[inline]
    pub fn xfields(&self) -> XFields<'_> {
        self.val()
            .xfields()
            .expect("extended fields validated on load")
    }

    /// The file's data stream, absent for directories and for empty files.
    pub fn dstream(&self) -> Option<jrec::JDstream> {
        apfuse_core::pod::get::<jrec::JDstream>(self.xfields().get(ino_ext::DSTREAM)?)
    }

    /// Logical size in bytes, as recorded by the data stream. A symbolic link
    /// has none: its length is the length of its target, which only the volume
    /// can supply.
    pub fn size(&self) -> u64 {
        self.dstream().map_or(0, |d| d.size.get())
    }

    /// What a compressed file reads as, which its data stream does not record.
    ///
    /// macOS keeps it in the inode alongside a flag, so a listing gets it
    /// without looking at the attribute that holds the contents.
    #[inline]
    pub fn uncompressed_size(&self) -> Option<u64> {
        let val = self.val();
        val.has_uncompressed_size().then_some(val.uncompressed_size)
    }

    /// Bytes actually allocated, which exceeds `size` for preallocated files
    /// and falls short of it for sparse ones.
    pub fn allocated(&self) -> u64 {
        self.dstream().map_or(0, |d| d.alloced_size.get())
    }

    /// Device number for block and character specials.
    pub fn rdev(&self) -> Option<u32> {
        let raw = self.xfields().get(ino_ext::RDEV)?;
        apfuse_core::pod::get::<apfuse_core::le::U32>(raw).map(|v| v.get())
    }

    pub fn document_id(&self) -> Option<u32> {
        let raw = self.xfields().get(ino_ext::DOCUMENT_ID)?;
        apfuse_core::pod::get::<apfuse_core::le::U32>(raw).map(|v| v.get())
    }

    /// Name of the inode's primary link.
    pub fn primary_name(&self) -> Option<&[u8]> {
        let raw = self.xfields().get(ino_ext::NAME)?;
        raw.split_last()
            .and_then(|(&nul, rest)| (nul == 0).then_some(rest))
    }

    pub fn finder_info(&self) -> Option<&[u8]> {
        self.xfields().get(ino_ext::FINDER_INFO)
    }

    /// Bytes of the logical size that are holes.
    pub fn sparse_bytes(&self) -> Option<u64> {
        let raw = self.xfields().get(ino_ext::SPARSE_BYTES)?;
        apfuse_core::pod::get::<apfuse_core::le::U64>(raw).map(|v| v.get())
    }

    /// Number of links to report. APFS stores the count of directory entries,
    /// which for directories excludes `.` and `..`.
    pub fn nlink(&self) -> u32 {
        let v = self.val();
        if v.is_dir() {
            // A directory's link count is its subdirectory count plus itself
            // and its parent, matching what macOS reports through stat.
            v.nchildren().saturating_add(2)
        } else {
            v.nlink()
        }
    }
}

/// What `stat(2)` needs about a file.
///
/// A reader builds one from the inode record and what the volume holds beside
/// it, the same way for a published checkpoint as for an open transaction, so
/// a reply to a create says exactly what a later `stat` will.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stat {
    pub id: u64,
    pub size: u64,
    /// Bytes the file actually occupies. A sparse file's extents span its
    /// holes as well, and macOS reports what is behind them rather than what
    /// they cover, so the hole count comes off.
    pub allocated: u64,
    pub mode: u16,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    /// Raw APFS timestamp words. Use `apfuse_core::timestamp::decode` for Unix timespecs.
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub crtime: u64,
}

impl Stat {
    /// Fill in everything the inode record itself carries.
    ///
    /// The size of a symbolic link is not among it: the target lives in an
    /// attribute, so the caller supplies that.
    pub fn from_record(id: u64, val: &jrec::InodeVal<'_>, xfields: &XFields<'_>) -> Self {
        let dstream = xfields
            .get(ino_ext::DSTREAM)
            .and_then(apfuse_core::pod::get::<jrec::JDstream>);
        let sparse = xfields
            .get(ino_ext::SPARSE_BYTES)
            .and_then(apfuse_core::pod::get::<apfuse_core::le::U64>)
            .map_or(0, |v| v.get());
        Self {
            id,
            size: dstream.map_or(0, |d| d.size.get()),
            allocated: dstream
                .map_or(0, |d| d.alloced_size.get())
                .saturating_sub(sparse),
            mode: val.mode,
            nlink: if val.is_dir() {
                val.nchildren().saturating_add(2)
            } else {
                val.nlink()
            },
            uid: val.owner,
            gid: val.group,
            rdev: xfields
                .get(ino_ext::RDEV)
                .and_then(apfuse_core::pod::get::<apfuse_core::le::U32>)
                .map_or(0, |v| v.get()),
            atime: val.access_time,
            mtime: val.mod_time,
            ctime: val.change_time,
            crtime: val.create_time,
        }
    }
}

impl core::fmt::Debug for Inode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let v = self.val();
        f.debug_struct("Inode")
            .field("id", &self.id)
            .field("mode", &format_args!("{:#o}", v.mode))
            .field("size", &self.size())
            .finish()
    }
}

/// An inode together with everything needed to read it.
#[derive(Clone, Debug)]
pub struct OpenFile {
    pub inode: Inode,
    /// Logical size of the data stream, zero when there is none.
    pub size: u64,
    pub extents: Vec<crate::file::Extent>,
    /// Set when the contents are in an attribute rather than the stream, which
    /// is how macOS keeps most of its own binaries.
    pub compressed: Option<crate::decmpfs::Compressed>,
    /// What reading those contents worked out last time.
    pub pieces: crate::decmpfs::Pieces,
}

impl<V: View> Reader<V> {
    /// Number of inodes sharing a data stream.
    ///
    /// APFS raw devices require exclusive ownership of their backing stream,
    /// so callers which expose a file's physical extents need this record as
    /// well as the inode's link count.
    pub fn dstream_refcount(&self, stream_id: u64) -> Result<u32> {
        let tree = self.fs_tree()?;
        let Some((block, kv)) = tree.lookup(keys::fs_head(stream_id, RecType::DSTREAM_ID))? else {
            return Err(Error::NoMapping {
                oid: stream_id,
                xid: self.xid(),
            });
        };
        let value = apfuse_core::pod::get::<jrec::JDstreamIdVal>(slice_of(&block, kv.val))
            .ok_or(Error::Malformed("short data-stream id record"))?;
        Ok(value.refcnt.get())
    }

    /// Load an inode and its extents in a single descent.
    ///
    /// A file's records are contiguous in the tree — the inode, then its
    /// attributes, then its extents — so one walk collects both. Doing it as
    /// two lookups doubles the cost of reading a small file, which is most of
    /// what a source tree or a dependency directory contains.
    pub fn open_file(&self, id: u64) -> Result<Option<OpenFile>> {
        let Some(key) = keys::inode_head(id) else {
            return Ok(None);
        };
        let tree = self.fs_tree()?;
        let Some(mut cur) = tree.seek_ge(key)? else {
            return Ok(None);
        };

        let mut found: Option<Inode> = None;
        let mut compressed = None;
        let mut extents = Vec::new();
        let mut prev_extent_end: Option<u64> = None;
        let mut stream = id;
        let mut order = crate::data::Ascending::new(false);
        while let Some((k, v)) = cur.entry()? {
            let hdr = jrec::key_header(k).ok_or(Error::Malformed("short catalog key"))?;
            order.check(k)?;
            if hdr.obj_id() != id {
                break;
            }
            match hdr.rec_type() {
                RecType::INODE => {
                    let (block, kv) = cur
                        .current_raw()
                        .ok_or(Error::Malformed("cursor lost its entry"))?;
                    let val = InodeVal::parse(slice_of(&block, kv.val))
                        .ok_or(Error::Malformed("short inode record"))?;
                    apfuse_core::xfield::InodeFields::decode(val.xfields)
                        .ok_or(Error::Malformed("invalid inode extended fields"))?;
                    stream = val.private_id;
                    found = Some(Inode {
                        id,
                        block,
                        val: kv.val,
                    });
                }
                RecType::FILE_EXTENT => {
                    if found.is_some() && stream == id {
                        let ext = crate::file::Extent::from_catalog(self.container(), k, v)?;
                        if prev_extent_end.is_some_and(|prev| ext.logical < prev) {
                            return Err(Error::Malformed("overlapping file extents"));
                        }
                        prev_extent_end = Some(ext.end());
                        extents.push(ext);
                    }
                }
                RecType::XATTR => {
                    // The header saying how large the file really is sits in
                    // an attribute, and the walk is already passing it.
                    // Only a file macOS marked compressed is one: the record
                    // comes before the attributes, so the flag is known here.
                    if found
                        .as_ref()
                        .is_some_and(|i| i.val().bsd_flags & crate::decmpfs::UF_COMPRESSED != 0)
                        && jrec::XattrKey::parse(k).is_some_and(|x| x.name == crate::decmpfs::XATTR)
                        && let Some(x) = jrec::XattrVal::parse(v)
                        && x.flags & jrec::xattr_flag::DATA_EMBEDDED != 0
                    {
                        compressed = crate::decmpfs::parse(x.data);
                    }
                }
                // Records past the extents belong to directories and links.
                t if t > RecType::FILE_EXTENT => break,
                _ => {}
            }
            if !cur.next()? {
                break;
            }
        }

        let Some(inode) = found else { return Ok(None) };
        // A hard link or a clone reads a stream that is not its own, and that
        // one is elsewhere in the tree.
        if stream != id || self.fext_tree()?.is_some() {
            extents = self.extent_map(stream)?;
        }
        let size = inode.dstream().map_or(0, |d| d.size.get());
        let compressed = if size != 0 {
            None
        } else if compressed.is_some() {
            compressed
        } else {
            // The record walk can read an embedded header directly. A
            // stream-backed decmpfs attribute requires a positional read.
            self.compression(&inode)?
        };
        Ok(Some(OpenFile {
            inode,
            size,
            extents,
            compressed,
            pieces: crate::decmpfs::Pieces::default(),
        }))
    }

    /// Load one inode by number.
    pub fn inode(&self, id: u64) -> Result<Option<Inode>> {
        let Some(key) = keys::inode_head(id) else {
            return Ok(None);
        };
        let tree = self.fs_tree()?;
        let Some((block, kv)) = tree.lookup(key)? else {
            return Ok(None);
        };
        InodeVal::parse(slice_of(&block, kv.val))
            .and_then(|v| apfuse_core::xfield::InodeFields::decode(v.xfields))
            .ok_or(Error::Malformed("invalid inode record"))?;
        Ok(Some(Inode {
            id,
            block,
            val: kv.val,
        }))
    }

    /// Load one inode, and say whether it has extended attributes when the
    /// node it lies in shows it: an inode's attributes are the records that
    /// follow its own, so the record after it is one of them or there are
    /// none. `None` when the inode's record ends its node, which leaves it
    /// to [`xattr_list`](Self::xattr_list) to find out.
    pub fn inode_with_xattr_hint(&self, id: u64) -> Result<Option<(Inode, Option<bool>)>> {
        let Some(key) = keys::inode_head(id) else {
            return Ok(None);
        };
        let tree = self.fs_tree()?;
        let Some(cur) = tree.seek(key)? else {
            return Ok(None);
        };
        if !cur.matched_exactly() {
            return Ok(None);
        }
        let Some((block, kv)) = cur.current_raw() else {
            return Ok(None);
        };
        InodeVal::parse(slice_of(&block, kv.val))
            .and_then(|v| apfuse_core::xfield::InodeFields::decode(v.xfields))
            .ok_or(Error::Malformed("invalid inode record"))?;
        let xattrs = cur.next_in_leaf().map(|(k, _)| {
            jrec::key_header(k).is_some_and(|h| h.obj_id() == id && h.rec_type() == RecType::XATTR)
        });
        Ok(Some((
            Inode {
                id,
                block,
                val: kv.val,
            },
            xattrs,
        )))
    }

    /// Load an inode, failing when it does not exist.
    pub fn inode_required(&self, id: u64) -> Result<Inode> {
        self.inode(id)?.ok_or(Error::NoMapping {
            oid: id,
            xid: self.xid(),
        })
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
    use apfuse_core::jrec::{JFileExtentKey, JFileExtentVal, JKey};
    use apfuse_core::le::{U32, U64};
    use apfuse_core::object::{ObjType, Storage};

    #[test]
    fn open_file_rejects_overlapping_file_extents() {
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

        let dev = crate::sync::Arc::new(Mem(std::sync::Mutex::new(vec![0u8; 8 * 1024 * 1024])));
        let cx = format_container(
            crate::sync::Arc::clone(&dev) as crate::sync::Arc<dyn crate::device::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("OverlapExt")),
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
                w.write_at(txn, id, 0, &[0x42u8; 8192])?;
                Ok(id)
            })
            .expect("create + write");
        session.sync().expect("sync");

        // Inject an overlapping FILE_EXTENT at logical=4096 inside [0, 8192).
        session
            .change(SessionEdit::Metadata, |w, txn| {
                let mut recs = {
                    let reader = w.reader(txn);
                    let tree = reader.fs_tree()?;
                    let mut out = Vec::new();
                    let mut iter = tree.iter()?;
                    while let Some((k, v)) = iter.next_with(|k, v| (k.to_vec(), v.to_vec()))? {
                        out.push((k, v));
                    }
                    out
                };
                let overlap_k = apfuse_core::pod::as_bytes(&JFileExtentKey {
                    hdr: JKey::new(ino, RecType::FILE_EXTENT),
                    logical_addr: U64::new(4096),
                })
                .to_vec();
                let overlap_v = apfuse_core::pod::as_bytes(&JFileExtentVal {
                    len_and_flags: U64::new(4096),
                    phys_block_num: U64::new(0),
                    crypto_id: U64::new(0),
                })
                .to_vec();
                recs.push((overlap_k, overlap_v));
                recs.sort_by(|(a, _), (b, _)| crate::keys::fs_key_cmp_with(a, b, true));

                let root_oid = w.sb.root_tree_oid.get();
                let root_paddr = txn.alloc(1)?;
                let mut root = txn.take_block();
                let mut info = BtreeInfo::default();
                info.fixed.flags = U32::new(tree_flag::KV_NONALIGNED);
                info.fixed.node_size = U32::new(4096);
                let spec = NodeSpec {
                    oid: root_oid,
                    xid: txn.xid(),
                    storage: Storage::VIRTUAL,
                    subtype: ObjType::FSTREE,
                    level: 0,
                    is_root: true,
                    is_leaf: true,
                    hashed: false,
                    noheader: false,
                    layout: Layout::Variable,
                };
                build(
                    &mut root,
                    &spec,
                    recs.iter().map(|(k, v)| (&k[..], &v[..])),
                    Some(&info),
                )
                .expect("build root");
                txn.stage(root_paddr, root)?;
                w.omap_put(txn, root_oid, root_paddr)?;
                Ok(())
            })
            .expect("inject overlap");
        session.sync().expect("sync overlap");

        let held = session.read();
        let err = held
            .volume()
            .open_file(ino)
            .expect_err("open_file must reject overlapping extents");
        assert!(matches!(err, Error::Malformed("overlapping file extents")));
    }
}
