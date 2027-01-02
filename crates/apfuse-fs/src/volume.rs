// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Volume mount and filesystem tree access.
//!
//! A volume is read the same way whether a checkpoint published it or an open
//! transaction is still changing it. [`View`] is what the two have in common:
//! a superblock, the filesystem tree it names, the container underneath and a
//! way to read file data. [`Reader`] answers everything else from those alone
//! — names and directories, inodes and `stat`, attributes, extents, file
//! contents — and a mounted [`Volume`] is a reader over the checkpoint it was
//! mounted from.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::sync::Arc;

use apfuse_core::integrity::{IntegrityMetaPhys, SealStatus};
use apfuse_core::object::{ObjType, Oid, Paddr, Xid};
use apfuse_core::pod;
use apfuse_core::volume::ApfsSuperblock;
use apfuse_core::{Error, Result};

use crate::block::Block;
use crate::container::{Container, CxRef, NodeCheck, Omap, TreeCtx};
use crate::tree::{ChildKind, NodeSource, Tree};

/// One state of a volume, as much of it as reading needs.
///
/// A published checkpoint is one ([`Mounted`]). An open transaction is
/// another (`write::TxnSource`): its staged nodes and data read exactly as
/// they will once it is published, so nothing has to be published, or
/// rebuilt, for a reader to see what an operation did.
pub trait View {
    /// The volume superblock as this state has it.
    fn superblock(&self) -> &ApfsSuperblock;
    /// The container the volume lives in.
    fn container(&self) -> &Container;
    /// The transaction this state belongs to.
    fn xid(&self) -> Xid;
    /// The filesystem tree: inodes, directory entries, extents, attributes.
    fn fs_tree(&self) -> Result<Tree<'_, dyn NodeSource + '_>>;
    /// The tree a sealed volume keeps its file extents in, when it has one.
    fn fext_tree(&self) -> Result<Option<Tree<'_, dyn NodeSource + '_>>>;
    /// The tree recording who references each run of the volume's blocks,
    /// when it has one.
    fn extentref_tree(&self) -> Result<Option<Tree<'_, dyn NodeSource + '_>>>;
    /// Whether this view's cryptographic volume seal is intact and verified.
    ///
    /// Returns `false` for unsealed volumes and for sealed volumes whose
    /// `IntegrityMetaPhys` carries `APFS_SEAL_BROKEN`.
    #[inline]
    fn is_seal_verified(&self) -> bool {
        false
    }
    /// Read file data at byte offset `at` of the container, through the
    /// volume's cipher when it has one.
    fn read_data(&self, at: u64, buf: &mut [u8]) -> Result<()>;
    /// Read file data at byte offset `at` of the container, decrypted through
    /// the volume's key under the tweak at byte offset `crypto_at`.
    #[cfg(feature = "encryption")]
    fn read_volume_data(&self, at: u64, crypto_at: u64, buf: &mut [u8]) -> Result<()>;
}

/// Everything a reader asks of a volume, answered from one [`View`] of it.
///
/// The read paths in `dir`, `inode`, `xattr`, `file` and `decmpfs` are this
/// type's methods, so they serve an open transaction exactly as they serve a
/// published checkpoint.
pub struct Reader<V>(pub V);

impl<V: View> Reader<V> {
    #[inline]
    pub fn superblock(&self) -> &ApfsSuperblock {
        self.0.superblock()
    }
    #[inline]
    pub fn container(&self) -> &Container {
        self.0.container()
    }
    #[inline]
    pub fn xid(&self) -> Xid {
        self.0.xid()
    }
    /// The filesystem tree: inodes, directory entries, extents, attributes.
    #[inline]
    pub fn fs_tree(&self) -> Result<Tree<'_, dyn NodeSource + '_>> {
        self.0.fs_tree()
    }
    /// Sealed volumes keep file extents here instead of in the filesystem tree.
    #[inline]
    pub fn fext_tree(&self) -> Result<Option<Tree<'_, dyn NodeSource + '_>>> {
        self.0.fext_tree()
    }
    /// The container-wide reverse map from physical extents to their owners.
    #[inline]
    pub fn extentref_tree(&self) -> Result<Option<Tree<'_, dyn NodeSource + '_>>> {
        self.0.extentref_tree()
    }
    /// Whether the volume's cryptographic seal is intact and verified.
    #[inline]
    pub fn is_seal_verified(&self) -> bool {
        self.0.is_seal_verified()
    }
}

/// A mounted APFS volume: a [`Reader`] over the checkpoint it was mounted
/// from.
pub type Volume<'c> = Reader<Mounted<'c>>;

/// A volume's trees as a published checkpoint, or one of its snapshots, left
/// them.
pub struct Mounted<'c> {
    /// Boxed: at ~1 KiB it would dominate mount and checkpoint-adopt frames if
    /// moved by value on a kernel stack.
    sb: Box<ApfsSuperblock>,
    /// Resolves virtual objects — the filesystem tree and its nodes.
    vctx: TreeCtx<'c>,
    /// Resolves physical objects — the extent reference and snapshot trees.
    pctx: TreeCtx<'c>,
    root_tree: Arc<Block>,
    extentref_tree: Option<Arc<Block>>,
    snap_meta_tree: Option<Arc<Block>>,
    fext_tree: Option<Arc<Block>>,
    /// Seal state, present only on a sealed volume.
    integrity: Option<(IntegrityMetaPhys, SealStatus)>,
    xid: Xid,
}

impl<'c> Volume<'c> {
    /// Read a volume's superblock without opening any of its trees.
    pub fn superblock_of(cx: &Container, oid: Oid, xid: Xid) -> Result<Box<ApfsSuperblock>> {
        let paddr = cx.resolve_at(cx.omap(), oid, xid)?;
        let block = cx.read_checked(paddr, ObjType::FS)?;
        let sb = pod::read::<ApfsSuperblock>(&block).ok_or(Error::Malformed("short apsb"))?;
        if sb.o.oid.get() != oid || sb.o.xid.get() > xid {
            return Err(Error::Malformed("mismatched live volume superblock"));
        }
        if !sb.is_valid_magic() {
            return Err(Error::BadMagic {
                expected: apfuse_core::volume::APFS_MAGIC,
                found: sb.magic.get(),
            });
        }
        Ok(pod::boxed(sb))
    }

    /// Resolve a live table slot and verify the APSB claims that same slot.
    pub fn superblock_in_slot(cx: &Container, slot: usize) -> Result<Box<ApfsSuperblock>> {
        let sb = Self::superblock_of(cx, cx.volume_oid(slot)?, cx.xid())?;
        if sb.fs_index.get() as usize != slot {
            return Err(Error::Malformed("volume superblock in wrong slot"));
        }
        Ok(sb)
    }

    /// Mount the volume whose superblock has virtual object id `oid`.
    pub fn open(cx: &'c Container, oid: Oid) -> Result<Self> {
        Self::open_at(cx, oid, cx.xid())
    }

    /// Mount the volume as it stood at transaction `xid`.
    pub fn open_at(cx: &'c Container, oid: Oid, xid: Xid) -> Result<Self> {
        Self::mount(CxRef::borrowed(cx), oid, xid)
    }

    /// Mount a volume that keeps the container alive itself, for a mount that
    /// outlives the scope the container was opened in.
    pub fn mount(cx: CxRef<'c>, oid: Oid, xid: Xid) -> Result<Self> {
        let sb = Self::superblock_of(&cx, oid, xid)?;
        let omap_oid = sb.omap_oid.get();
        let extentref_oid = sb.extentref_tree_oid.get();
        Self::assemble(cx, sb, xid, omap_oid, extentref_oid)
    }

    /// Mount the volume as one of its snapshots froze it.
    ///
    /// The snapshot record names a physical superblock and extent-reference
    /// tree. The live volume's object map retains the frozen virtual objects.
    pub fn mount_snapshot(
        cx: CxRef<'c>,
        volume_oid: Oid,
        sblock_oid: Oid,
        snap_xid: Xid,
    ) -> Result<Self> {
        let live = Self::superblock_of(&cx, volume_oid, cx.xid())?;
        if snap_xid == 0 || snap_xid > cx.xid() || live.snap_meta_tree_oid.get() == 0 {
            return Err(Error::NotFound);
        }
        // The snapshot shares its blocks with the live volume, whose keys are
        // changing under them.
        if live.er_state_oid.get() != 0 {
            return Err(Error::Unsupported {
                feature: "encryption rolling in progress",
                bits: live.er_state_oid.get(),
            });
        }
        let pctx = TreeCtx::physical_via(cx.clone());
        let tree = Tree::new(
            &pctx,
            cx.read_checked(live.snap_meta_tree_oid.get() as Paddr, ObjType::BTREE)?,
            ChildKind::Physical,
        )?
        .with_physical_layout(ObjType::SNAPMETATREE);
        let (block, kv) = tree
            .lookup(crate::keys::fs_head(
                snap_xid,
                apfuse_core::jrec::RecType::SNAP_METADATA,
            ))?
            .ok_or(Error::NotFound)?;
        let record =
            apfuse_core::snapshot::SnapMetadataVal::parse(crate::tree::slice_of(&block, kv.val))
                .ok_or(Error::Malformed("invalid snapshot metadata"))?;
        if record.flags != 0 {
            return Err(Error::Unsupported {
                feature: "snapshot metadata flags",
                bits: u64::from(record.flags),
            });
        }
        if record.sblock_oid != sblock_oid {
            return Err(Error::Malformed("snapshot superblock identity"));
        }
        let extentref = record.extentref_tree_oid;
        let block = cx.read_checked(sblock_oid as Paddr, ObjType::FS)?;
        let sb = pod::boxed(
            pod::read::<ApfsSuperblock>(&block)
                .ok_or(Error::Malformed("short snapshot superblock"))?,
        );
        if !sb.is_snapshot_of(&live, sblock_oid, snap_xid) {
            return Err(Error::Malformed("invalid snapshot superblock"));
        }
        Self::assemble(cx, sb, snap_xid, live.omap_oid.get(), extentref)
    }

    /// Snapshot metadata supplies the extent-reference root. Virtual objects
    /// resolve through the live volume's object map at the selected XID.
    fn assemble(
        cx: CxRef<'c>,
        sb: Box<ApfsSuperblock>,
        xid: Xid,
        omap_oid: u64,
        extentref_oid: u64,
    ) -> Result<Self> {
        let cx = &cx;
        if !sb.is_valid_magic() {
            return Err(Error::BadMagic {
                expected: apfuse_core::volume::APFS_MAGIC,
                found: sb.magic.get(),
            });
        }
        let unsupported = sb.unsupported_incompat();
        if unsupported != 0 {
            return Err(Error::Unsupported {
                feature: "volume incompatible",
                bits: unsupported,
            });
        }
        // Say so plainly rather than failing later on a block that decrypts to
        // noise and looks like a checksum error.
        if sb.is_encrypted() {
            // The volume's own blocks are encrypted; without the key nothing
            // below the superblock will read.
            //
            // A read-only build tries anyway. On Apple silicon the internal SSD
            // is also encrypted in hardware, below the controller, so a volume
            // APFS marks encrypted may still hand back plaintext to anything
            // reading through NVMe. Every object is checksummed, so if the
            // blocks really are ciphertext this fails as a checksum error a
            // moment later rather than reading anything wrongly.
            #[cfg(all(not(feature = "rw"), not(feature = "std")))]
            let _ = &cx;
            #[cfg(any(feature = "rw", feature = "std"))]
            if !cx.is_unlocked() {
                return Err(Error::NeedsKey);
            }
            // With a key per file, the volume key alone opens the metadata but
            // not the contents: files would read as noise. Refuse rather than
            // hand back plausible-looking rubbish. (Read-only builds go on, for
            // the same reason as above — checksums will say.)
            #[cfg(any(feature = "rw", feature = "std"))]
            if sb.fs_flags.get() & apfuse_core::volume::fs_flag::ONEKEY == 0
                && !cx.has_external_key()
            {
                return Err(Error::Unsupported {
                    feature: "a volume with a key for every file",
                    bits: sb.fs_flags.get(),
                });
            }
        }
        if sb.er_state_oid.get() != 0 {
            return Err(Error::Unsupported {
                feature: "encryption rolling in progress",
                bits: sb.er_state_oid.get(),
            });
        }

        let omap = cx.load_omap(omap_oid as Paddr)?;
        let vctx = TreeCtx::virtual_owned(cx.clone(), omap.clone(), xid);
        let pctx = TreeCtx::physical_via(cx.clone());

        // The seal has to be read first: it carries the digest that the
        // filesystem tree's own root is checked against.
        if !sb.valid_seal_layout() {
            return Err(Error::Malformed("invalid sealed volume roots"));
        }
        let integrity = match sb.integrity_meta_oid.get() {
            0 => None,
            oid => {
                let val = cx
                    .omap_lookup(&omap, oid, xid)?
                    .ok_or(Error::NoMapping { oid, xid })?;
                let block = cx.read_mapped(&val, ObjType::INTEGRITY_META, NodeCheck::Checksum)?;
                let meta = *pod::read::<IntegrityMetaPhys>(&block)
                    .ok_or(Error::Malformed("short integrity metadata"))?;
                if meta.o.oid.get() != oid || meta.o.subtype.get() != 0 {
                    return Err(Error::Malformed("invalid integrity metadata identity"));
                }
                if meta.hash() != apfuse_core::integrity::HashType::SHA256 {
                    return Err(Error::Unsupported {
                        feature: "sealed volume hash algorithm",
                        bits: meta.hash_type.get() as u64,
                    });
                }
                let status = meta
                    .sha256_seal_status(&block)
                    .ok_or(Error::Malformed("unusable volume seal"))?;
                Some((meta, status))
            }
        };

        let root_val =
            cx.omap_lookup(&omap, sb.root_tree_oid.get(), xid)?
                .ok_or(Error::NoMapping {
                    oid: sb.root_tree_oid.get(),
                    xid,
                })?;
        let root_check = match &integrity {
            None => NodeCheck::Checksum,
            Some((_, SealStatus::Intact(hash))) => NodeCheck::Sha256(hash.as_slice()),
            Some((_, SealStatus::Broken { .. })) => NodeCheck::UnverifiedNoHeader,
        };
        let root_tree = cx.read_mapped(&root_val, ObjType::BTREE, root_check)?;

        if sb.is_sealed() && !apfuse_core::integrity::valid_tree_node(&root_tree, true, true) {
            return Err(Error::Malformed("invalid sealed filesystem root"));
        }
        let extentref_tree = match extentref_oid {
            0 => None,
            p => Some(cx.read_checked(p as Paddr, ObjType::BTREE)?),
        };
        let snap_meta_tree = match sb.snap_meta_tree_oid.get() {
            0 => None,
            p => Some(cx.read_checked(p as Paddr, ObjType::BTREE)?),
        };
        let fext_tree = match sb.fext_tree_oid.get() {
            0 => None,
            p => {
                let block = cx.read_checked(p as Paddr, ObjType::BTREE)?;
                if !apfuse_core::integrity::valid_tree_node(&block, false, true) {
                    return Err(Error::Malformed("invalid file extent root"));
                }
                Some(block)
            }
        };

        Ok(Reader(Mounted {
            sb,
            vctx,
            pctx,
            root_tree,
            extentref_tree,
            snap_meta_tree,
            fext_tree,
            integrity,
            xid,
        }))
    }

    #[inline]
    pub fn omap(&self) -> &Omap {
        self.0.vctx.omap().expect("volume context carries an omap")
    }

    #[inline]
    pub fn integrity(&self) -> Option<&IntegrityMetaPhys> {
        self.0.integrity()
    }

    #[inline]
    pub fn seal_status(&self) -> Option<SealStatus> {
        self.0.seal_status()
    }

    /// The verified SHA-256 root digest of an intact sealed volume.
    ///
    /// Returns `None` when the volume is unsealed or when its seal is broken
    /// (`APFS_SEAL_BROKEN`), so a broken seal is never accepted as a verified one.
    pub fn seal_sha256(&self) -> Option<&[u8; 32]> {
        match self.0.integrity.as_ref() {
            Some((_, SealStatus::Intact(hash))) => Some(hash),
            _ => None,
        }
    }

    pub fn snap_meta_tree(&self) -> Result<Option<Tree<'_, TreeCtx<'c>>>> {
        self.0
            .snap_meta_tree
            .as_ref()
            .map(|r| {
                Tree::new(&self.0.pctx, Arc::clone(r), ChildKind::Physical)
                    .map(|t| t.with_physical_layout(ObjType::SNAPMETATREE))
            })
            .transpose()
    }
}

impl Mounted<'_> {
    #[inline]
    fn integrity(&self) -> Option<&IntegrityMetaPhys> {
        self.integrity.as_ref().map(|(meta, _)| meta)
    }

    #[inline]
    pub fn seal_status(&self) -> Option<SealStatus> {
        self.integrity.as_ref().map(|(_, status)| *status)
    }
}

impl View for Mounted<'_> {
    #[inline]
    fn superblock(&self) -> &ApfsSuperblock {
        &self.sb
    }
    #[inline]
    fn container(&self) -> &Container {
        self.vctx.container()
    }
    #[inline]
    fn xid(&self) -> Xid {
        self.xid
    }

    /// A sealed volume's tree is hashed: index entries carry a digest of each
    /// child, and the child identifier is stored relative to the tree's own
    /// root object id rather than absolutely. That offset form is not in the
    /// public documentation but holds on every sealed volume macOS ships.
    fn fs_tree(&self) -> Result<Tree<'_, dyn NodeSource + '_>> {
        let nodes: &dyn NodeSource = &self.vctx;
        let tree = Tree::new(nodes, Arc::clone(&self.root_tree), ChildKind::Virtual)?;
        if !tree.info().is_hashed() {
            return Ok(tree);
        }
        let hash_size = self
            .integrity()
            .and_then(|im| im.hash().digest_len())
            .ok_or(Error::Unsupported {
                feature: "sealed volume hash",
                bits: self.integrity().map_or(0, |im| im.hash_type.get() as u64),
            })?;
        let tree = tree
            .with_hash_size(hash_size)
            .with_oid_base(self.sb.root_tree_oid.get());
        match self.seal_status() {
            Some(SealStatus::Intact(_)) => Ok(tree),
            Some(SealStatus::Broken { .. }) => Ok(tree.with_unverified_hashes()),
            None => Err(Error::Malformed(
                "hashed filesystem tree without integrity metadata",
            )),
        }
    }

    #[inline]
    fn is_seal_verified(&self) -> bool {
        matches!(self.seal_status(), Some(SealStatus::Intact(_)))
    }

    fn fext_tree(&self) -> Result<Option<Tree<'_, dyn NodeSource + '_>>> {
        let nodes: &dyn NodeSource = &self.pctx;
        self.fext_tree
            .as_ref()
            .map(|r| {
                Tree::new(nodes, Arc::clone(r), ChildKind::Physical)
                    .map(|t| t.with_physical_layout(ObjType::FEXT_TREE))
            })
            .transpose()
    }

    fn extentref_tree(&self) -> Result<Option<Tree<'_, dyn NodeSource + '_>>> {
        let nodes: &dyn NodeSource = &self.pctx;
        self.extentref_tree
            .as_ref()
            .map(|r| Tree::new(nodes, Arc::clone(r), ChildKind::Physical))
            .transpose()
    }

    #[inline]
    fn read_data(&self, at: u64, buf: &mut [u8]) -> Result<()> {
        self.container()
            .read_data(None, at, buf, self.sb.is_encrypted())
    }

    #[cfg(feature = "encryption")]
    #[inline]
    fn read_volume_data(&self, at: u64, crypto_at: u64, buf: &mut [u8]) -> Result<()> {
        self.container().read_volume_data(None, at, crypto_at, buf)
    }
}

impl core::fmt::Debug for Volume<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let sb = self.superblock();
        f.debug_struct("Volume")
            .field("name", &String::from_utf8_lossy(sb.name()))
            .field("role", &sb.role())
            .field("xid", &self.xid())
            .finish()
    }
}
