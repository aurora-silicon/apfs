// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Changes to a volume whose disk confirmed a write and then lost it.
//!
//! The address then still holds the block that was there before, and its
//! checksum is right. A change that takes such a node for the one its parent
//! names seals the wrong records under the right name.

use std::sync::{Arc, Mutex};

use apfuse_core::checksum;
use apfuse_core::jrec::ino::ROOT_DIR;
use apfuse_core::object::{ObjPhys, ObjType};
use apfuse_core::{Error, pod};
use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};
use apfuse_fs::ops::{NewFile, SetAttr};
use apfuse_fs::session::{Edit, Session};
use apfuse_fs::{Container, Device, Volume};

const BS: usize = 4096;
const FILES: usize = 400;

struct MemDevice(Mutex<Vec<u8>>);

impl MemDevice {
    fn range(len: usize, offset: u64, want: usize) -> std::io::Result<core::ops::Range<usize>> {
        let at = offset as usize;
        at.checked_add(want)
            .filter(|&end| end <= len)
            .map(|end| at..end)
            .ok_or_else(|| std::io::ErrorKind::UnexpectedEof.into())
    }
}

impl Device for MemDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let image = self.0.lock().expect("not poisoned");
        buf.copy_from_slice(&image[Self::range(image.len(), offset, buf.len())?]);
        Ok(())
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        let mut image = self.0.lock().expect("not poisoned");
        let range = Self::range(image.len(), offset, buf.len())?;
        image[range].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&self) -> std::io::Result<()> {
        Ok(())
    }
    fn size(&self) -> Option<u64> {
        Some(self.0.lock().expect("not poisoned").len() as u64)
    }
}

fn block(image: &[u8], at: usize) -> &[u8] {
    &image[at * BS..(at + 1) * BS]
}

/// The header of a whole leaf of a filesystem tree that is not its root.
fn leaf_header(block: &[u8]) -> Option<ObjPhys> {
    let header = pod::get::<ObjPhys>(block)?;
    (header.kind() == ObjType::BTREE_NODE
        && header.subkind() == ObjType::FSTREE
        && u16::from_le_bytes([block[34], block[35]]) == 0
        && checksum::verify(block))
    .then_some(header)
}

fn open(image: &[u8]) -> (Arc<MemDevice>, Session) {
    let dev = Arc::new(MemDevice(Mutex::new(image.to_vec())));
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("it opens"));
    let (_, oid) = *cx.volume_slots().first().expect("a volume");
    let session = Session::open(cx, oid, None, false).expect("it mounts");
    (dev, session)
}

/// A volume with enough files that its tree has many leaves, all of them
/// published by one checkpoint, and the files' identifiers.
fn volume() -> (Vec<u8>, Vec<u64>) {
    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 << 20])));
    let cx = format_container(
        Arc::clone(&dev) as Arc<dyn Device>,
        FormatOptions::default(),
    )
    .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("Lost")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let file = NewFile {
        mode: 0o100644,
        uid: 0,
        gid: 0,
        rdev: 0,
    };
    let ids = session
        .change(Edit::Namespace, |w, txn| {
            (0..FILES)
                .map(|i| w.create(txn, ROOT_DIR, format!("file-{i:04}").as_bytes(), file))
                .collect()
        })
        .expect("the files are created");
    session.sync().expect("published");
    let image = dev.0.lock().expect("not poisoned").clone();
    (image, ids)
}

fn chmod(session: &Session, id: u64, mode: u16) -> Result<(), Error> {
    session
        .change(Edit::Namespace, |w, txn| {
            w.setattr(
                txn,
                id,
                &SetAttr {
                    mode: Some(mode),
                    ..Default::default()
                },
            )
        })
        .map(|_| ())
}

/// Change every file's inode, then its name, and return the errors.
fn errors(image: &[u8], ids: &[u64]) -> Vec<Error> {
    let (_dev, session) = open(image);
    let inodes = ids.iter().map(|&id| chmod(&session, id, 0o600));
    let names = (0..ids.len()).map(|i| session.unlink(ROOT_DIR, format!("file-{i:04}").as_bytes()));
    inodes.chain(names).filter_map(Result::err).collect()
}

/// Whether any of those changes was refused because of the tree.
fn refused(image: &[u8], ids: &[u64]) -> bool {
    errors(image, ids)
        .iter()
        .any(|e| matches!(e, Error::Malformed(_)))
}

#[test]
fn an_older_copy_of_a_node_is_not_rewritten_as_the_current_one() {
    let (image, ids) = volume();
    assert!(!refused(&image, &ids), "the volume is sound to begin with");

    let (dev, session) = open(&image);
    let mut before = image;
    // Blocks are reused only some checkpoints after they were released, so
    // change one file until its leaf lands where an older copy of it lay.
    let damaged = (0..400u16)
        .find_map(|round| {
            chmod(&session, ids[FILES / 2], 0o600 | (round & 0o77)).expect("changed");
            session.sync().expect("published");
            let after = dev.0.lock().expect("not poisoned").clone();
            let lost = (0..after.len() / BS).find(|&at| {
                block(&before, at) != block(&after, at)
                    && match (
                        leaf_header(block(&before, at)),
                        leaf_header(block(&after, at)),
                    ) {
                        (Some(old), Some(new)) => old.oid.get() == new.oid.get(),
                        _ => false,
                    }
            });
            let image = lost.map(|at| {
                let mut image = after.clone();
                image[at * BS..(at + 1) * BS].copy_from_slice(block(&before, at));
                image
            });
            before = after;
            image
        })
        .expect("a leaf is written over an older copy of itself");

    assert!(refused(&damaged, &ids));
}

#[test]
fn another_node_of_the_same_transaction_is_not_rewritten_as_the_one_mapped() {
    let (image, ids) = volume();
    let leaves: Vec<_> = (0..image.len() / BS)
        .filter_map(|at| leaf_header(block(&image, at)).map(|h| (at, h.xid.get())))
        .collect();
    let newest = leaves.iter().map(|l| l.1).max().expect("leaves");
    // A split leaves nodes behind that nothing names. Those the tree does use
    // are the ones that are missed when they are gone.
    let used: Vec<_> = leaves
        .iter()
        .filter(|l| l.1 == newest)
        .map(|l| l.0)
        .filter(|&at| {
            let mut image = image.clone();
            image[at * BS..(at + 1) * BS].fill(0);
            !errors(&image, &ids).is_empty()
        })
        .collect();
    assert!(used.len() > 2, "the tree has several leaves");

    for (i, &to) in used.iter().enumerate() {
        let from = used[(i + 1) % used.len()];
        let mut image = image.clone();
        image.copy_within(from * BS..(from + 1) * BS, to * BS);
        assert!(refused(&image, &ids), "block {from} in place of {to}");
    }
}

#[test]
fn a_node_of_another_physical_tree_is_not_rewritten_as_an_extent_reference() {
    let (image, ids) = volume();
    let (references, snapshots) = {
        let dev = Arc::new(MemDevice(Mutex::new(image.clone()))) as Arc<dyn Device>;
        let cx = Container::open(dev).expect("it opens");
        let (_, oid) = *cx.volume_slots().first().expect("a volume");
        let volume = Volume::open(&cx, oid).expect("it mounts");
        let sb = volume.superblock();
        (
            sb.extentref_tree_oid.get() as usize,
            sb.snap_meta_tree_oid.get() as usize,
        )
    };
    let write = |image: &[u8]| {
        let (_dev, session) = open(image);
        session.change(
            Edit::Write {
                offset: 0,
                len: 300_000,
            },
            |w, txn| w.write_at(txn, ids[0], 0, &vec![7u8; 300_000]),
        )
    };
    write(&image).expect("the volume is sound to begin with");

    // As it lies, and then under the right address but still of another tree.
    for rename in [false, true] {
        let mut image = image.clone();
        image.copy_within(snapshots * BS..(snapshots + 1) * BS, references * BS);
        let node = &mut image[references * BS..(references + 1) * BS];
        assert!(
            pod::get::<ObjPhys>(node)
                .expect("a header")
                .storage()
                .is_physical()
        );
        if rename {
            node[8..16].copy_from_slice(&(references as u64).to_le_bytes());
            checksum::seal(node);
        }
        assert!(
            matches!(write(&image), Err(Error::Malformed(_))),
            "renamed: {rename}"
        );
    }
}
