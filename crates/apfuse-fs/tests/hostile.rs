// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! What the driver does with an image that has been damaged.
//!
//! A filesystem reads structures it did not write. Every length, offset and
//! identifier in a block is a number an attacker or a failing disk chose, so
//! the read path has to answer with an error for all of them and never with a
//! panic: the mount is built with `panic = "abort"`, so one bad block that
//! trips an index would take the whole filesystem down.
//!
//! The corpus images are real ones from `newfs_apfs`; each round flips bytes
//! in a copy and then walks the volume as a mount would.

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use apfuse_fs::dir::Cookie;
use apfuse_fs::{Container, Device, Volume};

/// An image held in memory, so a round can damage it without touching disk.
struct MemDevice(Mutex<Vec<u8>>);

impl Device for MemDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let image = self.0.lock().expect("not poisoned");
        let at = offset as usize;
        let end = at
            .checked_add(buf.len())
            .filter(|&e| e <= image.len())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        buf.copy_from_slice(&image[at..end]);
        Ok(())
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        let mut image = self.0.lock().expect("not poisoned");
        let at = offset as usize;
        let end = at
            .checked_add(buf.len())
            .filter(|&e| e <= image.len())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        image[at..end].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&self) -> std::io::Result<()> {
        Ok(())
    }
    fn size(&self) -> Option<u64> {
        Some(self.0.lock().expect("not poisoned").len() as u64)
    }
}

/// A small, fast, reproducible generator; the point is coverage, not quality.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

/// How many rounds each test runs. Enough to be worth having in the suite;
/// `APFUSE_FUZZ_ROUNDS` turns it into a soak.
fn rounds(default: u64) -> u64 {
    std::env::var("APFUSE_FUZZ_ROUNDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

fn corpus(name: &str) -> Option<Vec<u8>> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../harness/corpus")
        .join(name);
    std::fs::read(p).ok()
}

/// Everything a mount does with a volume, ignoring errors but not panics.
fn exercise(image: Vec<u8>) {
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let Ok(cx) = Container::open(dev) else {
        return;
    };
    let slots = cx.volume_slots().to_vec();
    for (_, oid) in slots {
        let Ok(vol) = Volume::open(&cx, oid) else {
            continue;
        };
        let mut queue = vec![apfuse_fs::core::jrec::ino::ROOT_DIR];
        let mut seen = 0usize;
        while let Some(dir) = queue.pop() {
            if seen > 4000 {
                break;
            }
            let mut children = Vec::new();
            let _ = vol.readdir(dir, Cookie::START, |name, val, _| {
                children.push((name.to_vec(), val.file_id, val.file_type()));
                true
            });
            for (name, id, ty) in children {
                seen += 1;
                let _ = vol.lookup(dir, &name);
                let _ = vol.readlink(id);
                let mut names: Vec<Vec<u8>> = Vec::new();
                let _ = vol.xattr_list(id, |name| {
                    names.push(name.to_vec());
                    names.len() < 64
                });
                for attr in &names {
                    let mut value = Vec::new();
                    let _ = vol.xattr_read(id, attr, &mut value);
                }
                if let Ok(Some(inode)) = vol.inode(id) {
                    let _ = vol.stat(&inode);
                    let mut buf = vec![0u8; 1 << 16];
                    let _ = vol.read(&inode, 0, &mut buf);
                    let _ = vol.read(&inode, u64::MAX / 2, &mut buf);
                }
                if ty == apfuse_fs::core::jrec::dt::DIR && queue.len() < 512 {
                    queue.push(id);
                }
            }
        }
    }
}

/// Everything a mount does when it is asked to change a volume.
///
/// The write path reads structures too — the space manager's tables, the free
/// queues, the trees it is about to rebuild — and a number in any of them can
/// be hostile. Nothing here is expected to succeed; it is expected not to
/// panic, and not to write outside the device.
fn exercise_writes(image: Vec<u8>) {
    use apfuse_fs::ops::{NewFile, SetAttr};

    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let Ok(cx) = Container::open(dev) else {
        return;
    };
    let cx = Arc::new(cx);
    let Some(&(_, oid)) = cx.volume_slots().first() else {
        return;
    };
    let Ok(mut writer) = apfuse_fs::write::VolumeWriter::open(&cx, oid) else {
        return;
    };
    let Ok(mut txn) = cx.begin() else {
        return;
    };
    let root = apfuse_fs::core::jrec::ino::ROOT_DIR;
    let attrs = NewFile {
        mode: 0o100644,
        uid: 0,
        gid: 0,
        rdev: 0,
    };
    let _ = writer.create(&mut txn, root, b"hostile", attrs);
    let _ = writer.create(
        &mut txn,
        root,
        b"hostile-dir",
        NewFile {
            mode: 0o040755,
            ..attrs
        },
    );
    if let Ok(Some((id, _))) = writer.lookup(&txn, root, b"hostile") {
        let _ = writer.write_at(&mut txn, id, 0, &[7u8; 9000]);
        let _ = writer.write_at(&mut txn, id, 1 << 20, b"sparse");
        let _ = writer.truncate(&mut txn, id, 100);
        let _ = writer.truncate(&mut txn, id, 1 << 22);
        let _ = writer.allocate(&mut txn, id, 0, 1 << 16, false);
        let _ = writer.allocate(&mut txn, id, 1 << 20, 4096, true);
        let _ = writer.allocate(&mut txn, id, u64::MAX - 4095, 4096, false);
        let _ = writer.zero_range(&mut txn, id, 100, 9000, true);
        let _ = writer.zero_range(&mut txn, id, 0, u64::MAX, false);
        let _ = writer.punch_hole(&mut txn, id, 0, 8192);
        let _ = writer.punch_hole(&mut txn, id, 4095, 4097);
        let _ = writer.punch_hole(&mut txn, id, u64::MAX / 2, u64::MAX / 2);
        let _ = writer.set_xattr(&mut txn, id, b"user.a", &[1u8; 5000], 0);
        let _ = writer.setattr(
            &mut txn,
            id,
            &SetAttr {
                mode: Some(0o600),
                ..Default::default()
            },
        );
        let _ = writer.clone_file(&mut txn, id, root, b"hostile-clone");
        let _ = writer.rename(&mut txn, root, b"hostile", root, b"hostile2");
        let _ = writer.unlink(&mut txn, root, b"hostile2");
    }
    let _ = writer.finish(&mut txn).and_then(|(oid, paddr)| {
        txn.container_omap_put(oid, paddr)?;
        txn.commit().map(|_| ())
    });
}

/// Flip bytes anywhere in the image and walk what is left.
#[test]
fn damaged_images_produce_errors_rather_than_panics() {
    for name in ["small.img", "basic.img", "unicode.img"] {
        let Some(original) = corpus(name) else {
            eprintln!("skipping: harness/corpus/{name} not built");
            continue;
        };
        let mut rng = Rng(0x5eed_1234_9abc_def1);
        for round in 0..rounds(192) {
            let mut image = original.clone();
            // Anywhere from one byte to a whole block, so that both a single
            // bad field and a wholly unrelated block are covered.
            let hits = 1 + rng.below(64) as usize;
            for _ in 0..hits {
                let at = rng.below(image.len() as u64) as usize;
                image[at] = rng.next() as u8;
            }
            let _ = round;
            exercise(image.clone());
            exercise_writes(image);
        }
    }
}

/// The same, but with the damaged blocks resealed.
///
/// A flipped byte in a metadata block normally fails its checksum and is
/// refused before anything parses it, which tests the checksum rather than the
/// parsers. Recomputing the checksum after the damage is what puts hostile
/// structures in front of them: lengths that overrun their block, offsets that
/// point outside it, identifiers that name nothing, trees that claim to be
/// deeper than they are.
#[test]
fn resealed_damage_produces_errors_rather_than_panics() {
    for name in ["small.img", "basic.img", "unicode.img"] {
        let Some(original) = corpus(name) else {
            eprintln!("skipping: harness/corpus/{name} not built");
            continue;
        };
        let mut rng = Rng(0xfeed_face_dead_beef);
        let blocks = original.len() / 4096;
        for _ in 0..rounds(256) {
            let mut image = original.clone();
            for _ in 0..1 + rng.below(4) {
                let block = rng.below(blocks as u64) as usize * 4096;
                let hits = 1 + rng.below(16) as usize;
                for _ in 0..hits {
                    let at = block + rng.below(4096) as usize;
                    image[at] = rng.next() as u8;
                }
                apfuse_fs::core::checksum::seal(&mut image[block..block + 4096]);
            }
            exercise(image.clone());
            exercise_writes(image);
        }
    }
}

/// Truncated images: every structure has to cope with running out of device.
#[test]
fn truncated_images_produce_errors_rather_than_panics() {
    let Some(original) = corpus("small.img") else {
        eprintln!("skipping: harness/corpus/small.img not built");
        return;
    };
    for fraction in [1usize, 2, 3, 7, 15, 31, 63] {
        let keep = original.len() * fraction / 64;
        exercise(original[..keep].to_vec());
    }
}

/// A container superblock whose every field is nonsense must be refused
/// rather than believed.
#[test]
fn a_scrambled_superblock_is_refused() {
    let Some(original) = corpus("small.img") else {
        eprintln!("skipping: harness/corpus/small.img not built");
        return;
    };
    let mut rng = Rng(0x1234_5678_9abc_def0);
    for _ in 0..rounds(2048) {
        let mut image = original.clone();
        for byte in &mut image[..4096] {
            *byte = rng.next() as u8;
        }
        exercise(image);
    }
}

/// A file whose compression header lies about how large it is.
///
/// Every buffer the compressed read path allocates is sized from that header,
/// so a header claiming to expand to more than the machine has must be
/// refused before anything is allocated. The mount aborts on a panic, so an
/// allocation failure here is a filesystem that goes away.
#[test]
fn a_lying_compression_header_is_refused_rather_than_believed() {
    use apfuse_fs::ops::NewFile;

    let Some(image) = corpus("written.img") else {
        return;
    };
    // `fpmc`, a codec, and a length. The lengths below are the ones that would
    // ask for a petabyte, sixty-four terabytes and four gigabytes.
    let header = |kind: u32, size: u64| {
        let mut v = Vec::with_capacity(16);
        v.extend_from_slice(&0x636d_7066u32.to_le_bytes());
        v.extend_from_slice(&kind.to_le_bytes());
        v.extend_from_slice(&size.to_le_bytes());
        v
    };
    let cases = [
        header(3, u64::MAX),
        header(3, 1 << 46),
        header(7, u64::MAX),
        header(8, u64::MAX),
        header(8, 1 << 48),
        header(8, 1 << 40),
        header(9, u64::MAX),
        // Well-formed but for a codec that is not implemented.
        header(12, 1 << 20),
        // Not a header at all.
        vec![0u8; 16],
        vec![0xffu8; 16],
    ];

    for (i, attr) in cases.iter().enumerate() {
        let dev = Arc::new(MemDevice(Mutex::new(image.clone()))) as Arc<dyn Device>;
        let cx = Arc::new(Container::open(dev).expect("a real image opens"));
        let (_, oid) = *cx.volume_slots().first().expect("a volume");
        let mut writer = apfuse_fs::write::VolumeWriter::open(&cx, oid).expect("writable");
        let mut txn = cx.begin().expect("a transaction");
        let name = format!("compressed{i}");
        let id = writer
            .create(
                &mut txn,
                apfuse_core::jrec::ino::ROOT_DIR,
                name.as_bytes(),
                NewFile {
                    mode: 0o100644,
                    uid: 0,
                    gid: 0,
                    rdev: 0,
                },
            )
            .expect("a file is created");
        writer
            .set_xattr(&mut txn, id, b"com.apple.decmpfs", attr, 0)
            .expect("an attribute is set");
        // A fork small enough that no honest header could describe it, so the
        // table the header asks for has to be refused against what is there.
        writer
            .set_xattr(&mut txn, id, b"com.apple.ResourceFork", &[0u8; 64], 0)
            .expect("a fork is set");
        let (volume_oid, paddr) = writer.finish(&mut txn).expect("the volume settles");
        txn.container_omap_put(volume_oid, paddr).expect("mapped");
        let (_, cx) = txn.commit().expect("the checkpoint lands");

        let vol = Volume::open(&cx, oid).expect("the volume mounts");
        let inode = vol.inode(id).expect("readable").expect("present");
        // Whatever it says, asking for its size and reading it must come back
        // rather than take the process with it.
        let _ = vol.stat_size(&inode);
        let mut buf = vec![0u8; 4096];
        let _ = vol.read(&inode, 0, &mut buf);
        let _ = vol.read(&inode, 1 << 20, &mut buf);
    }
}

/// A tree held in memory, to put a hostile shape straight in front of the
/// tree editor. As on a device, a block given up stays readable.
struct MemTree {
    nodes: std::collections::HashMap<u64, Arc<apfuse_fs::block::Block>>,
    next: u64,
}

impl apfuse_fs::btree_write::NodeStore for MemTree {
    fn fetch(&mut self, id: u64) -> apfuse_core::Result<Arc<apfuse_fs::block::Block>> {
        self.nodes.get(&id).cloned().ok_or(apfuse_core::Error::Io)
    }

    fn replace(
        &mut self,
        _previous: u64,
        build: &mut dyn FnMut(u64, &mut apfuse_fs::block::Block) -> apfuse_core::Result<()>,
    ) -> apfuse_core::Result<u64> {
        self.create(build)
    }

    fn create(
        &mut self,
        build: &mut dyn FnMut(u64, &mut apfuse_fs::block::Block) -> apfuse_core::Result<()>,
    ) -> apfuse_core::Result<u64> {
        let id = self.next;
        self.next += 1;
        let mut block = apfuse_fs::block::Block::zeroed(4096);
        build(id, &mut block)?;
        self.nodes.insert(id, Arc::new(block));
        Ok(id)
    }

    fn destroy(&mut self, _id: u64) -> apfuse_core::Result<()> {
        Ok(())
    }

    fn keeps_identity(&self, _id: u64) -> bool {
        false
    }
}

/// A node of a tree of eight-byte keys and values: a leaf, or above level
/// zero an index naming each child under its first key.
fn tree_node(at: u64, level: u16, root: bool, entries: &[(u64, u64)]) -> apfuse_fs::block::Block {
    use apfuse_core::btree::{BtreeInfo, tree_flag};
    use apfuse_core::btree_build::{Layout, NodeSpec, build};

    let keys: Vec<_> = entries.iter().map(|e| e.0.to_le_bytes()).collect();
    let values: Vec<_> = entries.iter().map(|e| e.1.to_le_bytes()).collect();
    let spec = NodeSpec {
        oid: at,
        xid: 1,
        storage: apfuse_core::object::Storage::PHYSICAL,
        subtype: apfuse_core::object::ObjType::OMAP_SNAPSHOT,
        level,
        is_root: root,
        is_leaf: level == 0,
        hashed: false,
        noheader: false,
        layout: Layout::Fixed {
            key_size: 8,
            val_size: 8,
        },
    };
    let mut info = BtreeInfo::default();
    info.fixed.flags = tree_flag::PHYSICAL.into();
    info.fixed.node_size = 4096.into();
    info.fixed.key_size = 8.into();
    info.fixed.val_size = 8.into();
    let mut block = apfuse_fs::block::Block::zeroed(4096);
    let records = keys.iter().zip(&values).map(|(k, v)| (&k[..], &v[..]));
    build(&mut block, &spec, records, root.then_some(&info)).expect("the node fits");
    block
}

/// A root whose second child is an index node naming itself.
///
/// Removing the first child's only record leaves the root with one child,
/// and the editor folds a lone child into the root. Folding one that names
/// itself used to go on for ever.
#[test]
fn a_root_folding_in_a_child_that_names_itself_is_refused() {
    use apfuse_fs::btree_write::{Edit, edit};

    let mut tree = MemTree {
        nodes: [
            (1, tree_node(1, 1, true, &[(1, 2), (5, 3)])),
            (2, tree_node(2, 0, false, &[(1, 10)])),
            (3, tree_node(3, 1, false, &[(5, 3)])),
        ]
        .into_iter()
        .map(|(id, block)| (id, Arc::new(block)))
        .collect(),
        next: 100,
    };
    let result = edit(
        &mut tree,
        1,
        apfuse_core::object::ObjType::OMAP_SNAPSHOT,
        2,
        &1u64.to_le_bytes(),
        Edit::Remove,
        |stored: &[u8]| u64::from_le_bytes(stored[..8].try_into().unwrap()).cmp(&1),
    );
    assert!(matches!(result, Err(apfuse_core::Error::Malformed(_))));
}

/// A volume superblock that already counts as many snapshots as fit.
#[test]
fn a_snapshot_count_at_its_limit_is_refused() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(dev).expect("a real image opens"));
    let (_, oid) = *cx.volume_slots().first().expect("a volume");
    let (mut writer, mut txn) = apfuse_fs::write::VolumeWriter::begin(&cx, oid).expect("writable");
    writer.sb.num_snapshots = u64::MAX.into();
    assert!(matches!(
        writer.create_snapshot(&mut txn, b"one too many"),
        Err(apfuse_core::Error::Malformed(_))
    ));
}
