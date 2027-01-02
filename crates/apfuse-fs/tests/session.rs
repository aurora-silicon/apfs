// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! What a session's readers see between checkpoints.
//!
//! Every read between two checkpoints goes through the open transaction, so
//! what an operation did has to be there for the next request — names,
//! attributes, contents staged with the checkpoint and contents written
//! straight to the device — while the published checkpoint stays as it was
//! until the session publishes.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use apfuse_core::jrec::ino::ROOT_DIR;
use apfuse_fs::dir::Cookie;
use apfuse_fs::ops::NewFile;
use apfuse_fs::session::{Edit, Session};
use apfuse_fs::{Container, Device, Volume};

/// An image held in memory, so a test can write to it without touching disk.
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

fn corpus(name: &str) -> Option<Vec<u8>> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../harness/corpus")
        .join(name);
    std::fs::read(p).ok()
}

const FILE: NewFile = NewFile {
    mode: 0o100644,
    uid: 0,
    gid: 0,
    rdev: 0,
};

#[test]
fn readers_see_the_open_transaction_before_it_is_published() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("a real image opens"));
    let (_, oid) = *cx.volume_slots().first().expect("a volume");
    let before = Volume::open(&cx, oid).expect("the volume mounts").superblock().modified_by;
    let session = Session::open(cx, oid, None, false).expect("the volume mounts");
    let (generation, files) = {
        let held = session.read();
        (held.generation(), held.statfs().expect("statfs").files)
    };

    // Small enough to be staged with the checkpoint, and large enough to be
    // written to the device as it arrives.
    let small = vec![7u8; 5000];
    let large: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let id = session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"fresh", FILE)
        })
        .expect("a file is created");
    session
        .change(
            Edit::Write {
                offset: 0,
                len: small.len(),
            },
            |w, txn| w.write_at(txn, id, 0, &small),
        )
        .expect("it is written");
    let big = session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"big", FILE)
        })
        .expect("a file is created");
    session
        .change(
            Edit::Write {
                offset: 0,
                len: large.len(),
            },
            |w, txn| w.write_at(txn, big, 0, &large),
        )
        .expect("it is written");
    session
        .change(Edit::Data, |w, txn| {
            w.set_xattr(txn, id, b"user.note", b"kept", 0)
        })
        .expect("an attribute is set");
    // A refusal leaves the batch as it was.
    let again = session.change(Edit::Namespace, |w, txn| {
        w.create(txn, ROOT_DIR, b"fresh", FILE)
    });
    assert_eq!(again.err(), Some(apfuse_core::Error::Exists));
    assert!(!session.is_broken());

    {
        let held = session.read();
        assert!(held.generation() > generation);
        let vol = held.volume();
        let entry = vol
            .lookup(ROOT_DIR, b"fresh")
            .expect("lookup")
            .expect("visible before it is published");
        assert_eq!(entry.file_id(), id);

        let inode = vol.inode(id).expect("inode").expect("present");
        assert_eq!(vol.stat(&inode).expect("stat").size, small.len() as u64);
        let mut out = vec![0; small.len() + 10];
        assert_eq!(vol.read(&inode, 0, &mut out).expect("read"), small.len());
        assert_eq!(out[..small.len()], small[..]);

        let inode = vol.inode(big).expect("inode").expect("present");
        let mut out = vec![0; large.len()];
        assert_eq!(vol.read(&inode, 0, &mut out).expect("read"), large.len());
        assert!(out == large);

        let mut value = Vec::new();
        assert!(vol.xattr_read(id, b"user.note", &mut value).expect("xattr"));
        assert_eq!(value, b"kept");

        let mut names = Vec::new();
        vol.readdir(ROOT_DIR, Cookie::START, |name, _, _| {
            names.push(name.to_vec());
            true
        })
        .expect("readdir");
        assert!(names.iter().any(|n| n == b"fresh"));
        assert!(names.iter().any(|n| n == b"big"));
        assert_eq!(held.statfs().expect("statfs").files, files + 2);

        assert!(
            held.published()
                .lookup(ROOT_DIR, b"fresh")
                .expect("lookup")
                .is_none()
        );
    }

    session.sync().expect("the batch is published");
    assert!(
        session
            .read()
            .published()
            .lookup(ROOT_DIR, b"fresh")
            .expect("lookup")
            .is_some()
    );
    assert_eq!(session.reap_orphans().expect("nothing left open"), 0);

    // And it is what the device now holds.
    let cx = Container::open(dev).expect("the image reopens");
    let vol = Volume::open(&cx, oid).expect("the volume mounts");
    let inode = vol.inode(big).expect("inode").expect("present");
    let mut out = vec![0; large.len()];
    assert_eq!(vol.read(&inode, 0, &mut out).expect("read"), large.len());
    assert!(out == large);
    let inode = vol.inode(id).expect("inode").expect("present");
    let mut out = vec![0; small.len()];
    assert_eq!(vol.read(&inode, 0, &mut out).expect("read"), small.len());
    assert_eq!(out, small);

    // The volume names this engine as the last to change it, in the
    // checkpoint it published, with what changed it before one entry on.
    let sb = vol.superblock();
    let me = &sb.modified_by[0];
    assert!(me.name().starts_with(b"apfs-linux-rs ("), "{:?}", me.name());
    assert_eq!(me.last_xid.get(), sb.o.xid.get());
    assert_ne!(me.timestamp.get(), 0);
    assert_eq!(sb.modified_by[1].name(), before[0].name());
    assert_eq!(sb.modified_by[1].last_xid.get(), before[0].last_xid.get());
    if sb.cloneinfo_id_epoch.get() != 0 {
        assert_eq!(sb.cloneinfo_xid.get(), me.last_xid.get());
    }
}

#[test]
fn session_snapshot_create_list_rw_delete_lifecycle() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("open session");

    let v1: Vec<u8> = (0..16384u32).map(|i| ((i * 7 + 3) % 251) as u8).collect();
    let v2: Vec<u8> = (0..16384u32).map(|i| ((i * 13 + 9) % 241) as u8).collect();

    let id = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"doc", FILE))
        .expect("create doc");
    session
        .change(Edit::Write { offset: 0, len: v1.len() }, |w, txn| {
            w.write_at(txn, id, 0, &v1)
        })
        .expect("write v1");

    // Snapshot 1 freezes v1 (publishing the dirty write first automatically).
    let xid1 = session.create_snapshot(b"snap-1").expect("create snap-1");
    assert!(xid1 > 0);
    // Duplicate name is refused without breaking the session.
    assert_eq!(
        session.create_snapshot(b"snap-1").err(),
        Some(apfuse_core::Error::Exists)
    );
    assert!(!session.is_broken());

    // Modify doc to v2 and add a second file while snap-1 exists.
    session
        .change(Edit::Write { offset: 0, len: v2.len() }, |w, txn| {
            w.write_at(txn, id, 0, &v2)
        })
        .expect("overwrite with v2");
    let id2 = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"extra", FILE))
        .expect("create extra");
    session
        .change(Edit::Write { offset: 0, len: 4096 }, |w, txn| {
            w.write_at(txn, id2, 0, &[0xAB; 4096])
        })
        .expect("write extra");

    let xid2 = session.create_snapshot(b"snap-2").expect("create snap-2");
    assert!(xid2 > xid1);

    // Unlink doc on the live volume; both snapshots must preserve their copies.
    session
        .change(Edit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"doc"))
        .expect("unlink doc");
    session.sync().expect("sync unlink");

    let snaps = session.snapshots().expect("list snapshots");
    let names: Vec<&[u8]> = snaps.iter().map(|s| s.name.as_slice()).collect();
    assert_eq!(names, vec![b"snap-1".as_slice(), b"snap-2".as_slice()]);
    assert_eq!(snaps[0].xid, xid1);
    assert_eq!(snaps[1].xid, xid2);

    // Verify reopened container can mount both snapshots and read their frozen data.
    {
        let reopened = Arc::new(Container::open(Arc::clone(&dev)).expect("reopen"));
        let s1 = apfuse_fs::snapshot::named(&reopened, oid, b"snap-1")
            .unwrap()
            .expect("snap-1");
        let sess1 = Session::open(Arc::clone(&reopened), oid, Some(&s1), true)
            .expect("mount snap-1");
        let held1 = sess1.read();
        let vol1 = held1.volume();
        let ino1 = vol1.inode(id).unwrap().expect("doc in snap-1");
        let mut got1 = vec![0u8; v1.len()];
        assert_eq!(vol1.read(&ino1, 0, &mut got1).unwrap(), v1.len());
        assert_eq!(got1, v1);
        assert!(vol1.lookup(ROOT_DIR, b"extra").unwrap().is_none());

        let s2 = apfuse_fs::snapshot::named(&reopened, oid, b"snap-2")
            .unwrap()
            .expect("snap-2");
        let sess2 = Session::open(Arc::clone(&reopened), oid, Some(&s2), true)
            .expect("mount snap-2");
        let held2 = sess2.read();
        let vol2 = held2.volume();
        let ino2 = vol2.inode(id).unwrap().expect("doc in snap-2");
        let mut got2 = vec![0u8; v2.len()];
        assert_eq!(vol2.read(&ino2, 0, &mut got2).unwrap(), v2.len());
        assert_eq!(got2, v2);
        assert!(vol2.lookup(ROOT_DIR, b"extra").unwrap().is_some());
    }

    // Delete missing snapshot fails cleanly without breaking session.
    assert_eq!(
        session.delete_snapshot(b"nonexistent").err(),
        Some(apfuse_core::Error::NotFound)
    );
    assert!(!session.is_broken());

    // Delete snap-1; snap-2 must remain intact.
    session.delete_snapshot(b"snap-1").expect("delete snap-1");
    let snaps = session.snapshots().expect("list after delete");
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].name, b"snap-2");

    // Delete snap-2; zero snapshots left.
    session.delete_snapshot(b"snap-2").expect("delete snap-2");
    assert!(session.snapshots().expect("list empty").is_empty());
}

#[test]
fn written_clips_and_drops_blocks_past_truncated_size() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("open session");
    let bs = session.block_size() as u64;

    let id = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"raced", FILE))
        .expect("create");
    let free_before = session.read().statfs().expect("statfs").free;

    // Simulate writeback mapped at block 100 while truncate_setsize() lowered
    // i_size to 0 before ioend ran.
    session.reserve(id, 100 * bs, 4 * bs).expect("reserve");
    let t = session
        .writeback_target(id, 100 * bs, 4 * bs, 104 * bs)
        .expect("writeback_target");
    assert!(t.held);
    session
        .written(id, t.first, t.count, t.paddr, 0)
        .expect("written past truncated EOF");
    assert_eq!(
        session.read().statfs().expect("statfs").free,
        free_before,
        "held blocks past truncated EOF must be released"
    );
    {
        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(id).unwrap().expect("inode");
        assert_eq!(ino.size(), 0);
        assert_eq!(ino.allocated(), 0);
    }

    // Simulate a 4-block folio straddling a new size of 1 block: only block 0
    // should be claimed; blocks 1..4 must be released.
    session.reserve(id, 0, 4 * bs).expect("reserve");
    let t = session
        .writeback_target(id, 0, 4 * bs, 4 * bs)
        .expect("writeback_target");
    assert!(t.held);
    let count = t.count.min(4);
    assert!(count >= 2, "expected multi-block target");
    if t.count > count {
        session.release(t.paddr + count, t.count - count);
    }
    session
        .written(id, t.first, count, t.paddr, bs)
        .expect("written straddling EOF");
    session.sync().expect("sync");

    let cx = Container::open(dev).expect("reopen");
    let vol = Volume::open(&cx, oid).expect("mount");
    let ino = vol.inode(id).unwrap().expect("inode");
    assert_eq!(ino.size(), bs);
    assert_eq!(ino.allocated(), bs);
}

#[test]
fn set_length_and_truncate_discard_post_eof_prealloc_at_same_size() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("open session");

    for (name, use_set_length) in [(b"trim-setlen".as_slice(), true), (b"trim-trunc".as_slice(), false)] {
        let id = session
            .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, name, FILE))
            .expect("create");
        session
            .change(Edit::Data, |w, txn| w.allocate(txn, id, 0, 65536, true))
            .expect("allocate keep_size");
        {
            let held = session.read();
            let ino = held.volume().inode(id).unwrap().expect("inode");
            assert_eq!(ino.size(), 0);
            assert_eq!(ino.allocated(), 65536);
        }
        session
            .change(Edit::SetSize { inode: id, size: 0 }, |w, txn| {
                if use_set_length {
                    w.set_length(txn, id, 0)
                } else {
                    w.truncate(txn, id, 0)
                }
            })
            .expect("truncate to 0");
        let held = session.read();
        let ino = held.volume().inode(id).unwrap().expect("inode");
        assert_eq!(ino.size(), 0);
        assert_eq!(ino.allocated(), 0);
    }
    session.sync().expect("sync");
}

#[test]
fn fallocate_reclaims_queued_free_blocks_before_enospc() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("open session");
    let bs = session.block_size() as u64;

    // Pick a size larger than half the container's available space so a second
    // allocation after unlinking the first cannot succeed without reclaiming
    // blocks from the APFS free queue.
    let avail = session.read().statfs().expect("statfs").available;
    let span = (avail * 3 / 5) * bs;
    assert!(span > bs * 64, "container too small for reclaim test");

    for (round, zero) in [(0usize, false), (1, false), (2, true)] {
        let name = format!("falloc-{round}");
        let id = session
            .change(Edit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, name.as_bytes(), FILE)
            })
            .expect("create");
        let edit = Edit::Fallocate {
            inode: id,
            offset: 0,
            len: span,
            keep_size: false,
            zero,
        };
        session
            .change(edit, |w, txn| {
                if zero {
                    w.zero_range(txn, id, 0, span, false)
                } else {
                    w.allocate(txn, id, 0, span, false)
                }
            })
            .unwrap_or_else(|e| panic!("round {round} (zero={zero}) failed: {e:?}"));
        session.sync().expect("sync");
        session
            .change(Edit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, name.as_bytes()))
            .expect("unlink");
    }

    // Requesting more than the container can hold still returns NoSpace cleanly.
    let id = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"too-big", FILE))
        .expect("create");
    let too_big = avail * 2 * bs;
    let err = session.change(
        Edit::Fallocate {
            inode: id,
            offset: 0,
            len: too_big,
            keep_size: false,
            zero: false,
        },
        |w, txn| w.allocate(txn, id, 0, too_big, false),
    );
    assert_eq!(err.err(), Some(apfuse_core::Error::NoSpace));
    assert!(!session.is_broken());
}

#[test]
fn promised_blocks_excludes_already_allocated_extents() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("open session");
    let bs = session.block_size() as u64;

    // 1. Overwriting already-written synced blocks adds 0 net blocks.
    let f1 = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"cow", FILE))
        .expect("create f1");
    let data = vec![0xaa; (4 * bs) as usize];
    session
        .change(Edit::Data, |w, txn| w.write_at(txn, f1, 0, &data))
        .expect("write f1");
    session.sync().expect("sync f1");
    session.reserve(f1, 0, 4 * bs).expect("reserve f1 overwrite");
    assert_eq!(session.promised_blocks(f1), 0);

    // 2. Writing into a sparse hole after truncate counts the hole blocks.
    let f2 = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"hole", FILE))
        .expect("create f2");
    session
        .change(Edit::Data, |w, txn| w.write_at(txn, f2, 0, &data))
        .expect("write f2");
    session
        .change(Edit::SetSize { inode: f2, size: 8 * bs }, |w, txn| {
            w.truncate(txn, f2, 8 * bs)
        })
        .expect("extend f2");
    session.sync().expect("sync f2");
    session.reserve(f2, 4 * bs, 4 * bs).expect("reserve f2 hole");
    assert_eq!(session.promised_blocks(f2), 4);

    // 3. Writing into an uncommitted fallocate range adds 0 net blocks, while
    // extending past it counts only the unallocated tail.
    let f3 = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"prealloc", FILE))
        .expect("create f3");
    session
        .change(Edit::Data, |w, txn| w.allocate(txn, f3, 0, 2 * bs, true))
        .expect("fallocate f3");
    session.reserve(f3, 0, 2 * bs).expect("reserve f3 prealloc");
    assert_eq!(session.promised_blocks(f3), 0);
    session.reserve(f3, bs, 3 * bs).expect("reserve f3 tail");
    assert_eq!(session.promised_blocks(f3), 2);
}

/// Fails one read: the one after as many as the counter says.
struct FailOneRead(MemDevice, AtomicU64);

impl Device for FailOneRead {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let left = self.1.load(Ordering::SeqCst);
        if left != u64::MAX {
            self.1.store(left.wrapping_sub(1), Ordering::SeqCst);
        }
        if left == 0 {
            return Err(std::io::Error::other("injected read failure"));
        }
        self.0.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        self.0.write_at(offset, buf)
    }
    fn flush(&self) -> std::io::Result<()> {
        self.0.flush()
    }
    fn size(&self) -> Option<u64> {
        self.0.size()
    }
}

/// Writes already accepted reach the disk at the end of a mount, wherever
/// sweeping up files that were deleted while open fails.
#[test]
fn finish_publishes_accepted_writes_when_the_sweep_fails() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    const NEVER: u64 = u64::MAX;
    let create = |s: &Session, name: &[u8]| {
        s.change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, name, FILE))
            .expect("create")
    };
    let mem = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&mem) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("Finish")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    // Names and separate blocks enough to spread the parked files' records
    // over many nodes, so that removing them goes on reading after its first
    // change.
    let ids: Vec<_> = (0..400)
        .map(|i| create(&session, format!("f{i}").as_bytes()))
        .collect();
    let bs = session.block_size();
    let block = vec![0x5au8; bs];
    for i in 0..300 {
        for at in [0, 200, 399] {
            let offset = i * bs as u64;
            session
                .change(Edit::Write { offset, len: bs }, |w, txn| {
                    w.write_at(txn, ids[at], offset, &block)
                })
                .expect("write");
        }
    }
    for name in [b"f0".as_slice(), b"f200", b"f399"] {
        session
            .change(Edit::Unlink, |w, txn| w.unlink_keeping(txn, ROOT_DIR, name, true))
            .expect("park");
    }
    session.sync().expect("sync");
    drop(session);
    let image = mem.0.lock().unwrap().clone();

    // Fail the first read of the end of the mount, then the second, and so on.
    let mut broke = 0;
    for nth in 0.. {
        let dev = Arc::new(FailOneRead(
            MemDevice(Mutex::new(image.clone())),
            AtomicU64::new(NEVER),
        ));
        let device = || Arc::clone(&dev) as Arc<dyn Device>;
        let cx = Arc::new(Container::open(device()).expect("reopen"));
        let session = Session::open(cx, oid, None, false).expect("open again");
        let late = create(&session, b"late");
        dev.1.store(nth, Ordering::SeqCst);
        let finished = session.finish();
        let hit = dev.1.swap(NEVER, Ordering::SeqCst) == NEVER;
        broke += usize::from(session.is_broken());
        drop(session);

        assert_eq!(finished.is_err(), hit, "read {nth}: a failure is reported");
        let cx = Arc::new(Container::open(device()).expect("open the third time"));
        let session = Session::open(cx, oid, None, false).expect("open the third time");
        let found = session.read().volume().inode(late).expect("look up");
        assert!(found.is_some(), "read {nth}: the accepted write is on disk");
        if !hit {
            break;
        }
    }
    assert!(broke > 0, "at least one failure hit a sweep under way");
}

/// A read-only mount has nothing to sweep up or publish.
#[test]
fn finish_leaves_a_read_only_mount_alone() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let mem = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 * 1024 * 1024])));
    let dev = || Arc::clone(&mem) as Arc<dyn Device>;
    let cx = format_container(dev(), FormatOptions::default()).expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("Parked")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"f", FILE))
        .expect("create");
    session
        .change(Edit::Unlink, |w, txn| w.unlink_keeping(txn, ROOT_DIR, b"f", true))
        .expect("park");
    session.sync().expect("sync");
    drop(session);

    let before = mem.0.lock().unwrap().clone();
    let cx = Arc::new(Container::open(dev()).expect("reopen"));
    let session = Session::open(cx, oid, None, true).expect("open read-only");
    session.finish().expect("nothing to do");
    assert!(*mem.0.lock().unwrap() == before, "the disk is unchanged");
}

#[test]
fn snapshot_delete_waits_for_queued_blocks_on_a_full_disk() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    const EXTENTS: u64 = 3000;
    const PARKED: u64 = 600;
    const LEFT: u64 = 32;

    // Large enough that the queue of freed blocks takes the whole snapshot.
    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 512 * 1024 * 1024]))) as Arc<dyn Device>;
    let cx = format_container(Arc::clone(&dev), FormatOptions::default()).expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("SnapFull")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size();

    // Two files written a block at a time in turn: 6000 extent references that
    // cannot merge, so at least 50 leaves.
    let ids = [b"a", b"b"].map(|name| {
        session
            .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, name, FILE))
            .expect("create")
    });
    let block = vec![0x5au8; bs];
    for i in 0..EXTENTS {
        for id in ids {
            let offset = i * bs as u64;
            session
                .change(Edit::Write { offset, len: bs }, |w, txn| {
                    w.write_at(txn, id, offset, &block)
                })
                .expect("write");
        }
    }
    session.create_snapshot(b"s").expect("snapshot");
    session.unlink(ROOT_DIR, b"a").expect("unlink a");
    session.sync().expect("sync");
    drop(session);

    // Let everything queued come back, then leave LEFT blocks free and PARKED
    // more waiting in the free queue.
    let mut cx = Arc::new(Container::open(Arc::clone(&dev)).expect("reopen"));
    for _ in 0..6 {
        cx = cx.begin().expect("begin").commit().expect("commit").1;
    }
    let mut txn = cx.begin().expect("begin fill");
    let parked = txn.alloc_data(PARKED).expect("park");
    let mut step = 1 << 14;
    while txn.free_blocks() > LEFT {
        let n = step.min(txn.free_blocks() - LEFT);
        if txn.alloc_data(n).is_err() {
            assert!(step > 1, "fill");
            step /= 2;
        }
    }
    cx = txn.commit().expect("commit fill").1;
    let mut txn = cx.begin().expect("begin release");
    txn.free(parked, PARKED).expect("release");
    cx = txn.commit().expect("commit release").1;

    let session = Session::open(cx, oid, None, false).expect("open full");
    session
        .delete_snapshot(b"s")
        .expect("the queued blocks are enough to delete the snapshot");
    assert!(!session.is_broken());
    assert!(session.snapshots().expect("list").is_empty());
}

/// The queue of freed blocks has a size limit that grows with the container. A
/// snapshot that would free more separate runs than fit is refused, and the
/// session goes on as if nothing had been asked.
#[test]
fn snapshot_delete_too_large_for_the_free_queue_is_refused_cleanly() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    const EXTENTS: u64 = 3000;

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 64 * 1024 * 1024]))) as Arc<dyn Device>;
    let cx = format_container(Arc::clone(&dev), FormatOptions::default()).expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("SnapBig")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size();

    // Written a block at a time in turn, so no two blocks of a file touch.
    let ids = [b"a", b"b"].map(|name| {
        session
            .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, name, FILE))
            .expect("create")
    });
    let block = vec![0x5au8; bs];
    for i in 0..EXTENTS {
        for id in ids {
            let offset = i * bs as u64;
            session
                .change(Edit::Write { offset, len: bs }, |w, txn| {
                    w.write_at(txn, id, offset, &block)
                })
                .expect("write");
        }
    }
    session.create_snapshot(b"s").expect("snapshot");
    session.unlink(ROOT_DIR, b"a").expect("unlink a");
    session.sync().expect("sync");

    assert_eq!(session.delete_snapshot(b"s"), Err(apfuse_core::Error::NoSpace));
    assert!(!session.is_broken(), "a refused delete keeps the session");

    // Nothing of the delete is left, and writing goes on.
    let late = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"late", FILE))
        .expect("create after the refusal");
    session
        .change(Edit::Write { offset: 0, len: bs }, |w, txn| {
            w.write_at(txn, late, 0, &block)
        })
        .expect("write after the refusal");
    session.unmount().expect("unmount");
    drop(session);

    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("reopen"));
    let session = Session::open(cx, oid, None, false).expect("open again");
    let left = session.snapshots().expect("list");
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].name, b"s");
    let mut got = vec![0u8; bs];
    let volume = session.read();
    let inode = volume.volume().inode(late).expect("look up").expect("still there");
    volume.volume().read(&inode, 0, &mut got).expect("read back");
    assert_eq!(got, block);
}

#[test]
fn snapshot_edits_publish_atomically_before_releasing_lock() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("open session");
    let bs = session.block_size() as u64;

    let id = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"raced", FILE))
        .expect("create raced");
    let before = vec![0x11; bs as usize];
    session
        .change(Edit::Write { offset: 0, len: before.len() }, |w, txn| {
            w.write_at(txn, id, 0, &before)
        })
        .expect("write before snapshot");

    // Snapshot creation must publish its own checkpoint before releasing the
    // session lock, so no concurrent edit can enter the snapshot's xid after
    // its extentref tree has already been frozen.
    let snap_xid = session
        .change(Edit::SnapshotCreate, |w, txn| {
            w.create_snapshot(txn, b"snap-atomic")
        })
        .expect("create snap-atomic");
    assert_eq!(
        session.read().published().xid(),
        snap_xid,
        "Edit::SnapshotCreate must publish before returning"
    );

    // A write immediately following SnapshotCreate must land in a later xid
    // and never appear in the frozen snapshot or have its blocks freed out
    // from under the snapshot when the live file is unlinked.
    let after = vec![0x22; (2 * bs) as usize];
    session
        .change(
            Edit::Write {
                offset: bs,
                len: after.len(),
            },
            |w, txn| w.write_at(txn, id, bs, &after),
        )
        .expect("write after snapshot");
    session
        .change(Edit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"raced"))
        .expect("unlink raced");
    session.sync().expect("sync post-snapshot edits");

    {
        let reopened = Arc::new(Container::open(Arc::clone(&dev)).expect("reopen"));
        let snap = apfuse_fs::snapshot::named(&reopened, oid, b"snap-atomic")
            .unwrap()
            .expect("snap-atomic");
        let snap_sess = Session::open(Arc::clone(&reopened), oid, Some(&snap), true)
            .expect("mount snap-atomic");
        let held = snap_sess.read();
        let vol = held.volume();
        let ino = vol.inode(id).unwrap().expect("raced in snap-atomic");
        assert_eq!(
            vol.stat_size(&ino).unwrap(),
            bs,
            "post-snapshot write leaked into snapshot's catalog xid"
        );
        let mut got = vec![0u8; bs as usize];
        assert_eq!(vol.read(&ino, 0, &mut got).unwrap(), bs as usize);
        assert_eq!(got, before);
    }

    // Snapshot deletion must likewise publish atomically before returning.
    session
        .change(Edit::SnapshotDelete, |w, txn| {
            w.delete_snapshot(txn, b"snap-atomic")
        })
        .expect("delete snap-atomic");
    assert!(
        session.read().published().snapshots().unwrap().is_empty(),
        "Edit::SnapshotDelete must publish before returning"
    );
}

#[test]
fn resource_fork_enospc_reverts_cleanly_and_interior_nul_xattr_rejected() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("open session");

    let id = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"rf", FILE))
        .expect("create rf");

    // Interior NUL bytes in xattr names must be refused before disk insertion.
    let err = session
        .change(
            Edit::SetXattr {
                inode: id,
                len: 3,
                expands: false,
                streamed: false,
            },
            |w, txn| w.set_xattr(txn, id, b"user.a\0b", b"val", 0),
        )
        .expect_err("interior NUL xattr name must fail");
    assert!(matches!(err, apfuse_core::Error::Invalid(_)), "unexpected {err:?}");

    // Oversized ResourceFork setxattr that exceeds free space must fail with
    // NoSpace and leave the session healthy (not broken).
    let avail = session.read().statfs().expect("statfs").available;
    let bs = session.block_size() as u64;
    let huge = vec![0x55u8; ((avail + 64) * bs) as usize];
    let err = session
        .change(
            Edit::SetXattr {
                inode: id,
                len: huge.len() as u64,
                expands: true,
                streamed: true,
            },
            |w, txn| w.set_linux_xattr(txn, id, b"com.apple.ResourceFork", &huge, 0),
        )
        .expect_err("huge ResourceFork must hit ENOSPC");
    assert!(matches!(err, apfuse_core::Error::NoSpace), "unexpected {err:?}");

    // Even when a streamed ResourceFork fails mid-write after staging edits
    // inside the isolated transaction, the session must revert cleanly instead
    // of permanently breaking.
    let err = session
        .change(
            Edit::SetXattr {
                inode: id,
                len: 16,
                expands: true,
                streamed: true,
            },
            |w, txn| {
                w.set_linux_xattr(txn, id, b"com.apple.ResourceFork", b"small-rf-payload", 0)?;
                Err::<(), _>(apfuse_core::Error::NoSpace)
            },
        )
        .expect_err("simulated mid-stream ENOSPC");
    assert!(matches!(err, apfuse_core::Error::NoSpace), "unexpected {err:?}");

    // The session must remain writable, healthy, and without the reverted xattr.
    assert!(
        session
            .read()
            .volume()
            .xattr(id, b"com.apple.ResourceFork")
            .unwrap()
            .is_none(),
        "reverted ResourceFork must not remain visible"
    );
    session
        .change(
            Edit::SetXattr {
                inode: id,
                len: 4,
                expands: false,
                streamed: false,
            },
            |w, txn| w.set_linux_xattr(txn, id, b"user.after", b"good", 0),
        )
        .expect("subsequent setxattr after ENOSPC must succeed");
    session.sync().expect("sync after ENOSPC");
}

#[test]
fn fragmented_reap_and_truncate_drain_free_queue() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("open session");
    let bs = session.block_size() as u64;

    // 1024 contiguous blocks cloned to a second file whose even blocks are
    // punched produces 512 alternating refcount=1 / refcount=2 physical spans.
    // On written.img (SFQ_MAIN tree_node_limit = 1), retiring all 512 spans
    // without draining the free queue overflows the single-node free queue.
    const BLOCKS: usize = 1024;
    let mut payload = vec![0u8; BLOCKS * bs as usize];
    for b in 0..BLOCKS {
        payload[b * bs as usize..(b + 1) * bs as usize].fill((b as u8).wrapping_mul(37).wrapping_add(1));
    }

    let f1 = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"frag1", FILE))
        .expect("create frag1");
    session
        .change(Edit::Write { offset: 0, len: payload.len() }, |w, txn| {
            w.write_at(txn, f1, 0, &payload)
        })
        .expect("write frag1");
    let f2 = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"frag2", FILE))
        .expect("create frag2");
    session
        .change(Edit::Data, |w, txn| {
            w.clone_range(txn, f1, 0, f2, 0, payload.len() as u64)
        })
        .expect("clone frag1 -> frag2");
    for b in (0..BLOCKS).step_by(2) {
        let off = b as u64 * bs;
        session
            .change(Edit::Release, |w, txn| w.punch_hole_batch(txn, f2, off, bs))
            .expect("punch alternating block");
    }
    session.sync().expect("sync alternating clone setup");

    // Park frag1 as an orphan and drain it one bounded step at a time,
    // verifying intermediate crash-consistency after the first batch.
    let parked = session
        .change(Edit::Unlink, |w, txn| w.unlink_keeping(txn, ROOT_DIR, b"frag1", true))
        .expect("park frag1");
    assert_eq!(parked, Some(f1));

    let mut reap_steps = 0usize;
    loop {
        reap_steps += 1;
        match session.reap_step(f1).expect("reap_step frag1") {
            None => {
                if reap_steps == 1 {
                    session.sync().expect("sync mid-reap checkpoint");
                    let mid_cx = Container::open(Arc::clone(&dev)).expect("reopen mid-reap");
                    apfuse_fs::allocator::Allocator::check_allocation(&mid_cx)
                        .expect("mid-reap allocation valid");
                    let mid_vol = Volume::open(&mid_cx, oid).expect("open mid-reap vol");
                    let mid_ino = mid_vol.inode(f1).unwrap().expect("orphan still present mid-reap");
                    assert!(
                        mid_vol.stat_size(&mid_ino).unwrap() < payload.len() as u64,
                        "mid-reap orphan size should shrink monotonically"
                    );
                }
            }
            Some(reaped) => {
                assert!(reaped);
                break;
            }
        }
    }
    assert!(reap_steps > 1, "expected multi-batch reap, got {reap_steps}");
    assert!(!session.is_broken());

    // Surviving clone must keep every odd block intact and even blocks zeroed.
    {
        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(f2).unwrap().expect("frag2");
        let mut got = vec![0u8; payload.len()];
        assert_eq!(vol.read(&ino, 0, &mut got).unwrap(), payload.len());
        for b in 0..BLOCKS {
            let slice = &got[b * bs as usize..(b + 1) * bs as usize];
            let expected = if b % 2 == 0 {
                0
            } else {
                (b as u8).wrapping_mul(37).wrapping_add(1)
            };
            assert!(
                slice.iter().all(|&byte| byte == expected),
                "frag2 block {b} mismatch after fragmented reap"
            );
        }
    }

    // Now exercise batched truncate(0) on the same alternating refcount layout.
    let f3 = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"frag3", FILE))
        .expect("create frag3");
    session
        .change(Edit::Write { offset: 0, len: payload.len() }, |w, txn| {
            w.write_at(txn, f3, 0, &payload)
        })
        .expect("write frag3");
    let f4 = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"frag4", FILE))
        .expect("create frag4");
    session
        .change(Edit::Data, |w, txn| {
            w.clone_range(txn, f3, 0, f4, 0, payload.len() as u64)
        })
        .expect("clone frag3 -> frag4");
    for b in (0..BLOCKS).step_by(2) {
        let off = b as u64 * bs;
        session
            .change(Edit::Release, |w, txn| w.punch_hole_batch(txn, f4, off, bs))
            .expect("punch frag4");
    }
    session.sync().expect("sync frag3/frag4");

    let mut trunc_steps = 0usize;
    loop {
        trunc_steps += 1;
        let done = session
            .change(Edit::SetSize { inode: f3, size: 0 }, |w, txn| {
                w.set_length_batch(txn, f3, 0)
            })
            .expect("set_length_batch frag3");
        if trunc_steps == 1 {
            assert!(!done, "expected first truncate batch to leave tail extents");
            // Even before the remaining tail extents are peeled, the logical
            // length must already be 0 so a crash or snapshot cannot observe
            // an intermediate file size.
            session.sync().expect("sync mid-truncate");
            let held = session.read();
            let vol = held.volume();
            let ino = vol.inode(f3).unwrap().expect("frag3 mid-truncate");
            assert_eq!(vol.stat_size(&ino).unwrap(), 0);
            let mut buf = [0u8; 64];
            assert_eq!(vol.read(&ino, 0, &mut buf).unwrap(), 0);
        }
        if done {
            break;
        }
    }
    assert!(trunc_steps > 1, "expected multi-batch truncate, got {trunc_steps}");
    session.unmount().expect("clean unmount after fragmented reap + truncate");

    let final_cx = Container::open(Arc::clone(&dev)).expect("reopen final");
    apfuse_fs::allocator::Allocator::check_allocation(&final_cx).expect("final allocation valid");
}

#[test]
fn clone_range_batch_splits_fragmented_clone_across_steps() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("open session");
    let bs = session.block_size() as u64;

    // 320 blocks with alternating holes yields 320 separate file-extent
    // records (> 128 per batch), requiring multiple clone_range_batch calls.
    const BLOCKS: usize = 320;
    let total = BLOCKS as u64 * bs;
    let src = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"bsrc", FILE))
        .expect("create bsrc");
    let mut expected = vec![0u8; total as usize];
    for b in (0..BLOCKS).step_by(2) {
        let off = b as u64 * bs;
        let byte = (b as u8).wrapping_mul(13).wrapping_add(5);
        let blk = vec![byte; bs as usize];
        expected[b * bs as usize..(b + 1) * bs as usize].fill(byte);
        session
            .change(Edit::Write { offset: off, len: blk.len() }, |w, txn| {
                w.write_at(txn, src, off, &blk)
            })
            .expect("write bsrc block");
    }
    session.truncate(src, total).expect("extend bsrc to total");

    let dst = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"bdst", FILE))
        .expect("create bdst");
    let mut off = 0u64;
    let mut steps = 0usize;
    while off < total {
        let step = session
            .change(Edit::Data, |w, txn| {
                w.clone_range_batch(txn, src, off, dst, off, total - off)
            })
            .expect("clone_range_batch");
        assert!(step > 0, "clone_range_batch must make forward progress");
        off += step;
        steps += 1;
    }
    assert_eq!(off, total);
    assert!(steps > 1, "expected multi-batch clone, got {steps}");

    // Self-clone past EOF in bounded batches must also succeed cleanly.
    let mut self_off = 0u64;
    let mut self_steps = 0usize;
    while self_off < total {
        let step = session
            .change(Edit::Data, |w, txn| {
                w.clone_range_batch(txn, dst, self_off, dst, total + self_off, total - self_off)
            })
            .expect("self clone_range_batch");
        assert!(step > 0);
        self_off += step;
        self_steps += 1;
    }
    assert_eq!(self_off, total);
    assert!(self_steps > 1, "expected multi-batch self-clone, got {self_steps}");

    {
        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(dst).unwrap().expect("bdst");
        assert_eq!(vol.stat_size(&ino).unwrap(), 2 * total);
        let mut got = vec![0u8; (2 * total) as usize];
        assert_eq!(vol.read(&ino, 0, &mut got).unwrap(), 2 * total as usize);
        assert_eq!(&got[..total as usize], &expected[..]);
        assert_eq!(&got[total as usize..], &expected[..]);
    }

    session.unmount().expect("clean unmount after batched clone");
    let final_cx = Container::open(Arc::clone(&dev)).expect("reopen final");
    apfuse_fs::allocator::Allocator::check_allocation(&final_cx).expect("final allocation valid");
}

#[test]
fn rename_noreplace_rejects_same_and_respelled_name() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let ci = Volume::open(&cx, oid)
        .expect("open volume")
        .superblock()
        .is_case_insensitive();
    let session = Session::open(cx, oid, None, false).expect("open session");

    session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"samecase", FILE)
        })
        .expect("create samecase");

    let err = session.change(Edit::Namespace, |w, txn| {
        w.rename_keeping(
            txn,
            ROOT_DIR,
            b"samecase",
            ROOT_DIR,
            b"samecase",
            apfuse_fs::ops::Rename::NoReplace,
            false,
        )
    });
    assert_eq!(err.err(), Some(apfuse_core::Error::Exists));

    if ci {
        let err = session.change(Edit::Namespace, |w, txn| {
            w.rename_keeping(
                txn,
                ROOT_DIR,
                b"samecase",
                ROOT_DIR,
                b"SAMECASE",
                apfuse_fs::ops::Rename::NoReplace,
                false,
            )
        });
        assert_eq!(err.err(), Some(apfuse_core::Error::Exists));
    }
}

#[test]
fn setid_bits_preserved_for_mandatory_lock_and_internal_writes() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("open session");
    let bs = session.block_size() as u64;

    // 1. User write drops SUID but keeps SGID when group-exec (0o0010) is clear
    // (mandatory-locking / non-executable SGID).
    let f1 = session
        .change(Edit::Namespace, |w, txn| {
            w.create(
                txn,
                ROOT_DIR,
                b"mandlock",
                NewFile {
                    mode: 0o106644,
                    ..FILE
                },
            )
        })
        .expect("create mandlock");
    session
        .change(Edit::Write { offset: 0, len: 4 }, |w, txn| {
            w.write_at(txn, f1, 0, b"data")
        })
        .expect("write mandlock");
    let mode1 = session.read().volume().inode(f1).unwrap().unwrap().val().mode;
    assert_eq!(mode1 & 0o7777, 0o2644);

    // 2. Internal zero/allocate paths do not strip setid bits on their own.
    let f2 = session
        .change(Edit::Namespace, |w, txn| {
            w.create(
                txn,
                ROOT_DIR,
                b"suid-alloc",
                NewFile {
                    mode: 0o104755,
                    ..FILE
                },
            )
        })
        .expect("create suid-alloc");
    session
        .change(
            Edit::Fallocate {
                inode: f2,
                offset: 0,
                len: bs,
                keep_size: false,
                zero: false,
            },
            |w, txn| w.allocate(txn, f2, 0, bs, false),
        )
        .expect("allocate");
    session
        .change(
            Edit::Fallocate {
                inode: f2,
                offset: 0,
                len: bs,
                keep_size: false,
                zero: true,
            },
            |w, txn| w.zero_range(txn, f2, 0, bs, false),
        )
        .expect("zero_range");
    let mode2 = session.read().volume().inode(f2).unwrap().unwrap().val().mode;
    assert_eq!(mode2 & 0o7777, 0o4755);
}

#[test]
fn snapshot_create_initializes_missing_snap_meta_tree() {
    let Some(mut image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let (oid, sb_paddr, bs) = {
        let dev = Arc::new(MemDevice(Mutex::new(image.clone()))) as Arc<dyn Device>;
        let cx = Container::open(dev).expect("open container");
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let sb_paddr = cx.resolve(cx.omap(), oid).expect("resolve volume sb");
        (oid, sb_paddr as usize, cx.block_size())
    };

    // Simulate a volume created without a snapshot metadata tree (oid == 0).
    let start = sb_paddr * bs;
    let block = &mut image[start..start + bs];
    let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block)
        .expect("parse volume superblock");
    sb.snap_meta_tree_oid = apfuse_core::le::U64::new(0);
    sb.snap_meta_tree_type = apfuse_core::le::U32::new(0);
    apfuse_core::checksum::seal(block);

    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(Arc::clone(&dev)).expect("reopen container"));
    let session = Session::open(cx, oid, None, false).expect("open session");

    let id = session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"in-snap", FILE)
        })
        .expect("create");
    session
        .change(Edit::Write { offset: 0, len: 5 }, |w, txn| {
            w.write_at(txn, id, 0, b"hello")
        })
        .expect("write");
    session
        .change(Edit::SnapshotCreate, |w, txn| {
            w.create_snapshot(txn, b"lazy-meta")
        })
        .expect("create snapshot with zero snap_meta_tree_oid");

    let reopened = Arc::new(Container::open(Arc::clone(&dev)).expect("reopen after snap"));
    let snap = apfuse_fs::snapshot::named(&reopened, oid, b"lazy-meta")
        .unwrap()
        .expect("lazy-meta snapshot exists");
    let snap_sess = Session::open(reopened, oid, Some(&snap), true).expect("open snapshot");
    let held = snap_sess.read();
    let ino = held.volume().inode(id).unwrap().expect("file in snapshot");
    let mut got = [0u8; 5];
    assert_eq!(held.volume().read(&ino, 0, &mut got).unwrap(), 5);
    assert_eq!(&got, b"hello");
}

#[test]
fn keep_size_prealloc_preserved_across_set_length_and_writeback() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image)));
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let bs = cx.block_size() as u64;
    let session = Session::open(cx, oid, None, false).expect("open session");

    // 1. Growing via set_length keeps FALLOC_FL_KEEP_SIZE preallocated extents.
    let f_grow = session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"keep-grow", FILE)
        })
        .expect("create keep-grow");
    session
        .change(
            Edit::Fallocate {
                inode: f_grow,
                offset: 0,
                len: 8 * bs,
                keep_size: true,
                zero: false,
            },
            |w, txn| w.allocate(txn, f_grow, 0, 8 * bs, true),
        )
        .expect("allocate keep_size");
    session
        .change(
            Edit::SetSize {
                inode: f_grow,
                size: 8 * bs,
            },
            |w, txn| w.set_length(txn, f_grow, 8 * bs),
        )
        .expect("set_length grow");
    {
        let held = session.read();
        let ino = held.volume().inode(f_grow).unwrap().expect("inode");
        assert_eq!(ino.size(), 8 * bs);
        assert_eq!(ino.allocated(), 8 * bs);
    }

    // 2. Writing and metadata-syncing into KEEP_SIZE prealloc succeeds on a full volume.
    let f_full = session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"keep-full", FILE)
        })
        .expect("create keep-full");
    session
        .change(
            Edit::Fallocate {
                inode: f_full,
                offset: 0,
                len: 8 * bs,
                keep_size: true,
                zero: false,
            },
            |w, txn| w.allocate(txn, f_full, 0, 8 * bs, true),
        )
        .expect("allocate keep_size full");
    session.sync().expect("sync before fill");

    // Fill remaining data blocks until ENOSPC.
    let filler = session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"filler", FILE)
        })
        .expect("create filler");
    let mut off = 0u64;
    let chunk = vec![0xABu8; (bs * 8) as usize];
    loop {
        let res = session.change(
            Edit::Write {
                offset: off,
                len: chunk.len(),
            },
            |w, txn| w.write_at(txn, filler, off, &chunk),
        );
        match res {
            Ok(_) => off += chunk.len() as u64,
            Err(apfuse_core::Error::NoSpace) => break,
            Err(e) => panic!("unexpected error while filling volume: {e:?}"),
        }
    }
    let one = vec![0xCDu8; bs as usize];
    loop {
        let res = session.change(
            Edit::Write {
                offset: off,
                len: one.len(),
            },
            |w, txn| w.write_at(txn, filler, off, &one),
        );
        match res {
            Ok(_) => off += one.len() as u64,
            Err(apfuse_core::Error::NoSpace) => break,
            Err(e) => panic!("unexpected error while topping up volume: {e:?}"),
        }
    }
    session.sync().expect("sync full volume");

    // Reserve, write back in place, and update metadata (fsync path) on the full volume.
    session
        .reserve(f_full, 0, 8 * bs)
        .expect("reserve into keep_size prealloc on full volume");
    let mut at = 0u64;
    while at < 8 * bs {
        let t = session
            .writeback_target(f_full, at, 8 * bs - at, 8 * bs)
            .expect("writeback_target on full volume");
        assert!(!t.held, "keep_size prealloc must rewrite in place");
        {
            let mut img = dev.0.lock().unwrap();
            let start = (t.paddr * bs) as usize;
            let len = (t.count * bs) as usize;
            img[start..start + len].fill(0x42);
        }
        session
            .written(f_full, t.first, t.count, t.paddr, 8 * bs)
            .expect("record_written on full volume");
        at = (t.first + t.count) * bs;
    }
    // Repeated Edit::Metadata (e.g. fsync / touch) on full volume stays healthy.
    for i in 0..64u64 {
        session
            .change(Edit::Metadata, |w, txn| {
                w.setattr(
                    txn,
                    f_full,
                    &apfuse_fs::ops::SetAttr {
                        mtime: Some(1_700_000_000_000_000_000 + i),
                        ..Default::default()
                    },
                )
            })
            .expect("Edit::Metadata on full volume");
    }
    session.sync().expect("sync after full-volume writeback and metadata");
    assert!(!session.is_broken());

    let mut got = vec![0u8; (8 * bs) as usize];
    let held = session.read();
    let vol = held.volume();
    let ino = vol.inode(f_full).unwrap().expect("inode");
    let n = vol.read(&ino, 0, &mut got).expect("read");
    assert_eq!(n, (8 * bs) as usize);
    assert!(got.iter().all(|&b| b == 0x42));
}

#[test]
fn out_of_order_writeback_into_keep_size_prealloc_preserves_data() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image)));
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open container"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let bs = cx.block_size() as u64;
    let session = Session::open(cx, oid, None, false).expect("open session");

    let id = session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"ooo-keep", FILE)
        })
        .expect("create");
    session
        .change(
            Edit::Fallocate {
                inode: id,
                offset: 0,
                len: 8 * bs,
                keep_size: true,
                zero: false,
            },
            |w, txn| w.allocate(txn, id, 0, 8 * bs, true),
        )
        .expect("allocate keep_size");
    session.sync().expect("sync prealloc");

    // Two separate in-place writeback targets for block 3 and block 5.
    let t3 = session
        .writeback_target(id, 3 * bs, bs, 4 * bs)
        .expect("target block 3");
    let t5 = session
        .writeback_target(id, 5 * bs, bs, 6 * bs)
        .expect("target block 5");
    assert!(!t3.held && t3.count == 1);
    assert!(!t5.held && t5.count == 1);

    {
        let mut img = dev.0.lock().unwrap();
        let s3 = (t3.paddr * bs) as usize;
        let s5 = (t5.paddr * bs) as usize;
        img[s3..s3 + bs as usize].fill(0x33);
        img[s5..s5 + bs as usize].fill(0x55);
    }

    // Complete block 5 FIRST while block 3 is already written on disk; block 3
    // must NOT be mistaken for stale data and overwritten with zeros.
    session
        .written(id, 5, 1, t5.paddr, 8 * bs)
        .expect("record block 5 first");
    session
        .written(id, 3, 1, t3.paddr, 8 * bs)
        .expect("record block 3 second");
    session.sync().expect("sync");

    let mut got = vec![0u8; (6 * bs) as usize];
    let held = session.read();
    let vol = held.volume();
    let ino = vol.inode(id).unwrap().expect("inode");
    let n = vol.read(&ino, 0, &mut got).expect("read");
    assert_eq!(n, (6 * bs) as usize);
    assert!(got[..(3 * bs) as usize].iter().all(|&b| b == 0));
    assert!(got[(3 * bs) as usize..(4 * bs) as usize].iter().all(|&b| b == 0x33));
    assert!(got[(4 * bs) as usize..(5 * bs) as usize].iter().all(|&b| b == 0));
    assert!(got[(5 * bs) as usize..(6 * bs) as usize].iter().all(|&b| b == 0x55));
}

#[test]
fn unknown_post_eof_extent_on_full_volume_does_not_break_session() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    let dev = Arc::new(MemDevice(Mutex::new(image)));
    let bs;
    let id;
    let phys0;
    let oid;
    {
        let cx =
            Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open container"));
        (_, oid) = *cx.volume_slots().first().expect("volume");
        bs = cx.block_size() as u64;
        let session = Session::open(cx, oid, None, false).expect("open session");
        id = session
            .change(Edit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, b"foreign-prealloc", FILE)
            })
            .expect("create");
        session
            .change(
                Edit::Fallocate {
                    inode: id,
                    offset: 0,
                    len: 8 * bs,
                    keep_size: true,
                    zero: false,
                },
                |w, txn| w.allocate(txn, id, 0, 8 * bs, true),
            )
            .expect("allocate");
        session.sync().expect("sync");
        let held = session.read();
        let vol = held.volume();
        let stream = vol.inode(id).unwrap().unwrap().val().private_id;
        let mut first_phys = None;
        vol.extents(stream, 0, |e| {
            if !e.is_hole() {
                first_phys = Some(e.phys);
                return false;
            }
            true
        })
        .unwrap();
        phys0 = first_phys.expect("preallocated extent");
    }

    // Scribble non-zero bytes into the post-EOF extent (simulating foreign
    // macOS F_PREALLOCATE leftovers) and remount in a fresh session.
    {
        let mut img = dev.0.lock().unwrap();
        let s0 = (phys0 * bs) as usize;
        img[s0..s0 + bs as usize].fill(0xEE);
    }

    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("reopen"));
    let session = Session::open(cx, oid, None, false).expect("reopen session");

    // Fill the volume nearly full, leaving just enough room for 1 held block
    // (far less than needed to CoW-zero 5 stale gap blocks).
    let filler = session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"filler2", FILE)
        })
        .expect("create filler2");
    let mut off = 0u64;
    let one = vec![0x99u8; bs as usize];
    loop {
        let res = session.change(
            Edit::Write {
                offset: off,
                len: one.len(),
            },
            |w, txn| w.write_at(txn, filler, off, &one),
        );
        match res {
            Ok(_) => off += bs,
            Err(apfuse_core::Error::NoSpace) => break,
            Err(e) => panic!("unexpected fill error: {e:?}"),
        }
    }
    // Reclaim 2 blocks so one extending writeback block fits, but zeroing 5
    // gap blocks would fail ENOSPC if record_written() tried to allocate.
    session
        .change(
            Edit::SetSize {
                inode: filler,
                size: off - 2 * bs,
            },
            |w, txn| w.set_length(txn, filler, off - 2 * bs),
        )
        .expect("shrink filler by 2 blocks");
    session.sync().expect("sync 1");
    session.sync().expect("sync 2");

    // Unknown post-EOF extent must go to a held block, not in-place rewrite.
    let t = session
        .writeback_target(id, 5 * bs, bs, 6 * bs)
        .expect("writeback_target");
    assert!(t.held, "unknown post-EOF extent must not rewrite in place");
    {
        let mut img = dev.0.lock().unwrap();
        let sp = (t.paddr * bs) as usize;
        img[sp..sp + bs as usize].fill(0x77);
    }
    session
        .written(id, 5, 1, t.paddr, 6 * bs)
        .expect("record_written must cut unknown gap without breaking session");
    assert!(!session.is_broken(), "session must remain healthy");
    session.sync().expect("sync after record_written");

    let mut got = vec![0u8; (6 * bs) as usize];
    let held = session.read();
    let vol = held.volume();
    let ino = vol.inode(id).unwrap().expect("inode");
    let n = vol.read(&ino, 0, &mut got).expect("read");
    assert_eq!(n, (6 * bs) as usize);
    assert!(
        got[..(5 * bs) as usize].iter().all(|&b| b == 0),
        "unknown post-EOF non-zero bytes must never be exposed"
    );
    assert!(got[(5 * bs) as usize..].iter().all(|&b| b == 0x77));
}

#[test]
fn keep_size_allocate_over_foreign_post_eof_extent_does_not_leak_stale_bytes() {
    let Some(image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    for use_set_length in [true, false] {
        let dev = Arc::new(MemDevice(Mutex::new(image.clone())));
        let bs;
        let id;
        let oid;
        let mut extents = Vec::new();
        {
            let cx = Arc::new(
                Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open container"),
            );
            (_, oid) = *cx.volume_slots().first().expect("volume");
            bs = cx.block_size() as u64;
            let session = Session::open(cx, oid, None, false).expect("open session");
            id = session
                .change(Edit::Namespace, |w, txn| {
                    w.create(txn, ROOT_DIR, b"probe", FILE)
                })
                .expect("create probe");
            session
                .change(
                    Edit::Fallocate {
                        inode: id,
                        offset: 0,
                        len: 8 * bs,
                        keep_size: true,
                        zero: false,
                    },
                    |w, txn| w.allocate(txn, id, 0, 8 * bs, true),
                )
                .expect("initial keep_size allocate");
            session.sync().expect("sync initial");
            let held = session.read();
            let vol = held.volume();
            let stream = vol.inode(id).unwrap().unwrap().val().private_id;
            vol.extents(stream, 0, |e| {
                if !e.is_hole() {
                    extents.push((e.phys, e.len));
                }
                true
            })
            .unwrap();
        }
        assert!(!extents.is_empty());

        // Fill pre-existing post-EOF blocks with non-zero bytes and remount.
        {
            let mut img = dev.0.lock().unwrap();
            for (phys, len) in &extents {
                let start = (*phys * bs) as usize;
                img[start..start + *len as usize].fill(0xEE);
            }
        }

        let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("reopen"));
        let session = Session::open(cx, oid, None, false).expect("reopen session");

        // Re-running KEEP_SIZE allocate over already-backed blocks must NOT
        // mark those unzeroed blocks as known-zero.
        session
            .change(
                Edit::Fallocate {
                    inode: id,
                    offset: 0,
                    len: 8 * bs,
                    keep_size: true,
                    zero: false,
                },
                |w, txn| w.allocate(txn, id, 0, 8 * bs, true),
            )
            .expect("second keep_size allocate");

        if use_set_length {
            session
                .change(
                    Edit::SetSize {
                        inode: id,
                        size: 8 * bs,
                    },
                    |w, txn| w.set_length(txn, id, 8 * bs),
                )
                .expect("set_length grow");
        } else {
            let tail = vec![0x77u8; bs as usize];
            session
                .change(
                    Edit::Write {
                        offset: 7 * bs,
                        len: tail.len(),
                    },
                    |w, txn| w.write_at(txn, id, 7 * bs, &tail),
                )
                .expect("extending write_at");
        }
        session.sync().expect("sync after grow");

        let mut got = vec![0u8; (7 * bs) as usize];
        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(id).unwrap().expect("probe inode");
        assert_eq!(vol.read(&ino, 0, &mut got).expect("read"), (7 * bs) as usize);
        assert!(
            got.iter().all(|&b| b == 0),
            "use_set_length={use_set_length}: stale 0xEE bytes leaked past KEEP_SIZE allocate"
        );
    }
}

#[test]
fn session_shrink_cache_evicts_unpinned_blocks_and_reads_recover() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 32 * 1024 * 1024])));
    let cx = format_container(
        Arc::clone(&dev) as Arc<dyn Device>,
        FormatOptions::default(),
    )
    .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("ShrinkTest")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("session");

    // Populate the catalog across multiple B-tree leaves and publish them.
    let mut ids = Vec::with_capacity(128);
    for i in 0..128u32 {
        let name = format!("shrink-{i:03}");
        let id = session
            .change(Edit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, name.as_bytes(), FILE)
            })
            .expect("create");
        ids.push((name, id));
    }
    session.sync().expect("sync");

    // Walk the volume to populate the block cache with metadata nodes.
    {
        let held = session.read();
        let vol = held.volume();
        for (name, id) in &ids {
            assert_eq!(
                vol.lookup(ROOT_DIR, name.as_bytes())
                    .unwrap()
                    .map(|e| e.file_id()),
                Some(*id)
            );
        }
    }

    let before = session.cache_resident();
    assert!(before > 2, "expected cached metadata blocks, got {before}");
    let freed = session.shrink_cache(usize::MAX);
    assert!(freed > 0, "expected shrink_cache to evict unpinned blocks");
    assert_eq!(session.cache_resident(), before - freed);
    // A second unbounded shrink leaves only pinned blocks (e.g. omap roots).
    assert_eq!(session.shrink_cache(usize::MAX), 0);

    // Subsequent lookups transparently re-read evicted metadata blocks from disk.
    {
        let held = session.read();
        let vol = held.volume();
        for (name, id) in &ids {
            assert_eq!(
                vol.lookup(ROOT_DIR, name.as_bytes())
                    .unwrap()
                    .map(|e| e.file_id()),
                Some(*id)
            );
        }
    }
    assert!(
        session.cache_resident() > before - freed,
        "expected re-reads after shrink to repopulate the cache"
    );
}

#[test]
fn zero_range_reuses_exclusive_blocks_at_capacity() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 << 20])));
    let opts = FormatOptions {
        initial_volume: Some(VolumeOptions::new("ZeroCap")),
        ..Default::default()
    };
    format_container(Arc::clone(&dev) as Arc<dyn Device>, opts).expect("format");
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("session");
    let bs = session.block_size() as u64;

    let id = session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"cap", FILE)
        })
        .expect("create");

    // Take >50% of the container so a second COW copy cannot fit.
    let span = 9 << 20;
    let edit_grow = Edit::Fallocate {
        inode: id,
        offset: 0,
        len: span,
        keep_size: false,
        zero: true,
    };
    session
        .change(edit_grow, |w, txn| w.zero_range(txn, id, 0, span, false))
        .expect("initial zero_range");
    assert!(
        session.read().statfs().expect("statfs").available * bs < span,
        "test setup requires remaining space < span"
    );

    // Repeating zero_range on the open transaction must reuse exclusive blocks.
    let edit_keep = Edit::Fallocate {
        inode: id,
        offset: 0,
        len: span,
        keep_size: true,
        zero: true,
    };
    session
        .change(edit_keep, |w, txn| w.zero_range(txn, id, 0, span, true))
        .expect("second zero_range in same open transaction");
    session.sync().expect("sync");

    // Overwrite edges and middle with non-zero bytes, commit, then zero in place
    // after commit with less than `span` free.
    let pattern = vec![0xA5u8; (3 * bs) as usize];
    session
        .change(
            Edit::Write {
                offset: 0,
                len: pattern.len(),
            },
            |w, txn| w.write_at(txn, id, 0, &pattern),
        )
        .expect("write pattern");
    session.sync().expect("sync pattern");

    let sub_off = 17u64;
    let sub_len = span - 34;
    session
        .change(
            Edit::Fallocate {
                inode: id,
                offset: sub_off,
                len: sub_len,
                keep_size: true,
                zero: true,
            },
            |w, txn| w.zero_range(txn, id, sub_off, sub_len, true),
        )
        .expect("committed in-place zero_range at capacity");
    session.sync().expect("sync after committed zero_range");

    let held = session.read();
    let vol = held.volume();
    let ino = vol.inode(id).unwrap().expect("inode");
    assert_eq!(vol.stat_size(&ino).unwrap(), span);
    let mut head = vec![0u8; (3 * bs) as usize];
    assert_eq!(vol.read(&ino, 0, &mut head).unwrap(), head.len());
    assert!(head[..sub_off as usize].iter().all(|&b| b == 0xA5));
    assert!(head[sub_off as usize..].iter().all(|&b| b == 0));
    let mut tail = vec![0u8; 64];
    assert_eq!(vol.read(&ino, span - 64, &mut tail).unwrap(), 64);
    assert!(tail.iter().all(|&b| b == 0));
}

#[test]
fn zero_range_preserves_shared_clone_and_snapshot_blocks() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 << 20])));
    let opts = FormatOptions {
        initial_volume: Some(VolumeOptions::new("ZeroCow")),
        ..Default::default()
    };
    format_container(Arc::clone(&dev) as Arc<dyn Device>, opts).expect("format");
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("session");
    let bs = session.block_size() as u64;

    let src = session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"src", FILE)
        })
        .expect("create src");
    let dst = session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"dst", FILE)
        })
        .expect("create dst");
    let payload = vec![0x5Au8; (4 * bs) as usize];
    session
        .change(
            Edit::Write {
                offset: 0,
                len: payload.len(),
            },
            |w, txn| w.write_at(txn, src, 0, &payload),
        )
        .expect("write src");
    session
        .change(Edit::Data, |w, txn| {
            w.clone_range(txn, src, 0, dst, 0, payload.len() as u64)
        })
        .expect("clone src -> dst");
    session.sync().expect("sync clone");

    // Zeroing dst must COW shared extents and leave src intact.
    session
        .change(
            Edit::Fallocate {
                inode: dst,
                offset: 0,
                len: payload.len() as u64,
                keep_size: true,
                zero: true,
            },
            |w, txn| w.zero_range(txn, dst, 0, payload.len() as u64, true),
        )
        .expect("zero_range dst");
    session.sync().expect("sync dst");

    {
        let held = session.read();
        let vol = held.volume();
        let mut sbuf = vec![0u8; payload.len()];
        let mut dbuf = vec![0u8; payload.len()];
        assert_eq!(vol.read(&vol.inode(src).unwrap().unwrap(), 0, &mut sbuf).unwrap(), sbuf.len());
        assert_eq!(vol.read(&vol.inode(dst).unwrap().unwrap(), 0, &mut dbuf).unwrap(), dbuf.len());
        assert_eq!(sbuf, payload);
        assert!(dbuf.iter().all(|&b| b == 0));
    }

    // Take a snapshot of src, then zero src: snapshot must retain payload.
    session
        .change(Edit::SnapshotCreate, |w, txn| {
            w.create_snapshot(txn, b"snap1")
        })
        .expect("create_snapshot");
    session.sync().expect("sync snap");

    session
        .change(
            Edit::Fallocate {
                inode: src,
                offset: 0,
                len: payload.len() as u64,
                keep_size: true,
                zero: true,
            },
            |w, txn| w.zero_range(txn, src, 0, payload.len() as u64, true),
        )
        .expect("zero_range src after snapshot");
    session.sync().expect("sync src after snapshot");

    let snaps = session.read().published().snapshots().expect("snapshots");
    let snap = snaps.iter().find(|s| s.name == b"snap1").expect("snap1");
    let snap_session = Session::open(
        Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("reopen")),
        oid,
        Some(snap),
        true,
    )
    .expect("open snap");
    let held_snap = snap_session.read();
    let svol = held_snap.volume();
    let mut sbuf = vec![0u8; payload.len()];
    assert_eq!(
        svol.read(&svol.inode(src).unwrap().unwrap(), 0, &mut sbuf).unwrap(),
        sbuf.len()
    );
    assert_eq!(sbuf, payload);
}

#[test]
fn zero_range_clears_previously_staged_small_write_blocks() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 << 20])));
    let opts = FormatOptions {
        initial_volume: Some(VolumeOptions::new("ZeroStaged")),
        ..Default::default()
    };
    format_container(Arc::clone(&dev) as Arc<dyn Device>, opts).expect("format");
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("session");
    let bs = session.block_size() as u64;

    let id = session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"staged", FILE)
        })
        .expect("create");

    // Small write (< DIRECT_WRITE_MIN = 64 KiB) lands in txn.staged() when
    // reads_file_data_directly() is false.
    let small = vec![0xCCu8; (2 * bs) as usize];
    session
        .change(
            Edit::Write {
                offset: 0,
                len: small.len(),
            },
            |w, txn| w.write_at(txn, id, 0, &small),
        )
        .expect("small staged write");

    // Large zero_range (>= 64 KiB) in the SAME open transaction writes zeros
    // directly to the device and must clear the staged small-write blocks.
    let big = 128u64 << 10;
    session
        .change(
            Edit::Fallocate {
                inode: id,
                offset: 0,
                len: big,
                keep_size: false,
                zero: true,
            },
            |w, txn| w.zero_range(txn, id, 0, big, false),
        )
        .expect("large zero_range over staged small write");

    // Both before and after sync, the file must read all zeros.
    for phase in ["before-sync", "after-sync"] {
        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(id).unwrap().expect("inode");
        let mut buf = vec![0xFFu8; big as usize];
        assert_eq!(vol.read(&ino, 0, &mut buf).unwrap(), buf.len());
        assert!(buf.iter().all(|&b| b == 0), "{phase}: stale staged bytes survived zero_range");
        drop(held);
        if phase == "before-sync" {
            session.sync().expect("sync");
        }
    }
}


#[test]
fn quota_reserve_statfs_and_inline_xattr_exact_boundary() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 32 * 1024 * 1024])));
    let cx = format_container(
        Arc::clone(&dev) as Arc<dyn Device>,
        FormatOptions::default(),
    )
    .expect("format");
    let mut vopts = VolumeOptions::new("QuotaReserve");
    // Fresh empty volume owns 5 metadata blocks; quota 15 leaves exactly 10 free.
    vopts.reserve_blocks = 15;
    vopts.quota_blocks = 15;
    let (oid, cx) = create_volume(&cx, vopts).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("session");
    let bs = session.block_size() as u64;

    assert_eq!(session.read().statfs().expect("statfs").available, 10);

    let id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"exact", FILE)
        })
        .expect("create");

    // Promising 5 blocks reduces quota-bound statfs::available by exactly 5,
    // not by the container metadata cushion.
    session.reserve(id, 0, 5 * bs).expect("reserve first 5");
    assert_eq!(session.read().statfs().expect("statfs after 5").available, 5);

    // Promising the remaining 5 blocks fills the 10-block quota exactly.
    session
        .reserve(id, 5 * bs, 5 * bs)
        .expect("reserve remaining 5");
    assert_eq!(session.read().statfs().expect("statfs after 10").available, 0);

    // An 11th block is rejected with QuotaExceeded.
    assert!(matches!(
        session.reserve(id, 10 * bs, bs),
        Err(apfuse_core::Error::QuotaExceeded)
    ));

    // Write back and record all 10 promised blocks.
    let target = session
        .writeback_target(id, 0, 10 * bs, 10 * bs)
        .expect("writeback_target");
    assert_eq!(target.count, 10);
    assert!(target.held);
    let payload = vec![0x41u8; (10 * bs) as usize];
    dev.write_at(target.paddr * bs, &payload).expect("write data");
    session
        .written(id, target.first, target.count, target.paddr, 10 * bs)
        .expect("written");
    session.sync().expect("sync");
    assert_eq!(session.read().statfs().expect("statfs after sync").available, 0);

    // Extending past EOF fails with QuotaExceeded, while rewriting an exclusive
    // block in place and setting an inline xattr both succeed at 0 quota room.
    assert!(matches!(
        session.reserve(id, 10 * bs, 1),
        Err(apfuse_core::Error::QuotaExceeded)
    ));
    session
        .reserve(id, 1, 1)
        .expect("in-place overwrite needs no quota");
    session
        .change(
            Edit::SetXattr {
                inode: id,
                len: 4,
                expands: false,
                streamed: false,
            },
            |w, txn| w.set_linux_xattr(txn, id, b"user.kept", b"kept", 0),
        )
        .expect("inline xattr at zero quota");
    session.sync().expect("sync final");
    assert_eq!(session.read().statfs().expect("statfs final").available, 0);
}

#[test]
fn quota_change_with_protects_promised_blocks_and_prior_edits() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 32 * 1024 * 1024])));
    let cx = format_container(
        Arc::clone(&dev) as Arc<dyn Device>,
        FormatOptions::default(),
    )
    .expect("format");
    let mut vopts = VolumeOptions::new("QuotaPromised");
    vopts.quota_blocks = 15; // 10 blocks free
    let (oid, cx) = create_volume(&cx, vopts).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("session");
    let bs = session.block_size() as u64;

    let file = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"dirty", FILE)
        })
        .expect("create dirty");
    let marker = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"marker", FILE)
        })
        .expect("create marker");
    session
        .change(
            Edit::SetXattr {
                inode: marker,
                len: 8,
                expands: false,
                streamed: false,
            },
            |w, txn| w.set_linux_xattr(txn, marker, b"user.kept", b"accepted", 0),
        )
        .expect("set kept");

    // Promise 6 blocks to page-cache writeback; 4 quota blocks remain.
    session.reserve(file, 0, 6 * bs).expect("reserve 6");
    assert_eq!(session.read().statfs().expect("statfs").available, 4);

    // A 5-block streamed xattr would steal promised quota and must fail with
    // QuotaExceeded without discarding the earlier accepted xattr.
    let too_big = vec![0x5Au8; (5 * bs) as usize];
    let err = session
        .change(
            Edit::SetXattr {
                inode: marker,
                len: too_big.len() as u64,
                expands: false,
                streamed: true,
            },
            |w, txn| w.set_linux_xattr(txn, marker, b"user.big", &too_big, 0),
        )
        .expect_err("5-block xattr must not steal promised quota");
    assert!(matches!(err, apfuse_core::Error::QuotaExceeded));

    // A 4-block streamed xattr fits in the remaining 4 quota blocks.
    let fits = vec![0x59u8; (4 * bs) as usize];
    session
        .change(
            Edit::SetXattr {
                inode: marker,
                len: fits.len() as u64,
                expands: false,
                streamed: true,
            },
            |w, txn| w.set_linux_xattr(txn, marker, b"user.fits", &fits, 0),
        )
        .expect("4-block xattr fits alongside 6 promised blocks");

    // Earlier accepted edit survived the refusal, and promised blocks still fit.
    let target = session
        .writeback_target(file, 0, 6 * bs, 6 * bs)
        .expect("writeback_target");
    assert_eq!(target.count, 6);
    dev.write_at(target.paddr * bs, &vec![0x33u8; (6 * bs) as usize])
        .expect("write data");
    session
        .written(file, target.first, target.count, target.paddr, 6 * bs)
        .expect("written");
    session.sync().expect("sync");

    let held = session.read();
    let vol = held.volume();
    let kept_xa = vol
        .xattr(marker, b"user.kept")
        .expect("get kept")
        .expect("user.kept present");
    assert_eq!(kept_xa.inline(), Some(b"accepted".as_slice()));
    assert!(vol.xattr(marker, b"user.big").expect("get big").is_none());
    let fits_xa = vol
        .xattr(marker, b"user.fits")
        .expect("get fits")
        .expect("user.fits present");
    assert_eq!(fits_xa.len(), fits.len() as u64);
    assert_eq!(held.statfs().expect("statfs final").available, 0);
}

#[test]
fn quota_edit_write_exact_capacity_and_exclusive_overwrite_at_zero() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 32 * 1024 * 1024])));
    let cx = format_container(
        Arc::clone(&dev) as Arc<dyn Device>,
        FormatOptions::default(),
    )
    .expect("format");
    let mut vopts = VolumeOptions::new("QuotaWriteAt");
    vopts.quota_blocks = 15; // 10 blocks free
    let (oid, cx) = create_volume(&cx, vopts).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("session");
    let bs = session.block_size() as u64;

    let id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"direct", FILE)
        })
        .expect("create");

    // Writing exactly 10 blocks fills the 10-block quota.
    let full = vec![b'A'; (10 * bs) as usize];
    session
        .change(
            Edit::Write {
                offset: 0,
                len: full.len(),
            },
            |w, txn| w.write_at(txn, id, 0, &full),
        )
        .expect("write exact 10 blocks");
    session.sync().expect("sync");
    assert_eq!(session.read().statfs().expect("statfs").available, 0);

    // Extending by 1 byte at 0 quota fails with QuotaExceeded.
    let err = session
        .change(
            Edit::Write {
                offset: 10 * bs,
                len: 1,
            },
            |w, txn| w.write_at(txn, id, 10 * bs, b"C"),
        )
        .expect_err("append at zero quota");
    assert!(matches!(err, apfuse_core::Error::QuotaExceeded));

    // Overwriting an exclusive block in place succeeds at 0 quota.
    session
        .change(
            Edit::Write { offset: 1, len: 1 },
            |w, txn| w.write_at(txn, id, 1, b"B"),
        )
        .expect("exclusive overwrite at zero quota");
    session.sync().expect("sync overwrite");

    let held = session.read();
    let vol = held.volume();
    let ino = vol.inode(id).unwrap().expect("inode");
    let mut got = vec![0u8; (10 * bs) as usize];
    assert_eq!(vol.read(&ino, 0, &mut got).expect("read"), got.len());
    assert_eq!(&got[..3], b"ABA");
}

fn run_many_files_quota_writeback(quota_blocks: u64, file_count: u32, concurrent_targets: bool) -> usize {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 64 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let mut vopts = VolumeOptions::new("QuotaMany");
    vopts.quota_blocks = quota_blocks;
    let (oid, cx) = create_volume(&cx, vopts).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("session");
    let bs = session.block_size() as u64;

    let mut ids = Vec::new();
    for i in 0..file_count {
        let name = format!("f{i:04}");
        let id = session
            .change(Edit::Create { attributes: 0 }, |w, txn| {
                w.create(txn, ROOT_DIR, name.as_bytes(), FILE)
            })
            .expect("create");
        ids.push(id);
    }
    session.sync().expect("sync creates");

    let mut promised = Vec::new();
    for &id in &ids {
        if session.read().statfs().expect("statfs").available == 0 {
            break;
        }
        match session.reserve(id, 0, bs) {
            Ok(()) => promised.push(id),
            Err(apfuse_core::Error::QuotaExceeded) => break,
            Err(e) => panic!("unexpected reserve error at quota {quota_blocks}: {e:?}"),
        }
    }

    let mut failed = 0usize;
    if concurrent_targets {
        let mut in_flight = Vec::with_capacity(promised.len());
        for &id in &promised {
            let t = session.writeback_target(id, 0, bs, bs).expect("target");
            dev.write_at(t.paddr * bs, &vec![0x42u8; bs as usize])
                .expect("dev write");
            in_flight.push((id, t));
        }
        for (id, t) in in_flight {
            if session.written(id, t.first, t.count, t.paddr, bs).is_err() {
                failed += 1;
            }
        }
    } else {
        for &id in &promised {
            let t = session.writeback_target(id, 0, bs, bs).expect("target");
            dev.write_at(t.paddr * bs, &vec![0x42u8; bs as usize])
                .expect("dev write");
            if session.written(id, t.first, t.count, t.paddr, bs).is_err() {
                failed += 1;
            }
        }
    }
    assert_eq!(
        failed, 0,
        "promised dirty data failed to write back (quota={quota_blocks}, promised={}, concurrent={concurrent_targets})",
        promised.len()
    );
    session.sync().expect("sync");
    promised.len()
}

#[test]
fn quota_promised_writeback_across_many_files() {
    // Sweep tight, medium, and large quotas: every promised block must write
    // back without QuotaExceeded, and utilization stays far above the legacy
    // 4-blocks-per-file cushion.
    for quota in [21, 22, 25, 30, 50, 100, 150, 200, 250, 300] {
        let promised = run_many_files_quota_writeback(quota, 300, false);
        if quota == 300 {
            assert!(
                promised >= 240,
                "expected high utilization at quota 300, got only {promised} promised"
            );
        }
    }
    // Concurrent writeback_target() before any written() also succeeds.
    let promised_concurrent = run_many_files_quota_writeback(300, 300, true);
    assert!(promised_concurrent >= 240);
}

#[test]
fn quota_promised_writeback_adversarial_leaf_boundaries() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    // Case A: Single-leaf tree grown right up to the split boundary (1..40 files)
    // with tight quotas (1..4 free blocks). Must never admit a promise that fails
    // writeback when inserting the first extent splits the root leaf.
    for nfiles in [10u32, 20, 25, 28, 30, 32, 35, 40] {
        for extra_quota in [1u64, 2, 3, 5] {
            let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 32 * 1024 * 1024])));
            let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
                .expect("format");
            let (oid, cx) = create_volume(&cx, VolumeOptions::new("LeafEdge")).expect("create");
            let s0 = Session::open(cx, oid, None, false).expect("session");
            let mut ids = Vec::new();
            for i in 0..nfiles {
                let name = format!("edge_file_{i:04}");
                let id = s0
                    .change(Edit::Create { attributes: 0 }, |w, txn| {
                        w.create(txn, ROOT_DIR, name.as_bytes(), FILE)
                    })
                    .expect("create");
                ids.push(id);
            }
            s0.sync().expect("sync");
            let used = s0.read().volume().superblock().fs_alloc_count.get();
            drop(s0);

            // Re-run with quota = used + extra_quota from scratch.
            let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 32 * 1024 * 1024])));
            let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
                .expect("format");
            let mut vopts = VolumeOptions::new("LeafEdge");
            vopts.quota_blocks = used + extra_quota;
            let (oid, cx) = create_volume(&cx, vopts).expect("create");
            let session = Session::open(cx, oid, None, false).expect("session");
            let bs = session.block_size() as u64;
            let mut ids = Vec::new();
            for i in 0..nfiles {
                let name = format!("edge_file_{i:04}");
                let id = session
                    .change(Edit::Create { attributes: 0 }, |w, txn| {
                        w.create(txn, ROOT_DIR, name.as_bytes(), FILE)
                    })
                    .expect("create");
                ids.push(id);
            }
            session.sync().expect("sync");

            let mut promised = Vec::new();
            for &id in &ids {
                if session.read().statfs().expect("statfs").available == 0 {
                    break;
                }
                match session.reserve(id, 0, bs) {
                    Ok(()) => promised.push(id),
                    Err(apfuse_core::Error::QuotaExceeded) => break,
                    Err(e) => panic!("unexpected reserve error: {e:?}"),
                }
            }
            for &id in &promised {
                let t = session.writeback_target(id, 0, bs, bs).expect("target");
                dev.write_at(t.paddr * bs, &vec![0x11u8; bs as usize])
                    .expect("dev write");
                session
                    .written(id, t.first, t.count, t.paddr, bs)
                    .unwrap_or_else(|e| {
                        panic!(
                            "LeafEdge written() failed (nfiles={nfiles}, extra_quota={extra_quota}, promised={}): {e:?}",
                            promised.len()
                        )
                    });
            }
            session.sync().expect("sync");
        }
    }

    // Case B: Multi-leaf tree (400 files), strided order touching distinct leaves
    // at tight/medium quotas, plus competing streamed xattr before writeback.
    for stride in [1usize, 13, 19, 29] {
        for extra_quota in [5u64, 15, 30, 80, 200] {
            let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 64 * 1024 * 1024])));
            let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
                .expect("format");
            let mut vopts = VolumeOptions::new("Strided");
            vopts.quota_blocks = 30 + extra_quota;
            let (oid, cx) = create_volume(&cx, vopts).expect("create");
            let session = Session::open(cx, oid, None, false).expect("session");
            let bs = session.block_size() as u64;
            let mut ids = Vec::new();
            for i in 0..400u32 {
                let name = format!("s{i:04}");
                let id = session
                    .change(Edit::Create { attributes: 0 }, |w, txn| {
                        w.create(txn, ROOT_DIR, name.as_bytes(), FILE)
                    })
                    .expect("create");
                ids.push(id);
            }
            session.sync().expect("sync");

            let mut promised = Vec::new();
            let mut idx = 0usize;
            for _ in 0..ids.len() {
                let id = ids[idx];
                idx = (idx + stride) % ids.len();
                if session.read().statfs().expect("statfs").available == 0 {
                    break;
                }
                match session.reserve(id, 0, bs) {
                    Ok(()) => promised.push(id),
                    Err(apfuse_core::Error::QuotaExceeded) => break,
                    Err(e) => panic!("unexpected reserve error: {e:?}"),
                }
            }
            // Attempt a competing streamed xattr that should NOT steal the
            // metadata allowance reserved for promised writeback.
            let big = vec![0x99u8; (4 * bs) as usize];
            let _ = session.change(
                Edit::SetXattr {
                    inode: ids[0],
                    len: big.len() as u64,
                    expands: false,
                    streamed: true,
                },
                |w, txn| w.set_linux_xattr(txn, ids[0], b"user.compete", &big, 0),
            );
            for &id in &promised {
                let t = session.writeback_target(id, 0, bs, bs).expect("target");
                dev.write_at(t.paddr * bs, &vec![0x55u8; bs as usize])
                    .expect("dev write");
                session
                    .written(id, t.first, t.count, t.paddr, bs)
                    .unwrap_or_else(|e| {
                        panic!(
                            "Strided written() failed (stride={stride}, extra_quota={extra_quota}, promised={}): {e:?}",
                            promised.len()
                        )
                    });
            }
            session.sync().expect("sync");
        }
    }
}

#[test]
fn quota_promised_writeback_fragmented_single_file() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 64 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let mut vopts = VolumeOptions::new("QuotaFrag");
    vopts.quota_blocks = 220;
    let (oid, cx) = create_volume(&cx, vopts).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("session");
    let bs = session.block_size() as u64;

    let id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"frag", FILE)
        })
        .expect("create");
    session.sync().expect("sync");

    // Reserve disjoint 1-block runs separated by 1-block holes so each run
    // inserts its own J_FILE_EXTENT + extentref record at writeback.
    let mut offsets = Vec::new();
    for i in 0..300u64 {
        if session.read().statfs().expect("statfs").available == 0 {
            break;
        }
        let off = i * 2 * bs;
        match session.reserve(id, off, bs) {
            Ok(()) => offsets.push(off),
            Err(apfuse_core::Error::QuotaExceeded) => break,
            Err(e) => panic!("unexpected reserve error: {e:?}"),
        }
    }
    assert!(
        offsets.len() >= 190,
        "expected >=190 disjoint runs promised at quota 220, got {}",
        offsets.len()
    );
    let end_size = offsets.last().copied().unwrap_or(0) + bs;
    for &off in &offsets {
        let t = session
            .writeback_target(id, off, bs, end_size)
            .expect("target");
        dev.write_at(t.paddr * bs, &vec![0x37u8; bs as usize])
            .expect("dev write");
        session
            .written(id, t.first, t.count, t.paddr, end_size)
            .expect("promised disjoint run must write back");
    }
    session.sync().expect("sync");
}

#[test]
fn release_unused_restores_promised_without_allowing_overcommit() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("WbRestore")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size() as u64;
    let id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"filler", FILE)
        })
        .expect("create");

    // Fill the container with promised dirty blocks up to ENOSPC.
    let mut promised_blocks = 0u64;
    for i in 0..4096u64 {
        match session.reserve(id, i * bs, bs) {
            Ok(()) => promised_blocks += 1,
            Err(apfuse_core::Error::NoSpace) => break,
            Err(e) => panic!("unexpected reserve error: {e:?}"),
        }
    }
    assert!(promised_blocks > 64, "got {promised_blocks}");
    assert_eq!(session.promised_blocks(id), promised_blocks);
    let avail_at_full = session.read().statfs().expect("statfs").available;

    // Speculatively map a large contiguous run, write only the first 8 blocks,
    // and return the remaining still-dirty tail via `release_unused(..., true)`.
    let t = session
        .writeback_target(id, 0, bs, promised_blocks * bs)
        .expect("writeback_target");
    assert!(t.count > 16, "expected multi-block target, got {}", t.count);
    let used = 8u64;
    let unused = t.count - used;
    session.release_unused(id, t.first + used, t.paddr + used, unused, true);

    // Every still-dirty block outside the 8 in-flight blocks must stay promised,
    // and the container must still refuse overcommit beyond its free space.
    assert_eq!(session.promised_blocks(id), promised_blocks - used);
    assert_eq!(
        session.read().statfs().expect("statfs").available,
        avail_at_full
    );
    assert!(matches!(
        session.reserve(id, promised_blocks * bs, 16 * bs),
        Err(apfuse_core::Error::NoSpace)
    ));

    // Complete the 8 written blocks, then write back the restored tail cleanly.
    dev.write_at(t.paddr * bs, &vec![0x5au8; (used * bs) as usize])
        .expect("dev write");
    session
        .written(id, t.first, used, t.paddr, promised_blocks * bs)
        .expect("written first chunk");

    let mut next_block = used;
    while next_block < promised_blocks {
        let t2 = session
            .writeback_target(id, next_block * bs, bs, promised_blocks * bs)
            .expect("restored tail must map without ENOSPC");
        dev.write_at(t2.paddr * bs, &vec![0x5au8; (t2.count * bs) as usize])
            .expect("dev write");
        session
            .written(id, t2.first, t2.count, t2.paddr, promised_blocks * bs)
            .expect("restored tail must record cleanly");
        next_block += t2.count;
    }
    session.sync().expect("sync");
    assert_eq!(session.promised_blocks(id), 0);
}

#[test]
fn release_unused_without_restore_drops_clean_blocks() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("WbClean")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size() as u64;
    let id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"sparse", FILE)
        })
        .expect("create");

    session.reserve(id, 0, 16 * bs).expect("reserve");
    let t = session
        .writeback_target(id, 0, bs, 16 * bs)
        .expect("writeback_target");
    assert_eq!(t.count, 16);
    session.release_unused(id, t.first, t.paddr, t.count, false);
    assert_eq!(session.promised_blocks(id), 0);
}

#[test]
fn compressed_file_enospc_reverts_cleanly_across_setsize_punch_fallocate_and_write() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 4 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("CmpEnospc")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size() as u64;

    // Create a UF_COMPRESSED file whose inline zlib stream expands to 256 KiB (64 blocks).
    let cmp_id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"cmp", FILE)
        })
        .expect("create cmp");
    let mut attr = Vec::with_capacity(16 + 278);
    attr.extend_from_slice(&0x636d7066u32.to_le_bytes()); // "fpmc"
    attr.extend_from_slice(&3u32.to_le_bytes()); // inline zlib
    attr.extend_from_slice(&(256 * 1024u64).to_le_bytes());
    attr.extend_from_slice(&[
        0x78, 0xda, 0xed, 0xc1, 0x31, 0x01, 0x00, 0x00, 0x00, 0xc2, 0xa0, 0x6c, 0xeb, 0x5f, 0xca,
        0xdb, 0x0e, 0x40, 0x01,
    ]);
    attr.resize(attr.len() + 253, 0);
    attr.extend_from_slice(&[0xbc, 0x01, 0xd0, 0xf1, 0x0f, 0x3d]);
    session
        .change(
            Edit::SetXattr {
                inode: cmp_id,
                len: attr.len() as u64,
                expands: false,
                streamed: false,
            },
            |w, txn| {
                w.set_xattr(txn, cmp_id, b"com.apple.decmpfs", &attr, 0)?;
                w.setattr(
                    txn,
                    cmp_id,
                    &apfuse_fs::ops::SetAttr {
                        bsd_flags: Some(0x20), // UF_COMPRESSED
                        ..Default::default()
                    },
                )?;
                Ok(())
            },
        )
        .expect("mark compressed");

    // Sanity check: reading sees the expanded 256 KiB of 'A'.
    {
        let held = session.read();
        let ino = held.volume().inode(cmp_id).unwrap().unwrap();
        assert_eq!(held.volume().stat_size(&ino).unwrap(), 256 * 1024);
        let mut head = [0u8; 16];
        assert_eq!(held.volume().read(&ino, 0, &mut head).unwrap(), 16);
        assert_eq!(&head, &[b'A'; 16]);
    }

    // Fill the container so fewer than 64 data blocks remain (e.g. ~8 blocks free),
    // causing `convert_compressed()` to allocate part of the 64-block stream and fail
    // with `Error::NoSpace` mid-way.
    let filler = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"filler", FILE)
        })
        .expect("create filler");
    let mut off = 0u64;
    let chunk = vec![0x55u8; (16 * bs) as usize];
    while session.read().statfs().unwrap().available > 24 {
        if session
            .change(
                Edit::Write {
                    offset: off,
                    len: chunk.len(),
                },
                |w, txn| w.write_at(txn, filler, off, &chunk),
            )
            .is_err()
        {
            break;
        }
        off += chunk.len() as u64;
    }
    let one = vec![0x55u8; bs as usize];
    while session.read().statfs().unwrap().available > 8 {
        if session
            .change(
                Edit::Write {
                    offset: off,
                    len: one.len(),
                },
                |w, txn| w.write_at(txn, filler, off, &one),
            )
            .is_err()
        {
            break;
        }
        off += bs;
    }
    session.sync().expect("sync filled");
    assert!(session.read().statfs().unwrap().available < 32);

    // Every edit that triggers compressed-file expansion must fail with NoSpace
    // and revert cleanly without breaking the session.
    assert!(matches!(
        session.change(
            Edit::SetSize {
                inode: cmp_id,
                size: bs,
            },
            |w, txn| w.set_length(txn, cmp_id, bs),
        ),
        Err(apfuse_core::Error::NoSpace)
    ));
    assert!(matches!(
        session.change(Edit::Punch { inode: cmp_id }, |w, txn| {
            w.punch_hole_batch(txn, cmp_id, 0, bs)
        }),
        Err(apfuse_core::Error::NoSpace)
    ));
    assert!(matches!(
        session.change(
            Edit::Fallocate {
                inode: cmp_id,
                offset: 0,
                len: bs,
                keep_size: true,
                zero: false,
            },
            |w, txn| w.allocate(txn, cmp_id, 0, bs, true),
        ),
        Err(apfuse_core::Error::NoSpace)
    ));
    assert!(matches!(
        session.change(
            Edit::WriteInode {
                inode: cmp_id,
                offset: 0,
                len: 4,
            },
            |w, txn| w.write_at(txn, cmp_id, 0, b"test"),
        ),
        Err(apfuse_core::Error::NoSpace)
    ));

    // The session must remain completely healthy and the compressed file intact.
    session
        .change(Edit::Metadata, |w, txn| {
            w.setattr(
                txn,
                filler,
                &apfuse_fs::ops::SetAttr {
                    mode: Some(0o100600),
                    ..Default::default()
                },
            )
        })
        .expect("session must not be broken after compressed ENOSPC");
    session.sync().expect("sync after compressed ENOSPC");
    let held = session.read();
    let ino = held.volume().inode(cmp_id).unwrap().unwrap();
    assert_eq!(held.volume().stat_size(&ino).unwrap(), 256 * 1024);
}

#[test]
fn full_volume_unlink_batch_flushes_metadata_before_headroom_exhaustion() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 4 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("FullUnlink")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size() as u64;

    // Create 120 files spread across multiple catalog B-tree leaves, then fill the
    // volume completely (`available_data() == 0`).
    for i in 0..120u32 {
        let name = format!("f-{i:03}");
        session
            .change(Edit::Create { attributes: 0 }, |w, txn| {
                w.create(txn, ROOT_DIR, name.as_bytes(), FILE)
            })
            .expect("create file");
    }
    let filler = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"filler", FILE)
        })
        .expect("create filler");
    let mut off = 0u64;
    let chunk = vec![0x66u8; (16 * bs) as usize];
    while session
        .change(
            Edit::Write {
                offset: off,
                len: chunk.len(),
            },
            |w, txn| w.write_at(txn, filler, off, &chunk),
        )
        .is_ok()
    {
        off += chunk.len() as u64;
    }
    // Fill the remaining blocks right down to `available_data() == 0` via the
    // page-cache writeback path (`writeback_target` + `written`).
    let mut blk = off / bs;
    while session.read().statfs().unwrap().available > 0 {
        let t = session
            .writeback_target(filler, blk * bs, bs, (blk + 1) * bs)
            .expect("writeback_target fill");
        dev.write_at(t.paddr * bs, &vec![0x66u8; (t.count * bs) as usize])
            .expect("dev write");
        session
            .written(filler, t.first, t.count, t.paddr, (blk + t.count) * bs)
            .expect("written fill");
        blk += t.count;
    }
    assert_eq!(session.read().statfs().unwrap().available, 0);

    let xid_before = Container::open(Arc::clone(&dev) as Arc<dyn Device>)
        .expect("reopen")
        .xid();
    // Unlink all 120 files in a tight loop without explicit syncs. Without flushing
    // staged metadata blocks at `available_data() == 0`, COW B-tree updates would
    // exhaust checkpoint headroom and break the session.
    for i in 0..120u32 {
        let name = format!("f-{i:03}");
        session
            .change(Edit::Unlink, |w, txn| {
                w.unlink(txn, ROOT_DIR, name.as_bytes())
            })
            .expect("unlink on full volume must not exhaust checkpoint headroom");
    }
    let xid_after = Container::open(Arc::clone(&dev) as Arc<dyn Device>)
        .expect("reopen")
        .xid();
    assert!(
        xid_after > xid_before,
        "expected full-volume unlinks to flush checkpoints (xid {xid_before} -> {xid_after})"
    );
    session.sync().expect("final sync");
}

#[test]
fn zero_range_quota_rollback_preserves_committed_data() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    // 32 blocks (128 KiB, >= DIRECT_WRITE_MIN) committed data + small slack,
    // not enough quota room for another 32 blocks (128 KiB) plus promised data.
    let mut vopts = VolumeOptions::new("ZeroQuota");
    vopts.quota_blocks = 56;
    let (oid, cx) = create_volume(&cx, vopts).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size() as u64;

    let id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"data", FILE)
        })
        .expect("create data");
    let other = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"other", FILE)
        })
        .expect("create other");

    // Write 128 KiB (>= 64 KiB DIRECT_WRITE_MIN) and commit to disk.
    let payload: Vec<u8> = (0..(32 * bs as usize))
        .map(|i| ((i * 19 + 5) % 251) as u8)
        .collect();
    session
        .change(
            Edit::Write {
                offset: 0,
                len: payload.len(),
            },
            |w, txn| w.write_at(txn, id, 0, &payload),
        )
        .expect("write 128 KiB");
    session.sync().expect("sync 128 KiB");

    // Reserve blocks on `other` so `check_zero_range_space` (which only sees
    // fs_alloc_count) accepts 8 new blocks while Session::change_with's
    // post-stage promised-block quota check rejects and rolls back.
    let avail = session.read().statfs().expect("statfs").available;
    assert!(avail >= 12, "expected >=12 quota blocks free, got {avail}");
    let reserve_blks = avail - 4;
    session
        .reserve(other, 0, reserve_blks * bs)
        .expect("reserve promised blocks");

    let err = session
        .change(
            Edit::Fallocate {
                inode: id,
                offset: 0,
                len: (32 + 8) * bs,
                keep_size: false,
                zero: true,
            },
            |w, txn| w.zero_range(txn, id, 0, (32 + 8) * bs, false),
        )
        .expect_err("zero_range exceeding remaining quota after promised blocks must fail");
    assert!(
        matches!(err, apfuse_core::Error::QuotaExceeded),
        "expected QuotaExceeded, got {err:?}"
    );

    // Every committed byte in [0, 128 KiB) MUST still be intact on disk!
    let held = session.read();
    let vol = held.volume();
    let inode = vol.inode(id).unwrap().expect("inode");
    let mut got = vec![0u8; payload.len()];
    assert_eq!(vol.read(&inode, 0, &mut got).expect("read"), payload.len());
    assert_eq!(got, payload, "failed zero_range must never overwrite committed data");
}

#[test]
fn zero_length_reserve_unreserve_and_writeback_target() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("ZeroLen")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size() as u64;
    let id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"f", FILE)
        })
        .expect("create");

    // Non-block-aligned zero-length reserve must not promise block 0.
    session.reserve(id, 100, 0).expect("zero reserve");
    assert_eq!(session.promised_blocks(id), 0);

    // Non-block-aligned zero-length unreserve must not strip promised block 0.
    session.reserve(id, 0, bs).expect("reserve block 0");
    assert_eq!(session.promised_blocks(id), 1);
    session.unreserve(id, 100, 0);
    assert_eq!(session.promised_blocks(id), 1);

    // Zero-length writeback_target must fail cleanly as Invalid without holding blocks.
    assert!(matches!(
        session.writeback_target(id, 100, 0, 100),
        Err(apfuse_core::Error::Invalid(_))
    ));
    assert!(matches!(
        session.writeback_target(id, bs, 0, bs),
        Err(apfuse_core::Error::Invalid(_))
    ));
    assert_eq!(session.promised_blocks(id), 1);
    session.unreserve(id, 0, bs);
    assert_eq!(session.promised_blocks(id), 0);
}

#[test]
fn writeback_target_reclaims_queued_free_blocks() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 8 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("WbReclaim")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size() as u64;

    let victim = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"victim", FILE)
        })
        .expect("create victim");
    let target = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"target", FILE)
        })
        .expect("create target");
    let filler = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"filler", FILE)
        })
        .expect("create filler");

    // Allocate 256 blocks in `victim` and sync so unlinking it queues those blocks
    // in the free queue rather than freeing them immediately.
    let chunk = vec![0x33u8; (64 * bs) as usize];
    for i in 0..4u64 {
        session
            .change(
                Edit::Write {
                    offset: i * 64 * bs,
                    len: chunk.len(),
                },
                |w, txn| w.write_at(txn, victim, i * 64 * bs, &chunk),
            )
            .expect("write victim");
    }
    // Fill the container with `filler` until almost no free space remains.
    let mut off = 0u64;
    let step = (16 * bs) as usize;
    let buf16 = vec![0x44u8; step];
    while session
        .change(
            Edit::Write {
                offset: off,
                len: step,
            },
            |w, txn| w.write_at(txn, filler, off, &buf16),
        )
        .is_ok()
    {
        off += step as u64;
    }
    let one = vec![0x44u8; bs as usize];
    while session
        .change(
            Edit::Write {
                offset: off,
                len: one.len(),
            },
            |w, txn| w.write_at(txn, filler, off, &one),
        )
        .is_ok()
    {
        off += bs;
    }
    session.sync().expect("sync full");

    // Unlink `victim` so its 256 blocks sit in the free queue (`reclaim_until > xid`),
    // then immediately call `writeback_target` for `target` while the free bitmap is
    // still exhausted. `writeback_target` must publish checkpoints to reclaim the
    // free queue instead of failing with `Error::NoSpace`.
    session
        .change(Edit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"victim"))
        .expect("unlink victim");

    let xid_before_wb = Container::open(Arc::clone(&dev) as Arc<dyn Device>)
        .expect("reopen")
        .xid();
    // Map 128 blocks in flight while `victim`'s 256 blocks sit in the free queue.
    // Once the checkpoint headroom blocks in the free bitmap are held, subsequent
    // `writeback_target` calls must publish checkpoints to reclaim the free queue
    // rather than failing with `Error::NoSpace`.
    let mut targets = Vec::new();
    let mut mapped = 0u64;
    while mapped < 128 {
        let t = session
            .writeback_target(target, mapped * bs, bs, 128 * bs)
            .expect("writeback_target must reclaim queued free blocks");
        mapped += t.count;
        targets.push(t);
    }
    let xid_after_wb = Container::open(Arc::clone(&dev) as Arc<dyn Device>)
        .expect("reopen")
        .xid();
    assert!(
        xid_after_wb > xid_before_wb,
        "expected writeback_target to publish checkpoints to reclaim free queue (xid {xid_before_wb} -> {xid_after_wb})"
    );
    for t in targets {
        dev.write_at(t.paddr * bs, &vec![0x77u8; (t.count * bs) as usize])
            .expect("dev write");
        session
            .written(target, t.first, t.count, t.paddr, mapped * bs)
            .expect("written");
    }
    session.sync().expect("sync");
}

#[test]
fn quota_exceeded_does_not_publish_empty_checkpoints() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 32 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let bs = cx.block_size() as u64;
    let mut opts = VolumeOptions::new("QuotaNoChurn");
    opts.quota_blocks = 128;
    let (oid, cx) = create_volume(&cx, opts).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");

    // Create and unlink a file so the free queue has a pending reclaim_until > xid.
    let tmp = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"tmp", FILE)
        })
        .expect("create tmp");
    let data = vec![0x11u8; (32 * bs) as usize];
    session
        .change(
            Edit::Write {
                offset: 0,
                len: data.len(),
            },
            |w, txn| w.write_at(txn, tmp, 0, &data),
        )
        .expect("write tmp");
    session.sync().expect("sync tmp");
    session
        .change(Edit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"tmp"))
        .expect("unlink tmp");
    session.sync().expect("sync unlink");

    let xid_before = Container::open(Arc::clone(&dev) as Arc<dyn Device>)
        .expect("reopen")
        .xid();
    let big = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"big", FILE)
        })
        .expect("create big");
    session.sync().expect("sync create");
    let xid_after_create = Container::open(Arc::clone(&dev) as Arc<dyn Device>)
        .expect("reopen")
        .xid();
    assert!(xid_after_create > xid_before);

    // Exceeding quota while container space is plentiful must return QuotaExceeded
    // immediately without publishing empty checkpoints to drain the free queue.
    assert!(matches!(
        session.reserve(big, 0, 256 * bs),
        Err(apfuse_core::Error::QuotaExceeded)
    ));
    let xid_after_reserve = Container::open(Arc::clone(&dev) as Arc<dyn Device>)
        .expect("reopen")
        .xid();
    assert_eq!(xid_after_reserve, xid_after_create);

    let huge = vec![0x22u8; (256 * bs) as usize];
    assert!(matches!(
        session.change(
            Edit::Write {
                offset: 0,
                len: huge.len(),
            },
            |w, txn| w.write_at(txn, big, 0, &huge),
        ),
        Err(apfuse_core::Error::QuotaExceeded)
    ));
    let xid_after_write = Container::open(Arc::clone(&dev) as Arc<dyn Device>)
        .expect("reopen")
        .xid();
    assert_eq!(xid_after_write, xid_after_create);
}

#[test]
fn unreserve_zero_len_inside_reserved_range_does_not_split_run() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let bs = cx.block_size() as u64;
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("ZeroUnreserve")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");

    let ino = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"f", FILE)
        })
        .expect("create");
    session.reserve(ino, 0, 3 * bs).expect("reserve 3 blocks");
    assert_eq!(session.promised_blocks(ino), 3);

    // Zero-length unreserve inside [0, 3) must be a no-op and must not split the run.
    session.unreserve(ino, bs, 0);
    session.unreserve(ino, bs + 123, 0);
    assert_eq!(session.promised_blocks(ino), 3);

    // A writeback_target spanning [0, 3*bs) must still see one contiguous 3-block run.
    let t = session
        .writeback_target(ino, 0, bs, 3 * bs)
        .expect("writeback_target");
    assert_eq!((t.first, t.count), (0, 3));
}

#[test]
fn unlink_after_unshare_preserves_both_clones() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0; 16 * 1024 * 1024])));
    let cx = format_container(
        dev.clone(),
        FormatOptions {
            initial_volume: Some(VolumeOptions::new("Clones")),
            ..FormatOptions::default()
        },
    )
    .unwrap();
    let oid = cx.volume_slots()[0].1;
    let session = Session::open(cx, oid, None, false).unwrap();
    let original = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"a", FILE))
        .unwrap();
    let bs = session.block_size();
    let data = vec![0x37; bs];
    let write = |s: &Session, id, bytes: &[u8]| {
        s.change(Edit::Write { offset: 0, len: bs }, |w, txn| {
            w.write_at(txn, id, 0, bytes)
        })
        .unwrap()
    };
    assert_eq!(write(&session, original, &data), bs);
    let [b, c] = [b"b", b"c"].map(|name| {
        session
            .change(Edit::Namespace, |w, txn| {
                w.clone_file(txn, original, ROOT_DIR, name)
            })
            .unwrap()
    });
    session.sync().unwrap();
    assert_eq!(write(&session, original, &vec![0x48; bs]), bs);
    session.unlink(ROOT_DIR, b"a").unwrap();
    session.sync().unwrap();
    drop(session);

    let cx = Arc::new(Container::open(dev).unwrap());
    let session = Session::open(cx, oid, None, false).unwrap();
    let check = |id, expected: &[u8]| {
        let held = session.read();
        let vol = held.volume();
        let inode = vol.inode(id).unwrap().unwrap();
        let mut got = vec![0; bs];
        assert_eq!(vol.read(&inode, 0, &mut got).unwrap(), bs);
        assert_eq!(got, expected);
    };
    check(b, &data);
    check(c, &data);
    // Keeping the extents without their stream count would let b overwrite c.
    let update = vec![0x59; bs];
    assert_eq!(write(&session, b, &update), bs);
    session.sync().unwrap();
    check(b, &update);
    check(c, &data);
}

#[test]
fn record_written_unshares_cloned_stream_and_rejects_oversized_size() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("WbUnshare")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size() as u64;

    let a = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"a", FILE)
        })
        .expect("create a");
    let orig = vec![0x11u8; (2 * bs) as usize];
    session
        .change(Edit::Write { offset: 0, len: orig.len() }, |w, txn| {
            w.write_at(txn, a, 0, &orig)
        })
        .expect("write a");
    // Clone `a` to `b` so both share the same private_id stream (refcnt == 2).
    let b = session
        .change(Edit::Namespace, |w, txn| {
            w.clone_file(txn, a, ROOT_DIR, b"b")
        })
        .expect("clone_file");
    session.sync().expect("sync clone");

    let target = session
        .writeback_target(b, 0, bs, 2 * bs)
        .expect("writeback_target on cloned stream");
    assert!(target.held, "shared clone stream must allocate COW blocks");
    let updated = vec![0x99u8; (target.count * bs) as usize];
    dev.write_at(target.paddr * bs, &updated).expect("dev write");

    // Oversized `size` must fail cleanly without recording or leaking blocks.
    let bad_t = session
        .writeback_target(b, bs, bs, 2 * bs)
        .expect("second target");
    let err = session
        .written(b, bad_t.first, bad_t.count, bad_t.paddr, (i64::MAX as u64) + 1)
        .expect_err("oversized size must fail");
    assert!(matches!(err, apfuse_core::Error::Invalid(_)), "got {err:?}");

    session
        .written(b, target.first, target.count, target.paddr, 2 * bs)
        .expect("record_written on cloned stream");
    session.sync().expect("sync written");

    let held = session.read();
    let vol = held.volume();
    let mut got_a = vec![0u8; (2 * bs) as usize];
    let mut got_b = vec![0u8; (2 * bs) as usize];
    let ino_a = vol.inode(a).unwrap().unwrap();
    let ino_b = vol.inode(b).unwrap().unwrap();
    assert_eq!(vol.read(&ino_a, 0, &mut got_a).unwrap(), got_a.len());
    assert_eq!(vol.read(&ino_b, 0, &mut got_b).unwrap(), got_b.len());
    assert_eq!(got_a, orig, "sibling clone `a` must stay intact after writeback to `b`");
    assert_eq!(&got_b[..bs as usize], &vec![0x99u8; bs as usize][..]);
}

#[test]
fn writeback_target_matches_unbacked_blocks_across_shared_and_staged_prefix() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("WbStep")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size() as u64;

    let a = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"a", FILE)
        })
        .expect("create a");
    let b = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"b", FILE)
        })
        .expect("create b");
    session
        .change(Edit::Write { offset: 0, len: (3 * bs) as usize }, |w, txn| {
            w.write_at(txn, a, 0, &vec![0x22u8; (3 * bs) as usize])
        })
        .expect("write 3 blocks");
    // Share ONLY block 0 with `b` so `a`'s single 3-block extent has
    // [shared block 0, unshared block 1, unshared block 2].
    session
        .change(Edit::Namespace, |w, txn| {
            w.clone_range(txn, a, 0, b, 0, bs)
        })
        .expect("clone block 0");
    session.sync().expect("sync");

    session.reserve(a, 0, 3 * bs).expect("reserve");
    let t = session
        .writeback_target(a, 0, 3 * bs, 3 * bs)
        .expect("writeback_target");
    assert!(t.held);
    assert_eq!(t.count, 1, "only shared block 0 needs COW; blocks 1..3 are exclusive");
    let t1 = session
        .writeback_target(a, bs, 2 * bs, 3 * bs)
        .expect("writeback_target for exclusive suffix");
    assert!(!t1.held, "exclusive blocks 1..3 must rewrite in place");
    assert_eq!(t1.count, 2);
    session.release_unused(a, t.first, t.paddr, t.count, false);

    // Also stage block 1 so the 3-block extent is [shared 0, staged 1, unshared 2]:
    // writeback_target(0, 3*bs) must stop at unshared block 2 (count == 2, not 3).
    session
        .change(Edit::Write { offset: bs, len: 16 }, |w, txn| {
            w.write_at(txn, a, bs, &[0x33u8; 16])
        })
        .expect("stage block 1");
    let t_mixed = session
        .writeback_target(a, 0, 3 * bs, 3 * bs)
        .expect("writeback_target across [shared, staged, unshared]");
    assert!(t_mixed.held);
    assert_eq!(t_mixed.count, 2, "must stop at unshared block 2 instead of skipping past staged block 1");
    session.release_unused(a, t_mixed.first, t_mixed.paddr, t_mixed.count, false);
}

#[test]
fn clone_range_rejects_oversized_dst_and_non_reg_and_clears_is_sparse() {
    use apfuse_core::jrec::inode_flag;
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("CloneHard")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size() as u64;

    let src = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"src", FILE)
        })
        .expect("create src");
    let dst = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"dst", FILE)
        })
        .expect("create dst");
    let link = session
        .change(Edit::Namespace, |w, txn| {
            w.symlink(txn, ROOT_DIR, b"sym", b"target", FILE)
        })
        .expect("symlink");

    session
        .change(Edit::Write { offset: 0, len: bs as usize }, |w, txn| {
            w.write_at(txn, src, 0, &vec![0x44u8; bs as usize])
        })
        .expect("write src");

    // 1. Oversized dst_off > MAX_FILE_SIZE must fail cleanly.
    let bad_off = (i64::MAX as u64) & !(bs - 1);
    let err = session
        .change(Edit::Namespace, |w, txn| {
            w.clone_range(txn, src, 0, dst, bad_off, bs)
        })
        .expect_err("clone_range past MAX_FILE_SIZE must fail");
    assert!(matches!(err, apfuse_core::Error::Invalid(_)), "got {err:?}");

    // 2. Non-regular destination (symlink) must be rejected with NotPermitted.
    let err = session
        .change(Edit::Namespace, |w, txn| {
            w.clone_range(txn, src, 0, link, 0, bs)
        })
        .expect_err("clone_range into symlink must fail");
    assert!(matches!(err, apfuse_core::Error::NotPermitted), "got {err:?}");

    // 3. Filling the only hole in `dst` via clone_range must clear IS_SPARSE.
    session
        .change(Edit::Write { offset: bs, len: bs as usize }, |w, txn| {
            w.write_at(txn, dst, bs, &vec![0x55u8; bs as usize])
        })
        .expect("write sparse dst");
    assert_ne!(
        session.read().volume().inode(dst).unwrap().unwrap().val().internal_flags
            & inode_flag::IS_SPARSE,
        0
    );
    session
        .change(Edit::Namespace, |w, txn| {
            w.clone_range(txn, src, 0, dst, 0, bs)
        })
        .expect("clone over hole");
    session.sync().expect("sync");
    assert_eq!(
        session.read().volume().inode(dst).unwrap().unwrap().val().internal_flags
            & inode_flag::IS_SPARSE,
        0,
        "IS_SPARSE must be cleared once all holes are filled by clone_range"
    );
}

#[test]
fn quota_stream_allocation_respects_remaining_quota() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let mut vopts = VolumeOptions::new("PreallocQuota");
    vopts.quota_blocks = 30;
    let (oid, cx) = create_volume(&cx, vopts).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");
    let bs = session.block_size() as u64;

    let id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"f", FILE)
        })
        .expect("create");

    // Consume 15 blocks so remaining quota is ~10 blocks (< total quota 30).
    session
        .change(Edit::Write { offset: 0, len: (15 * bs) as usize }, |w, txn| {
            w.write_at(txn, id, 0, &vec![0x77u8; (15 * bs) as usize])
        })
        .expect("write 15 blocks");
    session.sync().expect("sync 15");

    // Streamed xattr needing 14 blocks (< total quota 30, > remaining quota) must fail QuotaExceeded.
    let big = vec![0x88u8; (14 * bs) as usize];
    let err = session
        .change(
            Edit::SetXattr {
                inode: id,
                len: big.len() as u64,
                expands: false,
                streamed: true,
            },
            |w, txn| w.set_xattr(txn, id, b"user.big", &big, 0),
        )
        .expect_err("streamed xattr exceeding remaining quota must fail");
    assert!(matches!(err, apfuse_core::Error::QuotaExceeded), "got {err:?}");
}

#[test]
fn read_only_compatible_and_fusion_refuse_writable_session_and_clean_unmount() {
    use apfuse_core::le::U64;
    use apfuse_core::nx::{NxSuperblock, incompat as nx_incompat};
    use apfuse_core::volume::ApfsSuperblock;
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let patch_nx = |mutate: fn(&mut NxSuperblock)| -> (Vec<u8>, u64) {
        let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 4 * 1024 * 1024])));
        let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
            .expect("format");
        let (oid, cx) = create_volume(&cx, VolumeOptions::new("Test")).expect("create_volume");
        let bs = cx.block_size();
        let sb = cx.superblock();
        let slot = (sb.xp_desc_index.get() + sb.xp_desc_len.get() - 1) % sb.xp_desc_blocks.get();
        let active_paddr = (sb.xp_desc_base.get() + i64::from(slot)) as usize;
        drop(cx);

        let mut image = dev.0.lock().unwrap().clone();
        for paddr in [0usize, active_paddr] {
            let block = &mut image[paddr * bs..(paddr + 1) * bs];
            let nxsb = apfuse_core::pod::read_mut::<NxSuperblock>(block).expect("nxsb");
            mutate(nxsb);
            apfuse_core::checksum::seal(block);
        }
        (image, oid)
    };

    // 1. Container with unsupported nx_readonly_compatible_features.
    let (image, oid) = patch_nx(|sb| {
        sb.readonly_compatible_features = U64::new(0x1);
    });
    let dev = Arc::new(MemDevice(Mutex::new(image.clone())));
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open"));
    assert!(matches!(
        Session::open(Arc::clone(&cx), oid, None, false),
        Err(apfuse_core::Error::Unsupported {
            feature: "container read-only compatible",
            bits: 0x1,
        })
    ));
    assert!(matches!(
        cx.record_clean_unmount(),
        Err(apfuse_core::Error::ReadOnly)
    ));
    let ro = Session::open(Arc::clone(&cx), oid, None, true).expect("read-only open");
    ro.unmount().expect("read-only unmount");
    assert_eq!(*dev.0.lock().unwrap(), image, "no writes on nx rocompat");

    // 2. Fusion container (incompat::FUSION is readable, not writable).
    let (image, oid) = patch_nx(|sb| {
        sb.incompatible_features = U64::new(sb.incompatible_features.get() | nx_incompat::FUSION);
    });
    let dev = Arc::new(MemDevice(Mutex::new(image.clone())));
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open"));
    assert!(matches!(
        Session::open(Arc::clone(&cx), oid, None, false),
        Err(apfuse_core::Error::Unsupported {
            feature: "writing a Fusion container",
            ..
        })
    ));
    assert!(matches!(
        cx.record_clean_unmount(),
        Err(apfuse_core::Error::Unsupported {
            feature: "writing a Fusion container",
            ..
        })
    ));
    let ro = Session::open(Arc::clone(&cx), oid, None, true).expect("read-only open");
    ro.unmount().expect("read-only unmount");
    assert_eq!(*dev.0.lock().unwrap(), image, "no writes on Fusion container");

    // 3. Volume with unsupported apfs_readonly_compatible_features.
    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 4 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("Test")).expect("create_volume");
    let bs = cx.block_size();
    let sb_paddr = cx.resolve(cx.omap(), oid).expect("resolve vol sb") as usize;
    drop(cx);

    let mut image = dev.0.lock().unwrap().clone();
    let block = &mut image[sb_paddr * bs..(sb_paddr + 1) * bs];
    let vsb = apfuse_core::pod::read_mut::<ApfsSuperblock>(block).expect("apsb");
    vsb.readonly_compatible_features = U64::new(0x1);
    apfuse_core::checksum::seal(block);

    let dev = Arc::new(MemDevice(Mutex::new(image.clone())));
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open"));
    assert!(matches!(
        Session::open(Arc::clone(&cx), oid, None, false),
        Err(apfuse_core::Error::Unsupported {
            feature: "volume read-only compatible",
            bits: 0x1,
        })
    ));
    let ro = Session::open(Arc::clone(&cx), oid, None, true).expect("read-only open");
    ro.unmount().expect("read-only unmount");
    assert_eq!(*dev.0.lock().unwrap(), image, "no writes on volume rocompat");
}

#[test]
fn a_volume_macos_has_yet_to_revert_is_not_written() {
    use apfuse_core::le::U64;
    use apfuse_core::omap::OmapPhys;
    use apfuse_core::volume::ApfsSuperblock;
    use apfuse_core::volume_select::VolumeSelector;
    use apfuse_core::{Error, checksum, pod};
    use apfuse_fs::manage::{
        FormatOptions, VolumeOptions, create_volume, delete_volume, format_container,
    };
    use apfuse_fs::write::VolumeWriter;

    // revert_to_xid, revert_to_sblock_oid, and the object map's
    // pending_revert_min and pending_revert_max.
    for (xid, sblock, min, max) in [(1, 0, 0, 0), (0, 1, 0, 0), (0, 0, 1, 0), (0, 0, 0, 2)] {
        let case = format!("xid={xid} sblock={sblock} omap={min}..{max}");
        let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 8 << 20])));
        let opts = || FormatOptions {
            initial_volume: Some(VolumeOptions::new("Revert")),
            max_file_systems: Some(2),
            ..Default::default()
        };
        let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, opts()).expect("format");
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let bs = cx.block_size();
        let omap_at = Volume::superblock_of(&cx, oid, cx.xid())
            .expect("volume superblock")
            .omap_oid
            .get() as usize
            * bs;
        assert!(VolumeWriter::open(&cx, oid).is_ok(), "{case}: writable before");
        // Grouping a new volume with it would rewrite its superblock.
        let grouped = || {
            let mut opts = VolumeOptions::new("Peer");
            opts.group_with = Some(VolumeSelector::default());
            opts
        };
        drop(cx);

        {
            let mut image = dev.0.lock().expect("not poisoned");
            let mut patched = false;
            for block in image.chunks_exact_mut(bs) {
                if &block[32..36] == b"APSB" && checksum::verify(block) {
                    let sb = pod::read_mut::<ApfsSuperblock>(block).expect("superblock");
                    sb.revert_to_xid = U64::new(xid);
                    sb.revert_to_sblock_oid = U64::new(sblock);
                    checksum::seal(block);
                    patched = true;
                }
            }
            assert!(patched, "{case}: no volume superblock found");
            let block = &mut image[omap_at..omap_at + bs];
            assert!(checksum::verify(block), "{case}: object map");
            let omap = pod::read_mut::<OmapPhys>(block).expect("object map");
            omap.pending_revert_min = U64::new(min);
            omap.pending_revert_max = U64::new(max);
            checksum::seal(block);
        }

        let before = dev.0.lock().expect("not poisoned").clone();
        let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open"));
        assert!(
            matches!(
                Session::open(Arc::clone(&cx), oid, None, false),
                Err(Error::Unsupported { .. })
            ),
            "{case}: a writable session"
        );
        assert!(
            matches!(VolumeWriter::open(&cx, oid), Err(Error::Unsupported { .. })),
            "{case}: a writer"
        );
        assert!(
            matches!(
                delete_volume(&cx, VolumeSelector::default()),
                Err(Error::Unsupported { .. })
            ),
            "{case}: deletion"
        );
        assert!(
            matches!(create_volume(&cx, grouped()), Err(Error::Unsupported { .. })),
            "{case}: a new volume in its group"
        );
        assert!(
            Session::open(cx, oid, None, true).is_ok(),
            "{case}: reading stays possible"
        );
        assert!(
            *dev.0.lock().expect("not poisoned") == before,
            "{case}: a refusal writes nothing"
        );

        // The same volume without a revert can be grouped, so there was room.
        let cx = format_container(Arc::new(MemDevice(Mutex::new(vec![0u8; 8 << 20]))), opts())
            .expect("format");
        assert!(create_volume(&cx, grouped()).is_ok(), "{case}: grouped without a revert");
    }
}

/// A device that counts cache flushes, and fails them when told to.
struct FlushDevice {
    image: MemDevice,
    flushes: AtomicU64,
    failing: AtomicBool,
}

impl Device for FlushDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        self.image.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        self.image.write_at(offset, buf)
    }
    fn flush(&self) -> std::io::Result<()> {
        if self.failing.load(Ordering::Relaxed) {
            return Err(std::io::Error::other("flush failed"));
        }
        self.flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn size(&self) -> Option<u64> {
        self.image.size()
    }
}

#[test]
fn sync_flushes_data_rewritten_in_place() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};

    let dev = Arc::new(FlushDevice {
        image: MemDevice(Mutex::new(vec![0u8; 16 << 20])),
        flushes: AtomicU64::new(0),
        failing: AtomicBool::new(false),
    });
    let opts = FormatOptions {
        initial_volume: Some(VolumeOptions::new("Flush")),
        ..Default::default()
    };
    format_container(Arc::clone(&dev) as Arc<dyn Device>, opts).expect("format");
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("session");
    let bs = session.block_size() as u64;
    let size = 4 * bs;

    // Write a file's blocks through the page cache's path, and publish them.
    let id = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"wal", FILE))
        .expect("create");
    let write_back = |byte: u8, held: bool| {
        session.reserve(id, 0, size).expect("reserve");
        let mut at = 0;
        while at < size {
            let t = session
                .writeback_target(id, at, size - at, size)
                .expect("target");
            assert_eq!(t.held, held, "new blocks are held, old ones rewritten");
            dev.write_at(t.paddr * bs, &vec![byte; (t.count * bs) as usize])
                .expect("write");
            session
                .written(id, t.first, t.count, t.paddr, size)
                .expect("written");
            at = (t.first + t.count) * bs;
        }
    };
    write_back(0x11, true);
    session.sync().expect("publish the file");

    // Rewriting them changes no record, so there is no checkpoint to publish,
    // but what was written is still only in the device's cache.
    let xid = session.read().volume().xid();
    write_back(0x22, false);
    let before = dev.flushes.load(Ordering::Relaxed);
    session.sync().expect("sync");
    assert_eq!(session.read().volume().xid(), xid);
    assert!(
        dev.flushes.load(Ordering::Relaxed) > before,
        "sync reported data durable without flushing the device"
    );

    // A flush that fails has to be reported.
    write_back(0x33, false);
    dev.failing.store(true, Ordering::Relaxed);
    assert_eq!(session.sync().err(), Some(apfuse_core::Error::Io));
}

#[test]
fn lzbitmap_kind_13_and_14_read_and_expand_on_write() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 4 * 1024 * 1024])));
    let cx = format_container(Arc::clone(&dev) as Arc<dyn Device>, FormatOptions::default())
        .expect("format");
    let (oid, cx) = create_volume(&cx, VolumeOptions::new("LzbitmapTest")).expect("create_volume");
    let session = Session::open(cx, oid, None, false).expect("open");

    fn zbm_raw_stream(data: &[u8]) -> Vec<u8> {
        let mut out = b"ZBM\x09".to_vec();
        for piece in data.chunks(0x8000) {
            let len = piece.len() + 6;
            out.extend_from_slice(&[len as u8, (len >> 8) as u8, (len >> 16) as u8]);
            out.extend_from_slice(&[
                piece.len() as u8,
                (piece.len() >> 8) as u8,
                (piece.len() >> 16) as u8,
            ]);
            out.extend_from_slice(piece);
        }
        out.extend_from_slice(&[6, 0, 0, 0, 0, 0]);
        out
    }

    // 1. Kind 13 inline LZBITMAP file.
    let inline_plain = b"hello inline lzbitmap on apfs!".to_vec();
    let inline_zbm = zbm_raw_stream(&inline_plain);
    let mut inline_attr = Vec::with_capacity(16 + inline_zbm.len());
    inline_attr.extend_from_slice(&0x636d7066u32.to_le_bytes());
    inline_attr.extend_from_slice(&13u32.to_le_bytes());
    inline_attr.extend_from_slice(&(inline_plain.len() as u64).to_le_bytes());
    inline_attr.extend_from_slice(&inline_zbm);

    let id13 = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"k13.txt", FILE)
        })
        .expect("create k13");
    session
        .change(
            Edit::SetXattr {
                inode: id13,
                len: inline_attr.len() as u64,
                expands: false,
                streamed: false,
            },
            |w, txn| {
                w.set_xattr(txn, id13, b"com.apple.decmpfs", &inline_attr, 0)?;
                w.setattr(
                    txn,
                    id13,
                    &apfuse_fs::ops::SetAttr {
                        bsd_flags: Some(0x20), // UF_COMPRESSED
                        ..Default::default()
                    },
                )?;
                Ok(())
            },
        )
        .expect("mark k13 compressed");

    // 2. Kind 14 resource-fork LZBITMAP file spanning two chunks (64 KiB + 123 B):
    //    chunk 0 stored as ZBM\x09 stream, chunk 1 stored raw with 0xff prefix.
    let total14 = 65536 + 123;
    let mut fork_plain = vec![0u8; total14];
    for (i, b) in fork_plain.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(17).wrapping_add(3);
    }
    let chunk0 = zbm_raw_stream(&fork_plain[..65536]);
    let mut chunk1 = Vec::with_capacity(1 + 123);
    chunk1.push(0xff);
    chunk1.extend_from_slice(&fork_plain[65536..]);

    let off0 = 12u32; // (2 + 1) * 4
    let off1 = off0 + chunk0.len() as u32;
    let off2 = off1 + chunk1.len() as u32;
    let mut rsrc = Vec::with_capacity(off2 as usize);
    rsrc.extend_from_slice(&off0.to_le_bytes());
    rsrc.extend_from_slice(&off1.to_le_bytes());
    rsrc.extend_from_slice(&off2.to_le_bytes());
    rsrc.extend_from_slice(&chunk0);
    rsrc.extend_from_slice(&chunk1);

    let mut hdr14 = Vec::with_capacity(16);
    hdr14.extend_from_slice(&0x636d7066u32.to_le_bytes());
    hdr14.extend_from_slice(&14u32.to_le_bytes());
    hdr14.extend_from_slice(&(total14 as u64).to_le_bytes());

    let id14 = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"k14.bin", FILE)
        })
        .expect("create k14");
    session
        .change(
            Edit::SetXattr {
                inode: id14,
                len: rsrc.len() as u64 + 16,
                expands: false,
                streamed: true,
            },
            |w, txn| {
                w.set_xattr(txn, id14, b"com.apple.decmpfs", &hdr14, 0)?;
                w.set_xattr(txn, id14, b"com.apple.ResourceFork", &rsrc, 0)?;
                w.setattr(
                    txn,
                    id14,
                    &apfuse_fs::ops::SetAttr {
                        bsd_flags: Some(0x20), // UF_COMPRESSED
                        ..Default::default()
                    },
                )?;
                Ok(())
            },
        )
        .expect("mark k14 compressed");

    // Read both compressed files back and verify exact contents.
    {
        let held = session.read();
        let ino13 = held.volume().inode(id13).unwrap().unwrap();
        assert_eq!(held.volume().stat_size(&ino13).unwrap(), inline_plain.len() as u64);
        let mut got13 = vec![0u8; inline_plain.len()];
        assert_eq!(held.volume().read(&ino13, 0, &mut got13).unwrap(), inline_plain.len());
        assert_eq!(got13, inline_plain);

        let ino14 = held.volume().inode(id14).unwrap().unwrap();
        assert_eq!(held.volume().stat_size(&ino14).unwrap(), total14 as u64);
        let mut got14 = vec![0u8; total14];
        assert_eq!(held.volume().read(&ino14, 0, &mut got14).unwrap(), total14);
        assert_eq!(got14, fork_plain);
    }

    // Writing to the kind-14 file transparently expands it and removes the dedicated fork.
    session
        .change(Edit::Write { offset: 0, len: 4 }, |w, txn| {
            w.write_at(txn, id14, 0, b"OVER")?;
            Ok(())
        })
        .expect("expand k14 on write");
    session.sync().expect("sync expanded k14");

    let held = session.read();
    let ino14 = held.volume().inode(id14).unwrap().unwrap();
    assert_eq!(ino14.val().bsd_flags & 0x20, 0, "UF_COMPRESSED cleared on expand");
    assert!(
        held.volume().xattr(id14, b"com.apple.ResourceFork").unwrap().is_none(),
        "dedicated kind-14 resource fork removed on expand"
    );
    let mut after = vec![0u8; total14];
    assert_eq!(held.volume().read(&ino14, 0, &mut after).unwrap(), total14);
    assert_eq!(&after[..4], b"OVER");
    assert_eq!(&after[4..], &fork_plain[4..]);
}

#[test]
fn compress_and_decompress_inline_fork_streaming_clone_and_refusals() {
    use apfuse_fs::decmpfs::{RESOURCE_FORK, UF_COMPRESSED, XATTR};
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 32 << 20])));
    let opts = FormatOptions {
        initial_volume: Some(VolumeOptions::new("Compress")),
        ..Default::default()
    };
    format_container(Arc::clone(&dev) as Arc<dyn Device>, opts).expect("format");
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("session");

    let read_all = |s: &Session, id: u64| -> Vec<u8> {
        let held = s.read();
        let vol = held.volume();
        let ino = vol.inode(id).unwrap().unwrap();
        let sz = vol.stat_size(&ino).unwrap() as usize;
        let mut buf = vec![0u8; sz];
        let mut got = 0;
        while got < sz {
            let n = if let Some(c) = vol.compression(&ino).unwrap() {
                vol.read_compressed(&ino, &c, got as u64, &mut buf[got..])
                    .unwrap()
            } else {
                vol.read_stream(ino.val().private_id, sz as u64, got as u64, &mut buf[got..])
                    .unwrap()
            };
            assert!(n > 0);
            got += n;
        }
        buf
    };

    // 1. Small compressible file -> inline kind 7 (no ResourceFork).
    let small_data = b"The quick brown fox jumps over the lazy dog. ".repeat(200);
    let small_id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            let id = w.create(txn, ROOT_DIR, b"small.txt", FILE)?;
            w.write_at(txn, id, 0, &small_data)?;
            Ok(id)
        })
        .unwrap();
    session
        .change(Edit::Compress { inode: small_id }, |w, txn| {
            w.compress_file(txn, small_id)
        })
        .unwrap();
    {
        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(small_id).unwrap().unwrap();
        assert_ne!(ino.val().bsd_flags & UF_COMPRESSED, 0);
        assert_eq!(ino.uncompressed_size(), Some(small_data.len() as u64));
        let c = vol.compression(&ino).unwrap().expect("compressed");
        assert_eq!(c.kind(), 7);
        assert_eq!(c.size, small_data.len() as u64);
        assert!(vol.xattr(small_id, RESOURCE_FORK).unwrap().is_none());
    }
    assert_eq!(read_all(&session, small_id), small_data);

    // Compressing an already compressed file is an idempotent no-op.
    session
        .change(Edit::Compress { inode: small_id }, |w, txn| {
            w.compress_file(txn, small_id)
        })
        .unwrap();
    assert_eq!(read_all(&session, small_id), small_data);

    // Decompressing restores ordinary uncompressed data stream.
    session
        .change(Edit::Expand { inode: small_id }, |w, txn| {
            w.decompress_file(txn, small_id)
        })
        .unwrap();
    {
        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(small_id).unwrap().unwrap();
        assert_eq!(ino.val().bsd_flags & UF_COMPRESSED, 0);
        assert!(vol.compression(&ino).unwrap().is_none());
        assert!(vol.xattr(small_id, XATTR).unwrap().is_none());
    }
    assert_eq!(read_all(&session, small_id), small_data);

    // 2. Single-chunk incompressible file (16 KiB) -> kind 8 (exceeds 3802 B inline limit).
    let mut x = 0x55aa_1234_9876_fedcu64;
    let rand_16k: Vec<u8> = (0..16384)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let rand_id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            let id = w.create(txn, ROOT_DIR, b"rand16k.bin", FILE)?;
            w.write_at(txn, id, 0, &rand_16k)?;
            Ok(id)
        })
        .unwrap();
    session
        .change(Edit::Compress { inode: rand_id }, |w, txn| {
            w.compress_file(txn, rand_id)
        })
        .unwrap();
    {
        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(rand_id).unwrap().unwrap();
        let c = vol.compression(&ino).unwrap().expect("compressed");
        assert_eq!(c.kind(), 8);
        assert!(vol.xattr(rand_id, RESOURCE_FORK).unwrap().is_some());
    }
    assert_eq!(read_all(&session, rand_id), rand_16k);

    // 3. Multi-chunk file > 1 MiB incompressible (exercises two-pass streaming path
    // because the incompressible prefix exceeds CACHE_LIMIT).
    let mut stream_data = Vec::with_capacity(1_300_000);
    for i in 0..1_300_000usize {
        if i < 1_150_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            stream_data.push(x as u8);
        } else {
            stream_data.push(b'Q');
        }
    }
    let big_id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            let id = w.create(txn, ROOT_DIR, b"stream.bin", FILE)?;
            w.write_at(txn, id, 0, &stream_data)?;
            Ok(id)
        })
        .unwrap();
    session
        .change(Edit::Compress { inode: big_id }, |w, txn| {
            w.compress_file(txn, big_id)
        })
        .unwrap();
    assert_eq!(read_all(&session, big_id), stream_data);
    // Subsequent write auto-expands kind 8 and applies the edit cleanly.
    session
        .change(
            Edit::WriteInode {
                inode: big_id,
                offset: 70_000,
                len: 4,
            },
            |w, txn| w.write_at(txn, big_id, 70_000, b"TEST"),
        )
        .unwrap();
    let mut expected_big = stream_data;
    expected_big[70_000..70_004].copy_from_slice(b"TEST");
    assert_eq!(read_all(&session, big_id), expected_big);

    // 4. Existing user com.apple.ResourceFork is never overwritten or hidden.
    let rsrc_id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            let id = w.create(txn, ROOT_DIR, b"has_rsrc", FILE)?;
            w.write_at(txn, id, 0, b"payload payload payload")?;
            w.set_xattr(txn, id, RESOURCE_FORK, b"user-fork-data", 0)?;
            Ok(id)
        })
        .unwrap();
    let err = session
        .change(Edit::Compress { inode: rsrc_id }, |w, txn| {
            w.compress_file(txn, rsrc_id)
        })
        .expect_err("must refuse compressing a file with an existing ResourceFork");
    assert_eq!(err, apfuse_core::Error::Exists);
    assert_eq!(read_all(&session, rsrc_id), b"payload payload payload");

    // 4b. Huge sparse file above MAX_COMPRESS_FILE_SIZE is refused cleanly
    // without allocating a giant chunk-offset table.
    let sparse_id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            let id = w.create(txn, ROOT_DIR, b"huge_sparse", FILE)?;
            w.truncate(
                txn,
                id,
                apfuse_fs::write::VolumeWriter::MAX_COMPRESS_FILE_SIZE + 4096,
            )?;
            Ok(id)
        })
        .unwrap();
    let err = session
        .change(Edit::Compress { inode: sparse_id }, |w, txn| {
            w.compress_file(txn, sparse_id)
        })
        .expect_err("must refuse compressing oversized sparse files");
    assert_eq!(err, apfuse_core::Error::Invalid("file too large to compress"));

    // 5. Compressing one clone leaves the other clone untouched and independent.
    let orig_data = b"shared clone block contents! ".repeat(500);
    let orig_id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            let id = w.create(txn, ROOT_DIR, b"orig", FILE)?;
            w.write_at(txn, id, 0, &orig_data)?;
            Ok(id)
        })
        .unwrap();
    let clone_id = session
        .change(Edit::Namespace, |w, txn| {
            w.clone_file(txn, orig_id, ROOT_DIR, b"clone")
        })
        .unwrap();
    session
        .change(Edit::Compress { inode: clone_id }, |w, txn| {
            w.compress_file(txn, clone_id)
        })
        .unwrap();
    assert_eq!(read_all(&session, clone_id), orig_data);
    assert_eq!(read_all(&session, orig_id), orig_data);
    {
        let held = session.read();
        let vol = held.volume();
        let c_ino = vol.inode(clone_id).unwrap().unwrap();
        let o_ino = vol.inode(orig_id).unwrap().unwrap();
        assert!(vol.compression(&c_ino).unwrap().is_some());
        assert!(vol.compression(&o_ino).unwrap().is_none());
        assert_ne!(c_ino.val().private_id, o_ino.val().private_id);
    }

    // 6. Empty file is a clean no-op.
    let empty_id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"empty", FILE)
        })
        .unwrap();
    session
        .change(Edit::Compress { inode: empty_id }, |w, txn| {
            w.compress_file(txn, empty_id)
        })
        .unwrap();
    assert!(
        session
            .read()
            .volume()
            .compression(&session.read().volume().inode(empty_id).unwrap().unwrap())
            .unwrap()
            .is_none()
    );

    session.unmount().unwrap();
    // Reopen from scratch and verify container integrity + compressed reads survive remount.
    let cx2 = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("reopen"));
    let session2 = Session::open(cx2, oid, None, true).expect("reopen session");
    assert_eq!(read_all(&session2, rand_id), rand_16k);
    assert_eq!(read_all(&session2, clone_id), orig_data);
    assert_eq!(read_all(&session2, orig_id), orig_data);
}

#[test]
fn compress_enospc_reverts_cleanly_without_breaking_session() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};

    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 4 << 20])));
    let opts = FormatOptions {
        initial_volume: Some(VolumeOptions::new("Tight")),
        ..Default::default()
    };
    format_container(Arc::clone(&dev) as Arc<dyn Device>, opts).expect("format");
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("open"));
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("session");

    // Fill most of the 4 MiB container with an incompressible file so there is
    // not enough free room to stage a second full copy as a kind-8 resource fork.
    let mut x = 0xdead_beef_cafe_babeu64;
    let payload: Vec<u8> = (0..(2 * 1024 * 1024))
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    let id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"incomp", FILE)
        })
        .unwrap();
    for (i, chunk) in payload.chunks(65536).enumerate() {
        let off = (i * 65536) as u64;
        session
            .change(
                Edit::Write {
                    offset: off,
                    len: chunk.len(),
                },
                |w, txn| w.write_at(txn, id, off, chunk),
            )
            .unwrap();
    }
    session.sync().unwrap();

    let err = session
        .change(Edit::Compress { inode: id }, |w, txn| {
            w.compress_file(txn, id)
        })
        .expect_err("must fail with NoSpace when fork cannot fit alongside original");
    assert_eq!(err, apfuse_core::Error::NoSpace);
    assert!(!session.is_broken(), "isolated compress must not break session");

    // Original file must remain intact and uncompressed.
    let held = session.read();
    let vol = held.volume();
    let ino = vol.inode(id).unwrap().unwrap();
    assert!(vol.compression(&ino).unwrap().is_none());
    let mut check = vec![0u8; 4096];
    vol.read_stream(ino.val().private_id, payload.len() as u64, 0, &mut check)
        .unwrap();
    assert_eq!(&check[..], &payload[..4096]);
}

#[test]
fn blocks_unshared_in_the_open_transaction_are_not_rewritten_in_place() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};

    // Once with shared extents (FICLONE), once with a shared stream (clonefile).
    for whole_file in [false, true] {
        let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 << 20])));
        let cx = format_container(
            Arc::clone(&dev) as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("Unshared")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let oid = cx.volume_slots()[0].1;
        let session = Session::open(cx, oid, None, false).expect("open");
        let bs = session.block_size() as u64;
        let old = vec![0x11u8; (2 * bs) as usize];

        let a = session
            .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"a", FILE))
            .expect("create a");
        session
            .change(Edit::Write { offset: 0, len: old.len() }, |w, txn| {
                w.write_at(txn, a, 0, &old)
            })
            .expect("write a");
        let b = if whole_file {
            session
                .change(Edit::Namespace, |w, txn| w.clone_file(txn, a, ROOT_DIR, b"b"))
                .expect("clone_file")
        } else {
            let b = session
                .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"b", FILE))
                .expect("create b");
            session
                .change(Edit::Data, |w, txn| w.clone_range(txn, a, 0, b, 0, 2 * bs))
                .expect("clone_range");
            b
        };
        session.sync().expect("publish the clone");

        // B goes, but only in the open transaction.
        session.unlink(ROOT_DIR, b"b").expect("unlink b");
        assert!(
            session.read().published().inode(b).expect("inode").is_some(),
            "the published checkpoint must still name b, or this proves nothing"
        );

        session.reserve(a, 0, 2 * bs).expect("reserve");
        let t = session.writeback_target(a, 0, 2 * bs, 2 * bs).expect("target");
        assert!(t.held, "whole_file={whole_file}: a published checkpoint still shares these blocks");
        dev.write_at(t.paddr * bs, &vec![0x22u8; (t.count * bs) as usize]).expect("device write");

        // The crash: mount what is on the device, without a sync.
        let cx = Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("reopen");
        let vol = Volume::open(&cx, oid).expect("mount");
        let inode = vol.inode(b).expect("inode").expect("b is back");
        let mut got = vec![0u8; old.len()];
        assert_eq!(vol.read(&inode, 0, &mut got).expect("read b"), old.len());
        assert_eq!(got, old, "b came back with a's new bytes");
        session.release(t.paddr, t.count);

        // Once published, the blocks are a's alone and are rewritten in place.
        session.sync().expect("publish the unlink");
        let t = session.writeback_target(a, 0, 2 * bs, 2 * bs).expect("target");
        assert!(!t.held, "whole_file={whole_file}: exclusive once published");
    }
}

/// Blocks unshared in the open transaction become rewritable by publishing it,
/// so a volume without room left, or at its quota, must not refuse an
/// overwrite that needs no room then.
#[test]
fn a_full_volume_still_takes_an_overwrite_of_blocks_just_unshared() {
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};

    // Once reserved first, as buffered writes are, once not, as direct ones.
    for (direct, quota) in [(false, 0), (true, 0), (false, 700), (true, 700)] {
        let case = format!("direct={direct} quota={quota}");
        let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 16 << 20])));
        let mut volume = VolumeOptions::new("Full");
        volume.quota_blocks = quota;
        let cx = format_container(
            Arc::clone(&dev) as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(volume),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let oid = cx.volume_slots()[0].1;
        let session = Session::open(cx, oid, None, false).expect("open");
        let bs = session.block_size() as u64;
        let make = |name: &[u8]| {
            session
                .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, name, FILE))
                .expect("create")
        };
        let (a, b, filler) = (make(b"a"), make(b"b"), make(b"filler"));
        let count = 256;
        let data = vec![0x11u8; (count * bs) as usize];
        session
            .change(Edit::Write { offset: 0, len: data.len() }, |w, txn| {
                w.write_at(txn, a, 0, &data)
            })
            .expect("write a");
        session
            .change(Edit::Data, |w, txn| w.clone_range(txn, a, 0, b, 0, count * bs))
            .expect("clone_range");
        // Promise all the room there is to another file.
        let (mut at, mut step) = (0, count);
        while step > 0 {
            match session.reserve(filler, at * bs, step * bs) {
                Ok(()) => at += step,
                Err(apfuse_core::Error::NoSpace) if quota == 0 => step /= 2,
                Err(apfuse_core::Error::QuotaExceeded) if quota != 0 => step /= 2,
                Err(e) => panic!("{case}: {e}"),
            }
        }
        session.sync().expect("publish the clone");
        session.unlink(ROOT_DIR, b"b").expect("unlink b");

        if !direct {
            let room = session.reserve(a, 0, count * bs);
            assert!(room.is_ok(), "{case}: an overwrite in place was refused: {room:?}");
        }
        let mut first = 0;
        while first < count {
            let t = session
                .writeback_target(a, first * bs, (count - first) * bs, count * bs)
                .unwrap_or_else(|e| panic!("{case}: no target: {e}"));
            let done = session.written(a, t.first, t.count, t.paddr, count * bs);
            assert!(done.is_ok(), "{case}: the write was refused: {done:?}");
            first = t.first + t.count;
        }
    }
}
