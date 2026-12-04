// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Writing a volume that keeps a key for each file, as FileVault keeps a Data
//! volume on Apple silicon, through a stand-in for the Secure Enclave.
//!
//! The stand-in makes a "key" for each new file and ciphers file data under
//! it, by key and by DUN, so that data written under the wrong key or the
//! wrong DUN reads back as noise: the engine has to give a file a key with
//! its first block, keep that key in a crypto state record, name it in every
//! extent, number each block by its place in the file, read edges back
//! through the same key, and let the record go with the file's last name.
//! The volume's own nodes stay plain here, as the image they come from was
//! made; their encryption is the module's suites' business.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use apfuse_core::jrec::ino::ROOT_DIR;
use apfuse_core::volume::fs_flag;
use apfuse_fs::device::{FileCrypto, KeyedIo, NewFileKey};
use apfuse_fs::ops::NewFile;
use apfuse_fs::session::{Edit, Session};
use apfuse_fs::{Container, Device};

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

/// The byte a block of file `id` at DUN `dun` is ciphered with at `i`.
fn pad(id: u64, dun: u64, i: usize) -> u8 {
    let x = id.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ dun.wrapping_mul(0xD6E8_FEB8_6659_FD93);
    (x >> ((i % 8) * 8)) as u8 ^ (i as u8)
}

fn cipher(id: u64, dun: u64, block: &mut [u8]) {
    for (i, b) in block.iter_mut().enumerate() {
        *b ^= pad(id, dun, i);
    }
}

/// What the wrapped keys of file `id`'s record have to say.
fn wrapped(id: u64, class: u32) -> NewFileKey {
    NewFileKey {
        wrapped_ekwk: id.to_le_bytes().repeat(5),
        wrapped_ek: vec![class as u8; 40],
    }
}

struct Enclave {
    dev: Arc<dyn Device>,
    /// Keys made, by crypto id, with their class.
    made: Mutex<HashMap<u64, u32>>,
}

impl Enclave {
    /// A key the enclave can use: one it made, asked for with the record it
    /// was kept in.
    fn check(&self, crypto: &FileCrypto<'_>) -> std::io::Result<()> {
        let made = self.made.lock().unwrap();
        let class = made
            .get(&crypto.crypto_id)
            .ok_or_else(|| std::io::Error::other("no such key"))?;
        let want = wrapped(crypto.crypto_id, *class);
        if crypto.protection_class != *class
            || crypto.wrapped_ekwk != want.wrapped_ekwk
            || crypto.wrapped_ek != want.wrapped_ek
        {
            return Err(std::io::Error::other("wrong wrapped key"));
        }
        Ok(())
    }
}

impl KeyedIo for Enclave {
    fn read_block(&self, paddr: u64, block_size: usize, buf: &mut [u8]) -> std::io::Result<()> {
        assert_eq!(buf.as_ptr() as usize % 4096, 0, "keyed read buffer must be block-aligned");
        self.dev.read_at(paddr * block_size as u64, buf)
    }
    fn writes(&self) -> bool {
        true
    }
    fn write_volume_blocks(&self, paddr: u64, _tweak: u64, buf: &[u8]) -> std::io::Result<()> {
        self.dev.write_at(paddr * BS as u64, buf)
    }
    fn read_volume_block(
        &self,
        paddr: u64,
        _dun: u64,
        block_size: usize,
        buf: &mut [u8],
    ) -> std::io::Result<()> {
        assert_eq!(buf.as_ptr() as usize % 4096, 0, "keyed volume read buffer must be block-aligned");
        self.dev.read_at(paddr * block_size as u64, buf)
    }
    fn read_file_block(
        &self,
        crypto: FileCrypto<'_>,
        paddr: u64,
        dun: u64,
        block_size: usize,
        buf: &mut [u8],
    ) -> std::io::Result<()> {
        assert_eq!(buf.as_ptr() as usize % 4096, 0, "keyed file read buffer must be block-aligned");
        self.check(&crypto)?;
        self.dev.read_at(paddr * block_size as u64, buf)?;
        cipher(crypto.crypto_id, dun, buf);
        Ok(())
    }
    fn makes_file_keys(&self) -> bool {
        true
    }
    fn new_file_key(&self, class: u32, crypto_id: u64) -> std::io::Result<NewFileKey> {
        let mut made = self.made.lock().unwrap();
        assert!(made.insert(crypto_id, class).is_none(), "a key id is made once");
        Ok(wrapped(crypto_id, class))
    }
    fn write_file_blocks(
        &self,
        crypto: FileCrypto<'_>,
        paddr: u64,
        dun: u64,
        buf: &[u8],
    ) -> std::io::Result<()> {
        self.check(&crypto)?;
        for (i, chunk) in buf.chunks(BS).enumerate() {
            let mut block = chunk.to_vec();
            cipher(crypto.crypto_id, dun + i as u64, &mut block);
            self.dev.write_at((paddr + i as u64) * BS as u64, &block)?;
        }
        Ok(())
    }
}

fn corpus(name: &str) -> Option<Vec<u8>> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../harness/corpus")
        .join(name);
    std::fs::read(p).ok()
}

/// Make every copy of the volume superblock say the volume is encrypted
/// with a key for each file.
fn mark_per_file(image: &mut [u8]) -> usize {
    let mut marked = 0;
    for block in image.chunks_exact_mut(BS) {
        if &block[32..36] != b"APSB" || !apfuse_core::checksum::verify(block) {
            continue;
        }
        let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block)
            .expect("a volume superblock");
        let flags = sb.fs_flags.get() & !(fs_flag::UNENCRYPTED | fs_flag::ONEKEY);
        sb.fs_flags = apfuse_core::le::U64::new(flags);
        apfuse_core::checksum::seal(block);
        marked += 1;
    }
    marked
}

const FILE: NewFile = NewFile {
    mode: 0o100644,
    uid: 0,
    gid: 0,
    rdev: 0,
};

#[test]
fn ordinary_files_on_per_file_volumes_use_volume_key_like_macos() {
    let Some(mut image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    assert!(mark_per_file(&mut image) > 0);
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let enclave = Arc::new(Enclave {
        dev: Arc::clone(&dev),
        made: Mutex::new(HashMap::new()),
    });
    let mut cx = Container::open(Arc::clone(&dev)).expect("the image opens");
    cx.unlock_external(Arc::clone(&enclave) as Arc<dyn KeyedIo>);
    let cx = Arc::new(cx);
    let (_, oid) = *cx.volume_slots().first().expect("a volume");
    let session = Session::open(cx, oid, None, false).expect("the volume mounts for writing");

    // Through the engine's own write path: three and a half blocks.
    let data: Vec<u8> = (0..(3 * BS + 1000) as u32).map(|i| (i % 253) as u8).collect();
    let id = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"secret", FILE))
        .expect("a file is made");
    session
        .change(
            Edit::Write {
                offset: 0,
                len: data.len(),
            },
            |w, txn| w.write_at(txn, id, 0, &data),
        )
        .expect("it is written");
    // An edge: the middle of a block, read back through the volume key and
    // written again under it.
    let patch = vec![0xAAu8; 100];
    session
        .change(
            Edit::Write {
                offset: 5000,
                len: patch.len(),
            },
            |w, txn| w.write_at(txn, id, 5000, &patch),
        )
        .expect("it is patched");
    let mut want = data.clone();
    want[5000..5100].copy_from_slice(&patch);

    // Large streamed xattr (> inline limit) also uses volume-key encryption.
    let big_xattr: Vec<u8> = (0..(2 * BS)).map(|i| ((i * 7) % 251) as u8).collect();
    session
        .change(Edit::Attribute { len: big_xattr.len() as u64 }, |w, txn| {
            w.set_xattr(txn, id, b"user.big", &big_xattr, 0)
        })
        .expect("streamed xattr written");

    // Through the page cache's path: a second file, written where the target
    // says under the volume key (crypto = 0, physical-block tweak).
    let other = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"cached", FILE))
        .expect("a second file is made");
    let cached: Vec<u8> = (0..(2 * BS) as u32).map(|i| (i % 241) as u8 ^ 0x5A).collect();
    let target = session
        .writeback_target(other, 0, cached.len() as u64, cached.len() as u64)
        .expect("a target");
    assert!(target.held, "a new file's blocks are held for it");
    assert_eq!(target.crypto, 0, "ordinary file writeback uses the volume key");
    enclave
        .write_volume_blocks(
            target.paddr,
            target.paddr,
            &cached[..(target.count as usize * BS).min(cached.len())],
        )
        .expect("the page cache writes");
    session
        .written(other, target.first, target.count, target.paddr, cached.len() as u64)
        .expect("the write is recorded");
    session.sync().expect("the checkpoint is published");

    assert!(
        enclave.made.lock().unwrap().is_empty(),
        "ordinary files must not mint OS-environment-bound per-file keys"
    );

    {
        let held = session.read();
        let vol = held.volume();
        for (ino, expect) in [(id, &want), (other, &cached)] {
            let inode = vol.inode(ino).expect("inode").expect("present");
            assert_eq!(
                inode.val().default_protection_class,
                3,
                "class C default matching macOS on Apple silicon"
            );
            assert_eq!(
                inode.val().internal_flags & apfuse_core::jrec::inode_flag::PROT_CLASS_EXPLICIT,
                0,
                "ordinary volume-key files do not set PROT_CLASS_EXPLICIT"
            );
            assert_eq!(
                inode.dstream().map(|d| d.default_crypto_id.get()),
                Some(apfuse_core::jrec::CRYPTO_SW_ID),
                "stream names CRYPTO_SW_ID (volume key)"
            );
            let mut out = vec![0u8; expect.len()];
            assert_eq!(vol.read(&inode, 0, &mut out).expect("read"), expect.len());
            assert!(out == **expect, "file {ino} reads back as written");
            let mut extents = Vec::new();
            vol.extents(inode.val().private_id, 0, |e| {
                extents.push(e);
                true
            })
            .expect("extents");
            assert!(!extents.is_empty());
            for e in extents.iter().filter(|e| !e.is_hole()) {
                assert_ne!(
                    e.flags & apfuse_core::jrec::FEXT_CRYPTO_FLAG,
                    0,
                    "volume-key extents carry FEXT_CRYPTO_FLAG"
                );
                assert_eq!(
                    e.crypto_id, e.phys,
                    "volume-key extents use physical block as tweak"
                );
            }
        }
        let attr = vol.xattr(id, b"user.big").expect("xattr").expect("present");
        let (sid, ds) = attr.stream().expect("streamed xattr");
        assert_eq!(ds.default_crypto_id.get(), apfuse_core::jrec::CRYPTO_SW_ID);
        let mut got_xattr = vec![0u8; ds.size.get() as usize];
        assert_eq!(
            vol.read_stream(sid, ds.size.get(), 0, &mut got_xattr).expect("read xattr stream"),
            big_xattr.len()
        );
        assert_eq!(got_xattr, big_xattr, "streamed xattr reads back cleanly");
    }

    // Sparse multi-extent file also stays volume-key across truncate and unlink.
    let sparse = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"sparse", FILE))
        .expect("sparse file created");
    let first_chunk = vec![0x11u8; BS];
    let second_chunk = vec![0x22u8; BS];
    session
        .change(Edit::Write { offset: 0, len: BS }, |w, txn| {
            w.write_at(txn, sparse, 0, &first_chunk)
        })
        .expect("first extent written");
    session
        .change(
            Edit::Write {
                offset: 16 * BS as u64,
                len: BS,
            },
            |w, txn| w.write_at(txn, sparse, 16 * BS as u64, &second_chunk),
        )
        .expect("second extent written");
    session.sync().expect("sparse synced");
    session
        .change(Edit::SetSize { inode: sparse, size: 0 }, |w, txn| {
            w.truncate(txn, sparse, 0)
        })
        .expect("truncated to zero");
    session
        .change(Edit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"sparse"))
        .expect("sparse unlinked");
    session.sync().expect("unlink synced");
    assert!(enclave.made.lock().unwrap().is_empty());
}

#[test]
fn volume_key_reflinks_and_streamed_xattrs_on_per_file_volumes() {
    let Some(mut image) = corpus("written.img") else {
        eprintln!("skipping: harness/corpus/written.img not built");
        return;
    };
    assert!(mark_per_file(&mut image) > 0);
    struct TweakEnclave(Arc<dyn Device>);
    impl KeyedIo for TweakEnclave {
        fn read_block(&self, paddr: u64, block_size: usize, buf: &mut [u8]) -> std::io::Result<()> {
            self.0.read_at(paddr * block_size as u64, buf)
        }
        fn writes(&self) -> bool {
            true
        }
        fn write_volume_blocks(&self, paddr: u64, tweak: u64, buf: &[u8]) -> std::io::Result<()> {
            for (i, chunk) in buf.chunks(BS).enumerate() {
                let mut block = chunk.to_vec();
                cipher(0x564F_4C55_4D45, tweak + i as u64, &mut block);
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
            cipher(0x564F_4C55_4D45, dun, buf);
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
            Err(std::io::Error::other("unexpected PFK read"))
        }
        fn makes_file_keys(&self) -> bool {
            true
        }
        fn new_file_key(&self, _class: u32, _crypto_id: u64) -> std::io::Result<NewFileKey> {
            Err(std::io::Error::other("ordinary files must not mint PFKs"))
        }
        fn write_file_blocks(
            &self,
            _crypto: FileCrypto<'_>,
            _paddr: u64,
            _dun: u64,
            _buf: &[u8],
        ) -> std::io::Result<()> {
            Err(std::io::Error::other("unexpected PFK write"))
        }
    }

    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let mut cx = Container::open(Arc::clone(&dev)).expect("open container");
    cx.unlock_external(Arc::new(TweakEnclave(Arc::clone(&dev))) as Arc<dyn KeyedIo>);
    let cx = Arc::new(cx);
    let (_, oid) = *cx.volume_slots().first().expect("volume");
    let session = Session::open(cx, oid, None, false).expect("open session");

    let src = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"src", FILE))
        .expect("create src");
    let dst = session
        .change(Edit::Namespace, |w, txn| w.create(txn, ROOT_DIR, b"dst", FILE))
        .expect("create dst");

    let src_data: Vec<u8> = (0..(4 * BS)).map(|i| ((i * 31 + 7) % 251) as u8).collect();
    session
        .change(Edit::Write { offset: 0, len: src_data.len() }, |w, txn| {
            w.write_at(txn, src, 0, &src_data)
        })
        .expect("write src");

    // Clone [BS..3*BS) into dst at DIFFERENT offset [2*BS..4*BS) and [0..BS) at [0..BS).
    let cloned1 = session
        .change(Edit::Namespace, |w, txn| {
            w.clone_range(txn, src, BS as u64, dst, 2 * BS as u64, 2 * BS as u64)
        })
        .expect("cross-offset volume-key reflink");
    assert_eq!(cloned1, 2 * BS as u64);

    let cloned2 = session
        .change(Edit::Namespace, |w, txn| {
            w.clone_range(txn, src, 0, dst, 0, BS as u64)
        })
        .expect("same-offset volume-key reflink");
    assert_eq!(cloned2, BS as u64);

    // Self-clone src [0..BS) into src [4*BS..5*BS).
    let cloned_self = session
        .change(Edit::Namespace, |w, txn| {
            w.clone_range(txn, src, 0, src, 4 * BS as u64, BS as u64)
        })
        .expect("self volume-key reflink");
    assert_eq!(cloned_self, BS as u64);

    // CoW overwrite middle of dst cloned range; src must stay untouched.
    let patch = vec![0xCCu8; BS];
    session
        .change(Edit::Write { offset: 2 * BS as u64, len: BS }, |w, txn| {
            w.write_at(txn, dst, 2 * BS as u64, &patch)
        })
        .expect("cow overwrite dst");

    // Large streamed xattr lifecycle: set -> replace larger -> replace inline -> remove.
    let xa1: Vec<u8> = (0..(3 * BS + 123)).map(|i| ((i * 13) % 239) as u8).collect();
    let xa2: Vec<u8> = (0..(5 * BS + 77)).map(|i| ((i * 17) % 233) as u8).collect();
    session
        .change(Edit::Attribute { len: xa1.len() as u64 }, |w, txn| {
            w.set_xattr(txn, dst, b"user.large", &xa1, 0)
        })
        .expect("set large xattr");
    session.sync().expect("sync 1");

    {
        let held = session.read();
        let vol = held.volume();
        let mut got_dst = vec![0u8; 4 * BS];
        let dst_ino = vol.inode(dst).unwrap().unwrap();
        assert_eq!(vol.read(&dst_ino, 0, &mut got_dst).unwrap(), 4 * BS);
        assert_eq!(&got_dst[0..BS], &src_data[0..BS]);
        assert_eq!(&got_dst[BS..2 * BS], &vec![0u8; BS][..]);
        assert_eq!(&got_dst[2 * BS..3 * BS], &patch[..]);
        assert_eq!(&got_dst[3 * BS..4 * BS], &src_data[2 * BS..3 * BS]);

        let mut got_src = vec![0u8; 5 * BS];
        let src_ino = vol.inode(src).unwrap().unwrap();
        assert_eq!(vol.read(&src_ino, 0, &mut got_src).unwrap(), 5 * BS);
        assert_eq!(&got_src[0..4 * BS], &src_data[..]);
        assert_eq!(&got_src[4 * BS..5 * BS], &src_data[0..BS]);

        let attr = vol.xattr(dst, b"user.large").unwrap().unwrap();
        let (sid, ds) = attr.stream().expect("streamed");
        let mut got_xa = vec![0u8; ds.size.get() as usize];
        assert_eq!(vol.read_stream(sid, ds.size.get(), 0, &mut got_xa).unwrap(), xa1.len());
        assert_eq!(got_xa, xa1);
    }

    session
        .change(Edit::Attribute { len: xa2.len() as u64 }, |w, txn| {
            w.set_xattr(txn, dst, b"user.large", &xa2, 0)
        })
        .expect("replace large xattr");
    session
        .change(Edit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"src"))
        .expect("unlink src");
    session.sync().expect("sync 2");

    {
        let held = session.read();
        let vol = held.volume();
        let mut got_dst = vec![0u8; 4 * BS];
        let dst_ino = vol.inode(dst).unwrap().unwrap();
        assert_eq!(vol.read(&dst_ino, 0, &mut got_dst).unwrap(), 4 * BS);
        assert_eq!(&got_dst[0..BS], &src_data[0..BS]);
        assert_eq!(&got_dst[3 * BS..4 * BS], &src_data[2 * BS..3 * BS]);

        let attr = vol.xattr(dst, b"user.large").unwrap().unwrap();
        let (sid, ds) = attr.stream().expect("streamed");
        let mut got_xa = vec![0u8; ds.size.get() as usize];
        assert_eq!(vol.read_stream(sid, ds.size.get(), 0, &mut got_xa).unwrap(), xa2.len());
        assert_eq!(got_xa, xa2);
    }

    session
        .change(Edit::Attribute { len: 0 }, |w, txn| {
            w.remove_xattr(txn, dst, b"user.large")
        })
        .expect("remove large xattr");
    session
        .change(Edit::Unlink, |w, txn| w.unlink(txn, ROOT_DIR, b"dst"))
        .expect("unlink dst");
    session.sync().expect("sync 3");
}

#[test]
fn relocated_volume_key_extent_in_place_writeback_uses_extent_crypto_tweak() {
    use apfuse_core::jrec::{FEXT_CRYPTO_FLAG, JFileExtentKey, JFileExtentVal, JKey, RecType};
    use apfuse_core::le::U64;
    use apfuse_core::pod;
    use apfuse_fs::btree_write::Edit as TreeEdit;

    for onekey in [true, false] {
        let Some(mut image) = corpus("written.img") else {
            eprintln!("skipping: harness/corpus/written.img not built");
            return;
        };
        let mut marked = 0;
        for block in image.as_chunks_mut::<BS>().0 {
            if &block[32..36] != b"APSB" || !apfuse_core::checksum::verify(block) {
                continue;
            }
            let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block)
                .expect("a volume superblock");
            let flags = if onekey {
                (sb.fs_flags.get() & !fs_flag::UNENCRYPTED) | fs_flag::ONEKEY
            } else {
                sb.fs_flags.get() & !(fs_flag::UNENCRYPTED | fs_flag::ONEKEY)
            };
            sb.fs_flags = U64::new(flags);
            apfuse_core::checksum::seal(block);
            marked += 1;
        }
        assert!(marked > 0);

        let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
        let enclave = Arc::new(Enclave {
            dev: Arc::clone(&dev),
            made: Mutex::new(HashMap::new()),
        });
        let mut cx = Container::open(Arc::clone(&dev)).expect("open");
        cx.unlock_external(Arc::clone(&enclave) as Arc<dyn KeyedIo>);
        let cx = Arc::new(cx);
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let session = Session::open(cx, oid, None, false).expect("open session");

        let id = session
            .change(Edit::Namespace, |w, txn| {
                w.create(txn, ROOT_DIR, b"relocated", FILE)
            })
            .expect("create");
        let initial = vec![0x11u8; 2 * BS];
        session
            .change(Edit::Write { offset: 0, len: initial.len() }, |w, txn| {
                w.write_at(txn, id, 0, &initial)
            })
            .expect("initial write");
        session.sync().expect("sync initial");

        // Relocate the extent's tweak (crypto_id != phys) while keeping
        // FEXT_CRYPTO_FLAG set, as macOS defragmentation/relocation produces.
        let (stream, phys) = {
            let held = session.read();
            let vol = held.volume();
            let ino = vol.inode(id).unwrap().unwrap();
            let stream = ino.val().private_id;
            let mut found = None;
            vol.extents(stream, 0, |e| {
                if !e.is_hole() {
                    found = Some(e.phys);
                    return false;
                }
                true
            })
            .unwrap();
            (stream, found.expect("extent"))
        };
        let relocated_tweak = phys + 0x1000;
        enclave
            .write_volume_blocks(phys, relocated_tweak, &initial)
            .expect("re-encrypt initial under relocated tweak");
        session
            .change(Edit::Data, |w, txn| {
                let key = pod::as_bytes(&JFileExtentKey {
                    hdr: JKey::new(stream, RecType::FILE_EXTENT),
                    logical_addr: U64::new(0),
                })
                .to_vec();
                let val = pod::as_bytes(&JFileExtentVal {
                    len_and_flags: U64::new((2 * BS as u64) | ((FEXT_CRYPTO_FLAG as u64) << 56)),
                    phys_block_num: U64::new(phys),
                    crypto_id: U64::new(relocated_tweak),
                })
                .to_vec();
                w.edit_fs_tree(
                    txn,
                    &key,
                    TreeEdit::Put(&val),
                    apfuse_fs::keys::file_extent(stream, 0),
                )
            })
            .expect("update extent crypto_id");
        session.sync().expect("sync relocated extent");

        // In-place writeback at offset 0 must report tweak = relocated_tweak (not paddr).
        let t0 = session
            .writeback_target(id, 0, 2 * BS as u64, 2 * BS as u64)
            .expect("target 0");
        assert!(!t0.held, "relocated exclusive extent rewrites in place");
        assert_eq!(t0.crypto, 0);
        assert_eq!(t0.paddr, phys);
        assert_eq!(t0.tweak, relocated_tweak);

        // Mid-extent in-place writeback at block 1 must advance tweak by +1.
        let t1 = session
            .writeback_target(id, BS as u64, BS as u64, 2 * BS as u64)
            .expect("target 1");
        assert!(!t1.held);
        assert_eq!(t1.crypto, 0);
        assert_eq!(t1.paddr, phys + 1);
        assert_eq!(t1.tweak, relocated_tweak + 1);

        // Rewrite both blocks using target.tweak and verify full decryption round-trip.
        let updated: Vec<u8> = (0..(2 * BS)).map(|i| ((i * 13 + 7) % 251) as u8).collect();
        enclave
            .write_volume_blocks(t0.paddr, t0.tweak, &updated[..BS])
            .expect("write block 0");
        enclave
            .write_volume_blocks(t1.paddr, t1.tweak, &updated[BS..])
            .expect("write block 1");
        session
            .written(id, 0, 2, phys, (2 * BS) as u64)
            .expect("record_written");
        session.sync().expect("sync updated");

        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(id).unwrap().unwrap();
        let mut got = vec![0u8; 2 * BS];
        assert_eq!(vol.read(&ino, 0, &mut got).expect("read"), 2 * BS);
        assert_eq!(got, updated, "onekey={onekey}: decrypted data must match rewritten blocks");
    }
}
