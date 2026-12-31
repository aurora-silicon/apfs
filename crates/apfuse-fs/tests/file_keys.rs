// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Writing a volume that keeps a key for each file, as FileVault keeps a Data
//! volume on Apple silicon, through a stand-in for the Secure Enclave.
//!
//! A synthetic key on an explicitly keyed stream ciphers its data by key
//! and by DUN. Using the wrong key or DUN gives noise on readback. The
//! engine must keep the key in a crypto state record, name it in every
//! extent, number each block by its place in the file, read edges back
//! through the same key, and let the record go with the file's last name.
//! The volume's own nodes stay plain here, as the image they come from was
//! made; their encryption is the module's suites' business.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use apfuse_core::Error;
use apfuse_core::jrec::ino::ROOT_DIR;
use apfuse_core::volume::{fs_flag, incompat};
use apfuse_fs::device::{FileCrypto, KeyedIo, NewFileKey};
use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};
use apfuse_fs::ops::NewFile;
use apfuse_fs::session::{Edit, Session};
use apfuse_fs::write::VolumeWriter;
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
    /// Generation and class of the last key made under each id.
    made: Mutex<HashMap<u64, (u64, u32)>>,
    fail_next: AtomicBool,
    fail_second_block: AtomicBool,
}

impl Enclave {
    // Reopening needs only the wrapped record. A retry with the same id
    // gets different synthetic key bytes to expose use of a discarded key.
    fn check(&self, crypto: &FileCrypto<'_>) -> std::io::Result<u64> {
        let key = u64::from_le_bytes(crypto.wrapped_ekwk[..8].try_into().unwrap());
        let want = wrapped(key, crypto.protection_class);
        if crypto.wrapped_ekwk != want.wrapped_ekwk || crypto.wrapped_ek != want.wrapped_ek {
            return Err(std::io::Error::other("wrong wrapped key"));
        }
        if let Some(&(generation, class)) = self.made.lock().unwrap().get(&crypto.crypto_id) {
            assert_eq!(
                (key, crypto.protection_class),
                (crypto.crypto_id ^ (generation << 32), class)
            );
        }
        Ok(key)
    }
}

impl KeyedIo for Enclave {
    fn read_block(&self, paddr: u64, block_size: usize, buf: &mut [u8]) -> std::io::Result<()> {
        assert_eq!(
            buf.as_ptr() as usize % 4096,
            0,
            "keyed read buffer must be block-aligned"
        );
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
        assert_eq!(
            buf.as_ptr() as usize % 4096,
            0,
            "keyed volume read buffer must be block-aligned"
        );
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
        assert_eq!(
            buf.as_ptr() as usize % 4096,
            0,
            "keyed file read buffer must be block-aligned"
        );
        let key = self.check(&crypto)?;
        self.dev.read_at(paddr * block_size as u64, buf)?;
        cipher(key, dun, buf);
        Ok(())
    }
    fn makes_file_keys(&self) -> bool {
        true
    }
    fn new_file_key(&self, class: u32, crypto_id: u64) -> std::io::Result<NewFileKey> {
        if self.fail_next.swap(false, Ordering::Relaxed) {
            return Err(std::io::Error::other("key creation refused"));
        }
        let mut made = self.made.lock().unwrap();
        let entry = made.entry(crypto_id).or_insert((0, class));
        entry.0 += 1;
        Ok(wrapped(crypto_id ^ (entry.0 << 32), class))
    }
    fn write_file_blocks(
        &self,
        crypto: FileCrypto<'_>,
        paddr: u64,
        dun: u64,
        buf: &[u8],
    ) -> std::io::Result<()> {
        let key = self.check(&crypto)?;
        for (i, chunk) in buf.chunks(BS).enumerate() {
            if dun + i as u64 == 1 && self.fail_second_block.swap(false, Ordering::Relaxed) {
                return Err(std::io::Error::other("second block write refused"));
            }
            let mut block = chunk.to_vec();
            cipher(key, dun + i as u64, &mut block);
            self.dev.write_at((paddr + i as u64) * BS as u64, &block)?;
        }
        Ok(())
    }
}

fn formatted_with_quota(quota_blocks: u64) -> Arc<MemDevice> {
    let dev = Arc::new(MemDevice(Mutex::new(vec![0; 16 * 1024 * 1024])));
    format_container(
        dev.clone(),
        FormatOptions {
            initial_volume: Some(VolumeOptions {
                quota_blocks,
                ..VolumeOptions::new("FileKeys")
            }),
            ..FormatOptions::default()
        },
    )
    .expect("format in-memory fixture");
    dev
}

// Keep coverage on builders without the optional macOS corpus.
fn written_image() -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../harness/corpus/written.img");
    match std::fs::read(p) {
        Ok(image) => image,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Arc::try_unwrap(formatted_with_quota(0))
            .ok()
            .unwrap()
            .0
            .into_inner()
            .unwrap(),
        Err(e) => panic!("reading written.img: {e}"),
    }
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
    let mut image = written_image();
    assert!(mark_per_file(&mut image) > 0);
    let dev = Arc::new(MemDevice(Mutex::new(image))) as Arc<dyn Device>;
    let enclave = Arc::new(Enclave {
        dev: Arc::clone(&dev),
        made: Mutex::new(HashMap::new()),
        fail_next: AtomicBool::new(false),
        fail_second_block: AtomicBool::new(false),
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
    let mut image = written_image();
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
        let mut image = written_image();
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
            fail_next: AtomicBool::new(false),
            fail_second_block: AtomicBool::new(false),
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

fn mount_keys(dev: Arc<dyn Device>) -> (Session, Arc<Enclave>) {
    mount_keyed_view(dev, None)
}

fn mount_keyed_view(dev: Arc<dyn Device>, name: Option<&[u8]>) -> (Session, Arc<Enclave>) {
    let mut cx = Container::open(dev.clone()).unwrap();
    let enclave = Arc::new(Enclave {
        dev,
        made: Mutex::default(),
        fail_next: AtomicBool::new(false),
        fail_second_block: AtomicBool::new(false),
    });
    cx.unlock_external(enclave.clone());
    let oid = cx.volume_slots()[0].1;
    let snap = name.map(|n| apfuse_fs::snapshot::named(&cx, oid, n).unwrap().unwrap());
    let session = Session::open(Arc::new(cx), oid, snap.as_ref(), snap.is_some()).unwrap();
    (session, enclave)
}

fn synthetic_key_record(w: &VolumeWriter, enclave: &Enclave, id: u64, class: u32) -> Vec<u8> {
    use apfuse_core::jrec::JCryptoStateVal;

    let key = enclave.new_file_key(class, id).unwrap();
    JCryptoStateVal {
        refcnt: 1,
        major_version: 6,
        minor_version: 0,
        cpflags: 0,
        persistent_class: class,
        key_os_version: w.sb.meta_crypto.key_os_version.get(),
        key_revision: 1,
        wrapped_ekwk: &key.wrapped_ekwk,
        wrapped_ek: &key.wrapped_ek,
    }
    .encode()
    .unwrap()
}

// Seed an empty stream independently of the default create policy. Its
// descriptor owns one reference and each non-hole extent adds another.
fn seed_own_key(
    w: &mut VolumeWriter,
    txn: &mut apfuse_fs::txn::Transaction,
    enclave: &Enclave,
    name: &[u8],
) -> apfuse_core::Result<u64> {
    use apfuse_core::jrec::{JDstream, JDstreamIdVal, JKey, RecType};
    use apfuse_core::le::{U32, U64};
    use apfuse_core::pod::as_bytes;
    use apfuse_core::xfield::{XFieldWriter, ino_ext, xf_flag};
    use apfuse_fs::btree_write::Edit::Put;

    let id = w.create(txn, ROOT_DIR, name, FILE)?;
    let ino = w.reader(txn).inode(id)?.unwrap();
    let class = ino.val().default_protection_class;
    let record = synthetic_key_record(w, enclave, id, class);
    let stream = JDstream {
        default_crypto_id: U64::new(id),
        ..JDstream::default()
    };
    let stream_id = JDstreamIdVal {
        refcnt: U32::new(1),
    };
    let mut fields = XFieldWriter::new();
    fields.push(
        ino_ext::NAME,
        xf_flag::DO_NOT_COPY,
        ino.xfields().get(ino_ext::NAME).unwrap(),
    );
    fields.push(ino_ext::DSTREAM, xf_flag::SYSTEM_FIELD, as_bytes(&stream));
    let inode = ino.val().encode(&fields.finish());
    for (kind, val) in [
        (RecType::CRYPTO_STATE, record.as_slice()),
        (RecType::DSTREAM_ID, as_bytes(&stream_id)),
        (RecType::INODE, inode.as_slice()),
    ] {
        w.edit_fs_tree(
            txn,
            as_bytes(&JKey::new(id, kind)),
            Put(val),
            apfuse_fs::keys::fs_head(id, kind),
        )?;
    }
    Ok(id)
}

#[test]
fn own_key_rollback_reuses_id_with_a_fresh_key() {
    // Quota-limited creates run with rollback even after catalog changes.
    let dev = formatted_with_quota(2048);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev);
    let mut failed = 0;
    let edit = Edit::Create { attributes: 0 };
    let result = session.change(edit, |w, txn| {
        failed = seed_own_key(w, txn, &enclave, b"retry")?;
        Err::<(), _>(Error::NoSpace)
    });
    assert!(matches!(result, Err(Error::NoSpace)));
    assert_ne!(failed, 0);
    assert!(
        session
            .read()
            .volume()
            .lookup(ROOT_DIR, b"retry")
            .unwrap()
            .is_none()
    );
    assert!(session.read().volume().inode(failed).unwrap().is_none());
    assert!(matches!(
        session.read().volume().crypto_state(failed),
        Err(Error::NoMapping { .. })
    ));
    let id = session
        .change(edit, |w, txn| seed_own_key(w, txn, &enclave, b"retry"))
        .unwrap();
    assert_eq!(id, failed);
    let state = session.read().volume().crypto_state(id).unwrap();
    assert_eq!(state.wrapped_ekwk, wrapped(id ^ (2 << 32), 3).wrapped_ekwk);
    session
        .change(Edit::Write { offset: 0, len: BS }, |w, txn| {
            w.write_at(txn, id, 0, &[7; BS])
        })
        .unwrap();
    session.sync().unwrap();
}

#[test]
fn own_key_streams_survive_writeback_truncate_and_reopen() {
    check_streams(false);
}

#[test]
fn created_keys_survive_writeback_truncate_and_reopen() {
    check_streams(true);
}

fn check_streams(create_key: bool) {
    use apfuse_core::jrec::{CRYPTO_SW_ID, FEXT_CRYPTO_FLAG};
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev.clone());
    let create = |name: &[u8]| {
        if create_key {
            return keyed_file(&session, name);
        }
        session
            .change(Edit::Namespace, |w, txn| {
                seed_own_key(w, txn, &enclave, name)
            })
            .unwrap()
    };
    let id = create(b"direct");
    let cached = create(b"cached");
    session.sync().unwrap();
    for file in [id, cached] {
        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(file).unwrap().unwrap();
        assert_eq!(ino.size(), 0);
        assert_eq!(ino.val().default_protection_class, 3);
        if create_key {
            assert_ne!(
                ino.val().internal_flags & apfuse_core::jrec::inode_flag::PROT_CLASS_EXPLICIT,
                0,
                "per-file-keyed class C files must set PROT_CLASS_EXPLICIT"
            );
        }
        assert_eq!(vol.crypto_state(file).unwrap().protection_class, 3);
        assert_eq!(vol.dstream_refcount(file).unwrap(), 1);
        assert_eq!(ino.dstream().unwrap().default_crypto_id.get(), file);
        assert_eq!(vol.crypto_state(file).unwrap().refcnt, 1);
    }
    let bs = BS as u64;
    session
        .change(Edit::Write { offset: 0, len: BS }, |w, txn| {
            w.write_at(txn, id, 0, &[9; BS])
        })
        .unwrap();
    session.truncate(id, 0).unwrap();
    assert_eq!(session.read().volume().crypto_state(id).unwrap().refcnt, 1);
    session
        .change(
            Edit::Write {
                offset: 2 * bs,
                len: BS,
            },
            |w, txn| w.write_at(txn, id, 2 * bs, &[5; BS]),
        )
        .unwrap();
    session
        .change(Edit::Attribute { len: 2 * bs }, |w, txn| {
            w.set_xattr(txn, id, b"user.large", &[8; 2 * BS], 0)
        })
        .unwrap();
    assert!(matches!(
        session.change(Edit::Namespace, |w, txn| {
            w.clone_range(txn, id, 2 * bs, cached, 0, bs)
        }),
        Err(Error::Unsupported { .. })
    ));
    assert!(matches!(
        session.change(Edit::Namespace, |w, txn| {
            w.clone_file(txn, id, ROOT_DIR, b"clone")
        }),
        Err(Error::Unsupported { .. })
    ));

    let t = session
        .writeback_target(cached, 2 * bs, bs, 3 * bs)
        .unwrap();
    assert!(t.held);
    assert_eq!((t.crypto, t.tweak, t.count), (cached, 2, 1));
    let state = session.read().volume().crypto_state(cached).unwrap();
    enclave
        .write_file_blocks(
            FileCrypto {
                crypto_id: cached,
                protection_class: state.protection_class,
                wrapped_ekwk: &state.wrapped_ekwk,
                wrapped_ek: &state.wrapped_ek,
            },
            t.paddr,
            t.tweak,
            &[7; BS],
        )
        .unwrap();
    session
        .written(cached, t.first, t.count, t.paddr, 3 * bs)
        .unwrap();
    session.sync().unwrap();
    drop(session);
    drop(enclave);

    let (session, fresh) = mount_keys(dev);
    for (file, byte) in [(id, 5), (cached, 7)] {
        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(file).unwrap().unwrap();
        let mut out = vec![0; 3 * BS];
        assert_eq!(vol.read(&ino, 0, &mut out).unwrap(), out.len());
        assert!(out[..2 * BS].iter().all(|b| *b == 0));
        assert!(out[2 * BS..].iter().all(|b| *b == byte));
        let real: Vec<_> = vol
            .extent_map(file)
            .unwrap()
            .into_iter()
            .filter(|e| !e.is_hole())
            .collect();
        assert_eq!(real.len(), 1);
        assert_eq!(real[0].crypto_id, file);
        assert_eq!(real[0].flags & FEXT_CRYPTO_FLAG, 0);
        assert_eq!(vol.crypto_state(file).unwrap().refcnt, 2);
    }
    let attr = session
        .read()
        .volume()
        .xattr(id, b"user.large")
        .unwrap()
        .unwrap();
    assert_eq!(
        attr.stream().unwrap().1.default_crypto_id.get(),
        CRYPTO_SW_ID
    );
    assert!(fresh.made.lock().unwrap().is_empty());
    session.unlink(ROOT_DIR, b"direct").unwrap();
    session.unlink(ROOT_DIR, b"cached").unwrap();
    session.sync().unwrap();
    for file in [id, cached] {
        assert!(matches!(
            session.read().volume().crypto_state(file),
            Err(Error::NoMapping { .. })
        ));
    }
}

#[test]
fn keyed_orphan_recovery_keeps_the_last_reflink_alive() {
    use apfuse_fs::allocator::Allocator;

    const RUNS: u64 = 144;
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, _) = mount_keys(dev.clone());
    let id = session
        .change(Edit::CreateKeyed { attributes: 0 }, |w, t| {
            Ok(
                w.create_absent_with_file_key(t, ROOT_DIR, b"fragmented", FILE)?
                    .id,
            )
        })
        .unwrap();
    let survivor = session
        .change(Edit::Namespace, |w, t| {
            w.create(t, ROOT_DIR, b"survivor", FILE)
        })
        .unwrap();

    // Alternate data and holes to exceed one 128-step orphan batch.
    let bs = BS as u64;
    let last = 2 * (RUNS - 1) * bs;
    for i in 0..RUNS {
        let offset = 2 * i * bs;
        session
            .change(Edit::Write { offset, len: BS }, |w, t| {
                w.write_at(t, id, offset, &[i as u8 + 1; BS])
            })
            .unwrap();
    }
    session
        .change(Edit::Data, |w, t| {
            w.clone_range(t, id, last, survivor, last, bs)
        })
        .unwrap();
    session.sync().unwrap();
    let parked = session
        .change(Edit::Unlink, |w, t| {
            w.unlink_keeping(t, ROOT_DIR, b"fragmented", true)
        })
        .unwrap();
    assert_eq!(parked, Some(id));
    assert_eq!(session.reap_step(id).unwrap(), None);
    session.sync().unwrap();
    drop(session);

    // Reopen the intermediate checkpoint with no cached key material.
    Allocator::check_allocation(&Container::open(dev.clone()).unwrap()).unwrap();
    let (recovered, _) = mount_keys(dev.clone());
    {
        let held = recovered.read();
        let vol = held.volume();
        assert!(vol.lookup(ROOT_DIR, b"fragmented").unwrap().is_none());
        let inode = vol.inode(id).unwrap().unwrap();
        assert!(inode.size() > 0 && inode.size() <= last);
        let remaining = vol
            .extent_map(inode.val().private_id)
            .unwrap()
            .into_iter()
            .filter(|e| !e.is_hole())
            .count();
        assert!((1..RUNS as usize).contains(&remaining));
        // One stream descriptor and one surviving reflink also hold the key.
        assert_eq!(vol.crypto_state(id).unwrap().refcnt as usize, remaining + 2);
    }
    assert_eq!(recovered.reap_orphans().unwrap(), 1);
    assert_eq!(recovered.reap_orphans().unwrap(), 0);
    drop(recovered);
    let (cold, _) = mount_keys(dev.clone());
    {
        let held = cold.read();
        let vol = held.volume();
        assert!(vol.inode(id).unwrap().is_none());
        assert_eq!(vol.crypto_state(id).unwrap().refcnt, 1);
        let inode = vol.inode(survivor).unwrap().unwrap();
        let mut got = [0u8; BS];
        assert_eq!(vol.read(&inode, last, &mut got).unwrap(), BS);
        assert!(got.iter().all(|&byte| byte == RUNS as u8));
    }
    cold.unlink(ROOT_DIR, b"survivor").unwrap();
    cold.sync().unwrap();
    drop(cold);
    Allocator::check_allocation(&Container::open(dev.clone()).unwrap()).unwrap();
    let (final_view, _) = mount_keys(dev);
    assert!(matches!(
        final_view.read().volume().crypto_state(id),
        Err(Error::NoMapping { .. })
    ));
}

#[test]
fn unknown_incompat_never_admits_writes_or_orphan_reaping() {
    struct Probe {
        dev: Arc<MemDevice>,
        read_only: bool,
        writes: AtomicU64,
    }
    impl Device for Probe {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            self.dev.read_at(offset, buf)
        }
        fn write_at(&self, _: u64, _: &[u8]) -> std::io::Result<()> {
            self.writes.fetch_add(1, Ordering::Relaxed);
            Err(std::io::Error::other("unexpected write"))
        }
        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }
        fn size(&self) -> Option<u64> {
            self.dev.size()
        }
        fn is_read_only(&self) -> bool {
            self.read_only
        }
    }
    let dev = formatted_with_quota(0);
    let cx = Arc::new(Container::open(dev.clone()).unwrap());
    let oid = cx.volume_slots()[0].1;
    let session = Session::open(cx, oid, None, false).unwrap();
    session
        .change(Edit::Namespace, |w, txn| {
            w.create(txn, ROOT_DIR, b"held", FILE)
        })
        .unwrap();
    session
        .change(Edit::Unlink, |w, txn| {
            w.unlink_keeping(txn, ROOT_DIR, b"held", true)
        })
        .unwrap();
    session.sync().unwrap();
    drop(session);

    for unknown in [0x80u64, 1 << 63] {
        for block in dev.0.lock().unwrap().chunks_exact_mut(BS) {
            if &block[32..36] == b"APSB" && apfuse_core::checksum::verify(block) {
                let sb =
                    apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block).unwrap();
                sb.incompatible_features =
                    apfuse_core::le::U64::new(sb.incompatible_features.get() | unknown);
                apfuse_core::checksum::seal(block);
            }
        }
        for read_only in [false, true] {
            let probe = Arc::new(Probe {
                dev: dev.clone(),
                read_only,
                writes: AtomicU64::new(0),
            });
            let cx = Arc::new(Container::open(probe.clone()).unwrap());
            assert!(matches!(VolumeWriter::open(&cx, oid), Err(Error::ReadOnly)));
            let result = Session::open(cx, oid, None, read_only);
            assert!(matches!(
                result,
                Err(Error::Unsupported { bits, .. }) if bits & unknown == unknown
            ));
            assert_eq!(probe.writes.load(Ordering::Relaxed), 0);
        }
    }
}

/// Convert a formatted fixture into a hybrid per-file-key volume (`fs_flags 0x100`)
/// with an allocated physical key-upgrade rolling B-tree (`incompat 0x40`,
/// `o_subtype = 0x20`, fixed 8-byte key, 24-byte value) and populated extended
/// superblock tail bytes (`0x420..0x478`).
fn make_hybrid_key_upgrade_volume(dev: &Arc<MemDevice>) -> (u64, [u8; 0x58]) {
    use apfuse_core::btree::{BtreeInfo, BtreeInfoFixed, BtreeNodeHeader, NLoc, btnode, tree_flag};
    use apfuse_core::le::{U16, U32, U64};
    use apfuse_core::object::{ObjPhys, ObjType, Storage};

    let cx = Arc::new(Container::open(dev.clone()).unwrap());
    let oid = cx.volume_slots()[0].1;
    let mut txn = cx.begin().unwrap();
    let ku_paddr = txn.alloc(1).unwrap();
    let xid = txn.xid();
    let mut ku_block = txn.take_block();
    let hdr = BtreeNodeHeader {
        o: ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(ku_paddr as u64),
            xid: U64::new(xid),
            ty: U32::new(Storage::PHYSICAL | ObjType::BTREE.0),
            subtype: U32::new(ObjType::KEY_UPGRADE_TREE.0),
        },
        flags: U16::new(btnode::ROOT | btnode::LEAF | btnode::FIXED_KV_SIZE),
        level: U16::new(0),
        nkeys: U32::new(0),
        table_space: NLoc {
            off: U16::new(0),
            len: U16::new(32),
        },
        free_space: NLoc {
            off: U16::new(0),
            len: U16::new((BS - 56 - 32 - 40) as u16),
        },
        key_free_list: NLoc::default(),
        val_free_list: NLoc::default(),
    };
    ku_block[..56].copy_from_slice(apfuse_core::pod::as_bytes(&hdr));
    let info = BtreeInfo {
        fixed: BtreeInfoFixed {
            flags: U32::new(tree_flag::PHYSICAL),
            node_size: U32::new(BS as u32),
            key_size: U32::new(8),
            val_size: U32::new(24),
        },
        longest_key: U32::new(0),
        longest_val: U32::new(0),
        key_count: U64::new(0),
        node_count: U64::new(1),
    };
    ku_block[BS - 40..].copy_from_slice(apfuse_core::pod::as_bytes(&info));
    apfuse_core::checksum::seal(&mut ku_block);
    txn.stage(ku_paddr, ku_block).unwrap();
    let (_, cx) = txn.commit().unwrap();
    cx.record_clean_unmount().unwrap();

    let mut tail_sentinel = [0u8; 0x58];
    tail_sentinel[0x00..0x08].copy_from_slice(&xid.to_le_bytes()); // +0x420 doc_id_index_xid
    tail_sentinel[0x08..0x0c].copy_from_slice(&0x10u32.to_le_bytes()); // +0x428 doc_id_index_flags
    tail_sentinel[0x40..0x48].copy_from_slice(&xid.to_le_bytes()); // +0x460 last_fixup_xid
    tail_sentinel[0x48..0x50].copy_from_slice(&0x0cu64.to_le_bytes()); // +0x468 fixup_flags
    tail_sentinel[0x50..0x58].copy_from_slice(&0x400u64.to_le_bytes()); // +0x470 clonegroup_next_id

    let vol_sb_paddr = cx.resolve(cx.omap(), oid).unwrap() as usize;
    let mut image = dev.0.lock().unwrap();
    let block = &mut image[vol_sb_paddr * BS..(vol_sb_paddr + 1) * BS];
    let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block).unwrap();
    sb.incompatible_features = U64::new(sb.incompatible_features.get() | incompat::KEY_UPGRADE_TREE);
    sb.fs_flags = U64::new(
        (sb.fs_flags.get() & !fs_flag::CRYPTO_FLAGS) | fs_flag::HYBRID_PFK,
    );
    sb.key_upgrade_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
    sb.key_upgrade_tree_oid = U64::new(ku_paddr as u64);
    sb.fs_alloc_count = U64::new(sb.fs_alloc_count.get() + 1);
    block[0x420..0x420 + tail_sentinel.len()].copy_from_slice(&tail_sentinel);
    apfuse_core::checksum::seal(block);
    (ku_paddr as u64, tail_sentinel)
}

#[test]
fn key_upgrade_tree_incompat_0x40_mounts_rw_and_enforces_invariants() {
    use apfuse_core::jrec::{CRYPTO_SW_ID, FEXT_CRYPTO_FLAG, JKey, RecType, inode_flag};
    use apfuse_core::pod::as_bytes;
    use apfuse_fs::btree_write::Edit::Put;

    let dev = formatted_with_quota(0);
    let (ku_oid, tail_sentinel) = make_hybrid_key_upgrade_volume(&dev);
    let (session, enclave) = mount_keys(dev.clone());

    // 1. Ordinary VEK file creation and writes succeed and follow VEK extent rules.
    let vek_id = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"vek.bin", FILE)
        })
        .unwrap();
    let payload = vec![0x5au8; BS + 123];
    session
        .change(Edit::Write { offset: 0, len: payload.len() }, |w, txn| {
            w.write_at(txn, vek_id, 0, &payload)
        })
        .unwrap();

    // 2. Per-file-key (`own_keys`) file creation sets PROT_CLASS_EXPLICIT for class C.
    let pfk_id = keyed_file(&session, b"pfk.bin");
    session
        .change(Edit::Write { offset: 0, len: BS }, |w, txn| {
            w.write_at(txn, pfk_id, 0, &[0xa5u8; BS])
        })
        .unwrap();
    session.sync().unwrap();

    {
        let held = session.read();
        let vol = held.volume();
        let vek = vol.inode(vek_id).unwrap().unwrap();
        assert_eq!(vek.val().internal_flags & inode_flag::PROT_CLASS_EXPLICIT, 0);
        assert_eq!(vek.dstream().unwrap().default_crypto_id.get(), CRYPTO_SW_ID);
        let mut vek_extents = Vec::new();
        vol.extents(vek.val().private_id, 0, |e| {
            vek_extents.push(e);
            true
        })
        .unwrap();
        assert!(!vek_extents.is_empty());
        for e in vek_extents {
            assert_ne!(e.flags & FEXT_CRYPTO_FLAG, 0);
            assert_eq!(e.crypto_id, e.phys);
        }

        let pfk = vol.inode(pfk_id).unwrap().unwrap();
        assert_ne!(pfk.val().internal_flags & inode_flag::PROT_CLASS_EXPLICIT, 0);
        assert_eq!(pfk.dstream().unwrap().default_crypto_id.get(), pfk_id);
        let mut got = vec![0u8; BS];
        assert_eq!(vol.read(&pfk, 0, &mut got).unwrap(), BS);
        assert_eq!(got, vec![0xa5u8; BS]);
    }

    // 3. Snapshots on `incompat 0x40` volumes deep-copy the physical key-upgrade
    // tree onto the live volume while the snapshot retains the original root, and
    // deleting the snapshot reclaims the snapshot's copy cleanly.
    let alloc_before_snap = {
        let held = session.read();
        held.volume().superblock().fs_alloc_count.get()
    };
    let snap_xid = session.create_snapshot(b"snap").unwrap();
    let live_ku_after_snap = {
        let snaps = session.snapshots().unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].xid, snap_xid);
        let held = session.read();
        let vol = held.volume();
        let live_ku = vol.superblock().key_upgrade_tree_oid.get();
        assert_ne!(live_ku, ku_oid, "live volume must receive the deep-copied key-upgrade tree");
        let frozen_blk = vol.container().read_checked(snaps[0].sblock_oid as i64, apfuse_core::object::ObjType::FS).unwrap();
        let frozen_sb = apfuse_core::pod::read::<apfuse_core::volume::ApfsSuperblock>(&frozen_blk).unwrap();
        assert_eq!(frozen_sb.key_upgrade_tree_oid.get(), ku_oid, "snapshot must retain original key-upgrade tree");
        live_ku
    };
    session.delete_snapshot(b"snap").unwrap();
    assert!(session.snapshots().unwrap().is_empty());
    {
        let held = session.read();
        let vol = held.volume();
        assert_eq!(vol.superblock().key_upgrade_tree_oid.get(), live_ku_after_snap);
        // Deleting the only snapshot reclaims its key-upgrade tree and extentref tree;
        // the newly created empty snap_meta_tree / omap_snap_tree roots remain.
        assert!(vol.superblock().fs_alloc_count.get() <= alloc_before_snap + 2);
    }

    // 4. Mark an inode as actively undergoing key-upgrade rolling (`0x0080_0000`) and
    // verify mutating data/extent/delete/ResourceFork ops are refused while safe
    // namespace & unrelated xattr ops remain permitted.
    session
        .change(Edit::Attribute { len: 0 }, |w, txn| {
            let ino = w.reader(txn).inode(pfk_id)?.unwrap();
            let mut val = ino.val();
            val.internal_flags |= inode_flag::KEY_UPGRADE_IN_PROGRESS;
            let encoded = val.encode(ino.val().xfields);
            w.edit_fs_tree(
                txn,
                as_bytes(&JKey::new(pfk_id, RecType::INODE)),
                Put(&encoded),
                apfuse_fs::keys::fs_head(pfk_id, RecType::INODE),
            )
        })
        .unwrap();
    session.sync().unwrap();

    assert!(matches!(
        session.change(Edit::Write { offset: 0, len: 16 }, |w, txn| {
            w.write_at(txn, pfk_id, 0, &[1u8; 16])
        }),
        Err(Error::Unsupported { bits, .. }) if bits == inode_flag::KEY_UPGRADE_IN_PROGRESS
    ));
    assert!(matches!(
        session.writeback_target(pfk_id, 0, 1, BS as u64),
        Err(Error::Unsupported { bits, .. }) if bits == inode_flag::KEY_UPGRADE_IN_PROGRESS
    ));
    assert!(matches!(
        session.truncate(pfk_id, 0),
        Err(Error::Unsupported { bits, .. }) if bits == inode_flag::KEY_UPGRADE_IN_PROGRESS
    ));
    assert!(matches!(
        session.change(Edit::Write { offset: 0, len: BS }, |w, txn| {
            w.allocate(txn, pfk_id, 0, BS as u64, false)
        }),
        Err(Error::Unsupported { bits, .. }) if bits == inode_flag::KEY_UPGRADE_IN_PROGRESS
    ));
    assert!(matches!(
        session.change(Edit::Write { offset: 0, len: BS }, |w, txn| {
            w.zero_range(txn, pfk_id, 0, BS as u64, false)
        }),
        Err(Error::Unsupported { bits, .. }) if bits == inode_flag::KEY_UPGRADE_IN_PROGRESS
    ));
    assert!(matches!(
        session.change(Edit::Write { offset: 0, len: BS }, |w, txn| {
            w.punch_hole(txn, pfk_id, 0, BS as u64)
        }),
        Err(Error::Unsupported { bits, .. }) if bits == inode_flag::KEY_UPGRADE_IN_PROGRESS
    ));
    assert!(matches!(
        session.change(Edit::Namespace, |w, txn| {
            w.clone_range(txn, pfk_id, 0, vek_id, 0, BS as u64)
        }),
        Err(Error::Unsupported { bits, .. }) if bits == inode_flag::KEY_UPGRADE_IN_PROGRESS
    ));
    assert!(matches!(
        session.change(Edit::Namespace, |w, txn| {
            w.clone_range(txn, vek_id, 0, pfk_id, 0, BS as u64)
        }),
        Err(Error::Unsupported { bits, .. }) if bits == inode_flag::KEY_UPGRADE_IN_PROGRESS
    ));
    assert!(matches!(
        session.change(Edit::Attribute { len: 16 }, |w, txn| {
            w.set_xattr(txn, pfk_id, b"com.apple.ResourceFork", &[3u8; 16], 0)
        }),
        Err(Error::Unsupported { bits, .. }) if bits == inode_flag::KEY_UPGRADE_IN_PROGRESS
    ));
    assert!(matches!(
        session.change(Edit::Unlink, |w, txn| {
            w.unlink(txn, ROOT_DIR, b"pfk.bin")
        }),
        Err(Error::Unsupported { bits, .. }) if bits == inode_flag::KEY_UPGRADE_IN_PROGRESS
    ));
    assert!(matches!(
        session.change(Edit::Namespace, |w, txn| {
            w.rename(txn, ROOT_DIR, b"vek.bin", ROOT_DIR, b"pfk.bin")
        }),
        Err(Error::Unsupported { bits, .. }) if bits == inode_flag::KEY_UPGRADE_IN_PROGRESS
    ));

    // Safe operations on a rolling inode still succeed: rename (source), link,
    // unlink of a non-last link, and non-ResourceFork xattrs.
    session
        .change(Edit::Namespace, |w, txn| {
            w.link(txn, pfk_id, ROOT_DIR, b"pfk-alias.bin")
        })
        .unwrap();
    session
        .change(Edit::Unlink, |w, txn| {
            w.unlink(txn, ROOT_DIR, b"pfk-alias.bin")
        })
        .unwrap();
    session
        .change(Edit::Namespace, |w, txn| {
            w.rename(txn, ROOT_DIR, b"pfk.bin", ROOT_DIR, b"pfk-moved.bin")
        })
        .unwrap();
    session
        .change(Edit::Attribute { len: 4 }, |w, txn| {
            w.set_xattr(txn, pfk_id, b"user.note", b"safe", 0)
        })
        .unwrap();
    session.unmount().unwrap();
    drop((session, enclave));

    // 5. Cold reopen verifies extended superblock bytes `0x414..0x478` (including
    // `key_upgrade_tree_oid` and untouched `last_fixup_xid`) and allocation maps.
    let cx = Arc::new(Container::open(dev.clone()).unwrap());
    apfuse_fs::allocator::Allocator::check_allocation(&cx).unwrap();
    let oid = cx.volume_slots()[0].1;
    let sb_paddr = cx.resolve(cx.omap(), oid).unwrap() as usize;
    let image = dev.0.lock().unwrap();
    let sb_block = &image[sb_paddr * BS..(sb_paddr + 1) * BS];
    let sb = apfuse_core::pod::read::<apfuse_core::volume::ApfsSuperblock>(sb_block).unwrap();
    assert!(sb.has_key_upgrade_tree());
    assert!(sb.is_hybrid_pfk());
    assert_eq!(sb.key_upgrade_tree_oid.get(), live_ku_after_snap);
    assert_eq!(&sb_block[0x420..0x420 + tail_sentinel.len()], &tail_sentinel);
}

#[test]
fn key_upgrade_tree_snapshots_deep_copy_multilevel_reclaim_and_refuse_aliasing() {
    use apfuse_core::btree::{BtreeInfo, BtreeInfoFixed, Node, tree_flag};
    use apfuse_core::btree_build::{Layout, NodeSpec, build};
    use apfuse_core::le::{U32, U64};
    use apfuse_core::object::{ObjPhys, ObjType, Storage};
    use std::collections::BTreeSet;

    // Build a 3-node (depth 1: root index + 2 leaves) physical KEY_UPGRADE_TREE
    // holding real 8-byte key / 24-byte value rolling entries.
    let dev = formatted_with_quota(0);
    let (old_empty_ku, _tail) = make_hybrid_key_upgrade_volume(&dev);

    let rec0_key = 0x100u64.to_le_bytes();
    let mut rec0_val = [0u8; 24];
    rec0_val[8..16].copy_from_slice(&4096u64.to_le_bytes());
    let rec1_key = 0x200u64.to_le_bytes();
    let mut rec1_val = [0u8; 24];
    rec1_val[4..8].copy_from_slice(&4u32.to_le_bytes());
    rec1_val[16..24].copy_from_slice(&8192u64.to_le_bytes());

    let (vol_oid, ku0_root, ku0_leaves) = {
        let cx = Arc::new(Container::open(dev.clone()).unwrap());
        let oid = cx.volume_slots()[0].1;
        let mut txn = cx.begin().unwrap();
        let xid = txn.xid();
        let leaf0 = txn.alloc(1).unwrap();
        let leaf1 = txn.alloc(1).unwrap();
        let root = txn.alloc(1).unwrap();

        let make_leaf = |paddr: i64, k: &[u8; 8], v: &[u8; 24], blk: &mut [u8]| {
            let spec = NodeSpec {
                oid: paddr as u64,
                xid,
                storage: Storage::PHYSICAL,
                subtype: ObjType::KEY_UPGRADE_TREE,
                level: 0,
                is_root: false,
                is_leaf: true,
                hashed: false,
                noheader: false,
                layout: Layout::Fixed {
                    key_size: 8,
                    val_size: 24,
                },
            };
            build(blk, &spec, [(k.as_slice(), v.as_slice())].into_iter(), None).unwrap();
            apfuse_core::checksum::seal(blk);
        };

        let mut b0 = txn.take_block();
        make_leaf(leaf0, &rec0_key, &rec0_val, &mut b0);
        txn.stage(leaf0, b0).unwrap();

        let mut b1 = txn.take_block();
        make_leaf(leaf1, &rec1_key, &rec1_val, &mut b1);
        txn.stage(leaf1, b1).unwrap();

        let mut br = txn.take_block();
        let info = BtreeInfo {
            fixed: BtreeInfoFixed {
                flags: U32::new(tree_flag::PHYSICAL),
                node_size: U32::new(BS as u32),
                key_size: U32::new(8),
                val_size: U32::new(24),
            },
            longest_key: U32::new(8),
            longest_val: U32::new(24),
            key_count: U64::new(2),
            node_count: U64::new(3),
        };
        let c0 = (leaf0 as u64).to_le_bytes();
        let c1 = (leaf1 as u64).to_le_bytes();
        let rspec = NodeSpec {
            oid: root as u64,
            xid,
            storage: Storage::PHYSICAL,
            subtype: ObjType::KEY_UPGRADE_TREE,
            level: 1,
            is_root: true,
            is_leaf: false,
            hashed: false,
            noheader: false,
            layout: Layout::Fixed {
                key_size: 8,
                val_size: 24,
            },
        };
        build(
            &mut br,
            &rspec,
            [
                (rec0_key.as_slice(), c0.as_slice()),
                (rec1_key.as_slice(), c1.as_slice()),
            ]
            .into_iter(),
            Some(&info),
        )
        .unwrap();
        apfuse_core::checksum::seal(&mut br);
        txn.stage(root, br).unwrap();
        txn.free_owned(old_empty_ku as i64, 1, oid).unwrap();
        let (_, cx) = txn.commit().unwrap();
        cx.record_clean_unmount().unwrap();

        let sb_paddr = cx.resolve(cx.omap(), oid).unwrap() as usize;
        let mut image = dev.0.lock().unwrap();
        let sb_blk = &mut image[sb_paddr * BS..(sb_paddr + 1) * BS];
        let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(sb_blk).unwrap();
        sb.key_upgrade_tree_oid = U64::new(root as u64);
        // Replaced 1 empty block with 3 nodes (+2 net).
        sb.fs_alloc_count = U64::new(sb.fs_alloc_count.get() + 2);
        apfuse_core::checksum::seal(sb_blk);
        (oid, root as u64, [leaf0 as u64, leaf1 as u64])
    };

    // Helper: walk a 3-node physical KEY_UPGRADE_TREE and verify identities,
    // checksums, and exact leaf records.
    let verify_ku_tree = |cx: &Container, root: u64, expected_xid: Option<u64>| -> Vec<u64> {
        let rblk = cx.read_checked(root as i64, ObjType::BTREE).unwrap();
        let rhdr = apfuse_core::pod::read::<ObjPhys>(&rblk).unwrap();
        assert_eq!(rhdr.oid.get(), root);
        assert_eq!(rhdr.subkind(), ObjType::KEY_UPGRADE_TREE);
        if let Some(x) = expected_xid {
            assert_eq!(rhdr.xid.get(), x);
        }
        let rnode = Node::new(&rblk, 8, 24).unwrap();
        assert!(!rnode.is_leaf());
        assert_eq!(rnode.len(), 2);
        let c0 = rnode.child(0).unwrap();
        let c1 = rnode.child(1).unwrap();
        let mut leaves = Vec::new();
        for (child, (ek, ev)) in [(c0, (&rec0_key, &rec0_val)), (c1, (&rec1_key, &rec1_val))] {
            let lblk = cx.read_checked(child as i64, ObjType::BTREE_NODE).unwrap();
            let lhdr = apfuse_core::pod::read::<ObjPhys>(&lblk).unwrap();
            assert_eq!(lhdr.oid.get(), child);
            assert_eq!(lhdr.subkind(), ObjType::KEY_UPGRADE_TREE);
            if let Some(x) = expected_xid {
                assert_eq!(lhdr.xid.get(), x);
            }
            let lnode = Node::new(&lblk, 8, 24).unwrap();
            assert!(lnode.is_leaf());
            assert_eq!(lnode.len(), 1);
            let (k, v) = lnode.entry(0).unwrap();
            assert_eq!(k, ek.as_slice());
            assert_eq!(v, ev.as_slice());
            leaves.push(child);
        }
        vec![root, leaves[0], leaves[1]]
    };

    let (session, enclave) = mount_keys(dev.clone());

    // Create encrypted file, take s1, overwrite it, take s2.
    let fid = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"data.bin", FILE)
        })
        .unwrap();
    session
        .change(Edit::Write { offset: 0, len: 6 }, |w, txn| {
            w.write_at(txn, fid, 0, b"first!")
        })
        .unwrap();
    session.sync().unwrap();

    let s1_xid = session.create_snapshot(b"s1").unwrap();
    session
        .change(Edit::Write { offset: 0, len: 6 }, |w, txn| {
            w.write_at(txn, fid, 0, b"second")
        })
        .unwrap();
    session.sync().unwrap();

    let s2_xid = session.create_snapshot(b"s2").unwrap();

    // Verify s1 kept ku0, s2 kept ku1, live has ku2 — 9 completely disjoint
    // physical blocks with identical records, and mounting s1 sees "first!".
    let (ku0_nodes, ku1_nodes, ku2_nodes, s1_sblock, s2_sblock) = {
        let snaps = session.snapshots().unwrap();
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].xid, s1_xid);
        assert_eq!(snaps[1].xid, s2_xid);

        let held = session.read();
        let vol = held.volume();
        let cx = vol.container();

        let sb1_blk = cx.read_checked(snaps[0].sblock_oid as i64, ObjType::FS).unwrap();
        let sb1 = apfuse_core::pod::read::<apfuse_core::volume::ApfsSuperblock>(&sb1_blk).unwrap();
        let sb2_blk = cx.read_checked(snaps[1].sblock_oid as i64, ObjType::FS).unwrap();
        let sb2 = apfuse_core::pod::read::<apfuse_core::volume::ApfsSuperblock>(&sb2_blk).unwrap();
        let live_ku = vol.superblock().key_upgrade_tree_oid.get();

        assert_eq!(sb1.key_upgrade_tree_oid.get(), ku0_root);
        let n0 = verify_ku_tree(cx, sb1.key_upgrade_tree_oid.get(), None);
        assert_eq!(n0, vec![ku0_root, ku0_leaves[0], ku0_leaves[1]]);
        let n1 = verify_ku_tree(cx, sb2.key_upgrade_tree_oid.get(), Some(s1_xid));
        let n2 = verify_ku_tree(cx, live_ku, Some(s2_xid));

        let all_nodes: BTreeSet<u64> = n0.iter().chain(&n1).chain(&n2).copied().collect();
        assert_eq!(all_nodes.len(), 9, "every snapshot and live tree must own disjoint physical blocks");

        // Snapshot mount still decrypts pre-overwrite content.
        let s1_vol = apfuse_fs::Volume::mount_snapshot(
            apfuse_fs::container::CxRef::borrowed(cx),
            vol_oid,
            snaps[0].sblock_oid,
            s1_xid,
        )
        .unwrap();
        let s1_ino = s1_vol.inode(fid).unwrap().unwrap();
        let mut buf = [0u8; 6];
        assert_eq!(s1_vol.read(&s1_ino, 0, &mut buf).unwrap(), 6);
        assert_eq!(&buf, b"first!");

        (n0, n1, n2, snaps[0].sblock_oid, snaps[1].sblock_oid)
    };

    // Delete oldest snapshot (s1), then remaining snapshot (s2); verify live tree
    // survives and every snapshot KU block is reclaimed cleanly.
    let alloc_with_two = session.read().volume().superblock().fs_alloc_count.get();
    session.delete_snapshot(b"s1").unwrap();
    let alloc_with_one = session.read().volume().superblock().fs_alloc_count.get();
    assert!(
        alloc_with_one <= alloc_with_two.saturating_sub(3),
        "deleting s1 must reclaim its 3-node key-upgrade tree"
    );
    {
        let held = session.read();
        let vol = held.volume();
        let cx = vol.container();
        verify_ku_tree(cx, ku1_nodes[0], Some(s1_xid));
        verify_ku_tree(cx, ku2_nodes[0], Some(s2_xid));
    }

    session.delete_snapshot(b"s2").unwrap();
    let alloc_with_none = session.read().volume().superblock().fs_alloc_count.get();
    assert!(
        alloc_with_none <= alloc_with_one.saturating_sub(3),
        "deleting s2 must reclaim its 3-node key-upgrade tree"
    );
    session.unmount().unwrap();
    drop((session, enclave));

    let cx = Arc::new(Container::open(dev.clone()).unwrap());
    apfuse_fs::allocator::Allocator::check_allocation(&cx).unwrap();
    let live_sb = apfuse_fs::Volume::superblock_in_slot(&cx, 0).unwrap();
    verify_ku_tree(&cx, live_sb.key_upgrade_tree_oid.get(), Some(s2_xid));
    let _ = (ku0_nodes, s1_sblock, s2_sblock);

    // Adversarial aliasing check (root alias AND internal child alias): create a
    // snapshot, corrupt its frozen superblock or its tree root so it shares a node
    // with the live tree, and verify `delete_snapshot` refuses without freeing
    // any live block.
    let (session, enclave) = mount_keys(dev.clone());
    let bad_xid = session.create_snapshot(b"aliased").unwrap();
    let (bad_sblock, orig_snap_ku, live_ku) = {
        let snaps = session.snapshots().unwrap();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].xid, bad_xid);
        let held = session.read();
        let vol = held.volume();
        let sblk = vol
            .container()
            .read_checked(snaps[0].sblock_oid as i64, ObjType::FS)
            .unwrap();
        let ssb = apfuse_core::pod::read::<apfuse_core::volume::ApfsSuperblock>(&sblk).unwrap();
        (
            snaps[0].sblock_oid,
            ssb.key_upgrade_tree_oid.get(),
            vol.superblock().key_upgrade_tree_oid.get(),
        )
    };
    session.unmount().unwrap();
    drop((session, enclave));

    // (a) Direct root aliasing on the snapshot superblock.
    {
        let mut image = dev.0.lock().unwrap();
        let blk = &mut image[bad_sblock as usize * BS..(bad_sblock as usize + 1) * BS];
        let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(blk).unwrap();
        sb.key_upgrade_tree_oid = U64::new(live_ku);
        apfuse_core::checksum::seal(blk);
    }
    {
        let (session, enclave) = mount_keys(dev.clone());
        let err = session.delete_snapshot(b"aliased").unwrap_err();
        assert_eq!(err, Error::Malformed("snapshot shares key-upgrade tree node"));
        {
            let held = session.read();
            let vol = held.volume();
            verify_ku_tree(vol.container(), live_ku, Some(bad_xid));
        }
        session.unmount().unwrap();
        drop((session, enclave));
    }

    // (b) Internal child-node aliasing: restore snapshot superblock root, then
    // point child 0 of the snapshot's index root at child 0 of the live tree.
    let live_child0 = {
        let cx = Arc::new(Container::open(dev.clone()).unwrap());
        let rblk = cx.read_checked(live_ku as i64, ObjType::BTREE).unwrap();
        Node::new(&rblk, 8, 24).unwrap().child(0).unwrap()
    };
    {
        let mut image = dev.0.lock().unwrap();
        let blk = &mut image[bad_sblock as usize * BS..(bad_sblock as usize + 1) * BS];
        let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(blk).unwrap();
        sb.key_upgrade_tree_oid = U64::new(orig_snap_ku);
        apfuse_core::checksum::seal(blk);

        let rblk = &mut image[orig_snap_ku as usize * BS..(orig_snap_ku as usize + 1) * BS];
        let range = Node::new(rblk, 8, 24).unwrap().value_range(0).unwrap();
        rblk[range].copy_from_slice(&live_child0.to_le_bytes());
        apfuse_core::checksum::seal(rblk);
    }
    {
        let (session, enclave) = mount_keys(dev.clone());
        let err = session.delete_snapshot(b"aliased").unwrap_err();
        assert_eq!(err, Error::Malformed("snapshot shares key-upgrade tree node"));
        {
            let held = session.read();
            let vol = held.volume();
            verify_ku_tree(vol.container(), live_ku, Some(bad_xid));
        }

        // Overlapping index child value slots: two distinct non-zero child
        // pointers whose 8-byte value slots overlap inside the root node must
        // be rejected before deep-copy can clobber one pointer with the other.
        let live_ku = {
            let held = session.read();
            held.volume().superblock().key_upgrade_tree_oid.get()
        };
        session.unmount().unwrap();
        drop((session, enclave));
        {
            let mut image = dev.0.lock().unwrap();
            let blk = &mut image[live_ku as usize * BS..(live_ku as usize + 1) * BS];
            // Fixed TOC starts right after the 56-byte BtreeNodeHeader; each
            // entry is a 4-byte KvOff { k: U16, v: U16 }. Shift entry 1's
            // value offset to overlap entry 0's 8-byte child slot by 4 bytes
            // (both remain non-zero valid 8-byte ranges inside the node).
            let v0 = u16::from_le_bytes([blk[56 + 2], blk[56 + 3]]);
            let overlap_v = v0 + 4;
            blk[56 + 4 + 2..56 + 4 + 4].copy_from_slice(&overlap_v.to_le_bytes());
            apfuse_core::checksum::seal(blk);
        }
        let (session, enclave) = mount_keys(dev.clone());
        assert_eq!(
            session.create_snapshot(b"overlap").unwrap_err(),
            Error::Malformed("overlapping key-upgrade index child slots")
        );
        assert!(!session.is_broken());
        session.unmount().unwrap();
        drop((session, enclave));
    }

    // ENOSPC rollback check: fill a small hybrid `incompat 0x40` volume until
    // `create_snapshot` cannot fit the key-upgrade deep-copy, and verify the
    // session stays unbroken with `key_upgrade_tree_oid` unchanged.
    let tiny = formatted_with_quota(0);
    let (tiny_ku, _) = make_hybrid_key_upgrade_volume(&tiny);
    let (session, enclave) = mount_keys(tiny.clone());
    let filler = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            w.create(txn, ROOT_DIR, b"fill.bin", FILE)
        })
        .unwrap();
    let chunk = vec![0x77u8; 64 * 1024];
    let mut off = 0u64;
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
    let small = vec![0x88u8; BS];
    while session
        .change(
            Edit::Write {
                offset: off,
                len: small.len(),
            },
            |w, txn| w.write_at(txn, filler, off, &small),
        )
        .is_ok()
    {
        off += small.len() as u64;
    }
    session.sync().unwrap();

    let err = session.create_snapshot(b"no-room").unwrap_err();
    assert_eq!(err, Error::NoSpace);
    assert!(!session.is_broken());
    assert!(session.snapshots().unwrap().is_empty());
    assert_eq!(
        session.read().volume().superblock().key_upgrade_tree_oid.get(),
        tiny_ku
    );
    session.unmount().unwrap();
    drop((session, enclave));
    let cx = Arc::new(Container::open(tiny).unwrap());
    apfuse_fs::allocator::Allocator::check_allocation(&cx).unwrap();
}

#[test]
fn malformed_key_upgrade_tree_superblocks_are_refused() {
    use apfuse_core::le::U64;

    // 1. `incompat 0x40` without `fs_flags 0x100` (unencrypted, as `set-incompat40.py` produces):
    // read-only open still works, while writable open and VolumeWriter refuse.
    let dev = formatted_with_quota(0);
    let _ = make_hybrid_key_upgrade_volume(&dev);
    edit_superblocks(
        &dev,
        |_| true,
        |sb| {
            sb.fs_flags = U64::new((sb.fs_flags.get() & !fs_flag::CRYPTO_FLAGS) | fs_flag::UNENCRYPTED);
        },
    );
    let cx = Arc::new(Container::open(dev.clone()).unwrap());
    let oid = cx.volume_slots()[0].1;
    assert!(Session::open(cx.clone(), oid, None, true).is_ok());
    assert!(matches!(
        Session::open(cx.clone(), oid, None, false),
        Err(Error::Unsupported {
            feature: "writing a volume with an unsupported key-upgrade layout",
            ..
        })
    ));
    assert!(matches!(
        VolumeWriter::open(&cx, oid),
        Err(Error::Malformed("invalid key-upgrade tree layout"))
    ));

    // 2. `incompat 0x40` with zero `key_upgrade_tree_oid`.
    let dev = formatted_with_quota(0);
    let _ = make_hybrid_key_upgrade_volume(&dev);
    edit_superblocks(&dev, |_| true, |sb| sb.key_upgrade_tree_oid = U64::new(0));
    let mut cx = Container::open(dev.clone()).unwrap();
    cx.unlock_external(Arc::new(Enclave {
        dev: dev.clone(),
        made: Mutex::default(),
        fail_next: AtomicBool::new(false),
        fail_second_block: AtomicBool::new(false),
    }));
    let cx = Arc::new(cx);
    let oid = cx.volume_slots()[0].1;
    assert!(Session::open(cx.clone(), oid, None, true).is_ok());
    assert!(matches!(
        Session::open(cx.clone(), oid, None, false),
        Err(Error::Unsupported {
            feature: "writing a volume with an unsupported key-upgrade layout",
            ..
        })
    ));
    assert!(matches!(
        VolumeWriter::open(&cx, oid),
        Err(Error::Malformed("invalid key-upgrade tree layout"))
    ));

    // 3. `fs_flags 0x100` without `incompat 0x40` (and without compact `rocompat 0x2`).
    let dev = formatted_with_quota(0);
    let _ = make_hybrid_key_upgrade_volume(&dev);
    edit_superblocks(
        &dev,
        |_| true,
        |sb| {
            sb.incompatible_features =
                U64::new(sb.incompatible_features.get() & !incompat::KEY_UPGRADE_TREE);
            sb.key_upgrade_tree_oid = U64::new(0);
        },
    );
    let mut cx = Container::open(dev.clone()).unwrap();
    cx.unlock_external(Arc::new(Enclave {
        dev: dev.clone(),
        made: Mutex::default(),
        fail_next: AtomicBool::new(false),
        fail_second_block: AtomicBool::new(false),
    }));
    let cx = Arc::new(cx);
    let oid = cx.volume_slots()[0].1;
    assert!(Session::open(cx.clone(), oid, None, true).is_ok());
    assert!(matches!(
        Session::open(cx.clone(), oid, None, false),
        Err(Error::Unsupported {
            feature: "writing a volume with an unsupported key-upgrade layout",
            ..
        })
    ));
    assert!(matches!(
        VolumeWriter::open(&cx, oid),
        Err(Error::Malformed("invalid key-upgrade tree layout"))
    ));

    // 4. Valid `0x40` superblock pointing at a B-tree with wrong subtype.
    let dev = formatted_with_quota(0);
    let (ku_oid, _) = make_hybrid_key_upgrade_volume(&dev);
    {
        let mut image = dev.0.lock().unwrap();
        let blk = &mut image[ku_oid as usize * BS..(ku_oid as usize + 1) * BS];
        let hdr = apfuse_core::pod::read_mut::<apfuse_core::object::ObjPhys>(blk).unwrap();
        hdr.subtype = apfuse_core::le::U32::new(apfuse_core::object::ObjType::SNAPMETATREE.0);
        apfuse_core::checksum::seal(blk);
    }
    let mut cx = Container::open(dev.clone()).unwrap();
    cx.unlock_external(Arc::new(Enclave {
        dev: dev.clone(),
        made: Mutex::default(),
        fail_next: AtomicBool::new(false),
        fail_second_block: AtomicBool::new(false),
    }));
    let cx = Arc::new(cx);
    let oid = cx.volume_slots()[0].1;
    assert!(Session::open(cx.clone(), oid, None, true).is_ok());
    assert!(matches!(
        VolumeWriter::open(&cx, oid),
        Err(Error::Malformed("invalid key-upgrade tree header"))
    ));

    // 5. Valid `0x40` superblock pointing at a key-upgrade root missing `BTNODE_ROOT`.
    let dev = formatted_with_quota(0);
    let (ku_oid, _) = make_hybrid_key_upgrade_volume(&dev);
    {
        let mut image = dev.0.lock().unwrap();
        let blk = &mut image[ku_oid as usize * BS..(ku_oid as usize + 1) * BS];
        let flags = u16::from_le_bytes([blk[32], blk[33]]) & !apfuse_core::btree::btnode::ROOT;
        blk[32..34].copy_from_slice(&flags.to_le_bytes());
        apfuse_core::checksum::seal(blk);
    }
    let mut cx = Container::open(dev.clone()).unwrap();
    cx.unlock_external(Arc::new(Enclave {
        dev: dev.clone(),
        made: Mutex::default(),
        fail_next: AtomicBool::new(false),
        fail_second_block: AtomicBool::new(false),
    }));
    let cx = Arc::new(cx);
    let oid = cx.volume_slots()[0].1;
    assert!(Session::open(cx.clone(), oid, None, true).is_ok());
    assert!(matches!(
        VolumeWriter::open(&cx, oid),
        Err(Error::Malformed("invalid key-upgrade tree layout"))
    ));
}

#[test]
fn invalid_destination_preserves_pending_keyed_write() {
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, _) = mount_keys(dev.clone());
    let file = keyed_file(&session, b"source");
    let parent = keyed_file(&session, b"regular");
    session.sync().unwrap();
    let data = [0x5b; BS];
    write_keyed(&session, file, 0, &data).unwrap();

    for (dir, error) in [(parent, Error::NotDir), (parent + 1, Error::NotFound)] {
        let moved = session.change(Edit::Namespace, |w, txn| {
            w.rename(txn, ROOT_DIR, b"source", dir, b"dest")
        });
        assert!(
            !session.is_broken(),
            "rename returned {moved:?}, session broken"
        );
        assert_eq!(moved, Err(error));
        assert_eq!(
            session.change(Edit::Namespace, |w, txn| w.link(txn, file, dir, b"link")),
            Err(error)
        );
        assert_eq!(
            session.change(Edit::Namespace, |w, txn| w.create(txn, dir, b"new", FILE)),
            Err(error)
        );
        check_keyed_bytes(&session, file, &data);
    }

    session.sync().unwrap();
    drop(session);
    let (cold, _) = mount_keys(dev);
    check_keyed_bytes(&cold, file, &data);
    let held = cold.read();
    let vol = held.volume();
    assert_eq!(
        vol.lookup(ROOT_DIR, b"source").unwrap().unwrap().file_id(),
        file
    );
    assert_eq!(
        vol.inode(file).unwrap().unwrap().val().nchildren_or_nlink,
        1
    );
}

#[test]
fn invalid_destination_precedes_key_creation() {
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev);
    let parent = keyed_file(&session, b"regular");
    for (dir, error) in [(parent, Error::NotDir), (parent + 1, Error::NotFound)] {
        let result = session.change(Edit::CreateKeyed { attributes: 0 }, |w, txn| {
            w.create_absent_with_file_key(txn, dir, b"child", FILE)
                .map(|i| i.id)
        });
        assert_eq!(
            enclave.made.lock().unwrap().len(),
            1,
            "create returned {result:?}"
        );
        assert_eq!(result, Err(error));
    }
    // The first unused ID was also the missing directory above.
    assert_eq!(keyed_file(&session, b"retry"), parent + 1);
    session.sync().unwrap();
}

#[test]
fn invalid_destination_cannot_become_its_own_parent() {
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, _) = mount_keys(dev.clone());
    let dir = NewFile {
        mode: 0o040755,
        ..FILE
    };
    let next = session.read().volume().superblock().next_obj_id.get();
    let result = session.change(Edit::Namespace, |w, txn| w.create(txn, next, b"loop", dir));
    session.sync().unwrap();
    drop(session);

    let (cold, _) = mount_keys(dev);
    assert!(
        cold.read().volume().inode(next).unwrap().is_none(),
        "self-parent persisted: {result:?}"
    );
    assert_eq!(result, Err(Error::NotFound));
    // A directory created earlier in the same transaction is a valid parent.
    cold.change(Edit::Namespace, |w, txn| {
        let parent = w.create(txn, ROOT_DIR, b"valid", dir)?;
        assert_eq!(parent, next);
        w.create(txn, parent, b"child", FILE)
    })
    .unwrap();
    cold.sync().unwrap();
}

#[test]
fn invalid_destination_must_not_alias_root() {
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, _) = mount_keys(dev);
    let alias = ROOT_DIR | (apfuse_core::jrec::OBJ_ID_MASK + 1);
    let result = session.change(Edit::Namespace, |w, txn| {
        w.create(txn, alias, b"unexpected", FILE)
    });
    assert_eq!(result, Err(Error::NotFound));
    assert!(
        session
            .read()
            .volume()
            .lookup(ROOT_DIR, b"unexpected")
            .unwrap()
            .is_none()
    );
}

#[test]
fn keyed_create_rolls_back_both_before_and_after_mint() {
    for quota in [0, 2048] {
        for pending in [false, true] {
            let dev = formatted_with_quota(quota);
            assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
            let (session, enclave) = mount_keys(dev.clone());
            let edit = Edit::CreateKeyed { attributes: 0 };
            let before = pending.then(|| {
                session
                    .change(Edit::Namespace, |w, txn| {
                        w.create(txn, ROOT_DIR, b"prior", FILE)
                    })
                    .unwrap()
            });
            let mut expected = 0;
            enclave.fail_next.store(true, Ordering::Relaxed);
            let create = session.change(edit, |w, txn| {
                expected = w.sb.next_obj_id.get();
                w.create_absent_with_file_key(txn, ROOT_DIR, b"keyed", FILE)
            });
            assert!(matches!(create, Err(Error::Io)));
            assert_ne!(expected, 0);
            assert!(enclave.made.lock().unwrap().is_empty());
            assert!(
                session
                    .read()
                    .volume()
                    .lookup(ROOT_DIR, b"keyed")
                    .unwrap()
                    .is_none()
            );
            let create = session.change(edit, |w, txn| {
                let ino = w.create_absent_with_file_key(txn, ROOT_DIR, b"keyed", FILE)?;
                assert_eq!(ino.id, expected);
                assert_eq!(w.sb.next_obj_id.get(), expected + 1);
                assert_eq!(ino.dstream().unwrap().default_crypto_id.get(), ino.id);
                Err::<(), _>(Error::NoSpace)
            });
            assert!(matches!(create, Err(Error::NoSpace)));
            {
                let held = session.read();
                let vol = held.volume();
                if let Some(prior) = before {
                    assert!(vol.inode(prior).unwrap().is_some());
                }
                assert!(vol.inode(expected).unwrap().is_none());
                assert!(vol.lookup(ROOT_DIR, b"keyed").unwrap().is_none());
                assert!(matches!(
                    vol.crypto_state(expected),
                    Err(Error::NoMapping { .. })
                ));
                assert!(matches!(
                    vol.dstream_refcount(expected),
                    Err(Error::NoMapping { .. })
                ));
            }
            let id = session
                .change(edit, |w, txn| {
                    Ok(
                        w.create_absent_with_file_key(txn, ROOT_DIR, b"keyed", FILE)?
                            .id,
                    )
                })
                .unwrap();
            assert_eq!(id, expected);
            let state = session.read().volume().crypto_state(id).unwrap();
            assert_eq!(state.wrapped_ekwk, wrapped(id ^ (2 << 32), 3).wrapped_ekwk);
            session
                .change(Edit::Write { offset: 0, len: BS }, |w, txn| {
                    w.write_at(txn, id, 0, &[0x63; BS])
                })
                .unwrap();
            session.sync().unwrap();
            drop(session);
            let (cold, _) = mount_keys(dev);
            let held = cold.read();
            let vol = held.volume();
            let ino = vol.inode(id).unwrap().unwrap();
            let mut buf = vec![0; BS];
            assert_eq!(vol.read(&ino, 0, &mut buf).unwrap(), BS);
            assert_eq!(buf, vec![0x63; BS]);
        }
    }
}

#[test]
fn own_key_rejects_ineligible_streams_and_catalog_collisions_before_mint() {
    use apfuse_core::jrec::{CRYPTO_SW_ID, JKey, RecType};
    use apfuse_core::le::U64;
    use apfuse_core::pod::as_bytes;
    use apfuse_fs::btree_write::Edit::Put;

    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev);
    let edit = Edit::CreateKeyed { attributes: 0 };
    for flag in [fs_flag::ONEKEY, fs_flag::UNENCRYPTED] {
        let create = session.change(edit, |w, txn| {
            w.sb.fs_flags = U64::new(w.sb.fs_flags.get() | flag);
            w.create_absent_with_file_key(txn, ROOT_DIR, b"invalid", FILE)
        });
        assert!(matches!(create, Err(Error::Invalid(_))));
    }
    for mode in [0o040755, 0o120777, 0o010600] {
        let create = session.change(edit, |w, txn| {
            w.create_absent_with_file_key(txn, ROOT_DIR, b"invalid", NewFile { mode, ..FILE })
        });
        assert!(matches!(create, Err(Error::Invalid(_))));
    }
    for kind in [RecType::INODE, RecType::CRYPTO_STATE, RecType::DSTREAM_ID] {
        let create = session.change(edit, |w, txn| {
            let id = w.sb.next_obj_id.get();
            w.edit_fs_tree(
                txn,
                as_bytes(&JKey::new(id, kind)),
                Put(&[1; 4]),
                apfuse_fs::keys::fs_head(id, kind),
            )?;
            w.create_absent_with_file_key(txn, ROOT_DIR, b"invalid", FILE)
        });
        assert!(matches!(
            create,
            Err(Error::Malformed("file key id already in use"))
        ));
    }
    let create = session.change(edit, |w, txn| {
        w.sb.next_obj_id = U64::new(CRYPTO_SW_ID);
        w.create_absent_with_file_key(txn, ROOT_DIR, b"invalid", FILE)
    });
    assert!(matches!(create, Err(Error::Malformed(_))));
    assert!(
        session
            .read()
            .volume()
            .lookup(ROOT_DIR, b"invalid")
            .unwrap()
            .is_none()
    );
    assert!(enclave.made.lock().unwrap().is_empty());
}

#[test]
fn keyed_create_refuses_orphan_attributes_and_extents_before_mint() {
    use apfuse_core::jrec::{
        JFileExtentKey, JFileExtentVal, JKey, RecType, XattrKey, XattrVal, xattr_flag,
    };
    use apfuse_core::le::U64;
    use apfuse_core::pod::as_bytes;
    use apfuse_fs::btree_write::Edit::Put;
    use apfuse_fs::keys;

    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev);
    let edit = Edit::CreateKeyed { attributes: 0 };
    for kind in [RecType::XATTR, RecType::FILE_EXTENT] {
        // Model a stale next_obj_id. Only a record with a variable-length
        // or numbered key remains, with no inode, stream count or key.
        let create = session.change(edit, |w, txn| {
            let id = w.sb.next_obj_id.get();
            if kind == RecType::XATTR {
                let name = b"user.stale";
                let key = XattrKey::encode(id, name);
                let value = XattrVal::encode(xattr_flag::DATA_EMBEDDED, b"old");
                w.edit_fs_tree(txn, &key, Put(&value), keys::xattr(id, name))?;
            } else {
                let key = JFileExtentKey {
                    hdr: JKey::new(id, kind),
                    logical_addr: U64::new(BS as u64),
                };
                let value = JFileExtentVal {
                    len_and_flags: U64::new(BS as u64),
                    phys_block_num: U64::new(0),
                    crypto_id: U64::new(0),
                };
                w.edit_fs_tree(
                    txn,
                    as_bytes(&key),
                    Put(as_bytes(&value)),
                    keys::file_extent(id, BS as u64),
                )?;
            }
            w.create_absent_with_file_key(txn, ROOT_DIR, b"fresh", FILE)
        });
        assert!(
            matches!(create, Err(Error::Malformed("file key id already in use"))),
            "{kind:?}: {:?}",
            create.map(|ino| ino.id)
        );
        assert!(enclave.made.lock().unwrap().is_empty());
        assert!(
            session
                .read()
                .volume()
                .lookup(ROOT_DIR, b"fresh")
                .unwrap()
                .is_none()
        );
    }
}

#[test]
fn keyed_snapshot_survives_deleting_its_predecessor() {
    check_keyed_snapshots(true);
}

#[test]
fn keyed_snapshot_survives_deleting_its_successor() {
    check_keyed_snapshots(false);
}

fn check_keyed_snapshots(oldest_first: bool) {
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev.clone());
    let id = session
        .change(Edit::CreateKeyed { attributes: 0 }, |w, t| {
            Ok(w.create_absent_with_file_key(t, ROOT_DIR, b"doc", FILE)?.id)
        })
        .unwrap();
    let original = [0x37; 2 * BS];
    session
        .change(
            Edit::Write {
                offset: 0,
                len: 2 * BS,
            },
            |w, t| w.write_at(t, id, 0, &original),
        )
        .unwrap();
    session.create_snapshot(b"before").unwrap();
    let key = session.read().volume().crypto_state(id).unwrap();

    // Page-cache writeback must copy the frozen block and keep its logical tweak.
    let bs = BS as u64;
    let target = session.writeback_target(id, bs, bs, 2 * bs).unwrap();
    assert!(target.held);
    assert_eq!((target.crypto, target.tweak, target.count), (id, 1, 1));
    let mut updated = original;
    updated[BS..].fill(0x82);
    enclave
        .write_file_blocks(
            FileCrypto {
                crypto_id: target.crypto,
                protection_class: key.protection_class,
                wrapped_ekwk: &key.wrapped_ekwk,
                wrapped_ek: &key.wrapped_ek,
            },
            target.paddr,
            target.tweak,
            &updated[BS..],
        )
        .unwrap();
    session
        .written(id, target.first, target.count, target.paddr, 2 * bs)
        .unwrap();
    session.create_snapshot(b"after").unwrap();
    session.unlink(ROOT_DIR, b"doc").unwrap();
    session.sync().unwrap();
    drop(session);
    drop(enclave);

    let check = |name: &[u8], expected: &[u8]| {
        let (snap, fresh) = mount_keyed_view(dev.clone(), Some(name));
        let held = snap.read();
        let vol = held.volume();
        let inode = vol.inode(id).unwrap().unwrap();
        let state = vol.crypto_state(id).unwrap();
        assert_eq!(state.protection_class, key.protection_class);
        assert_eq!(state.wrapped_ekwk, key.wrapped_ekwk);
        assert_eq!(state.wrapped_ek, key.wrapped_ek);
        assert_eq!(inode.dstream().unwrap().default_crypto_id.get(), id);
        let extents = vol.extent_map(inode.val().private_id).unwrap();
        assert!(extents.iter().all(|e| e.crypto_id == id));
        assert_eq!(state.refcnt as usize, 1 + extents.len());
        let mut got = vec![0; expected.len()];
        assert_eq!(vol.read(&inode, 0, &mut got).unwrap(), expected.len());
        assert!(
            got == expected,
            "snapshot {name:?} returned different bytes"
        );
        assert!(fresh.made.lock().unwrap().is_empty());
    };
    check(b"before", &original);
    check(b"after", &updated);

    let (live, _) = mount_keys(dev.clone());
    assert!(matches!(
        live.read().volume().crypto_state(id),
        Err(Error::NoMapping { .. })
    ));
    if oldest_first {
        live.delete_snapshot(b"before").unwrap();
        check(b"after", &updated);
        live.delete_snapshot(b"after").unwrap();
    } else {
        live.delete_snapshot(b"after").unwrap();
        check(b"before", &original);
        live.delete_snapshot(b"before").unwrap();
    }
    drop(live);
    let (cold, _) = mount_keys(dev);
    assert!(cold.snapshots().unwrap().is_empty());
    assert!(matches!(
        cold.read().volume().crypto_state(id),
        Err(Error::NoMapping { .. })
    ));
}

#[test]
fn compressed_stream_keeps_its_file_key_on_expansion() {
    check_compressed_key(false);
}

#[test]
fn compressed_stream_keeps_its_file_key_on_whole_file_punch() {
    check_compressed_key(true);
}

fn check_compressed_key(punch: bool) {
    use apfuse_core::jrec::FEXT_CRYPTO_FLAG;
    use apfuse_fs::decmpfs::{UF_COMPRESSED, XATTR};
    use apfuse_fs::ops::SetAttr;

    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev.clone());
    let id = session
        .change(Edit::CreateKeyed { attributes: 0 }, |w, txn| {
            Ok(
                w.create_absent_with_file_key(txn, ROOT_DIR, b"compressed", FILE)?
                    .id,
            )
        })
        .unwrap();
    let original_key = session.read().volume().crypto_state(id).unwrap();

    // An empty data stream with a key, and the file's bytes stored inline
    // in a kind-1 decmpfs attribute.
    let mut attr = b"fpmc".to_vec();
    attr.extend_from_slice(&1u32.to_le_bytes());
    attr.extend_from_slice(&5u64.to_le_bytes());
    attr.extend_from_slice(b"hello");
    session
        .change(
            Edit::Attribute {
                len: attr.len() as u64,
            },
            |w, txn| {
                w.set_xattr(txn, id, XATTR, &attr, 0)?;
                w.setattr(
                    txn,
                    id,
                    &SetAttr {
                        bsd_flags: Some(UF_COMPRESSED),
                        ..Default::default()
                    },
                )?;
                Ok(())
            },
        )
        .unwrap();
    session.sync().unwrap();

    session
        .change(Edit::Data, |w, txn| {
            if punch {
                w.punch_hole(txn, id, 0, BS as u64)
            } else {
                w.make_writable(txn, id)
            }
        })
        .unwrap();
    let converted = session.read().volume().inode(id).unwrap().unwrap();
    assert_eq!(converted.dstream().unwrap().default_crypto_id.get(), id);
    let after = session.read().volume().crypto_state(id).unwrap();
    assert_eq!(after.refcnt, if punch { 1 } else { 2 });
    assert_eq!(after.wrapped_ekwk, original_key.wrapped_ekwk);
    session
        .change(Edit::Write { offset: 1, len: 1 }, |w, txn| {
            w.write_at(txn, id, 1, b"X")
        })
        .unwrap();
    session.sync().unwrap();
    assert_eq!(enclave.made.lock().unwrap()[&id].0, 1);
    drop(session);

    let (session, _) = mount_keys(dev);
    {
        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(id).unwrap().unwrap();
        let key = vol.crypto_state(id).unwrap();
        assert_eq!(key.wrapped_ekwk, original_key.wrapped_ekwk);
        assert_eq!(key.refcnt, 2);
        let extents = vol.extent_map(ino.val().private_id).unwrap();
        assert_eq!(extents.len(), 1);
        assert_eq!(extents[0].crypto_id, id);
        assert_eq!(extents[0].flags & FEXT_CRYPTO_FLAG, 0);
        let mut buf = [0; 5];
        assert_eq!(vol.read(&ino, 0, &mut buf).unwrap(), 5);
        assert_eq!(&buf, if punch { b"\0X\0\0\0" } else { b"hXllo" });
    }
    session.unlink(ROOT_DIR, b"compressed").unwrap();
    session.sync().unwrap();
    assert!(matches!(
        session.read().volume().crypto_state(id),
        Err(Error::NoMapping { .. })
    ));
}

fn keyed_file(session: &Session, name: &[u8]) -> u64 {
    session
        .change(Edit::CreateKeyed { attributes: 0 }, |w, txn| {
            Ok(w.create_absent_with_file_key(txn, ROOT_DIR, name, FILE)?.id)
        })
        .unwrap()
}

fn write_keyed(session: &Session, id: u64, offset: u64, bytes: &[u8]) -> Result<usize, Error> {
    session.change(
        Edit::WriteInode {
            inode: id,
            offset,
            len: bytes.len(),
        },
        |w, t| w.write_at(t, id, offset, bytes),
    )
}

fn check_keyed_bytes(session: &Session, id: u64, expected: &[u8]) {
    use apfuse_core::jrec::FEXT_CRYPTO_FLAG;
    let held = session.read();
    let vol = held.volume();
    let inode = vol.inode(id).unwrap().unwrap();
    assert_eq!(inode.size(), expected.len() as u64);
    assert_eq!(inode.dstream().unwrap().default_crypto_id.get(), id);
    // The stream itself and each allocated extent own one reference.
    let mut refs = 1;
    for extent in vol.extent_map(inode.val().private_id).unwrap() {
        if !extent.is_hole() {
            assert_eq!(extent.crypto_id, id);
            assert_eq!(extent.flags & FEXT_CRYPTO_FLAG, 0);
            refs += 1;
        }
    }
    assert_eq!(vol.crypto_state(id).unwrap().refcnt, refs);
    let mut got = vec![0xff; expected.len()];
    assert_eq!(vol.read(&inode, 0, &mut got).unwrap(), expected.len());
    assert!(
        got == expected,
        "first mismatch at {:?}",
        got.iter().zip(expected).position(|(a, b)| a != b)
    );
}

#[test]
fn keyed_sparse_ranges_keep_the_file_key_across_reopen() {
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev.clone());
    let id = keyed_file(&session, b"sparse");
    let bs = BS as u64;
    let mut expected = vec![0x51; 5 * BS];
    write_keyed(&session, id, 0, &expected).unwrap();
    session.sync().unwrap();
    session.truncate(id, bs + 17).unwrap();
    expected.truncate(BS + 17);
    check_keyed_bytes(&session, id, &expected);
    session
        .change(
            Edit::Fallocate {
                inode: id,
                offset: 3 * bs,
                len: 2 * bs,
                keep_size: true,
                zero: false,
            },
            |w, t| w.allocate(t, id, 3 * bs, 2 * bs, true),
        )
        .unwrap();
    check_keyed_bytes(&session, id, &expected);
    session.truncate(id, 5 * bs).unwrap();
    expected.resize(5 * BS, 0);
    check_keyed_bytes(&session, id, &expected);
    write_keyed(&session, id, bs, &[0x77; 4 * BS]).unwrap();
    expected[BS..].fill(0x77);
    session
        .change(Edit::Punch { inode: id }, |w, t| {
            w.punch_hole(t, id, bs + 19, 2 * bs)
        })
        .unwrap();
    expected[BS + 19..3 * BS + 19].fill(0);
    check_keyed_bytes(&session, id, &expected);
    session
        .change(
            Edit::Fallocate {
                inode: id,
                offset: 2 * bs + 9,
                len: 2 * bs,
                keep_size: false,
                zero: true,
            },
            |w, t| w.zero_range(t, id, 2 * bs + 9, 2 * bs, false),
        )
        .unwrap();
    expected[2 * BS + 9..4 * BS + 9].fill(0);
    session.sync().unwrap();
    assert_eq!(enclave.made.lock().unwrap()[&id].0, 1);
    drop(session);
    let (cold, _) = mount_keys(dev);
    check_keyed_bytes(&cold, id, &expected);
}

#[test]
fn replacing_keyed_inode_preserves_the_key_of_a_surviving_reflink() {
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, _) = mount_keys(dev.clone());
    let victim = keyed_file(&session, b"target");
    let survivor = session
        .change(Edit::Namespace, |w, t| {
            w.create(t, ROOT_DIR, b"shared", FILE)
        })
        .unwrap();
    let replacement = session
        .change(Edit::Namespace, |w, t| w.create(t, ROOT_DIR, b"new", FILE))
        .unwrap();
    let bs = BS as u64;
    write_keyed(&session, victim, 0, &[0x39; 2 * BS]).unwrap();
    session
        .change(Edit::Attribute { len: 2 * bs }, |w, t| {
            w.set_xattr(t, victim, b"user.large", &[0x13; 2 * BS], 0)
        })
        .unwrap();
    session
        .change(Edit::Data, |w, t| {
            w.clone_range(t, victim, bs, survivor, bs, bs)
        })
        .unwrap();
    session.sync().unwrap();
    assert!(
        session
            .read()
            .volume()
            .xattr(victim, b"user.large")
            .unwrap()
            .is_some()
    );
    session
        .change(Edit::Namespace, |w, t| {
            w.rename(t, ROOT_DIR, b"new", ROOT_DIR, b"target")
        })
        .unwrap();
    session.sync().unwrap();
    drop(session);
    let (cold, _) = mount_keys(dev);
    {
        let held = cold.read();
        let vol = held.volume();
        assert_eq!(
            vol.lookup(ROOT_DIR, b"target").unwrap().unwrap().file_id(),
            replacement
        );
        assert!(vol.inode(victim).unwrap().is_none());
        assert!(vol.xattr(victim, b"user.large").unwrap().is_none());
        assert_eq!(vol.crypto_state(victim).unwrap().refcnt, 1);
        let src = vol.inode(survivor).unwrap().unwrap();
        let mut buf = vec![0; BS];
        assert_eq!(vol.read(&src, bs, &mut buf).unwrap(), BS);
        assert!(buf.iter().all(|b| *b == 0x39));
    }
    cold.unlink(ROOT_DIR, b"shared").unwrap();
    cold.sync().unwrap();
    assert!(matches!(
        cold.read().volume().crypto_state(victim),
        Err(Error::NoMapping { .. })
    ));
}

#[test]
fn failed_keyed_overwrite_reopens_the_committed_extents() {
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev.clone());
    let id = keyed_file(&session, b"overwrite");
    let original = [0x57; 2 * BS];
    write_keyed(&session, id, 0, &original).unwrap();
    session.sync().unwrap();

    // The first replacement block reaches the device before the second fails.
    enclave.fail_second_block.store(true, Ordering::Relaxed);
    assert!(matches!(
        write_keyed(&session, id, 0, &[0x86; 2 * BS]),
        Err(Error::Io)
    ));
    assert!(!enclave.fail_second_block.load(Ordering::Relaxed));
    drop(session);

    let (cold, _) = mount_keys(dev.clone());
    check_keyed_bytes(&cold, id, &original);
    write_keyed(&cold, id, 0, &[0x86; 2 * BS]).unwrap();
    cold.sync().unwrap();
    drop(cold);
    let (retry, _) = mount_keys(dev);
    check_keyed_bytes(&retry, id, &[0x86; 2 * BS]);
}

#[test]
fn refused_sparse_extension_preserves_the_pending_keyed_write() {
    // A quota-limited session branches the batch for the next edit.
    let dev = formatted_with_quota(2048);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, _) = mount_keys(dev.clone());
    let id = keyed_file(&session, b"pending");
    let original = [0x23; BS];
    write_keyed(&session, id, 0, &original).unwrap();

    // Inject ENOSPC after the new extent and its reference have been staged.
    let offset = 3 * BS as u64;
    let edit = Edit::WriteInode {
        inode: id,
        offset,
        len: BS,
    };
    let result = session.change(edit, |w, t| {
        assert_eq!(w.write_at(t, id, offset, &[0x85; BS]).unwrap(), BS);
        Err::<(), _>(Error::NoSpace)
    });
    assert!(matches!(result, Err(Error::NoSpace)));
    check_keyed_bytes(&session, id, &original);
    session.sync().unwrap();
    drop(session);

    let (cold, _) = mount_keys(dev);
    check_keyed_bytes(&cold, id, &original);
}

#[test]
fn replacing_keyed_resource_fork_preserves_its_key() {
    use apfuse_core::jrec::{FEXT_CRYPTO_FLAG, JKey, RecType, XattrKey, XattrVal};
    use apfuse_core::pod::as_bytes;
    use apfuse_core::xattr_stream::{DATA_STREAM, descriptor};
    use apfuse_fs::btree_write::Edit::Put;
    use apfuse_fs::keys;

    const FORK: &[u8] = b"com.apple.ResourceFork";
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev.clone());
    let id = keyed_file(&session, b"fork");
    // Give the empty resource fork its own key, distinct from the data fork.
    let key = session
        .change(Edit::Attribute { len: 0 }, |w, txn| {
            w.set_xattr(txn, id, FORK, &[], 0)?;
            let attr = w.reader(txn).xattr(id, FORK)?.unwrap();
            let (sid, _) = attr.stream().unwrap();
            let record = synthetic_key_record(w, &enclave, sid, 4);
            w.edit_fs_tree(
                txn,
                as_bytes(&JKey::new(sid, RecType::CRYPTO_STATE)),
                Put(&record),
                keys::fs_head(sid, RecType::CRYPTO_STATE),
            )?;
            let value = XattrVal::encode(DATA_STREAM, &descriptor(sid, 0, 0, sid));
            w.edit_fs_tree(
                txn,
                &XattrKey::encode(id, FORK),
                Put(&value),
                keys::xattr(id, FORK),
            )?;
            Ok(sid)
        })
        .unwrap();
    session.sync().unwrap();
    let original = session.read().volume().crypto_state(key).unwrap();
    assert_eq!(original.refcnt, 1);
    let replace = |s: &Session, data: &[u8]| {
        s.change(
            Edit::Attribute {
                len: data.len() as u64,
            },
            |w, txn| w.set_xattr(txn, id, FORK, data, 0),
        )
    };
    let check = |s: &Session, data: &[u8]| {
        let held = s.read();
        let vol = held.volume();
        let (sid, ds) = vol.xattr(id, FORK).unwrap().unwrap().stream().unwrap();
        assert_eq!(ds.default_crypto_id.get(), key);
        let extents = vol.extent_map(sid).unwrap();
        for e in &extents {
            assert_eq!(e.crypto_id, key);
            assert_eq!(e.flags & FEXT_CRYPTO_FLAG, 0);
        }
        let state = vol.crypto_state(key).unwrap();
        assert_eq!(state.wrapped_ekwk, original.wrapped_ekwk);
        assert_eq!(state.refcnt as usize, 1 + extents.len());
        let mut got = Vec::new();
        assert!(vol.xattr_read(id, FORK, &mut got).unwrap());
        assert_eq!(got, data);
    };

    let first = [0x35; BS + 17];
    replace(&session, &first).unwrap();
    session.sync().unwrap();
    check(&session, &first);
    enclave.fail_second_block.store(true, Ordering::Relaxed);
    assert!(matches!(replace(&session, &[0xaa; 2 * BS]), Err(Error::Io)));
    drop(session);

    let (session, _) = mount_keys(dev.clone());
    check(&session, &first);
    let second = [0x83; 2 * BS + 3];
    replace(&session, &second).unwrap();
    session.sync().unwrap();
    drop(session);

    let (session, _) = mount_keys(dev);
    check(&session, &second);
    session
        .change(Edit::Release, |w, txn| w.remove_xattr(txn, id, FORK))
        .unwrap();
    session.sync().unwrap();
    let held = session.read();
    assert!(matches!(
        held.volume().crypto_state(key),
        Err(Error::NoMapping { .. })
    ));
    assert_eq!(held.volume().crypto_state(id).unwrap().refcnt, 1);
}

#[test]
fn data_edits_reject_out_of_range_inode_ids_before_type_checks() {
    use apfuse_core::jrec::OBJ_ID_MASK;

    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, _) = mount_keys(dev.clone());
    let file = keyed_file(&session, b"pending");
    let data = [0x3d; BS];
    write_keyed(&session, file, 0, &data).unwrap();
    let before = session.read().statfs().unwrap();
    let budget = |id| {
        session.change(Edit::Data, |w, txn| {
            w.fallocate_space_budget(txn, id, 0, BS as u64, false, false)
        })
    };
    assert!(matches!(budget(ROOT_DIR), Err(Error::NotPermitted)));
    let invalid = (OBJ_ID_MASK + 1) | ROOT_DIR;
    let result = budget(invalid);
    assert!(matches!(result, Err(Error::NotFound)), "{result:?}");
    {
        let held = session.read();
        let vol = held.volume();
        assert!(vol.inode(invalid).unwrap().is_none());
        assert!(vol.inode_with_xattr_hint(invalid).unwrap().is_none());
        assert!(vol.open_file(invalid).unwrap().is_none());
    }
    assert!(matches!(
        write_keyed(&session, invalid, 0, b"bad"),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        session.truncate(invalid, 0),
        Err(Error::NoMapping { oid, .. }) if oid == invalid
    ));
    assert!(matches!(
        session.change(Edit::Data, |w, txn| w.truncate(txn, invalid, 0)),
        Err(Error::NotFound)
    ));
    assert_eq!(session.read().statfs().unwrap(), before);
    session.sync().unwrap();
    drop(session);
    let (cold, _) = mount_keys(dev);
    check_keyed_bytes(&cold, file, &data);
}

#[test]
fn data_edits_refuse_non_regular_inodes_before_changing_the_catalog() {
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev.clone());
    let file = keyed_file(&session, b"file");
    let link = session
        .change(Edit::Namespace, |w, txn| {
            w.symlink(txn, ROOT_DIR, b"link", b"file", FILE)
        })
        .unwrap();
    let fifo = session
        .change(Edit::Namespace, |w, txn| {
            w.create(
                txn,
                ROOT_DIR,
                b"pipe",
                NewFile {
                    mode: 0o010600,
                    ..FILE
                },
            )
        })
        .unwrap();
    let data = [0x3d; BS];
    write_keyed(&session, file, 0, &data).unwrap();

    for id in [ROOT_DIR, link, fifo] {
        let results = [
            write_keyed(&session, id, 0, b"bad").map(|_| ()),
            session.truncate(id, BS as u64),
            session.change(Edit::Data, |w, txn| w.set_length(txn, id, 17)),
            session.change(Edit::Data, |w, txn| w.truncate(txn, id, 0)),
            session.change(Edit::Data, |w, txn| {
                w.set_length_batch(txn, id, 0).map(|_| ())
            }),
            session.change(Edit::Data, |w, txn| w.make_writable(txn, id)),
        ];
        assert!(
            results
                .iter()
                .all(|r| matches!(r, Err(Error::NotPermitted))),
            "inode {id}: {results:?}"
        );

        // A rejected completion must return the caller's held blocks.
        let bs = BS as u64;
        let before = session.read().statfs().unwrap();
        let target = session.writeback_target(file, bs, bs, 2 * bs).unwrap();
        assert!(target.held);
        assert!(session.read().statfs().unwrap().available < before.available);
        assert!(matches!(
            session.change(Edit::Written, |w, txn| {
                w.record_written(txn, id, target.first, target.count, target.paddr, 2 * bs)
            }),
            Err(Error::NotPermitted)
        ));
        assert_eq!(session.read().statfs().unwrap(), before);
    }
    assert_eq!(enclave.made.lock().unwrap().len(), 1);
    session.sync().unwrap();
    drop(session);

    let (cold, _) = mount_keys(dev);
    check_keyed_bytes(&cold, file, &data);
    let held = cold.read();
    let vol = held.volume();
    for id in [ROOT_DIR, link, fifo] {
        let inode = vol.inode(id).unwrap().unwrap();
        assert!(inode.dstream().is_none());
        assert!(vol.extent_map(inode.val().private_id).unwrap().is_empty());
    }
    assert_eq!(vol.readlink(link).unwrap().unwrap(), b"file");
}

/// Edit the volume superblocks of `dev` that `pick` chooses, and reseal them.
fn edit_superblocks(
    dev: &MemDevice,
    pick: impl Fn(&apfuse_core::volume::ApfsSuperblock) -> bool,
    edit: impl Fn(&mut apfuse_core::volume::ApfsSuperblock),
) {
    let mut edited = 0;
    for block in dev.0.lock().unwrap().chunks_exact_mut(BS) {
        if &block[32..36] != b"APSB" || !apfuse_core::checksum::verify(block) {
            continue;
        }
        let sb = apfuse_core::pod::read_mut::<apfuse_core::volume::ApfsSuperblock>(block)
            .expect("a volume superblock");
        if pick(sb) {
            edit(sb);
            apfuse_core::checksum::seal(block);
            edited += 1;
        }
    }
    assert_ne!(edited, 0);
}

/// Open the snapshot `frozen` of a volume with a key for each file, after
/// `edit` changed its image.
fn open_frozen(edit: impl Fn(&MemDevice)) -> apfuse_core::Result<Session> {
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev.clone());
    session.create_snapshot(b"frozen").unwrap();
    session.unmount().unwrap();
    drop((session, enclave));
    edit(&dev);
    let mut cx = Container::open(dev.clone()).unwrap();
    cx.unlock_external(Arc::new(Enclave {
        dev,
        made: Mutex::default(),
        fail_next: AtomicBool::new(false),
        fail_second_block: AtomicBool::new(false),
    }));
    let oid = cx.volume_slots()[0].1;
    let snap = apfuse_fs::snapshot::named(&cx, oid, b"frozen")
        .unwrap()
        .unwrap();
    Session::open(Arc::new(cx), oid, Some(&snap), true)
}

// The volume is unlocked by what its live superblock says, so a snapshot
// that was encrypted another way must not be read with those keys.
#[test]
fn a_snapshot_encrypted_another_way_is_refused() {
    use apfuse_core::le::U64;

    open_frozen(|_| ()).expect("the snapshot as it was made");
    for flag in [fs_flag::ONEKEY, fs_flag::UNENCRYPTED] {
        let opened = open_frozen(|dev| {
            edit_superblocks(
                dev,
                |sb| sb.o.storage().is_physical(),
                |sb| sb.fs_flags = U64::new(sb.fs_flags.get() ^ flag),
            );
        });
        assert!(
            matches!(
                opened.err(),
                Some(Error::Malformed("invalid snapshot superblock"))
            ),
            "flag {flag:#x}"
        );
    }
}

#[test]
fn a_snapshot_is_refused_while_the_live_volume_changes_keys() {
    let opened = open_frozen(|dev| {
        edit_superblocks(
            dev,
            |sb| !sb.o.storage().is_physical(),
            |sb| sb.er_state_oid = apfuse_core::le::U64::new(1),
        );
    });
    assert!(matches!(
        opened.err(),
        Some(Error::Unsupported {
            feature: "encryption rolling in progress",
            bits: 1
        })
    ));
}

#[test]
fn compress_refuses_per_file_keyed_files_without_downgrading_encryption() {
    let dev = formatted_with_quota(0);
    assert_ne!(mark_per_file(&mut dev.0.lock().unwrap()), 0);
    let (session, enclave) = mount_keys(dev.clone());

    // Test both small (would become inline kind 7) and large (would become
    // kind-8 ResourceFork) per-file-keyed files: both must fail closed with
    // `Error::Unsupported` so payloads are never downgraded to metadata/volume
    // encryption.
    for (name, data) in [
        (&b"keyed_small"[..], b"encrypted compressible payload -- ".repeat(100)),
        (&b"keyed_large"[..], b"encrypted large fork payload -- ".repeat(3000)),
    ] {
        let id = session
            .change(Edit::CreateKeyed { attributes: 0 }, |w, txn| {
                Ok(w.create_absent_with_file_key(txn, ROOT_DIR, name, FILE)?.id)
            })
            .unwrap();
        let original_key = session.read().volume().crypto_state(id).unwrap();
        assert_eq!(original_key.refcnt, 1);

        session
            .change(
                Edit::Write {
                    offset: 0,
                    len: data.len(),
                },
                |w, txn| w.write_at(txn, id, 0, &data),
            )
            .unwrap();
        session.sync().unwrap();
        assert_eq!(session.read().volume().crypto_state(id).unwrap().refcnt, 2);

        let err = session
            .change(Edit::Compress { inode: id }, |w, txn| {
                w.compress_file(txn, id)
            })
            .expect_err("must refuse compressing per-file-keyed files");
        assert!(matches!(
            err,
            Error::Unsupported {
                feature: "compressing a file with its own encryption key",
                bits: 0,
            }
        ));
        session.sync().unwrap();

        let held = session.read();
        let vol = held.volume();
        let ino = vol.inode(id).unwrap().unwrap();
        assert!(vol.compression(&ino).unwrap().is_none());
        assert_eq!(ino.dstream().unwrap().default_crypto_id.get(), id);
        let st = vol.crypto_state(id).unwrap();
        assert_eq!(st.refcnt, 2);
        assert_eq!(st.wrapped_ekwk, original_key.wrapped_ekwk);
        let mut out = vec![0u8; data.len()];
        assert_eq!(
            vol.read_stream(ino.val().private_id, data.len() as u64, 0, &mut out)
                .unwrap(),
            data.len()
        );
        assert_eq!(out, data);
        assert_eq!(enclave.made.lock().unwrap()[&id].0, 1);
    }

    // Also refuse compressing an ordinary (volume-keyed) inode that received
    // a per-file-keyed extent via same-offset `clone_range`.
    let keyed_src = session
        .change(Edit::CreateKeyed { attributes: 0 }, |w, txn| {
            Ok(w.create_absent_with_file_key(txn, ROOT_DIR, b"keyed_src", FILE)?.id)
        })
        .unwrap();
    let src_data = vec![b'K'; 8192];
    session
        .change(
            Edit::Write {
                offset: 0,
                len: src_data.len(),
            },
            |w, txn| w.write_at(txn, keyed_src, 0, &src_data),
        )
        .unwrap();
    let cloned_dst = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            let dst = w.create(txn, ROOT_DIR, b"cloned_from_keyed", FILE)?;
            w.clone_range(txn, keyed_src, 0, dst, 0, src_data.len() as u64)?;
            Ok(dst)
        })
        .unwrap();
    session.sync().unwrap();
    let err = session
        .change(Edit::Compress { inode: cloned_dst }, |w, txn| {
            w.compress_file(txn, cloned_dst)
        })
        .expect_err("must refuse compressing file with cloned per-file-keyed extents");
    assert!(matches!(
        err,
        Error::Unsupported {
            feature: "compressing a file with its own encryption key",
            bits: 0,
        }
    ));
}
