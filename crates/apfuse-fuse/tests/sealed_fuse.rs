// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! FUSE (`apfuse-mount`) checks for intact and broken (`APFS_SEAL_BROKEN`) seals.

#![cfg(target_os = "linux")]

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use apfuse_core::btree::{BtreeInfo, BtreeInfoFixed, tree_flag};
use apfuse_core::btree_build::{Layout, NodeSpec, build as build_btree_node};
use apfuse_core::checksum;
use apfuse_core::integrity::{
    APFS_SEAL_BROKEN, HashType, INTEGRITY_META_VERSION_2, IntegrityMetaPhys,
};
use apfuse_core::jrec::{self, RecType, ino::ROOT_DIR};
use apfuse_core::le::{I64, U16, U32, U64};
use apfuse_core::object::{ObjPhys, ObjType, Storage};
use apfuse_core::omap::{OmapKey, OmapPhys, OmapVal, omap_val_flag};
use apfuse_core::pod;
use apfuse_core::sha256;
use apfuse_core::volume::{ApfsSuperblock, VolumeRole, incompat};
use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};
use apfuse_fs::ops::NewFile;
use apfuse_fs::session::{Edit, Session};
use apfuse_fs::{Container, Device, Volume};

const BS: usize = 4096;
const ALPHA: &[u8] = b"alpha fuse sealed payload\n";
const BETA: &[u8] = b"beta fuse broken-seal payload\n";

struct MemDevice(Mutex<Vec<u8>>);

impl Device for MemDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let img = self.0.lock().expect("lock");
        let at = offset as usize;
        buf.copy_from_slice(&img[at..at + buf.len()]);
        Ok(())
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        let mut img = self.0.lock().expect("lock");
        let at = offset as usize;
        img[at..at + buf.len()].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&self) -> std::io::Result<()> {
        Ok(())
    }
    fn size(&self) -> Option<u64> {
        Some(self.0.lock().expect("lock").len() as u64)
    }
}

fn hex_digest(d: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in d {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn build_sealed_image(broken: bool) -> (Vec<u8>, [u8; 32]) {
    let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 1024 * BS])));
    let cx = format_container(
        Arc::clone(&dev) as Arc<dyn Device>,
        FormatOptions {
            block_count: Some(1024),
            max_file_systems: Some(2),
            initial_volume: Some(VolumeOptions::new("System")),
            ..FormatOptions::default()
        },
    )
    .expect("format");
    let vol_oid = cx.volume_oid(0).expect("vol 0");
    let file = NewFile {
        mode: 0o100644,
        uid: 0,
        gid: 0,
        rdev: 0,
    };
    let (alpha_ino, beta_ino) = {
        let session = Session::open(Arc::clone(&cx), vol_oid, None, false).expect("rw");
        let a = session
            .change(Edit::Create { attributes: 0 }, |w, txn| {
                let ino = w.create(txn, ROOT_DIR, b"alpha.txt", file)?;
                w.write_at(txn, ino, 0, ALPHA)?;
                Ok(ino)
            })
            .expect("alpha");
        let b = session
            .change(Edit::Create { attributes: 0 }, |w, txn| {
                let ino = w.create(txn, ROOT_DIR, b"beta.txt", file)?;
                w.write_at(txn, ino, 0, BETA)?;
                Ok(ino)
            })
            .expect("beta");
        session.unmount().expect("unmount");
        (a, b)
    };

    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("reopen"));
    let vol = Volume::open(&cx, vol_oid).expect("open");
    let sb_paddr = cx.resolve(cx.omap(), vol_oid).expect("sb paddr") as usize;
    let mut sb = *vol.superblock();
    let xid = sb.o.xid.get();
    let root_oid = sb.root_tree_oid.get();
    let omap_paddr = sb.omap_oid.get() as usize;

    let alpha_stream = vol.inode(alpha_ino).unwrap().unwrap().val().private_id;
    let beta_stream = vol.inode(beta_ino).unwrap().unwrap().val().private_id;

    let mut fext_records: Vec<([u8; 16], [u8; 16])> = Vec::new();
    for stream_id in [alpha_stream, beta_stream] {
        vol.extents(stream_id, 0, |e| {
            let mut k = [0u8; 16];
            k[..8].copy_from_slice(&stream_id.to_le_bytes());
            k[8..].copy_from_slice(&e.logical.to_le_bytes());
            let mut v = [0u8; 16];
            v[..8].copy_from_slice(&e.len.to_le_bytes());
            v[8..].copy_from_slice(&(e.phys as u64).to_le_bytes());
            fext_records.push((k, v));
            true
        })
        .expect("extents");
    }
    fext_records.sort_by_key(|(k, _)| {
        (
            u64::from_le_bytes(k[..8].try_into().unwrap()),
            u64::from_le_bytes(k[8..].try_into().unwrap()),
        )
    });

    let mut recs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut it = vol.fs_tree().expect("fs_tree").iter().expect("iter");
    while let Some((k, v)) = it.next_with(|k, v| (k.to_vec(), v.to_vec())).expect("next") {
        if jrec::key_header(&k).expect("hdr").rec_type() != RecType::FILE_EXTENT {
            recs.push((k, v));
        }
    }
    let add_hash =
        |recs: &mut Vec<(Vec<u8>, Vec<u8>)>, stream_id: u64, data: &[u8], corrupt: bool| {
            let mut blk = [0u8; BS];
            blk[..data.len()].copy_from_slice(data);
            let mut digest = sha256::digest(&blk);
            if corrupt {
                digest[0] ^= 0xff;
            }
            let mut k = Vec::with_capacity(16);
            k.extend_from_slice(&(((RecType::FILE_INFO.0 as u64) << 60) | stream_id).to_le_bytes());
            k.extend_from_slice(&(1u64 << 56).to_le_bytes());
            let mut v = Vec::with_capacity(35);
            v.extend_from_slice(&1u16.to_le_bytes());
            v.push(32);
            v.extend_from_slice(&digest);
            let pos = recs
                .iter()
                .rposition(|(rk, _)| jrec::key_header(rk).unwrap().obj_id() <= stream_id)
                .map_or(recs.len(), |i| i + 1);
            recs.insert(pos, (k, v));
        };
    add_hash(&mut recs, alpha_stream, ALPHA, broken);
    if !broken {
        add_hash(&mut recs, beta_stream, BETA, false);
    }

    let root_info = BtreeInfo {
        fixed: BtreeInfoFixed {
            flags: U32::new(tree_flag::KV_NONALIGNED | tree_flag::HASHED | tree_flag::NOHEADER),
            node_size: U32::new(BS as u32),
            key_size: U32::new(0),
            val_size: U32::new(0),
        },
        longest_key: U32::new(64),
        longest_val: U32::new(256),
        key_count: U64::new(recs.len() as u64),
        node_count: U64::new(1),
    };
    let root_spec = NodeSpec {
        oid: 0,
        xid,
        storage: Storage::VIRTUAL,
        subtype: ObjType::FSTREE,
        level: 0,
        is_root: true,
        is_leaf: true,
        hashed: true,
        noheader: true,
        layout: Layout::Variable,
    };
    let mut root_blk = vec![0u8; BS];
    build_btree_node(
        &mut root_blk,
        &root_spec,
        recs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        Some(&root_info),
    )
    .expect("root");
    root_blk[..32].fill(0);
    let real_root_hash = sha256::digest(&root_blk);

    let imeta_oid = root_oid + 10;
    let mut imeta_blk = vec![0u8; BS];
    let imeta = IntegrityMetaPhys {
        o: ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(imeta_oid),
            xid: U64::new(xid),
            ty: U32::new(Storage::VIRTUAL | ObjType::INTEGRITY_META.0),
            subtype: U32::new(0),
        },
        version: U32::new(INTEGRITY_META_VERSION_2),
        flags: U32::new(if broken { APFS_SEAL_BROKEN } else { 0 }),
        hash_type: U32::new(HashType::SHA256.0),
        root_hash_offset: U32::new(128),
        broken_xid: U64::new(if broken { 5755 } else { 0 }),
        reserved: [U64::new(0); 9],
    };
    imeta_blk[..size_of::<IntegrityMetaPhys>()].copy_from_slice(pod::as_bytes(&imeta));
    let mut stored_hash = real_root_hash;
    if broken {
        stored_hash[0] ^= 0x55;
    }
    imeta_blk[128..160].copy_from_slice(&stored_hash);
    checksum::seal(&mut imeta_blk);

    let p_root = 900usize;
    let p_imeta = 901usize;
    let p_fext = 902usize;

    let mut fext_blk = vec![0u8; BS];
    let fext_info = BtreeInfo {
        fixed: BtreeInfoFixed {
            flags: U32::new(tree_flag::PHYSICAL),
            node_size: U32::new(BS as u32),
            key_size: U32::new(16),
            val_size: U32::new(16),
        },
        longest_key: U32::new(16),
        longest_val: U32::new(16),
        key_count: U64::new(fext_records.len() as u64),
        node_count: U64::new(1),
    };
    let fext_spec = NodeSpec {
        oid: p_fext as u64,
        xid,
        storage: Storage::PHYSICAL,
        subtype: ObjType::FEXT_TREE,
        level: 0,
        is_root: true,
        is_leaf: true,
        hashed: false,
        noheader: false,
        layout: Layout::Fixed {
            key_size: 16,
            val_size: 16,
        },
    };
    build_btree_node(
        &mut fext_blk,
        &fext_spec,
        fext_records
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice())),
        Some(&fext_info),
    )
    .expect("fext");
    checksum::seal(&mut fext_blk);

    drop(vol);
    drop(cx);
    let mut img = dev.0.lock().expect("lock").clone();
    let omap_hdr = *pod::read::<OmapPhys>(&img[omap_paddr * BS..(omap_paddr + 1) * BS]).unwrap();
    let p_omap_tree = omap_hdr.tree_oid.get() as usize;
    let omap_entries = [
        (
            OmapKey::new(root_oid, xid),
            OmapVal {
                flags: U32::new(omap_val_flag::NOHEADER),
                size: U32::new(BS as u32),
                paddr: I64::new(p_root as i64),
            },
        ),
        (
            OmapKey::new(imeta_oid, xid),
            OmapVal {
                flags: U32::new(0),
                size: U32::new(BS as u32),
                paddr: I64::new(p_imeta as i64),
            },
        ),
    ];
    let omap_info = BtreeInfo {
        fixed: BtreeInfoFixed {
            flags: U32::new(tree_flag::PHYSICAL),
            node_size: U32::new(BS as u32),
            key_size: U32::new(16),
            val_size: U32::new(16),
        },
        longest_key: U32::new(16),
        longest_val: U32::new(16),
        key_count: U64::new(2),
        node_count: U64::new(1),
    };
    let omap_spec = NodeSpec {
        oid: p_omap_tree as u64,
        xid,
        storage: Storage::PHYSICAL,
        subtype: ObjType::OMAP,
        level: 0,
        is_root: true,
        is_leaf: true,
        hashed: false,
        noheader: false,
        layout: Layout::Fixed {
            key_size: 16,
            val_size: 16,
        },
    };
    let mut omap_blk = vec![0u8; BS];
    build_btree_node(
        &mut omap_blk,
        &omap_spec,
        omap_entries
            .iter()
            .map(|(k, v)| (pod::as_bytes(k), pod::as_bytes(v))),
        Some(&omap_info),
    )
    .expect("omap");
    checksum::seal(&mut omap_blk);

    img[p_root * BS..(p_root + 1) * BS].copy_from_slice(&root_blk);
    img[p_imeta * BS..(p_imeta + 1) * BS].copy_from_slice(&imeta_blk);
    img[p_fext * BS..(p_fext + 1) * BS].copy_from_slice(&fext_blk);
    img[p_omap_tree * BS..(p_omap_tree + 1) * BS].copy_from_slice(&omap_blk);

    sb.role = U16::new(VolumeRole::SYSTEM.0);
    sb.incompatible_features = U64::new(sb.incompatible_features.get() | incompat::SEALED_VOLUME);
    sb.integrity_meta_oid = U64::new(imeta_oid);
    sb.fext_tree_oid = U64::new(p_fext as u64);
    sb.fext_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
    let sb_slice = &mut img[sb_paddr * BS..(sb_paddr + 1) * BS];
    sb_slice[..size_of::<ApfsSuperblock>()].copy_from_slice(pod::as_bytes(&sb));
    checksum::seal(sb_slice);

    (img, stored_hash)
}

struct TempDir(PathBuf);
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn fuse_refuses_pin_on_broken_seal_and_reads_broken_seal_readonly() {
    let bin = env!("CARGO_BIN_EXE_apfuse-mount");
    let dir = TempDir(std::env::temp_dir().join(format!("apfs-fuse-seal-{}", std::process::id())));
    fs::create_dir_all(&dir.0).expect("mkdir");
    let mnt = dir.0.join("mnt");
    fs::create_dir(&mnt).expect("mkdir mnt");

    let (broken_bytes, stale_hash) = build_sealed_image(true);
    let broken_img = dir.0.join("broken.img");
    fs::write(&broken_img, &broken_bytes).expect("write broken");

    // 1. Pinning seal_sha256 on a broken seal fails before opening /dev/fuse.
    let stale_pin = hex_digest(&stale_hash);
    let pinned = Command::new(bin)
        .args([
            broken_img.to_str().unwrap(),
            mnt.to_str().unwrap(),
            "-o",
            &format!("ro,foreground,seal_sha256={stale_pin}"),
        ])
        .output()
        .expect("run apfuse-mount pinned");
    assert!(!pinned.status.success());
    let stderr = String::from_utf8_lossy(&pinned.stderr);
    assert!(stderr.contains("broken"), "{stderr}");

    // 2. Live FUSE mount check when /dev/fuse and fusermount3 are usable.
    if !std::path::Path::new("/dev/fuse").exists() {
        return;
    }
    let mut child = Command::new(bin)
        .args([
            broken_img.to_str().unwrap(),
            mnt.to_str().unwrap(),
            "-o",
            "foreground,threads=2",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn apfuse-mount");

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut mounted = false;
    while Instant::now() < deadline {
        if child.try_wait().expect("try_wait").is_some() {
            break;
        }
        if mnt.join("alpha.txt").exists() {
            mounted = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    if !mounted {
        // Container/CI environment without FUSE mount privileges: verify it only
        // failed at FUSE mount time (not during APFS open) and still logged the
        // broken-seal warning.
        let _ = child.kill();
        let out = child.wait_with_output().expect("wait");
        let stderr = String::from_utf8_lossy(&out.stderr);
        eprintln!("sealed_fuse: live FUSE mount unavailable, checked open+warning path: {stderr}");
        assert!(stderr.contains("broken at xid 5755"), "{stderr}");
        assert!(stderr.contains("NOT verified"), "{stderr}");
        return;
    }

    // Read both files (one with stale FILE_INFO, one with no FILE_INFO).
    assert_eq!(fs::read(mnt.join("alpha.txt")).expect("read alpha"), ALPHA);
    assert_eq!(fs::read(mnt.join("beta.txt")).expect("read beta"), BETA);
    // Writing must fail on a broken-seal volume (fell back to read-only).
    assert!(fs::write(mnt.join("new.txt"), b"nope").is_err());

    let _ = Command::new("fusermount3")
        .args(["-u", mnt.to_str().unwrap()])
        .status()
        .or_else(|_| {
            Command::new("fusermount")
                .args(["-u", mnt.to_str().unwrap()])
                .status()
        });

    let out = child.wait_with_output().expect("wait after unmount");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("mounting read-only"), "{stderr}");
    assert!(stderr.contains("broken at xid 5755"), "{stderr}");
    assert!(
        stderr.contains("metadata/omap/fext checksums verified"),
        "{stderr}"
    );
    assert!(stderr.contains("NOT verified"), "{stderr}");
}
