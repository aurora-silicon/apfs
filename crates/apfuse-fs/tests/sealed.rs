// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Synthetic tests for intact and broken (`APFS_SEAL_BROKEN`) volume seals.

use std::sync::{Arc, Mutex};

use apfuse_core::Error;
use apfuse_core::btree::{BtreeInfo, BtreeInfoFixed, tree_flag};
use apfuse_core::btree_build::{Layout, NodeSpec, build as build_btree_node};
use apfuse_core::checksum;
use apfuse_core::integrity::{
    APFS_SEAL_BROKEN, HashType, INTEGRITY_META_VERSION_2, IntegrityMetaPhys, SealStatus,
};
use apfuse_core::jrec::{self, RecType, ino::ROOT_DIR};
use apfuse_core::le::{I64, U32, U64};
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
const ALPHA: &[u8] = b"alpha sealed system file payload\n";
const BETA: &[u8] = b"beta staged update file payload\n";

const FILE: NewFile = NewFile {
    mode: 0o100644,
    uid: 0,
    gid: 0,
    rdev: 0,
};

struct MemDevice(Mutex<Vec<u8>>);

impl MemDevice {
    fn new(size: usize) -> Self {
        Self(Mutex::new(vec![0u8; size]))
    }
    fn snapshot(&self) -> Vec<u8> {
        self.0.lock().expect("lock").clone()
    }
    fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(Mutex::new(bytes))
    }
}

impl Device for MemDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let img = self.0.lock().expect("lock");
        let at = offset as usize;
        let end = at
            .checked_add(buf.len())
            .filter(|&e| e <= img.len())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        buf.copy_from_slice(&img[at..end]);
        Ok(())
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        let mut img = self.0.lock().expect("lock");
        let at = offset as usize;
        let end = at
            .checked_add(buf.len())
            .filter(|&e| e <= img.len())
            .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
        img[at..end].copy_from_slice(buf);
        Ok(())
    }
    fn flush(&self) -> std::io::Result<()> {
        Ok(())
    }
    fn size(&self) -> Option<u64> {
        Some(self.0.lock().expect("lock").len() as u64)
    }
}

struct SealedFixture {
    bytes: Vec<u8>,
    root_hash: [u8; 32],
    p_root: usize,
    p_leaf2: usize,
    p_imeta: usize,
    p_fext: usize,
    p_omap_tree: usize,
    alpha_data_paddr: usize,
}

#[derive(Clone, Copy)]
struct SealConfig {
    imeta_version: u32,
    imeta_flags: u32,
    imeta_broken_xid: u64,
    imeta_root_hash_offset: u32,
    mismatch_root_hash: bool,
    stale_child1_hash: bool,
    zero_child2_hash: bool,
    stale_alpha_file_hash: bool,
    omit_beta_file_hash: bool,
    clear_leaf2_noheader: bool,
}

impl Default for SealConfig {
    fn default() -> Self {
        Self {
            imeta_version: INTEGRITY_META_VERSION_2,
            imeta_flags: 0,
            imeta_broken_xid: 0,
            imeta_root_hash_offset: 128,
            mismatch_root_hash: false,
            stale_child1_hash: false,
            zero_child2_hash: false,
            stale_alpha_file_hash: false,
            omit_beta_file_hash: false,
            clear_leaf2_noheader: false,
        }
    }
}

fn make_file_info_record(stream_id: u64, digest: [u8; 32]) -> (Vec<u8>, Vec<u8>) {
    let mut k = Vec::with_capacity(16);
    k.extend_from_slice(&(((RecType::FILE_INFO.0 as u64) << 60) | stream_id).to_le_bytes());
    k.extend_from_slice(&(1u64 << 56).to_le_bytes()); // lba 0, type 1 (DATA_HASH)
    let mut v = Vec::with_capacity(35);
    v.extend_from_slice(&1u16.to_le_bytes()); // 1 block
    v.push(32); // sha256 length
    v.extend_from_slice(&digest);
    (k, v)
}

fn padded_block_sha256(data: &[u8]) -> [u8; 32] {
    let mut blk = [0u8; BS];
    blk[..data.len()].copy_from_slice(data);
    sha256::digest(&blk)
}

fn build_sealed_fixture(cfg: SealConfig) -> SealedFixture {
    let dev = Arc::new(MemDevice::new(1024 * BS));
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
    let vol_oid = cx.volume_oid(0).expect("vol 0 oid");

    // Populate two files through the normal write path so all inode/drec/dstream records are authentic.
    let (alpha_ino, beta_ino) = {
        let session = Session::open(Arc::clone(&cx), vol_oid, None, false).expect("rw session");
        let a = session
            .change(Edit::Create { attributes: 0 }, |w, txn| {
                let ino = w.create(txn, ROOT_DIR, b"alpha.txt", FILE)?;
                w.write_at(txn, ino, 0, ALPHA)?;
                Ok(ino)
            })
            .expect("write alpha");
        let b = session
            .change(Edit::Create { attributes: 0 }, |w, txn| {
                let ino = w.create(txn, ROOT_DIR, b"beta.txt", FILE)?;
                w.write_at(txn, ino, 0, BETA)?;
                Ok(ino)
            })
            .expect("write beta");
        session.unmount().expect("unmount");
        (a, b)
    };

    // Re-open read-only to extract the authentic catalog records, extents, and omap addresses.
    let cx = Arc::new(Container::open(Arc::clone(&dev) as Arc<dyn Device>).expect("reopen"));
    let vol = Volume::open(&cx, vol_oid).expect("open unsealed vol");
    let sb_paddr = cx.resolve(cx.omap(), vol_oid).expect("sb paddr") as usize;
    let mut sb = *vol.superblock();
    let xid = sb.o.xid.get();
    let root_oid = sb.root_tree_oid.get();
    let omap_paddr = sb.omap_oid.get() as usize;

    let alpha_stream = vol.inode(alpha_ino).unwrap().unwrap().val().private_id;
    let beta_stream = vol.inode(beta_ino).unwrap().unwrap().val().private_id;

    let mut fext_records: Vec<([u8; 16], [u8; 16])> = Vec::new();
    let mut alpha_data_paddr = 0usize;
    for (stream_id, is_alpha) in [(alpha_stream, true), (beta_stream, false)] {
        vol.extents(stream_id, 0, |e| {
            let mut k = [0u8; 16];
            k[..8].copy_from_slice(&stream_id.to_le_bytes());
            k[8..].copy_from_slice(&e.logical.to_le_bytes());
            let mut v = [0u8; 16];
            v[..8].copy_from_slice(&e.len.to_le_bytes());
            v[8..].copy_from_slice(&(e.phys as u64).to_le_bytes());
            fext_records.push((k, v));
            if is_alpha && e.logical == 0 {
                alpha_data_paddr = e.phys as usize;
            }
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
    assert!(alpha_data_paddr > 0);

    // Collect catalog entries without FILE_EXTENT (sealed volumes keep extents in fext_tree).
    let mut leaf1_recs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut leaf2_recs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    let mut it = vol.fs_tree().expect("fs_tree").iter().expect("iter");
    while let Some((k, v)) = it.next_with(|k, v| (k.to_vec(), v.to_vec())).expect("next") {
        let hdr = jrec::key_header(&k).expect("hdr");
        if hdr.rec_type() == RecType::FILE_EXTENT {
            continue;
        }
        if hdr.obj_id() < beta_ino {
            leaf1_recs.push((k, v));
        } else {
            leaf2_recs.push((k, v));
        }
    }

    // Add FILE_INFO (HashRun) records for alpha (in leaf1) and optionally beta (in leaf2).
    let mut alpha_digest = padded_block_sha256(ALPHA);
    if cfg.stale_alpha_file_hash {
        alpha_digest[0] ^= 0xff;
    }
    leaf1_recs.push(make_file_info_record(alpha_stream, alpha_digest));
    if !cfg.omit_beta_file_hash {
        leaf2_recs.push(make_file_info_record(
            beta_stream,
            padded_block_sha256(BETA),
        ));
    }
    assert!(!leaf1_recs.is_empty() && !leaf2_recs.is_empty());

    // Build two BTNODE_LEAF | BTNODE_HASHED | BTNODE_NOHEADER leaf blocks.
    let leaf_spec = NodeSpec {
        oid: 0,
        xid,
        storage: Storage::VIRTUAL,
        subtype: ObjType::FSTREE,
        level: 0,
        is_root: false,
        is_leaf: true,
        hashed: true,
        noheader: true,
        layout: Layout::Variable,
    };
    let mut leaf1_blk = vec![0u8; BS];
    build_btree_node(
        &mut leaf1_blk,
        &leaf_spec,
        leaf1_recs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        None,
    )
    .expect("build leaf1");
    leaf1_blk[..32].fill(0);
    let mut leaf2_blk = vec![0u8; BS];
    build_btree_node(
        &mut leaf2_blk,
        &leaf_spec,
        leaf2_recs.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
        None,
    )
    .expect("build leaf2");
    leaf2_blk[..32].fill(0);

    let mut hash1 = sha256::digest(&leaf1_blk);
    if cfg.stale_child1_hash {
        hash1[0] ^= 0xaa;
    }
    let hash2 = if cfg.zero_child2_hash {
        [0u8; 32]
    } else {
        sha256::digest(&leaf2_blk)
    };

    // Build BTNODE_ROOT | BTNODE_HASHED | BTNODE_NOHEADER index root pointing to rel_oid 1 & 2.
    let mut idx1_val = [0u8; 40];
    idx1_val[..8].copy_from_slice(&1u64.to_le_bytes());
    idx1_val[8..40].copy_from_slice(&hash1);
    let mut idx2_val = [0u8; 40];
    idx2_val[..8].copy_from_slice(&2u64.to_le_bytes());
    idx2_val[8..40].copy_from_slice(&hash2);

    let root_entries = [
        (leaf1_recs[0].0.as_slice(), idx1_val.as_slice()),
        (leaf2_recs[0].0.as_slice(), idx2_val.as_slice()),
    ];
    let root_info = BtreeInfo {
        fixed: BtreeInfoFixed {
            flags: U32::new(tree_flag::KV_NONALIGNED | tree_flag::HASHED | tree_flag::NOHEADER),
            node_size: U32::new(BS as u32),
            key_size: U32::new(0),
            val_size: U32::new(0),
        },
        longest_key: U32::new(64),
        longest_val: U32::new(256),
        key_count: U64::new((leaf1_recs.len() + leaf2_recs.len()) as u64),
        node_count: U64::new(3),
    };
    let root_spec = NodeSpec {
        oid: 0,
        xid,
        storage: Storage::VIRTUAL,
        subtype: ObjType::FSTREE,
        level: 1,
        is_root: true,
        is_leaf: false,
        hashed: true,
        noheader: true,
        layout: Layout::Variable,
    };
    let mut root_blk = vec![0u8; BS];
    build_btree_node(
        &mut root_blk,
        &root_spec,
        root_entries.into_iter(),
        Some(&root_info),
    )
    .expect("build sealed root");
    root_blk[..32].fill(0);
    let real_root_hash = sha256::digest(&root_blk);

    // Build IntegrityMetaPhys block (Fletcher-64 checksummed).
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
        version: U32::new(cfg.imeta_version),
        flags: U32::new(cfg.imeta_flags),
        hash_type: U32::new(HashType::SHA256.0),
        root_hash_offset: U32::new(cfg.imeta_root_hash_offset),
        broken_xid: U64::new(cfg.imeta_broken_xid),
        reserved: [U64::new(0); 9],
    };
    imeta_blk[..size_of::<IntegrityMetaPhys>()].copy_from_slice(pod::as_bytes(&imeta));
    let mut stored_root_hash = real_root_hash;
    if cfg.mismatch_root_hash {
        stored_root_hash[0] ^= 0x55;
    }
    let off = cfg.imeta_root_hash_offset as usize;
    if off + 32 <= BS {
        imeta_blk[off..off + 32].copy_from_slice(&stored_root_hash);
    }
    checksum::seal(&mut imeta_blk);

    // Build physical fext_tree root (Fletcher-64 checksummed).
    let p_leaf1 = 900usize;
    let p_leaf2 = 901usize;
    let p_root = 902usize;
    let p_imeta = 903usize;
    let p_fext = 904usize;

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
    .expect("build fext_tree");
    checksum::seal(&mut fext_blk);

    // Drop the open Container before mutating raw image bytes.
    drop(vol);
    drop(cx);
    let mut img = dev.snapshot();

    // Locate the volume's omap tree root block and replace its entries.
    let omap_hdr =
        *pod::read::<OmapPhys>(&img[omap_paddr * BS..(omap_paddr + 1) * BS]).expect("omap hdr");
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
            OmapKey::new(root_oid + 1, xid),
            OmapVal {
                flags: U32::new(omap_val_flag::NOHEADER),
                size: U32::new(BS as u32),
                paddr: I64::new(p_leaf1 as i64),
            },
        ),
        (
            OmapKey::new(root_oid + 2, xid),
            OmapVal {
                flags: U32::new(if cfg.clear_leaf2_noheader {
                    0
                } else {
                    omap_val_flag::NOHEADER
                }),
                size: U32::new(BS as u32),
                paddr: I64::new(p_leaf2 as i64),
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
        key_count: U64::new(omap_entries.len() as u64),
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
    let mut omap_tree_blk = vec![0u8; BS];
    build_btree_node(
        &mut omap_tree_blk,
        &omap_spec,
        omap_entries
            .iter()
            .map(|(k, v)| (pod::as_bytes(k), pod::as_bytes(v))),
        Some(&omap_info),
    )
    .expect("build omap tree");
    checksum::seal(&mut omap_tree_blk);

    // Write the new blocks into the image.
    img[p_leaf1 * BS..(p_leaf1 + 1) * BS].copy_from_slice(&leaf1_blk);
    img[p_leaf2 * BS..(p_leaf2 + 1) * BS].copy_from_slice(&leaf2_blk);
    img[p_root * BS..(p_root + 1) * BS].copy_from_slice(&root_blk);
    img[p_imeta * BS..(p_imeta + 1) * BS].copy_from_slice(&imeta_blk);
    img[p_fext * BS..(p_fext + 1) * BS].copy_from_slice(&fext_blk);
    img[p_omap_tree * BS..(p_omap_tree + 1) * BS].copy_from_slice(&omap_tree_blk);

    // Update volume superblock to sealed System volume and reseal its Fletcher-64 checksum.
    sb.role = apfuse_core::le::U16::new(VolumeRole::SYSTEM.0);
    sb.incompatible_features = U64::new(sb.incompatible_features.get() | incompat::SEALED_VOLUME);
    sb.integrity_meta_oid = U64::new(imeta_oid);
    sb.fext_tree_oid = U64::new(p_fext as u64);
    sb.fext_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
    let sb_slice = &mut img[sb_paddr * BS..(sb_paddr + 1) * BS];
    sb_slice[..size_of::<ApfsSuperblock>()].copy_from_slice(pod::as_bytes(&sb));
    checksum::seal(sb_slice);

    SealedFixture {
        bytes: img,
        root_hash: real_root_hash,
        p_root,
        p_leaf2,
        p_imeta,
        p_fext,
        p_omap_tree,
        alpha_data_paddr,
    }
}

fn read_file(vol: &Volume<'_>, name: &[u8]) -> apfuse_core::Result<Vec<u8>> {
    let entry = vol.lookup(ROOT_DIR, name)?.ok_or(Error::NotFound)?;
    let inode = vol.inode(entry.file_id())?.ok_or(Error::NotFound)?;
    let mut out = vec![0u8; inode.size() as usize];
    let n = vol.read_stream(inode.val().private_id, inode.size(), 0, &mut out)?;
    out.truncate(n);
    Ok(out)
}

#[test]
fn intact_sealed_volume_verifies_tree_and_data_and_refuses_writes() {
    let fix = build_sealed_fixture(SealConfig::default());
    let dev = Arc::new(MemDevice::from_bytes(fix.bytes.clone())) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(dev).expect("open intact container"));
    let oid = cx.volume_oid(0).expect("vol 0");

    let vol = Volume::open(&cx, oid).expect("open intact sealed volume");
    assert_eq!(vol.seal_status(), Some(SealStatus::Intact(fix.root_hash)));
    assert_eq!(vol.seal_sha256(), Some(&fix.root_hash));
    assert!(vol.is_seal_verified());
    assert_eq!(read_file(&vol, b"alpha.txt").expect("read alpha"), ALPHA);
    assert_eq!(read_file(&vol, b"beta.txt").expect("read beta"), BETA);

    // Writable session must be refused on an intact sealed volume.
    assert!(matches!(
        Session::open(Arc::clone(&cx), oid, None, false),
        Err(Error::ReadOnly)
    ));
    let ro = Session::open(Arc::clone(&cx), oid, None, true).expect("ro session");
    assert_eq!(ro.read().published().seal_sha256(), Some(&fix.root_hash));

    // Tampering root node on an intact seal must fail with Checksum.
    let mut bad_root = fix.bytes.clone();
    bad_root[fix.p_root * BS + BS - 41] ^= 1;
    let cx_bad = Container::open(Arc::new(MemDevice::from_bytes(bad_root))).expect("open");
    assert!(matches!(
        Volume::open(&cx_bad, oid),
        Err(Error::Checksum { .. })
    ));

    // Tampering child leaf node on an intact seal must fail with Checksum.
    let mut bad_leaf = fix.bytes.clone();
    bad_leaf[fix.p_leaf2 * BS + BS - 1] ^= 1;
    let cx_bad = Container::open(Arc::new(MemDevice::from_bytes(bad_leaf))).expect("open");
    let vol_bad = Volume::open(&cx_bad, oid).expect("root itself intact");
    assert!(matches!(
        read_file(&vol_bad, b"beta.txt"),
        Err(Error::Checksum { .. })
    ));

    // Tampering file data on an intact seal must fail hash verification.
    let mut bad_data = fix.bytes.clone();
    bad_data[fix.alpha_data_paddr * BS] ^= 1;
    let cx_bad = Container::open(Arc::new(MemDevice::from_bytes(bad_data))).expect("open");
    let vol_bad = Volume::open(&cx_bad, oid).expect("open");
    assert!(matches!(
        read_file(&vol_bad, b"alpha.txt"),
        Err(Error::Malformed(
            "sealed file data does not match its hash record"
        ))
    ));
}

#[test]
fn broken_seal_reads_readonly_without_claiming_verified_seal() {
    // Mirrors what macOS MSUPrepareUpdate leaves on a live System volume:
    // APFS_SEAL_BROKEN + broken_xid, stale root hash, stale and zeroed child
    // hashes, stale FILE_INFO on one file, and missing FILE_INFO on another.
    let cfg = SealConfig {
        imeta_flags: APFS_SEAL_BROKEN,
        imeta_broken_xid: 5755,
        mismatch_root_hash: true,
        stale_child1_hash: true,
        zero_child2_hash: true,
        stale_alpha_file_hash: true,
        omit_beta_file_hash: true,
        ..SealConfig::default()
    };
    let fix = build_sealed_fixture(cfg);
    let dev = Arc::new(MemDevice::from_bytes(fix.bytes.clone())) as Arc<dyn Device>;
    let cx = Arc::new(Container::open(dev).expect("open broken-seal container"));
    let oid = cx.volume_oid(0).expect("vol 0");

    let vol = Volume::open(&cx, oid).expect("broken-seal volume must open read-only");
    assert_eq!(
        vol.seal_status(),
        Some(SealStatus::Broken { broken_xid: 5755 })
    );
    // Must NEVER be reported as a verified seal digest.
    assert_eq!(vol.seal_sha256(), None);
    assert!(!vol.is_seal_verified());

    // Both files remain readable read-only through fext_tree.
    assert_eq!(read_file(&vol, b"alpha.txt").expect("read alpha"), ALPHA);
    assert_eq!(read_file(&vol, b"beta.txt").expect("read beta"), BETA);

    // Writable open is STILL refused; read-only session succeeds.
    assert!(matches!(
        Session::open(Arc::clone(&cx), oid, None, false),
        Err(Error::ReadOnly)
    ));
    let ro = Session::open(Arc::clone(&cx), oid, None, true).expect("ro session");
    assert_eq!(
        ro.read().published().seal_status(),
        Some(SealStatus::Broken { broken_xid: 5755 })
    );
    assert_eq!(ro.read().published().seal_sha256(), None);
    assert!(!ro.read().volume().is_seal_verified());

    // Metadata checksums (IntegrityMetaPhys and fext_tree) are STILL verified.
    let mut bad_imeta = fix.bytes.clone();
    bad_imeta[fix.p_imeta * BS + 200] ^= 1;
    let cx_bad = Container::open(Arc::new(MemDevice::from_bytes(bad_imeta))).expect("open");
    assert!(matches!(
        Volume::open(&cx_bad, oid),
        Err(Error::Checksum { .. })
    ));

    let mut bad_fext = fix.bytes.clone();
    bad_fext[fix.p_fext * BS + 200] ^= 1;
    let cx_bad = Container::open(Arc::new(MemDevice::from_bytes(bad_fext))).expect("open");
    assert!(matches!(
        Volume::open(&cx_bad, oid),
        Err(Error::Checksum { .. })
    ));

    // Headerless B-tree node structure is STILL enforced on broken seals.
    let mut bad_hdr = fix.bytes.clone();
    bad_hdr[fix.p_leaf2 * BS] = 1; // violates zeroed 32-byte ObjPhys header
    let cx_bad = Container::open(Arc::new(MemDevice::from_bytes(bad_hdr))).expect("open");
    let vol_bad = Volume::open(&cx_bad, oid).expect("root itself structurally valid");
    assert!(matches!(
        read_file(&vol_bad, b"beta.txt"),
        Err(Error::Malformed("invalid sealed filesystem child"))
    ));

    // OMAP_VAL_NOHEADER is STILL required on broken-seal catalog nodes.
    let fix_noflag = build_sealed_fixture(SealConfig {
        clear_leaf2_noheader: true,
        ..cfg
    });
    let cx_bad = Container::open(Arc::new(MemDevice::from_bytes(fix_noflag.bytes))).expect("open");
    let vol_bad = Volume::open(&cx_bad, oid).expect("open");
    assert!(matches!(
        read_file(&vol_bad, b"beta.txt"),
        Err(Error::Malformed("invalid sealed object map entry"))
    ));
    let _ = fix.p_omap_tree;
}

#[test]
fn malformed_integrity_metadata_is_still_refused() {
    let cases = [
        // broken_xid without APFS_SEAL_BROKEN
        SealConfig {
            imeta_flags: 0,
            imeta_broken_xid: 5755,
            ..SealConfig::default()
        },
        // unknown integrity metadata flag
        SealConfig {
            imeta_flags: APFS_SEAL_BROKEN | (1 << 1),
            imeta_broken_xid: 5755,
            ..SealConfig::default()
        },
        // unsupported integrity metadata version
        SealConfig {
            imeta_version: 3,
            imeta_flags: APFS_SEAL_BROKEN,
            imeta_broken_xid: 5755,
            ..SealConfig::default()
        },
        // root_hash_offset inside IntegrityMetaPhys v2 header
        SealConfig {
            imeta_flags: APFS_SEAL_BROKEN,
            imeta_broken_xid: 5755,
            imeta_root_hash_offset: 64,
            ..SealConfig::default()
        },
    ];
    for cfg in cases {
        let fix = build_sealed_fixture(cfg);
        let cx = Container::open(Arc::new(MemDevice::from_bytes(fix.bytes))).expect("open");
        let oid = cx.volume_oid(0).expect("vol 0");
        assert!(matches!(
            Volume::open(&cx, oid),
            Err(Error::Malformed("unusable volume seal"))
        ));
    }
}
