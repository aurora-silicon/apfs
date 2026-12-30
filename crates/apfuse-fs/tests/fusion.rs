// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! End-to-end tests for two-tier Fusion containers (`NX_INCOMPAT_FUSION`,
//! tier-2 addressing, `FUSION_MIDDLE_TREE`, and `NX_FUSION_WBC` overlays).

use std::sync::{Arc, Mutex};

use apfuse_core::btree::{BtreeInfo, BtreeInfoFixed, tree_flag};
use apfuse_core::btree_build::{Layout, NodeSpec, build};
use apfuse_core::checksum;
use apfuse_core::fusion::{
    FUSION_MT_DIRTY, FUSION_MT_TENANT, FUSION_UUID_TIER2_BIT, FUSION_WBC_LIST_VERSION,
    FUSION_WBC_VERSION, FusionMtKey, FusionMtVal, FusionWbcListEntry, FusionWbcListPhysHeader,
    FusionWbcPhys, make_tier2_block,
};
use apfuse_core::jrec::ino::ROOT_DIR;
use apfuse_core::jrec::{JFileExtentKey, JFileExtentVal, JKey, RecType};
use apfuse_core::le::{I64, U32, U64};
use apfuse_core::nx::{
    CHECKPOINT_MAP_LAST, CheckpointMapPhysHeader, CheckpointMapping, NX_MAGIC, NxSuperblock,
    PRange, incompat as nx_incompat,
};
use apfuse_core::object::{ObjPhys, ObjType, Storage};
use apfuse_core::omap::{OmapKey, OmapPhys, OmapVal};
use apfuse_core::pod;
use apfuse_core::volume::ApfsSuperblock;
use apfuse_core::Error;

use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};
use apfuse_fs::ops::NewFile;
use apfuse_fs::session::{Edit, Session};
use apfuse_fs::{Container, Device, Volume};

const BS: usize = 4096;

#[derive(Clone)]
struct MemDevice(Arc<Mutex<Vec<u8>>>);

impl MemDevice {
    fn new(blocks: usize) -> Self {
        Self(Arc::new(Mutex::new(vec![0u8; blocks * BS])))
    }

    fn read_block(&self, blk: u64) -> Vec<u8> {
        let g = self.0.lock().unwrap();
        let off = blk as usize * BS;
        g[off..off + BS].to_vec()
    }

    fn write_block(&self, blk: u64, data: &[u8]) {
        assert_eq!(data.len(), BS);
        let mut g = self.0.lock().unwrap();
        let off = blk as usize * BS;
        g[off..off + BS].copy_from_slice(data);
    }
}

impl Device for MemDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        let g = self.0.lock().unwrap();
        let start = offset as usize;
        let end = start + buf.len();
        if end > g.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "read past end of memory device",
            ));
        }
        buf.copy_from_slice(&g[start..end]);
        Ok(())
    }

    fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        let mut g = self.0.lock().unwrap();
        let start = offset as usize;
        let end = start + buf.len();
        if end > g.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "write past end of memory device",
            ));
        }
        g[start..end].copy_from_slice(buf);
        Ok(())
    }

    fn flush(&self) -> std::io::Result<()> {
        Ok(())
    }

    fn size(&self) -> Option<u64> {
        Some(self.0.lock().unwrap().len() as u64)
    }
}

/// Build a synthetic two-tier Fusion container:
/// - `ssd.bin`: 2 blocks stored directly on tier 1 (SSD).
/// - `hdd.bin`: 2 blocks stored directly on tier 2 (HDD).
/// - `mixed.bin`: 3 blocks: block 0 on tier 1, block 1 on tier 2, block 2 on tier 1.
/// - `cached.bin`: 2 blocks addressed on tier 2 (poisoned on HDD) but redirected
///   by `FUSION_MIDDLE_TREE` to fresh blocks on tier 1.
/// - `wbc.bin`: 2 blocks addressed on tier 2 (poisoned on HDD, stale in middle tree)
///   with block 0 overridden by `NX_FUSION_WBC_LIST` (wrapped ring buffer) and
///   block 1 served from `FUSION_MIDDLE_TREE`.
/// - The volume's filesystem tree root itself is relocated to tier 2 so omap
///   resolution and metadata reads across tiers are exercised too.
fn build_fusion_fixture() -> (
    MemDevice,
    MemDevice,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
) {
    let tier0_blocks = 2048usize;
    let tier2_blocks = 512usize;
    let tier0 = MemDevice::new(tier0_blocks);
    let tier2 = MemDevice::new(tier2_blocks);

    let opts = FormatOptions {
        block_size: BS as u32,
        block_count: Some(tier0_blocks as u64),
        uuid: Some([0x42; 16]),
        max_file_systems: Some(4),
        initial_volume: Some(VolumeOptions::new("FusionVol")),
    };
    format_container(Arc::new(tier0.clone()), opts).unwrap();

    let ssd_data: Vec<u8> = (0..2 * BS).map(|i| ((i * 3 + 1) & 0xff) as u8).collect();
    let hdd_data: Vec<u8> = (0..2 * BS).map(|i| ((i * 5 + 7) & 0xff) as u8).collect();
    let mixed_data: Vec<u8> = (0..3 * BS).map(|i| ((i * 7 + 13) & 0xff) as u8).collect();
    let cached_data: Vec<u8> = (0..2 * BS).map(|i| ((i * 11 + 19) & 0xff) as u8).collect();
    let wbc_data: Vec<u8> = (0..2 * BS).map(|i| ((i * 13 + 23) & 0xff) as u8).collect();

    let attrs = NewFile {
        mode: 0o100644,
        uid: 0,
        gid: 0,
        rdev: 0,
    };

    let cx = Arc::new(Container::open(Arc::new(tier0.clone())).unwrap());
    let vol_oid = cx.volume_oid(0).unwrap();
    let session = Session::open(cx, vol_oid, None, false).unwrap();

    let (hdd_id, mixed_id, cached_id, wbc_id) = session
        .change(Edit::Create { attributes: 0 }, |w, txn| {
            let ssd_id = w.create(txn, ROOT_DIR, b"ssd.bin", attrs)?;
            w.write_at(txn, ssd_id, 0, &ssd_data)?;

            let hdd_id = w.create(txn, ROOT_DIR, b"hdd.bin", attrs)?;
            w.write_at(txn, hdd_id, 0, &hdd_data)?;

            let mixed_id = w.create(txn, ROOT_DIR, b"mixed.bin", attrs)?;
            w.write_at(txn, mixed_id, 0, &mixed_data)?;

            let cached_id = w.create(txn, ROOT_DIR, b"cached.bin", attrs)?;
            w.write_at(txn, cached_id, 0, &cached_data)?;

            let wbc_id = w.create(txn, ROOT_DIR, b"wbc.bin", attrs)?;
            w.write_at(txn, wbc_id, 0, &wbc_data)?;

            Ok((hdd_id, mixed_id, cached_id, wbc_id))
        })
        .unwrap();
    session.unmount().unwrap();

    // Inspect the committed container so we can rewrite extents and add Fusion
    // metadata cleanly on top of the latest checkpoint.
    let cx = Container::open(Arc::new(tier0.clone())).unwrap();
    let vol = Volume::open(&cx, vol_oid).unwrap();
    let mixed_extents = vol.extent_map(vol.inode(mixed_id).unwrap().unwrap().val().private_id).unwrap();
    let mixed_t0_blk0 = mixed_extents[0].phys;
    let mixed_t0_blk2 = mixed_extents[0].phys + 2;

    let hdd_stream = vol.inode(hdd_id).unwrap().unwrap().val().private_id;
    let mixed_stream = vol.inode(mixed_id).unwrap().unwrap().val().private_id;
    let cached_stream = vol.inode(cached_id).unwrap().unwrap().val().private_id;
    let wbc_stream = vol.inode(wbc_id).unwrap().unwrap().val().private_id;

    let sb = *cx.superblock();
    let xid = cx.xid();
    let vol_sb_paddr = cx.resolve(cx.omap(), vol_oid).unwrap();
    let vol_sb_block = tier0.read_block(vol_sb_paddr as u64);
    let vol_sb = pod::get::<ApfsSuperblock>(&vol_sb_block).unwrap();
    let vol_omap_paddr = vol_sb.omap_oid.get();
    let vol_omap_block = tier0.read_block(vol_omap_paddr);
    let vol_omap = pod::get::<OmapPhys>(&vol_omap_block).unwrap();
    let vol_omap_root_paddr = vol_omap.tree_oid.get();
    let root_tree_oid = vol_sb.root_tree_oid.get();
    let root_tree_paddr = cx.resolve(vol.omap(), root_tree_oid).unwrap() as u64;

    // 1. Place data blocks on tier 2 and cache/WBC staging blocks on tier 0
    //    (using high block numbers near the end of tier 0, far from formatted blocks).
    let t2_hdd_local = 20u64;
    tier2.write_block(t2_hdd_local, &hdd_data[..BS]);
    tier2.write_block(t2_hdd_local + 1, &hdd_data[BS..]);

    let t2_mixed_local = 30u64;
    tier2.write_block(t2_mixed_local, &mixed_data[BS..2 * BS]);

    // `cached.bin`: poison tier 2, put real bytes in tier 0 cache blocks.
    let t2_cached_local = 40u64;
    tier2.write_block(t2_cached_local, &vec![0xDE; BS]);
    tier2.write_block(t2_cached_local + 1, &vec![0xAD; BS]);
    let t0_cached_blk = 1800u64;
    tier0.write_block(t0_cached_blk, &cached_data[..BS]);
    tier0.write_block(t0_cached_blk + 1, &cached_data[BS..]);

    // `wbc.bin`: poison tier 2, put stale block 0 + live block 1 in middle-tree
    // tier 0 blocks, and put live block 0 in WBC tier 0 block!
    let t2_wbc_local = 50u64;
    tier2.write_block(t2_wbc_local, &vec![0x11; BS]);
    tier2.write_block(t2_wbc_local + 1, &vec![0x22; BS]);
    let t0_wbc_mt_blk = 1810u64;
    tier0.write_block(t0_wbc_mt_blk, &vec![0x33; BS]); // stale MT copy for block 0
    tier0.write_block(t0_wbc_mt_blk + 1, &wbc_data[BS..]); // live MT copy for block 1
    let t0_wbc_live_blk = 1820u64;
    tier0.write_block(t0_wbc_live_blk, &wbc_data[..BS]); // latest WBC copy for block 0

    // 2. Rebuild the volume's single-leaf filesystem root tree with rewritten
    //    extents pointing into tier 2 (and mixed tier 1 + tier 2), and move that
    //    root tree block itself onto tier 2!
    let orig_root_block = tier0.read_block(root_tree_paddr);
    let orig_node = apfuse_core::btree::Node::new(&orig_root_block, 0, 0).unwrap();
    assert!(orig_node.is_root() && orig_node.is_leaf());

    let mut records: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    for i in 0..orig_node.len() {
        let (k, v) = orig_node.entry(i).unwrap();
        let hdr = apfuse_core::jrec::key_header(k).unwrap();
        if hdr.rec_type() == RecType::FILE_EXTENT {
            let id = hdr.obj_id();
            if id == hdd_stream {
                let fk = JFileExtentKey {
                    hdr: JKey::new(hdd_stream, RecType::FILE_EXTENT),
                    logical_addr: 0.into(),
                };
                let fv = JFileExtentVal {
                    len_and_flags: ((2 * BS) as u64).into(),
                    phys_block_num: make_tier2_block(t2_hdd_local, BS as u64).unwrap().into(),
                    crypto_id: 0.into(),
                };
                records.push((pod::as_bytes(&fk).to_vec(), pod::as_bytes(&fv).to_vec()));
                continue;
            }
            if id == mixed_stream {
                let segs = [
                    (0u64, mixed_t0_blk0),
                    (BS as u64, make_tier2_block(t2_mixed_local, BS as u64).unwrap()),
                    ((2 * BS) as u64, mixed_t0_blk2),
                ];
                for (logical, phys) in segs {
                    let fk = JFileExtentKey {
                        hdr: JKey::new(mixed_stream, RecType::FILE_EXTENT),
                        logical_addr: logical.into(),
                    };
                    let fv = JFileExtentVal {
                        len_and_flags: (BS as u64).into(),
                        phys_block_num: phys.into(),
                        crypto_id: 0.into(),
                    };
                    records.push((pod::as_bytes(&fk).to_vec(), pod::as_bytes(&fv).to_vec()));
                }
                continue;
            }
            if id == cached_stream {
                let fk = JFileExtentKey {
                    hdr: JKey::new(cached_stream, RecType::FILE_EXTENT),
                    logical_addr: 0.into(),
                };
                let fv = JFileExtentVal {
                    len_and_flags: ((2 * BS) as u64).into(),
                    phys_block_num: make_tier2_block(t2_cached_local, BS as u64).unwrap().into(),
                    crypto_id: 0.into(),
                };
                records.push((pod::as_bytes(&fk).to_vec(), pod::as_bytes(&fv).to_vec()));
                continue;
            }
            if id == wbc_stream {
                let fk = JFileExtentKey {
                    hdr: JKey::new(wbc_stream, RecType::FILE_EXTENT),
                    logical_addr: 0.into(),
                };
                let fv = JFileExtentVal {
                    len_and_flags: ((2 * BS) as u64).into(),
                    phys_block_num: make_tier2_block(t2_wbc_local, BS as u64).unwrap().into(),
                    crypto_id: 0.into(),
                };
                records.push((pod::as_bytes(&fk).to_vec(), pod::as_bytes(&fv).to_vec()));
                continue;
            }
        }
        records.push((k.to_vec(), v.to_vec()));
    }

    let mut new_fs_root = vec![0u8; BS];
    let orig_fs_info = *orig_node.info().unwrap();
    let fs_spec = NodeSpec {
        oid: root_tree_oid,
        xid,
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
        &mut new_fs_root,
        &fs_spec,
        records.iter().map(|(k, v)| (&k[..], &v[..])),
        Some(&orig_fs_info),
    )
    .unwrap();
    // Place the new FS tree root on tier 2 (and poison the old tier-0 copy).
    let t2_fs_root_local = 60u64;
    let t2_fs_root_paddr = make_tier2_block(t2_fs_root_local, BS as u64).unwrap();
    tier2.write_block(t2_fs_root_local, &new_fs_root);
    tier0.write_block(root_tree_paddr, &vec![0xFF; BS]);

    // Update the volume's omap root leaf to map `root_tree_oid -> t2_fs_root_paddr`.
    let orig_omap_root = tier0.read_block(vol_omap_root_paddr);
    let omap_node = apfuse_core::btree::Node::new(&orig_omap_root, 16, 16).unwrap();
    assert!(omap_node.is_root() && omap_node.is_leaf());
    let mut omap_entries: Vec<(OmapKey, OmapVal)> = Vec::new();
    for i in 0..omap_node.len() {
        let (k, v) = omap_node.entry(i).unwrap();
        let ok = pod::get::<OmapKey>(k).unwrap();
        let mut ov = pod::get::<OmapVal>(v).unwrap();
        if ok.oid.get() == root_tree_oid {
            ov.paddr = I64::new(t2_fs_root_paddr as i64);
        }
        omap_entries.push((ok, ov));
    }
    let mut new_omap_root = vec![0u8; BS];
    let orig_omap_info = *omap_node.info().unwrap();
    let omap_spec = NodeSpec {
        oid: vol_omap_root_paddr,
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
    build(
        &mut new_omap_root,
        &omap_spec,
        omap_entries
            .iter()
            .map(|(k, v)| (pod::as_bytes(k), pod::as_bytes(v))),
        Some(&orig_omap_info),
    )
    .unwrap();
    tier0.write_block(vol_omap_root_paddr, &new_omap_root);

    // 3. Build `FUSION_MIDDLE_TREE` root at tier 0 block 1900.
    let mt_root_paddr = 1900u64;
    let mt_entries = [
        (
            FusionMtKey {
                paddr: I64::new(make_tier2_block(t2_cached_local, BS as u64).unwrap() as i64),
            },
            FusionMtVal {
                lba: I64::new(t0_cached_blk as i64),
                length: 2.into(),
                flags: (FUSION_MT_DIRTY | FUSION_MT_TENANT).into(),
            },
        ),
        (
            FusionMtKey {
                paddr: I64::new(make_tier2_block(t2_wbc_local, BS as u64).unwrap() as i64),
            },
            FusionMtVal {
                lba: I64::new(t0_wbc_mt_blk as i64),
                length: 2.into(),
                flags: (FUSION_MT_DIRTY | FUSION_MT_TENANT).into(),
            },
        ),
    ];
    let mut mt_root = vec![0u8; BS];
    let mt_info = BtreeInfo {
        fixed: BtreeInfoFixed {
            flags: U32::new(tree_flag::PHYSICAL),
            node_size: U32::new(BS as u32),
            key_size: U32::new(8),
            val_size: U32::new(16),
        },
        longest_key: U32::new(8),
        longest_val: U32::new(16),
        key_count: U64::new(mt_entries.len() as u64),
        node_count: U64::new(1),
    };
    let mt_spec = NodeSpec {
        oid: mt_root_paddr,
        xid,
        storage: Storage::PHYSICAL,
        subtype: ObjType::FUSION_MIDDLE_TREE,
        level: 0,
        is_root: true,
        is_leaf: true,
        hashed: false,
        noheader: false,
        layout: Layout::Fixed {
            key_size: 8,
            val_size: 16,
        },
    };
    build(
        &mut mt_root,
        &mt_spec,
        mt_entries
            .iter()
            .map(|(k, v)| (pod::as_bytes(k), pod::as_bytes(v))),
        Some(&mt_info),
    )
    .unwrap();
    tier0.write_block(mt_root_paddr, &mt_root);

    // 4. Build `NX_FUSION_WBC` (ephemeral) and `NX_FUSION_WBC_LIST` (physical at 1901)
    //    with a wrapped ring buffer (index_begin = 3, index_end = 1, index_max = 4)
    //    holding an older entry followed by the final override for `wbc.bin` block 0.
    let wbc_list_paddr = 1901u64;
    let mut wbc_list_block = vec![0u8; BS];
    let list_hdr = FusionWbcListPhysHeader {
        o: ObjPhys {
            cksum: 0.into(),
            oid: wbc_list_paddr.into(),
            xid: xid.into(),
            ty: U32::new(Storage::PHYSICAL | ObjType::NX_FUSION_WBC_LIST.0),
            subtype: 0.into(),
        },
        version: FUSION_WBC_LIST_VERSION.into(),
        tail_offset: 0.into(),
        index_begin: 3.into(),
        index_end: 1.into(),
        index_max: 4.into(),
        reserved: 0.into(),
    };
    wbc_list_block[..64].copy_from_slice(pod::as_bytes(&list_hdr));
    // Slot 3 (read first): stale temporary override for wbc block 0
    let entry_old = FusionWbcListEntry {
        wbc_lba: I64::new(t0_wbc_mt_blk as i64),
        target_lba: I64::new(make_tier2_block(t2_wbc_local, BS as u64).unwrap() as i64),
        length: 1.into(),
    };
    // Slot 0 (read second, wins!): live override for wbc block 0
    let entry_live = FusionWbcListEntry {
        wbc_lba: I64::new(t0_wbc_live_blk as i64),
        target_lba: I64::new(make_tier2_block(t2_wbc_local, BS as u64).unwrap() as i64),
        length: 1.into(),
    };
    wbc_list_block[64..64 + 24].copy_from_slice(pod::as_bytes(&entry_live));
    wbc_list_block[64 + 3 * 24..64 + 4 * 24].copy_from_slice(pod::as_bytes(&entry_old));
    checksum::seal(&mut wbc_list_block);
    tier0.write_block(wbc_list_paddr, &wbc_list_block);

    // Place `NX_FUSION_WBC` in the next slot of the checkpoint data ring and
    // register it in the checkpoint map!
    let wbc_oid = sb.next_oid.get() + 100;
    let data_base = sb.xp_data_base.get() as u64;
    let data_ring = sb.xp_data_blocks.get();
    let data_len = sb.xp_data_len.get();
    assert!(data_len < data_ring);
    let wbc_data_slot = (sb.xp_data_index.get() + data_len) % data_ring;
    let wbc_data_paddr = data_base + u64::from(wbc_data_slot);

    let mut wbc_block = vec![0u8; BS];
    let wbc_phys = FusionWbcPhys {
        o: ObjPhys {
            cksum: 0.into(),
            oid: wbc_oid.into(),
            xid: xid.into(),
            ty: U32::new(Storage::EPHEMERAL | ObjType::NX_FUSION_WBC.0),
            subtype: 0.into(),
        },
        version: FUSION_WBC_VERSION.into(),
        list_head_oid: wbc_list_paddr.into(),
        list_tail_oid: wbc_list_paddr.into(),
        stable_head_offset: 0.into(),
        stable_tail_offset: 0.into(),
        list_blocks_count: 1.into(),
        reserved: 0.into(),
        used_by_rc: 0.into(),
        rc_stash: PRange::default(),
    };
    wbc_block[..104].copy_from_slice(pod::as_bytes(&wbc_phys));
    checksum::seal(&mut wbc_block);
    tier0.write_block(wbc_data_paddr, &wbc_block);

    // Append `NX_FUSION_WBC` to the checkpoint map block of the active checkpoint.
    let desc_base = sb.xp_desc_base.get() as u64;
    let desc_ring = sb.xp_desc_blocks.get();
    let map_slot = sb.xp_desc_index.get();
    assert_eq!(sb.xp_desc_len.get(), 2);
    let map_paddr = desc_base + u64::from(map_slot);
    let mut map_block = tier0.read_block(map_paddr);
    let mut map_hdr = pod::get::<CheckpointMapPhysHeader>(&map_block).unwrap();
    let count = map_hdr.count.get() as usize;
    map_hdr.count = U32::new((count + 1) as u32);
    map_hdr.flags = U32::new(CHECKPOINT_MAP_LAST);
    map_block[..40].copy_from_slice(pod::as_bytes(&map_hdr));
    let new_mapping = CheckpointMapping {
        ty: U32::new(Storage::EPHEMERAL | ObjType::NX_FUSION_WBC.0),
        subtype: 0.into(),
        size: (BS as u32).into(),
        pad: 0.into(),
        fs_oid: 0.into(),
        oid: wbc_oid.into(),
        paddr: wbc_data_paddr.into(),
    };
    let map_off = 40 + count * 40;
    map_block[map_off..map_off + 40].copy_from_slice(pod::as_bytes(&new_mapping));
    checksum::seal(&mut map_block);
    tier0.write_block(map_paddr, &map_block);

    // 5. Stamp Fusion superblock fields on tier 0 (both active checkpoint and block 0)
    //    and write the paired tier-2 superblock at block 0 of tier 2.
    let mut main_fusion_uuid = [0x33u8; 16];
    main_fusion_uuid[0] &= !FUSION_UUID_TIER2_BIT;
    let mut tier2_fusion_uuid = main_fusion_uuid;
    tier2_fusion_uuid[0] |= FUSION_UUID_TIER2_BIT;

    let mut nx_main = sb;
    nx_main.incompatible_features = U64::new(nx_main.incompatible_features.get() | nx_incompat::FUSION);
    nx_main.fusion_uuid = main_fusion_uuid;
    nx_main.fusion_mt_oid = U64::new(mt_root_paddr);
    nx_main.fusion_wbc_oid = U64::new(wbc_oid);
    nx_main.fusion_wbc = PRange {
        start_paddr: I64::new(1800),
        block_count: U64::new(64),
    };
    nx_main.xp_data_len = U32::new(data_len + 1);
    nx_main.xp_data_next = U32::new((sb.xp_data_index.get() + data_len + 1) % data_ring);

    let mut nx_main_block = vec![0u8; BS];
    nx_main_block[..1408].copy_from_slice(pod::as_bytes(&nx_main));
    checksum::seal(&mut nx_main_block);
    let sb_slot = (sb.xp_desc_index.get() + sb.xp_desc_len.get() - 1) % desc_ring;
    tier0.write_block(desc_base + u64::from(sb_slot), &nx_main_block);
    tier0.write_block(0, &nx_main_block);

    // Tier-2 block-0 superblock (no checkpoint ring of its own).
    let mut nx_t2: NxSuperblock = pod::get(&[0u8; 1408]).unwrap();
    nx_t2.o = ObjPhys {
        cksum: 0.into(),
        oid: 1.into(),
        xid: 1.into(),
        ty: U32::new(Storage::EPHEMERAL | ObjType::NX_SUPERBLOCK.0),
        subtype: 0.into(),
    };
    nx_t2.magic = U32::new(NX_MAGIC);
    nx_t2.block_size = U32::new(BS as u32);
    nx_t2.block_count = U64::new(tier2_blocks as u64);
    nx_t2.incompatible_features = U64::new(nx_incompat::VERSION2 | nx_incompat::FUSION);
    nx_t2.uuid = nx_main.uuid;
    nx_t2.fusion_uuid = tier2_fusion_uuid;
    let mut nx_t2_block = vec![0u8; BS];
    nx_t2_block[..1408].copy_from_slice(pod::as_bytes(&nx_t2));
    checksum::seal(&mut nx_t2_block);
    tier2.write_block(0, &nx_t2_block);

    (tier0, tier2, ssd_data, hdd_data, mixed_data, cached_data, wbc_data)
}

fn read_all(vol: &Volume<'_>, name: &[u8]) -> Vec<u8> {
    let entry = vol.lookup(ROOT_DIR, name).unwrap().unwrap();
    let inode = vol.inode(entry.file_id()).unwrap().unwrap();
    let size = vol.stat_size(&inode).unwrap() as usize;
    let mut out = vec![0u8; size];
    let n = vol.read(&inode, 0, &mut out).unwrap();
    assert_eq!(n, size);
    out
}

#[test]
fn fusion_two_tier_reads_middle_tree_wbc_and_auto_ordering() {
    let (tier0, tier2, ssd_data, hdd_data, mixed_data, cached_data, wbc_data) =
        build_fusion_fixture();

    // Open in both (tier0, tier2) and reversed (tier2, tier0) argument orders.
    for (first, second) in [
        (Arc::new(tier0.clone()) as Arc<dyn Device>, Arc::new(tier2.clone()) as Arc<dyn Device>),
        (Arc::new(tier2.clone()) as Arc<dyn Device>, Arc::new(tier0.clone()) as Arc<dyn Device>),
    ] {
        let cx = Container::open_fusion(first, second).unwrap();
        assert_eq!(cx.block_count(), 2048);
        assert_eq!(cx.tier2_block_count(), 512);
        assert_eq!(cx.fusion_redirect_count(), 3);

        let vol_oid = cx.volume_oid(0).unwrap();
        let vol = Volume::open(&cx, vol_oid).unwrap();

        assert_eq!(read_all(&vol, b"ssd.bin"), ssd_data);
        assert_eq!(read_all(&vol, b"hdd.bin"), hdd_data);
        assert_eq!(read_all(&vol, b"mixed.bin"), mixed_data);
        assert_eq!(read_all(&vol, b"cached.bin"), cached_data);
        assert_eq!(read_all(&vol, b"wbc.bin"), wbc_data);

        // Also test unaligned sub-block reads spanning the WBC -> MT boundary in wbc.bin.
        let entry = vol.lookup(ROOT_DIR, b"wbc.bin").unwrap().unwrap();
        let inode = vol.inode(entry.file_id()).unwrap().unwrap();
        let mut slice = vec![0u8; 512];
        let n = vol.read(&inode, (BS - 256) as u64, &mut slice).unwrap();
        assert_eq!(n, 512);
        assert_eq!(&slice[..], &wbc_data[BS - 256..BS + 256]);

        // Writable session must be refused; read-only session must succeed.
        let cx = Arc::new(cx);
        assert!(matches!(
            Session::open(Arc::clone(&cx), vol_oid, None, false),
            Err(Error::Unsupported {
                feature: "writing a Fusion container",
                ..
            })
        ));
        let ro = Session::open(Arc::clone(&cx), vol_oid, None, true).unwrap();
        assert!(!ro.writable());
    }
}

#[test]
fn fusion_rejects_mismatched_and_single_device_tier2_access() {
    let (tier0, tier2, ..) = build_fusion_fixture();

    // Passing the same tier twice must fail UUID pairing.
    assert!(Container::open_fusion(Arc::new(tier0.clone()), Arc::new(tier0.clone())).is_err());

    // Tampering with tier2 fusion_uuid must fail pairing.
    let bad_tier2 = MemDevice(Arc::new(Mutex::new(tier2.0.lock().unwrap().clone())));
    let mut blk = bad_tier2.read_block(0);
    let mut sb = pod::get::<NxSuperblock>(&blk).unwrap();
    sb.fusion_uuid[15] ^= 1;
    blk[..1408].copy_from_slice(pod::as_bytes(&sb));
    checksum::seal(&mut blk);
    bad_tier2.write_block(0, &blk);
    assert!(Container::open_fusion(Arc::new(tier0.clone()), Arc::new(bad_tier2)).is_err());

    // Opening only tier0 via single-device Container::open succeeds at the
    // container level, but trying to open the volume whose root tree lives on
    // tier 2 fails cleanly instead of reading garbage.
    let single = Container::open(Arc::new(tier0.clone())).unwrap();
    assert_eq!(single.tier2_block_count(), 0);
    let vol_oid = single.volume_oid(0).unwrap();
    assert!(Volume::open(&single, vol_oid).is_err());

    // Claiming more blocks on tier 2 than the tier-2 device actually holds must
    // be rejected at open_fusion.
    let huge_t2 = MemDevice(Arc::new(Mutex::new(tier2.0.lock().unwrap().clone())));
    let mut blk = huge_t2.read_block(0);
    let mut sb = pod::get::<NxSuperblock>(&blk).unwrap();
    sb.block_count = U64::new(sb.block_count.get() + 1);
    blk[..1408].copy_from_slice(pod::as_bytes(&sb));
    checksum::seal(&mut blk);
    huge_t2.write_block(0, &blk);
    assert!(Container::open_fusion(Arc::new(tier0.clone()), Arc::new(huge_t2)).is_err());

    // A non-Fusion container must be rejected by open_fusion.
    let plain = MemDevice::new(1024);
    format_container(
        Arc::new(plain.clone()),
        FormatOptions {
            block_size: BS as u32,
            block_count: Some(1024),
            uuid: Some([0x77; 16]),
            max_file_systems: Some(2),
            initial_volume: Some(VolumeOptions::new("Plain")),
        },
    )
    .unwrap();
    assert!(Container::open_fusion(Arc::new(plain), Arc::new(tier2)).is_err());
}

#[test]
fn fusion_rejects_out_of_bounds_middle_tree_and_wbc_entries() {
    let (tier0, tier2, ..) = build_fusion_fixture();

    // Corrupt a WBC list entry so `wbc_lba` points past the end of tier 0.
    let bad_wbc = MemDevice(Arc::new(Mutex::new(tier0.0.lock().unwrap().clone())));
    let mut list_blk = bad_wbc.read_block(1901);
    let mut entry = pod::get::<FusionWbcListEntry>(&list_blk[64..64 + 24]).unwrap();
    entry.wbc_lba = I64::new(2048);
    list_blk[64..64 + 24].copy_from_slice(pod::as_bytes(&entry));
    checksum::seal(&mut list_blk);
    bad_wbc.write_block(1901, &list_blk);
    assert!(Container::open_fusion(Arc::new(bad_wbc), Arc::new(tier2.clone())).is_err());

    // Corrupt a middle-tree record so its `fmv_lba` points past tier 0.
    let bad_mt = MemDevice(Arc::new(Mutex::new(tier0.0.lock().unwrap().clone())));
    let orig_mt = bad_mt.read_block(1900);
    let node = apfuse_core::btree::Node::new(&orig_mt, 8, 16).unwrap();
    let info = *node.info().unwrap();
    let (k0, v0) = node.entry(0).unwrap();
    let mut val0 = pod::get::<FusionMtVal>(v0).unwrap();
    val0.lba = I64::new(2047);
    val0.length = U32::new(2); // 2047 + 2 > 2048
    let mut rebuilt = vec![0u8; BS];
    let spec = NodeSpec {
        oid: 1900,
        xid: node.header().o.xid.get(),
        storage: Storage::PHYSICAL,
        subtype: ObjType::FUSION_MIDDLE_TREE,
        level: 0,
        is_root: true,
        is_leaf: true,
        hashed: false,
        noheader: false,
        layout: Layout::Fixed {
            key_size: 8,
            val_size: 16,
        },
    };
    build(
        &mut rebuilt,
        &spec,
        [(k0, pod::as_bytes(&val0))].into_iter(),
        Some(&info),
    )
    .unwrap();
    bad_mt.write_block(1900, &rebuilt);
    assert!(Container::open_fusion(Arc::new(bad_mt), Arc::new(tier2)).is_err());
}

/// Memory device that reports `size() == None` so superblock geometry checks
/// must enforce `main.block_count < tier2_block_base(bs)` without device size.
struct UnsizedDevice(MemDevice);

impl Device for UnsizedDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
        self.0.read_at(offset, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
        self.0.write_at(offset, buf)
    }
    fn flush(&self) -> std::io::Result<()> {
        self.0.flush()
    }
    fn size(&self) -> Option<u64> {
        None
    }
}

#[test]
fn fusion_rejects_oversized_main_block_count_and_checkpoint_clearing_fusion_flag() {
    let (tier0, tier2, ..) = build_fusion_fixture();
    let base = apfuse_core::fusion::tier2_block_base(BS as u64).unwrap();

    // 1. Main block_count >= tier2_block_base must be rejected even when
    //    `Device::size()` is `None` (preventing tier-1/tier-2 address aliasing).
    let oversized_t0 = MemDevice(Arc::new(Mutex::new(tier0.0.lock().unwrap().clone())));
    let mut blk0 = oversized_t0.read_block(0);
    let mut sb = pod::get::<NxSuperblock>(&blk0).unwrap();
    sb.block_count = U64::new(base);
    blk0[..1408].copy_from_slice(pod::as_bytes(&sb));
    checksum::seal(&mut blk0);
    oversized_t0.write_block(0, &blk0);
    let desc_base = sb.xp_desc_base.get() as u64;
    let desc_ring = sb.xp_desc_blocks.get();
    let sb_slot = (sb.xp_desc_index.get() + sb.xp_desc_len.get() - 1) % desc_ring;
    oversized_t0.write_block(desc_base + u64::from(sb_slot), &blk0);
    assert!(
        Container::open_fusion(
            Arc::new(UnsizedDevice(oversized_t0)),
            Arc::new(tier2.clone()),
        )
        .is_err()
    );

    // 2. Latest checkpoint superblock clearing `NX_INCOMPAT_FUSION` while
    //    block 0 still declares Fusion must be rejected by `open_fusion`.
    let cleared_cp_t0 = MemDevice(Arc::new(Mutex::new(tier0.0.lock().unwrap().clone())));
    let mut cp_blk = cleared_cp_t0.read_block(desc_base + u64::from(sb_slot));
    let mut cp_sb = pod::get::<NxSuperblock>(&cp_blk).unwrap();
    cp_sb.incompatible_features =
        U64::new(cp_sb.incompatible_features.get() & !nx_incompat::FUSION);
    cp_blk[..1408].copy_from_slice(pod::as_bytes(&cp_sb));
    checksum::seal(&mut cp_blk);
    cleared_cp_t0.write_block(desc_base + u64::from(sb_slot), &cp_blk);
    assert!(Container::open_fusion(Arc::new(cleared_cp_t0), Arc::new(tier2.clone())).is_err());

    // 3. A Fusion middle-tree OID pointing into tier-2 address space must be
    //    rejected before any tier-2 read can enter the block cache.
    let t2_mt_t0 = MemDevice(Arc::new(Mutex::new(tier0.0.lock().unwrap().clone())));
    let t2_mt_t2 = MemDevice(Arc::new(Mutex::new(tier2.0.lock().unwrap().clone())));
    // Copy the valid middle-tree root block onto tier-2 local block 50.
    let mt_blk = t2_mt_t0.read_block(1900);
    t2_mt_t2.write_block(50, &mt_blk);
    let mut sb_blk = t2_mt_t0.read_block(desc_base + u64::from(sb_slot));
    let mut mt_sb = pod::get::<NxSuperblock>(&sb_blk).unwrap();
    mt_sb.fusion_mt_oid = U64::new(base | 50);
    sb_blk[..1408].copy_from_slice(pod::as_bytes(&mt_sb));
    checksum::seal(&mut sb_blk);
    t2_mt_t0.write_block(desc_base + u64::from(sb_slot), &sb_blk);
    assert!(Container::open_fusion(Arc::new(t2_mt_t0), Arc::new(t2_mt_t2)).is_err());
}
