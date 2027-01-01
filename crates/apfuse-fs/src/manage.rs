// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Container creation, volume lifecycle (create and delete with roles and
//! volume groups), and container resize (grow and shrink).

#[allow(unused_imports)]
use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use apfuse_core::bitmap;
use apfuse_core::btree::{BtreeInfo, BtreeInfoFixed, Node, tree_flag};
use apfuse_core::btree_build::{Layout, NodeSpec, build as build_btree_node};
use apfuse_core::checksum;
use apfuse_core::directory::{dt, new_name_word};
use apfuse_core::extent::FileExtent;
use apfuse_core::jrec::{DrecKey, DrecVal, InodeVal, JKey, PhysExtVal, RecType, ino};
use apfuse_core::le::{I64, U16, U32, U64};
use apfuse_core::nx::{
    CHECKPOINT_MAP_LAST, CheckpointMapPhysHeader, CheckpointMapping, NX_DEFAULT_BLOCK_SIZE,
    NX_MAGIC, NX_MAX_FILE_SYSTEMS, NX_MAXIMUM_BLOCK_SIZE, NX_MINIMUM_BLOCK_SIZE,
    NX_MINIMUM_CONTAINER_SIZE, NxSuperblock, incompat as nx_incompat,
};
use apfuse_core::object::{OID_NX_SUPERBLOCK, OID_RESERVED_COUNT, ObjPhys, ObjType, Oid, Paddr, Storage};
use apfuse_core::omap::{OmapKey, OmapPhys, OmapVal, omap_flag};
use apfuse_core::pod;
use apfuse_core::spaceman::{
    ChunkInfo, ChunkInfoBlockHeader, CibAddrBlockHeader, SD_MAIN, SD_TIER2, SFQ_IP, SFQ_MAIN,
    SpacemanPhys, sm_flag,
};
use apfuse_core::volume::{
    APFS_MAGIC, APFS_VOLNAME_LEN, ApfsModifiedBy, ApfsSuperblock, FIRST_USER_ID, UNIFIED_ID_MARK,
    VolumeRole, feature as vol_feature, fs_flag, incompat as vol_incompat,
};
use apfuse_core::volume_select::VolumeSelector;
use apfuse_core::xfield::{XFieldWriter, ino_ext, xf_flag};
use apfuse_core::{Error, Result};

use crate::block::Block;
use crate::container::Container;
use crate::device::Device;
use crate::runs::RunSet;
use crate::sync::Arc;
use crate::volume::Volume;

/// Base inode prefix for a `SYSTEM` volume participating in a volume group
/// with `VOLGRP_SYSTEM_INO_SPACE` (bits 32..59 set, leaving the low 32 bits
/// for System volume object IDs, matching macOS APFS volume-group layout).
const SYSTEM_INO_SPACE_BASE: u64 = 0x0fff_ffff_0000_0000;

/// Physical blocks owned by a freshly created empty volume (omap header, omap
/// tree, fs_tree, extentref_tree, snap_meta_tree; the volume superblock itself
/// is container-level and excluded from `fs_alloc_count`).
const INITIAL_VOL_OWNED_BLOCKS: u64 = 5;

/// Default container size unit for `nx_max_file_systems` (512 MiB per volume slot).
const MAX_FILE_SYSTEMS_STRIDE: u64 = 512 << 20;

/// Compute the default `nx_max_file_systems` slot limit for a container of
/// `container_bytes` bytes, matching Apple's `newfs_apfs` and `apfsck` rule:
/// `ceil(container_bytes / 512 MiB)`, clamped to `1..=NX_MAX_FILE_SYSTEMS`.
pub fn default_max_file_systems(container_bytes: u64) -> u32 {
    container_bytes
        .div_ceil(MAX_FILE_SYSTEMS_STRIDE)
        .clamp(1, NX_MAX_FILE_SYSTEMS as u64) as u32
}

/// Options for formatting a new APFS container.
#[derive(Clone, Debug)]
pub struct FormatOptions {
    /// Container block size in bytes (power of two in `4096..=65536`; default 4096).
    pub block_size: u32,
    /// Number of container blocks to format (defaults to the full device size).
    pub block_count: Option<u64>,
    /// Container UUID (generated if omitted).
    pub uuid: Option<[u8; 16]>,
    /// Maximum volume slots (`1..=100`; defaults to
    /// `default_max_file_systems(container_bytes)`).
    pub max_file_systems: Option<u32>,
    /// Optional initial volume created immediately after container creation.
    pub initial_volume: Option<VolumeOptions>,
}

impl Default for FormatOptions {
    fn default() -> Self {
        Self {
            block_size: NX_DEFAULT_BLOCK_SIZE,
            block_count: None,
            uuid: None,
            max_file_systems: None,
            initial_volume: None,
        }
    }
}

/// Options for adding a volume to an existing container.
#[derive(Clone, Debug)]
pub struct VolumeOptions {
    /// UTF-8 volume name (1..=255 bytes, no NUL).
    pub name: String,
    /// APFS volume role (`VolumeRole::NONE`, `SYSTEM`, `DATA`, `PREBOOT`,
    /// `RECOVERY`, `VM`, etc.).
    pub role: VolumeRole,
    /// Explicit volume group UUID (16 bytes). Mutually exclusive with `group_with`.
    pub volume_group_id: Option<[u8; 16]>,
    /// Join (or form) a volume group with an existing volume in the container.
    /// When the peer has no group ID yet, its `vol_uuid` becomes the group ID
    /// on both volumes atomically.
    pub group_with: Option<VolumeSelector>,
    /// Format as case-sensitive (`APFSX`); default is case-insensitive.
    pub case_sensitive: bool,
    /// Reserved blocks guaranteed to this volume (default 0).
    pub reserve_blocks: u64,
    /// Maximum blocks this volume may allocate (0 = unlimited).
    pub quota_blocks: u64,
    /// Volume UUID (generated if omitted).
    pub uuid: Option<[u8; 16]>,
    /// Creation timestamp in nanoseconds since the Unix epoch.
    pub now_ns: u64,
}

impl VolumeOptions {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            role: VolumeRole::NONE,
            volume_group_id: None,
            group_with: None,
            case_sensitive: false,
            reserve_blocks: 0,
            quota_blocks: 0,
            uuid: None,
            now_ns: current_time_ns(),
        }
    }
}

/// Parse a human-readable volume role name or single-letter `diskutil` shorthand.
pub fn parse_volume_role(input: &str) -> Option<VolumeRole> {
    let lower = input.trim().to_ascii_lowercase();
    match lower.as_str() {
        "none" | "0" => Some(VolumeRole::NONE),
        "system" | "s" => Some(VolumeRole::SYSTEM),
        "user" | "u" => Some(VolumeRole::USER),
        "recovery" | "r" => Some(VolumeRole::RECOVERY),
        "vm" | "v" => Some(VolumeRole::VM),
        "preboot" | "b" => Some(VolumeRole::PREBOOT),
        "installer" | "i" => Some(VolumeRole::INSTALLER),
        "data" | "d" => Some(VolumeRole::DATA),
        "baseband" => Some(VolumeRole::BASEBAND),
        "update" => Some(VolumeRole::UPDATE),
        "xart" => Some(VolumeRole::XART),
        "hardware" => Some(VolumeRole::HARDWARE),
        "backup" | "e" => Some(VolumeRole::BACKUP),
        "enterprise" => Some(VolumeRole::ENTERPRISE),
        "prelogin" => Some(VolumeRole::PRELOGIN),
        _ => None,
    }
}

fn is_known_role(role: VolumeRole) -> bool {
    matches!(
        role,
        VolumeRole::NONE
            | VolumeRole::SYSTEM
            | VolumeRole::USER
            | VolumeRole::RECOVERY
            | VolumeRole::VM
            | VolumeRole::PREBOOT
            | VolumeRole::INSTALLER
            | VolumeRole::DATA
            | VolumeRole::BASEBAND
            | VolumeRole::UPDATE
            | VolumeRole::XART
            | VolumeRole::HARDWARE
            | VolumeRole::BACKUP
            | VolumeRole::ENTERPRISE
            | VolumeRole::PRELOGIN
    )
}

fn validate_volume_options(opts: &VolumeOptions) -> Result<()> {
    if opts.name.is_empty()
        || opts.name.len() >= APFS_VOLNAME_LEN
        || opts.name.as_bytes().contains(&0)
    {
        return Err(Error::Invalid("volume name"));
    }
    if !is_known_role(opts.role) {
        return Err(Error::Invalid("volume role"));
    }
    if opts.volume_group_id.is_some() && opts.group_with.is_some() {
        return Err(Error::Invalid("conflicting volume group options"));
    }
    if opts.volume_group_id == Some([0u8; 16]) {
        return Err(Error::Invalid("zero volume group UUID"));
    }
    if opts.quota_blocks != 0 && opts.quota_blocks < opts.reserve_blocks {
        return Err(Error::Invalid("volume quota smaller than reserve"));
    }
    if opts.quota_blocks != 0 && opts.quota_blocks < INITIAL_VOL_OWNED_BLOCKS {
        return Err(Error::Invalid("volume quota smaller than initial metadata"));
    }
    Ok(())
}

/// Format a new v2 APFS container on `dev`, optionally creating an initial volume.
///
/// Validates all geometry and initial-volume options before writing any blocks
/// to `dev`.
pub fn format_container(dev: Arc<dyn Device>, opts: FormatOptions) -> Result<Arc<Container>> {
    if dev.is_read_only() {
        return Err(Error::ReadOnly);
    }
    let bs = opts.block_size;
    if !bs.is_power_of_two() || !(NX_MINIMUM_BLOCK_SIZE..=NX_MAXIMUM_BLOCK_SIZE).contains(&bs) {
        return Err(Error::Invalid("container block size"));
    }
    let bs_u64 = u64::from(bs);
    let bs_usize = bs as usize;

    let dev_size = dev.size().ok_or(Error::Invalid("unknown device size"))?;
    let total_blocks = match opts.block_count {
        Some(n) => n,
        None => dev_size / bs_u64,
    };
    let container_bytes = total_blocks
        .checked_mul(bs_u64)
        .ok_or(Error::Invalid("container size overflow"))?;
    if container_bytes < NX_MINIMUM_CONTAINER_SIZE || container_bytes > dev_size {
        return Err(Error::Invalid("container block count"));
    }

    let max_fs = opts
        .max_file_systems
        .unwrap_or_else(|| default_max_file_systems(container_bytes));
    if max_fs == 0 || max_fs as usize > NX_MAX_FILE_SYSTEMS {
        return Err(Error::Invalid("max_file_systems"));
    }

    if let Some(ref vopts) = opts.initial_volume {
        validate_volume_options(vopts)?;
        if vopts.group_with.is_some() {
            return Err(Error::Invalid("initial volume cannot use group_with"));
        }
    }

    let blocks_per_chunk = bs_u64 * 8;
    let chunks_per_cib = (bs_u64 - size_of::<ChunkInfoBlockHeader>() as u64)
        / size_of::<ChunkInfo>() as u64;
    let cibs_per_cab = (bs_u64 - size_of::<CibAddrBlockHeader>() as u64) / 8;

    let chunk_count = total_blocks.div_ceil(blocks_per_chunk);
    let cib_count = u32::try_from(chunk_count.div_ceil(chunks_per_cib))
        .map_err(|_| Error::Invalid("container too large"))?;

    let xp_desc_blocks = (total_blocks / 1024).clamp(8, 64) as u32;
    let xp_data_blocks = (total_blocks / 64).clamp(32, 2048) as u32;

    // Apple's spaceman invariant requires ip_block_count == (chunks + cibs + cabs) * 3.
    let mut cab_count = 0u32;
    let (ip_block_count, ip_bm_size_in_blocks, ip_bm_tx_multiplier, ip_bm_block_count, struct_size, ip_bm_xid_offset, ip_bitmap_offset, ip_bm_free_next_offset, addr_offset) = loop {
        let ip_block_count = (chunk_count + u64::from(cib_count) + u64::from(cab_count)) * 3;
        let ip_bm_size_in_blocks = u32::try_from(ip_block_count.div_ceil(bs_u64 * 8))
            .map_err(|_| Error::Invalid("internal pool too large"))?;
        let ip_bm_tx_multiplier = 16u32;
        let ip_bm_block_count = ip_bm_tx_multiplier
            .checked_mul(ip_bm_size_in_blocks)
            .ok_or(Error::Invalid("internal pool bitmap ring overflow"))?;

        let struct_size = size_of::<SpacemanPhys>() as u32;
        let ip_bm_xid_offset = struct_size;
        let ip_bitmap_offset = ip_bm_xid_offset
            .checked_add(8 * ip_bm_size_in_blocks)
            .ok_or(Error::NoSpace)?;
        let ip_bm_free_next_offset = ip_bitmap_offset
            .checked_add(2 * ip_bm_size_in_blocks)
            .ok_or(Error::NoSpace)?
            .next_multiple_of(8);
        let addr_offset = ip_bm_free_next_offset
            .checked_add(2 * ip_bm_block_count)
            .ok_or(Error::NoSpace)?
            .next_multiple_of(8);
        let max_direct = bs.checked_sub(addr_offset).ok_or(Error::NoSpace)? / 8;
        let needed_cabs = if cib_count <= max_direct {
            0u32
        } else {
            let cabs = u32::try_from(u64::from(cib_count).div_ceil(cibs_per_cab))
                .map_err(|_| Error::Invalid("container too large"))?;
            if cabs > max_direct {
                return Err(Error::NoSpace);
            }
            cabs
        };
        if needed_cabs == cab_count {
            break (
                ip_block_count,
                ip_bm_size_in_blocks,
                ip_bm_tx_multiplier,
                ip_bm_block_count,
                struct_size,
                ip_bm_xid_offset,
                ip_bitmap_offset,
                ip_bm_free_next_offset,
                addr_offset,
            );
        }
        cab_count = needed_cabs;
    };

    let xp_desc_base: u64 = 1;
    let xp_data_base: u64 = xp_desc_base + u64::from(xp_desc_blocks);
    let ip_bm_base: u64 = xp_data_base + u64::from(xp_data_blocks);
    let ip_base: u64 = ip_bm_base + u64::from(ip_bm_block_count);
    let omap_hdr_paddr: u64 = ip_base + ip_block_count;
    let omap_tree_paddr: u64 = omap_hdr_paddr + 1;
    let initial_used_main: u64 = omap_tree_paddr + 1;
    if initial_used_main + 8 > total_blocks {
        return Err(Error::NoSpace);
    }
    if let Some(ref vopts) = opts.initial_volume {
        // Mirror create_volume()'s exact capacity check before the first write
        // so an unserviceable initial-volume reserve leaves the target device
        // completely untouched.
        let initial_free = total_blocks - initial_used_main;
        let available = apfuse_core::space_budget::available_data(total_blocks, initial_free);
        let initial_charged = INITIAL_VOL_OWNED_BLOCKS.min(vopts.reserve_blocks);
        let reserve_need = vopts.reserve_blocks.saturating_sub(initial_charged);
        let needed = 6u64.checked_add(reserve_need).ok_or(Error::NoSpace)?;
        if needed > available {
            return Err(Error::NoSpace);
        }
    }

    let xid: u64 = 1;
    let sm_oid: Oid = OID_RESERVED_COUNT; // 1024
    let reaper_oid: Oid = OID_RESERVED_COUNT + 1; // 1025
    let fq_ip_oid: Oid = OID_RESERVED_COUNT + 2; // 1026
    let fq_main_oid: Oid = OID_RESERVED_COUNT + 3; // 1027
    let next_oid: Oid = OID_RESERVED_COUNT + 4; // 1028

    // Zero the checkpoint descriptor ring so no stale NXSB from a previous
    // image on the same partition can masquerade as a newer checkpoint.
    let zero_block = Block::zeroed(bs_usize);
    for slot in 0..xp_desc_blocks {
        write_block(&*dev, xp_desc_base + u64::from(slot), &zero_block)?;
    }

    // 1. Container object map header and empty physical B-tree root.
    let mut omap_tree_block = Block::zeroed(bs_usize);
    {
        let info = BtreeInfo {
            fixed: BtreeInfoFixed {
                flags: U32::new(tree_flag::SEQUENTIAL_INSERT | tree_flag::PHYSICAL),
                node_size: U32::new(bs),
                key_size: U32::new(16),
                val_size: U32::new(16),
            },
            longest_key: U32::new(0),
            longest_val: U32::new(0),
            key_count: U64::new(0),
            node_count: U64::new(1),
        };
        let spec = NodeSpec {
            oid: omap_tree_paddr,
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
        build_btree_node(&mut omap_tree_block, &spec, [].into_iter(), Some(&info))
            .ok_or(Error::Malformed("container omap tree does not fit"))?;
        checksum::seal(&mut omap_tree_block);
    }
    write_block(&*dev, omap_tree_paddr, &omap_tree_block)?;

    let mut omap_hdr_block = Block::zeroed(bs_usize);
    {
        let phys = pod::read_mut::<OmapPhys>(&mut omap_hdr_block)
            .ok_or(Error::Malformed("block too small for omap"))?;
        phys.o = ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(omap_hdr_paddr),
            xid: U64::new(xid),
            ty: U32::new(Storage::PHYSICAL | ObjType::OMAP.0),
            subtype: U32::new(0),
        };
        phys.flags = U32::new(omap_flag::MANUALLY_MANAGED);
        phys.snap_count = U32::new(0);
        phys.tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
        phys.snapshot_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
        phys.tree_oid = U64::new(omap_tree_paddr);
        phys.snapshot_tree_oid = U64::new(0);
        checksum::seal(&mut omap_hdr_block);
    }
    write_block(&*dev, omap_hdr_paddr, &omap_hdr_block)?;

    // 2. Main-device chunk bitmaps, CIBs, and (if needed) CABs in the internal pool.
    let mut ip_next: u64 = 0;
    let mut alloc_ip = || -> Result<u64> {
        if ip_next >= ip_block_count {
            return Err(Error::NoSpace);
        }
        let addr = ip_base + ip_next;
        ip_next += 1;
        Ok(addr)
    };

    let mut chunks = Vec::with_capacity(chunk_count as usize);
    for k in 0..chunk_count {
        let start = k * blocks_per_chunk;
        let len = blocks_per_chunk.min(total_blocks - start) as u32;
        if start < initial_used_main {
            let used = (initial_used_main - start).min(u64::from(len)) as usize;
            let bm_paddr = alloc_ip()?;
            let mut bm = Block::zeroed(bs_usize);
            bitmap::set_run(&mut bm, 0, used, true);
            write_block(&*dev, bm_paddr, &bm)?;
            chunks.push(ChunkInfo {
                xid: U64::new(xid),
                addr: U64::new(start),
                block_count: U32::new(len),
                free_count: U32::new(len - used as u32),
                bitmap_addr: I64::new(bm_paddr as Paddr),
            });
        } else {
            chunks.push(ChunkInfo {
                xid: U64::new(xid),
                addr: U64::new(start),
                block_count: U32::new(len),
                free_count: U32::new(len),
                bitmap_addr: I64::new(0),
            });
        }
    }

    let mut cib_addrs = Vec::with_capacity(cib_count as usize);
    for (ci, slice) in chunks.chunks(chunks_per_cib as usize).enumerate() {
        let cib_paddr = alloc_ip()?;
        let mut blk = Block::zeroed(bs_usize);
        {
            let hdr = pod::read_mut::<ChunkInfoBlockHeader>(&mut blk)
                .ok_or(Error::Malformed("block too small for CIB"))?;
            hdr.o = ObjPhys {
                cksum: U64::new(0),
                oid: U64::new(cib_paddr),
                xid: U64::new(xid),
                ty: U32::new(Storage::PHYSICAL | ObjType::SPACEMAN_CIB.0),
                subtype: U32::new(0),
            };
            hdr.index = U32::new(ci as u32);
            hdr.chunk_info_count = U32::new(slice.len() as u32);
        }
        for (j, info) in slice.iter().enumerate() {
            let off = size_of::<ChunkInfoBlockHeader>() + j * size_of::<ChunkInfo>();
            blk[off..off + size_of::<ChunkInfo>()].copy_from_slice(pod::as_bytes(info));
        }
        checksum::seal(&mut blk);
        write_block(&*dev, cib_paddr, &blk)?;
        cib_addrs.push(cib_paddr as Paddr);
    }

    let root_addrs = if cab_count == 0 {
        cib_addrs
    } else {
        let mut cab_addrs = Vec::with_capacity(cab_count as usize);
        for (idx, slice) in cib_addrs.chunks(cibs_per_cab as usize).enumerate() {
            let cab_paddr = alloc_ip()?;
            let mut blk = Block::zeroed(bs_usize);
            {
                let hdr = pod::read_mut::<CibAddrBlockHeader>(&mut blk)
                    .ok_or(Error::Malformed("block too small for CAB"))?;
                hdr.o = ObjPhys {
                    cksum: U64::new(0),
                    oid: U64::new(cab_paddr),
                    xid: U64::new(xid),
                    ty: U32::new(Storage::PHYSICAL | ObjType::SPACEMAN_CAB.0),
                    subtype: U32::new(0),
                };
                hdr.index = U32::new(idx as u32);
                hdr.cib_count = U32::new(slice.len() as u32);
            }
            for (j, &cib_addr) in slice.iter().enumerate() {
                let off = size_of::<CibAddrBlockHeader>() + j * 8;
                blk[off..off + 8].copy_from_slice(&cib_addr.to_le_bytes());
            }
            checksum::seal(&mut blk);
            write_block(&*dev, cab_paddr, &blk)?;
            cab_addrs.push(cab_paddr as Paddr);
        }
        cab_addrs
    };

    // Write the internal pool's own allocation bitmap in slots 0..ip_bm_size_in_blocks.
    let mut ip_bm = Block::zeroed(ip_bm_size_in_blocks as usize * bs_usize);
    bitmap::set_run(&mut ip_bm, 0, ip_next as usize, true);
    for slot in 0..ip_bm_size_in_blocks {
        let s = slot as usize;
        let slice = &ip_bm[s * bs_usize..(s + 1) * bs_usize];
        dev.write_at((ip_bm_base + u64::from(slot)) * bs_u64, slice)
            .map_err(|_| Error::Io)?;
    }

    // 3. Ephemeral objects in xp_data: Spaceman, Reaper, IP free queue, Main free queue.
    let mut sm_block = Block::zeroed(bs_usize);
    {
        let sm = pod::read_mut::<SpacemanPhys>(&mut sm_block)
            .ok_or(Error::Malformed("block too small for spaceman"))?;
        sm.o = ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(sm_oid),
            xid: U64::new(xid),
            ty: U32::new(Storage::EPHEMERAL | ObjType::SPACEMAN.0),
            subtype: U32::new(0),
        };
        sm.block_size = U32::new(bs);
        sm.blocks_per_chunk = U32::new(blocks_per_chunk as u32);
        sm.chunks_per_cib = U32::new(chunks_per_cib as u32);
        sm.cibs_per_cab = U32::new(cibs_per_cab as u32);
        sm.dev[SD_MAIN].block_count = U64::new(total_blocks);
        sm.dev[SD_MAIN].chunk_count = U64::new(chunk_count);
        sm.dev[SD_MAIN].cib_count = U32::new(cib_count);
        sm.dev[SD_MAIN].cab_count = U32::new(cab_count);
        sm.dev[SD_MAIN].free_count = U64::new(total_blocks - initial_used_main);
        sm.dev[SD_MAIN].addr_offset = U32::new(addr_offset);
        sm.dev[SD_TIER2].addr_offset = U32::new(addr_offset + (root_addrs.len() as u32) * 8);
        sm.flags = U32::new(sm_flag::VERSIONED);
        sm.ip_bm_tx_multiplier = U32::new(ip_bm_tx_multiplier);
        sm.ip_block_count = U64::new(ip_block_count);
        sm.ip_bm_size_in_blocks = U32::new(ip_bm_size_in_blocks);
        sm.ip_bm_block_count = U32::new(ip_bm_block_count);
        sm.ip_bm_base = I64::new(ip_bm_base as Paddr);
        sm.ip_base = I64::new(ip_base as Paddr);
        sm.fq[SFQ_IP].tree_oid = U64::new(fq_ip_oid);
        sm.fq[SFQ_IP].tree_node_limit =
            U16::new(crate::allocator::fq_ip_node_limit(bs, ip_block_count));
        sm.fq[SFQ_MAIN].tree_oid = U64::new(fq_main_oid);
        sm.fq[SFQ_MAIN].tree_node_limit =
            U16::new(crate::allocator::fq_main_node_limit(bs, total_blocks));
        sm.ip_bm_free_head = U16::new(ip_bm_size_in_blocks as u16);
        sm.ip_bm_free_tail = U16::new((ip_bm_block_count - 1) as u16);
        sm.ip_bm_xid_offset = U32::new(ip_bm_xid_offset);
        sm.ip_bitmap_offset = U32::new(ip_bitmap_offset);
        sm.ip_bm_free_next_offset = U32::new(ip_bm_free_next_offset);
        sm.version = U32::new(1);
        sm.struct_size = U32::new(struct_size);
    }
    for i in 0..ip_bm_size_in_blocks as usize {
        let off = ip_bm_xid_offset as usize + i * 8;
        sm_block[off..off + 8].copy_from_slice(&xid.to_le_bytes());
        let boff = ip_bitmap_offset as usize + i * 2;
        sm_block[boff..boff + 2].copy_from_slice(&(i as u16).to_le_bytes());
    }
    for slot in 0..ip_bm_block_count as usize {
        let val: u16 = if slot < ip_bm_size_in_blocks as usize
            || slot + 1 == ip_bm_block_count as usize
        {
            u16::MAX
        } else {
            (slot + 1) as u16
        };
        let off = ip_bm_free_next_offset as usize + slot * 2;
        sm_block[off..off + 2].copy_from_slice(&val.to_le_bytes());
    }
    for (i, &addr) in root_addrs.iter().enumerate() {
        let off = addr_offset as usize + i * 8;
        sm_block[off..off + 8].copy_from_slice(&addr.to_le_bytes());
    }
    checksum::seal(&mut sm_block);

    // Ephemeral NxReaperPhys (matching Apple's initial reaper state).
    let mut reaper_block = Block::zeroed(bs_usize);
    {
        let hdr = pod::read_mut::<ObjPhys>(&mut reaper_block)
            .ok_or(Error::Malformed("block too small for reaper"))?;
        *hdr = ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(reaper_oid),
            xid: U64::new(xid),
            ty: U32::new(Storage::EPHEMERAL | ObjType::NX_REAPER.0),
            subtype: U32::new(0),
        };
        // nr_next_reap_id = 1, nr_flags = NR_BHM_FLAG (1), nr_state_buffer_size = bs - 112.
        reaper_block[32..40].copy_from_slice(&1u64.to_le_bytes());
        reaper_block[64..68].copy_from_slice(&1u32.to_le_bytes());
        reaper_block[108..112].copy_from_slice(&(bs - 112).to_le_bytes());
        checksum::seal(&mut reaper_block);
    }

    let build_empty_fq = |oid: Oid| -> Result<Block> {
        let mut blk = Block::zeroed(bs_usize);
        let info = BtreeInfo {
            fixed: BtreeInfoFixed {
                flags: U32::new(
                    tree_flag::SEQUENTIAL_INSERT
                        | tree_flag::ALLOW_GHOSTS
                        | tree_flag::EPHEMERAL,
                ),
                node_size: U32::new(bs),
                key_size: U32::new(16),
                val_size: U32::new(8),
            },
            longest_key: U32::new(16),
            longest_val: U32::new(0),
            key_count: U64::new(0),
            node_count: U64::new(1),
        };
        let spec = NodeSpec {
            oid,
            xid,
            storage: Storage::EPHEMERAL,
            subtype: ObjType::SPACEMAN_FREE_QUEUE,
            level: 0,
            is_root: true,
            is_leaf: true,
            hashed: false,
            noheader: false,
            layout: Layout::Fixed {
                key_size: 16,
                val_size: 8,
            },
        };
        build_btree_node(&mut blk, &spec, [].into_iter(), Some(&info))
            .ok_or(Error::Malformed("free queue root does not fit"))?;
        checksum::seal(&mut blk);
        Ok(blk)
    };
    let fq_ip_block = build_empty_fq(fq_ip_oid)?;
    let fq_main_block = build_empty_fq(fq_main_oid)?;

    let ephemeral_entries = [
        (sm_oid, Storage::EPHEMERAL | ObjType::SPACEMAN.0, 0u32, sm_block),
        (reaper_oid, Storage::EPHEMERAL | ObjType::NX_REAPER.0, 0u32, reaper_block),
        (
            fq_ip_oid,
            Storage::EPHEMERAL | ObjType::BTREE.0,
            ObjType::SPACEMAN_FREE_QUEUE.0,
            fq_ip_block,
        ),
        (
            fq_main_oid,
            Storage::EPHEMERAL | ObjType::BTREE.0,
            ObjType::SPACEMAN_FREE_QUEUE.0,
            fq_main_block,
        ),
    ];

    let mut cpm_block = Block::zeroed(bs_usize);
    {
        let hdr = pod::read_mut::<CheckpointMapPhysHeader>(&mut cpm_block)
            .ok_or(Error::Malformed("block too small for checkpoint map"))?;
        hdr.o = ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(xp_desc_base),
            xid: U64::new(xid),
            ty: U32::new(Storage::PHYSICAL | ObjType::CHECKPOINT_MAP.0),
            subtype: U32::new(0),
        };
        hdr.flags = U32::new(CHECKPOINT_MAP_LAST);
        hdr.count = U32::new(ephemeral_entries.len() as u32);
    }
    for (i, (oid, ty, subtype, blk)) in ephemeral_entries.iter().enumerate() {
        let data_paddr = xp_data_base + i as u64;
        write_block(&*dev, data_paddr, blk)?;
        let mapping = CheckpointMapping {
            ty: U32::new(*ty),
            subtype: U32::new(*subtype),
            size: U32::new(bs),
            pad: U32::new(0),
            fs_oid: U64::new(0),
            oid: U64::new(*oid),
            paddr: U64::new(data_paddr),
        };
        let off = size_of::<CheckpointMapPhysHeader>() + i * size_of::<CheckpointMapping>();
        cpm_block[off..off + size_of::<CheckpointMapping>()].copy_from_slice(pod::as_bytes(&mapping));
    }
    checksum::seal(&mut cpm_block);
    write_block(&*dev, xp_desc_base, &cpm_block)?;

    // 4. Container superblock in xp_desc[1] and block 0.
    let uuid = opts.uuid.unwrap_or_else(generate_uuid);
    let mut nxsb_block = Block::zeroed(bs_usize);
    {
        let nx = pod::read_mut::<NxSuperblock>(&mut nxsb_block)
            .ok_or(Error::Malformed("block too small for NX superblock"))?;
        nx.o = ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(OID_NX_SUPERBLOCK),
            xid: U64::new(xid),
            ty: U32::new(Storage::EPHEMERAL | ObjType::NX_SUPERBLOCK.0),
            subtype: U32::new(0),
        };
        nx.magic = U32::new(NX_MAGIC);
        nx.block_size = U32::new(bs);
        nx.block_count = U64::new(total_blocks);
        nx.incompatible_features = U64::new(nx_incompat::VERSION2);
        nx.uuid = uuid;
        nx.next_oid = U64::new(next_oid);
        nx.next_xid = U64::new(xid + 1);
        nx.xp_desc_blocks = U32::new(xp_desc_blocks);
        nx.xp_data_blocks = U32::new(xp_data_blocks);
        nx.xp_desc_base = I64::new(xp_desc_base as Paddr);
        nx.xp_data_base = I64::new(xp_data_base as Paddr);
        nx.xp_desc_index = U32::new(0);
        nx.xp_desc_len = U32::new(2);
        nx.xp_desc_next = U32::new(2 % xp_desc_blocks);
        nx.xp_data_index = U32::new(0);
        nx.xp_data_len = U32::new(ephemeral_entries.len() as u32);
        nx.xp_data_next = U32::new(ephemeral_entries.len() as u32 % xp_data_blocks);
        nx.spaceman_oid = U64::new(sm_oid);
        nx.omap_oid = U64::new(omap_hdr_paddr);
        nx.reaper_oid = U64::new(reaper_oid);
        nx.max_file_systems = U32::new(max_fs);
        // nx_ephemeral_info[0]: version=1 (bits 0..16), structures_per_fs=4 (bits 16..32),
        // min_block_count_per_structure in 1..=8 (bits 32..48).
        let eph_min_blocks = (total_blocks / 4096).clamp(1, 8);
        nx.ephemeral_info[0] = U64::new((eph_min_blocks << 32) | (4 << 16) | 1);
        checksum::seal(&mut nxsb_block);
    }
    dev.write_durable((xp_desc_base + 1) * bs_u64, &nxsb_block)
        .map_err(|_| Error::Io)?;
    dev.write_durable(0, &nxsb_block).map_err(|_| Error::Io)?;

    let cx = Arc::new(Container::open(dev)?);
    if let Some(vopts) = opts.initial_volume {
        let (_, next_cx) = create_volume(&cx, vopts)?;
        return Ok(next_cx);
    }
    Ok(cx)
}

/// Create a new volume inside `cx` in a single atomic transaction.
///
/// Preserves all pre-existing volumes. If validation or allocation fails, no
/// checkpoint is published and the on-disk container is left untouched.
pub fn create_volume(cx: &Arc<Container>, opts: VolumeOptions) -> Result<(Oid, Arc<Container>)> {
    create_volume_with(cx, opts, None)
}

/// What makes a new volume encrypted the way Apple-silicon storage keeps a
/// Data volume that no FileVault user protects: the nodes of its filesystem
/// tree under its own key, and that key, wrapped, in the container's keybag
/// (tag 2 under the volume's UUID), which is itself encrypted under the
/// container's media key. The keys never reach the engine: `volume_io` and
/// `media_io` cipher whole blocks under the block's own number.
#[cfg(feature = "encryption")]
pub struct VolumeEncryption<'a> {
    /// The volume key record the Secure Enclave made for this volume's UUID
    /// (`VolumeOptions::uuid` must be set).
    pub volume_key: &'a [u8],
    /// Writes through the new volume's key.
    pub volume_io: &'a dyn crate::device::KeyedIo,
    /// Reads and writes through the container's media key.
    pub media_io: &'a dyn crate::device::KeyedIo,
    /// The container's new media key, wrapped as its media keybag keeps it,
    /// when it has no media keybag yet; `None` when it has one.
    pub new_media_key: Option<&'a [u8]>,
    /// The OS build the volume's keys are tied to (`key_os_version`).
    pub key_os_version: u32,
}

/// Add an encrypted volume to `cx` in one transaction: a media keybag if the
/// container has none, the volume's key in the container keybag, and the
/// volume with its filesystem tree under that key.
///
/// The volume is laid out as a Data volume of an older macOS would be: none of
/// the newer optional structures, which macOS adds when it next mounts it.
#[cfg(feature = "encryption")]
pub fn create_encrypted_volume(
    cx: &Arc<Container>,
    opts: VolumeOptions,
    encryption: &VolumeEncryption<'_>,
) -> Result<(Oid, Arc<Container>)> {
    if opts.uuid.is_none() {
        return Err(Error::Invalid("an encrypted volume needs its UUID before its key"));
    }
    if encryption.volume_key.is_empty() {
        return Err(Error::Invalid("no volume key"));
    }
    if !encryption.volume_io.writes() || !encryption.media_io.writes() {
        return Err(Error::NeedsKey);
    }
    match (cx.superblock().mkb_locker.len(), encryption.new_media_key) {
        (0, None) => return Err(Error::Invalid("the container has no media key")),
        (n, Some(_)) if n != 0 => {
            return Err(Error::Invalid("the container already has a media key"));
        }
        _ => {}
    }
    let old = cx.superblock().keylocker;
    let (oid, next) = create_volume_with(cx, opts, Some(encryption))?;
    if old.is_empty() {
        return Ok((oid, next));
    }
    // The superblock names the keybag it had until that transaction
    // committed, and the space manager keeps what the superblock names, so
    // the old copy is let go in the next one. Were that lost, one block would
    // stay allocated and nothing else would be wrong.
    let mut txn = next.begin()?;
    txn.free(old.start(), old.len())?;
    let (_, next) = txn.commit()?;
    next.record_clean_unmount()?;
    Ok((oid, next))
}

#[cfg(not(feature = "encryption"))]
struct VolumeEncryption<'a>(core::marker::PhantomData<&'a ()>);

fn create_volume_with(
    cx: &Arc<Container>,
    opts: VolumeOptions,
    encryption: Option<&VolumeEncryption<'_>>,
) -> Result<(Oid, Arc<Container>)> {
    validate_volume_options(&opts)?;
    let mut txn = cx.begin()?;
    let bs = txn.block_size();
    let bs_u32 = bs as u32;
    let xid = txn.xid();

    let max_slots = txn.nxsb().volume_slots();
    let slot = (0..max_slots)
        .find(|&i| txn.nxsb().fs_oid[i].get() == 0)
        .ok_or(Error::NoSpace)?;

    // Resolve volume group membership and optional peer superblock update.
    let mut peer_update: Option<(Oid, Paddr, alloc::boxed::Box<ApfsSuperblock>)> = None;
    let volume_group_id: [u8; 16] = if let Some(peer_sel) = opts.group_with {
        let (peer_slot, peer_oid) = resolve_slot(cx, peer_sel)?;
        let peer_paddr = cx.resolve(cx.omap(), peer_oid)?;
        let mut peer_sb = Volume::superblock_in_slot(cx, peer_slot)?;
        if peer_sb.volume_group_id != [0u8; 16] {
            peer_sb.volume_group_id
        } else {
            crate::write::check_volume_write_features(&peer_sb)?;
            crate::write::check_no_revert(cx, &peer_sb)?;
            let gid = peer_sb.vol_uuid;
            if gid == [0u8; 16] {
                return Err(Error::Malformed("peer volume has zero UUID"));
            }
            peer_sb.volume_group_id = gid;
            if matches!(peer_sb.role(), VolumeRole::SYSTEM | VolumeRole::DATA) {
                if peer_sb.role() == VolumeRole::SYSTEM
                    && peer_sb.next_obj_id.get() < SYSTEM_INO_SPACE_BASE + FIRST_USER_ID
                {
                    return Err(Error::Invalid(
                        "cannot join existing system volume with low inode counter into group",
                    ));
                }
                if peer_sb.role() == VolumeRole::DATA
                    && peer_sb.next_obj_id.get() >= UNIFIED_ID_MARK
                {
                    return Err(Error::Invalid(
                        "cannot join existing data volume with system inode counter into group",
                    ));
                }
                peer_sb.features =
                    U64::new(peer_sb.features.get() | vol_feature::VOLGRP_SYSTEM_INO_SPACE);
            }
            peer_update = Some((peer_oid, peer_paddr, peer_sb));
            gid
        }
    } else {
        opts.volume_group_id.unwrap_or([0u8; 16])
    };

    // Guard against duplicate SYSTEM or DATA roles inside the same volume group.
    if volume_group_id != [0u8; 16]
        && matches!(opts.role, VolumeRole::SYSTEM | VolumeRole::DATA)
    {
        for (existing_slot, _) in cx.volume_slots() {
            let existing = Volume::superblock_in_slot(cx, existing_slot)?;
            let existing_gid = match &peer_update {
                Some((oid, _, updated)) if cx.volume_oid(existing_slot).ok() == Some(*oid) => {
                    updated.volume_group_id
                }
                _ => existing.volume_group_id,
            };
            if existing_gid == volume_group_id && existing.role() == opts.role {
                return Err(Error::Exists);
            }
        }
    }

    // Two volumes with one UUID could no longer be told apart by it, and their
    // keys are kept under it. Only a UUID the caller chose can be in use.
    if let Some(uuid) = opts.uuid {
        for (existing_slot, _) in cx.volume_slots() {
            if Volume::superblock_in_slot(cx, existing_slot)?.vol_uuid == uuid {
                return Err(Error::Exists);
            }
        }
    }

    // Reserve accounting: a fresh volume owns INITIAL_VOL_OWNED_BLOCKS (5) blocks.
    let reserves = txn.volume_reserves();
    let new_reserved = reserves
        .reserved
        .checked_add(opts.reserve_blocks)
        .ok_or(Error::NoSpace)?;
    let initial_charged = INITIAL_VOL_OWNED_BLOCKS.min(opts.reserve_blocks);
    let new_charged = reserves
        .charged
        .checked_add(initial_charged)
        .ok_or(Error::NoSpace)?;
    // An encrypted volume also needs the keybag rewritten and, for a
    // container that has never had one, a media keybag.
    let keybag_blocks = encryption.map_or(Ok(0), |e| keybag_room(cx, e))?;
    let extra_blocks = 6u64 + u64::from(peer_update.is_some()) + keybag_blocks;
    let reserve_need = opts.reserve_blocks.saturating_sub(initial_charged);
    if !txn.can_afford(extra_blocks.saturating_add(reserve_need)) {
        return Err(Error::NoSpace);
    }

    let vol_oid = txn.next_oid()?;
    let root_tree_oid = txn.next_oid()?;

    let vol_sb_paddr = txn.alloc(1)?;
    let omap_hdr_paddr = txn.alloc(1)?;
    let omap_tree_paddr = txn.alloc(1)?;
    let fs_tree_paddr = txn.alloc(1)?;
    let extref_paddr = txn.alloc(1)?;
    let snapmeta_paddr = txn.alloc(1)?;

    // Build initial catalog records: root (ino 2) and private-dir (ino 3) under parent 1.
    // Plain (unhashed) directory keys are required when neither CASE_INSENSITIVE nor
    // NORMALIZATION_INSENSITIVE is set (i.e. case-sensitive APFSX); hashed keys are
    // required when case-insensitive.
    let hashed = !opts.case_sensitive;
    let fold = !opts.case_sensitive;
    let drec_root_word = new_name_word(b"root", hashed, fold)
        .map_err(Error::FileName)?;
    let drec_priv_word = new_name_word(b"private-dir", hashed, fold)
        .map_err(Error::FileName)?;

    let mut root_xf = XFieldWriter::new();
    root_xf.push(ino_ext::NAME, xf_flag::DO_NOT_COPY, b"root\0");
    let root_ino = InodeVal::new(
        ino::ROOT_DIR_PARENT,
        ino::ROOT_DIR,
        opts.now_ns,
        0,
        0,
        0o040755,
    )
    .encode(&root_xf.finish());

    let mut priv_xf = XFieldWriter::new();
    priv_xf.push(ino_ext::NAME, xf_flag::DO_NOT_COPY, b"private-dir\0");
    let priv_ino = InodeVal::new(
        ino::ROOT_DIR_PARENT,
        ino::PRIV_DIR,
        opts.now_ns,
        0,
        0,
        0o040644,
    )
    .encode(&priv_xf.finish());

    let mut records: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (
            DrecKey::encode(ino::ROOT_DIR_PARENT, b"private-dir", hashed.then_some(drec_priv_word)),
            DrecVal::encode(ino::PRIV_DIR, opts.now_ns, dt::DIR, &[]),
        ),
        (
            DrecKey::encode(ino::ROOT_DIR_PARENT, b"root", hashed.then_some(drec_root_word)),
            DrecVal::encode(ino::ROOT_DIR, opts.now_ns, dt::DIR, &[]),
        ),
        (
            pod::as_bytes(&JKey::new(ino::ROOT_DIR, RecType::INODE)).to_vec(),
            root_ino,
        ),
        (
            pod::as_bytes(&JKey::new(ino::PRIV_DIR, RecType::INODE)).to_vec(),
            priv_ino,
        ),
    ];
    records.sort_by(|(a, _), (b, _)| crate::keys::fs_key_cmp_with(a, b, hashed));

    let longest_key = records.iter().map(|(k, _)| k.len()).max().unwrap_or(0) as u32;
    let longest_val = records.iter().map(|(_, v)| v.len()).max().unwrap_or(0) as u32;

    let mut fs_tree_block = txn.take_block();
    {
        let info = BtreeInfo {
            fixed: BtreeInfoFixed {
                flags: U32::new(tree_flag::SEQUENTIAL_INSERT | tree_flag::KV_NONALIGNED),
                node_size: U32::new(bs_u32),
                key_size: U32::new(0),
                val_size: U32::new(0),
            },
            longest_key: U32::new(longest_key),
            longest_val: U32::new(longest_val),
            key_count: U64::new(records.len() as u64),
            node_count: U64::new(1),
        };
        let spec = NodeSpec {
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
        build_btree_node(
            &mut fs_tree_block,
            &spec,
            records.iter().map(|(k, v)| (k.as_slice(), v.as_slice())),
            Some(&info),
        )
        .ok_or(Error::Malformed("initial fs tree does not fit"))?;
        if encryption.is_some() {
            // Said in the node's own header as well as in the map.
            let o = pod::read_mut::<ObjPhys>(&mut fs_tree_block)
                .ok_or(Error::Malformed("block too small for a node"))?;
            o.ty = U32::new(o.ty.get() | Storage::ENCRYPTED);
        }
        checksum::seal(&mut fs_tree_block);
    }
    match encryption {
        // Under the volume's key, at the tweak of the block it lands in. The
        // block is this transaction's and nothing names it until it commits.
        #[cfg(feature = "encryption")]
        Some(e) => e
            .volume_io
            .write_volume_blocks(fs_tree_paddr as u64, fs_tree_paddr as u64, &fs_tree_block)
            .map_err(|_| Error::Io)?,
        _ => txn.stage(fs_tree_paddr, fs_tree_block)?,
    }

    // Volume object map B-tree with single mapping for root_tree_oid -> fs_tree_paddr.
    let mut vol_omap_tree = txn.take_block();
    {
        let k = OmapKey::new(root_tree_oid, xid);
        let v = OmapVal {
            flags: U32::new(if encryption.is_some() {
                apfuse_core::omap::omap_val_flag::ENCRYPTED
            } else {
                0
            }),
            size: U32::new(bs_u32),
            paddr: I64::new(fs_tree_paddr),
        };
        let info = BtreeInfo {
            fixed: BtreeInfoFixed {
                flags: U32::new(tree_flag::SEQUENTIAL_INSERT | tree_flag::PHYSICAL),
                node_size: U32::new(bs_u32),
                key_size: U32::new(16),
                val_size: U32::new(16),
            },
            longest_key: U32::new(16),
            longest_val: U32::new(16),
            key_count: U64::new(1),
            node_count: U64::new(1),
        };
        let spec = NodeSpec {
            oid: omap_tree_paddr as u64,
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
        build_btree_node(
            &mut vol_omap_tree,
            &spec,
            [(pod::as_bytes(&k), pod::as_bytes(&v))].into_iter(),
            Some(&info),
        )
        .ok_or(Error::Malformed("volume omap tree does not fit"))?;
        checksum::seal(&mut vol_omap_tree);
    }
    txn.stage(omap_tree_paddr, vol_omap_tree)?;

    // Volume object map header.
    let mut vol_omap_hdr = txn.take_block();
    {
        let phys = pod::read_mut::<OmapPhys>(&mut vol_omap_hdr)
            .ok_or(Error::Malformed("block too small for volume omap"))?;
        phys.o = ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(omap_hdr_paddr as u64),
            xid: U64::new(xid),
            ty: U32::new(Storage::PHYSICAL | ObjType::OMAP.0),
            subtype: U32::new(0),
        };
        phys.flags = U32::new(0);
        phys.snap_count = U32::new(0);
        phys.tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
        phys.snapshot_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
        phys.tree_oid = U64::new(omap_tree_paddr as u64);
        phys.snapshot_tree_oid = U64::new(0);
        checksum::seal(&mut vol_omap_hdr);
    }
    txn.stage(omap_hdr_paddr, vol_omap_hdr)?;

    // Empty physical extent-reference and snapshot-metadata trees.
    for (paddr, subtype) in [
        (extref_paddr, ObjType::BLOCKREFTREE),
        (snapmeta_paddr, ObjType::SNAPMETATREE),
    ] {
        let mut blk = txn.take_block();
        let info = BtreeInfo {
            fixed: BtreeInfoFixed {
                flags: U32::new(
                    tree_flag::SEQUENTIAL_INSERT | tree_flag::PHYSICAL | tree_flag::KV_NONALIGNED,
                ),
                node_size: U32::new(bs_u32),
                key_size: U32::new(0),
                val_size: U32::new(0),
            },
            longest_key: U32::new(0),
            longest_val: U32::new(0),
            key_count: U64::new(0),
            node_count: U64::new(1),
        };
        let spec = NodeSpec {
            oid: paddr as u64,
            xid,
            storage: Storage::PHYSICAL,
            subtype,
            level: 0,
            is_root: true,
            is_leaf: true,
            hashed: false,
            noheader: false,
            layout: Layout::Variable,
        };
        build_btree_node(&mut blk, &spec, [].into_iter(), Some(&info))
            .ok_or(Error::Malformed("empty volume tree does not fit"))?;
        checksum::seal(&mut blk);
        txn.stage(paddr, blk)?;
    }

    // Volume superblock.
    let grouped_ino_space = volume_group_id != [0u8; 16]
        && matches!(opts.role, VolumeRole::SYSTEM | VolumeRole::DATA);
    let mut features = vol_feature::HARDLINK_MAP_RECORDS;
    if grouped_ino_space {
        features |= vol_feature::VOLGRP_SYSTEM_INO_SPACE;
    }
    let incompat = if opts.case_sensitive {
        0
    } else {
        vol_incompat::CASE_INSENSITIVE
    };
    let next_obj_id = if grouped_ino_space && opts.role == VolumeRole::SYSTEM {
        SYSTEM_INO_SPACE_BASE + FIRST_USER_ID
    } else {
        FIRST_USER_ID
    };
    let vol_uuid = opts.uuid.unwrap_or_else(generate_uuid);

    let mut vol_sb_block = txn.take_block();
    {
        let sb = pod::read_mut::<ApfsSuperblock>(&mut vol_sb_block)
            .ok_or(Error::Malformed("block too small for volume superblock"))?;
        sb.o = ObjPhys {
            cksum: U64::new(0),
            oid: U64::new(vol_oid),
            xid: U64::new(xid),
            ty: U32::new(Storage::VIRTUAL | ObjType::FS.0),
            subtype: U32::new(0),
        };
        sb.magic = U32::new(APFS_MAGIC);
        sb.fs_index = U32::new(slot as u32);
        sb.features = U64::new(features);
        sb.readonly_compatible_features = U64::new(0);
        sb.incompatible_features = U64::new(incompat);
        sb.unmount_time = U64::new(opts.now_ns);
        sb.fs_reserve_block_count = U64::new(opts.reserve_blocks);
        sb.fs_quota_block_count = U64::new(opts.quota_blocks);
        sb.fs_alloc_count = U64::new(INITIAL_VOL_OWNED_BLOCKS);
        sb.root_tree_type = U32::new(Storage::VIRTUAL | ObjType::BTREE.0);
        sb.extentref_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
        sb.snap_meta_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
        sb.omap_oid = U64::new(omap_hdr_paddr as u64);
        sb.root_tree_oid = U64::new(root_tree_oid);
        sb.extentref_tree_oid = U64::new(extref_paddr as u64);
        sb.snap_meta_tree_oid = U64::new(snapmeta_paddr as u64);
        sb.next_obj_id = U64::new(next_obj_id);
        sb.vol_uuid = vol_uuid;
        sb.last_mod_time = U64::new(opts.now_ns);
        sb.fs_flags = U64::new(fs_flag::UNENCRYPTED);
        #[cfg(feature = "encryption")]
        if let Some(e) = encryption {
            // A key for each file, as macOS keeps a Data volume: neither
            // unencrypted nor one key for all.
            sb.fs_flags = U64::new(0);
            sb.meta_crypto = apfuse_core::volume::WrappedMetaCryptoState {
                major_version: U16::new(META_CRYPTO_MAJOR),
                minor_version: U16::new(0),
                cpflags: U32::new(0),
                persistent_class: U32::new(META_CRYPTO_CLASS),
                key_os_version: U32::new(e.key_os_version),
                key_revision: U16::new(1),
                unused: U16::new(0),
            };
            sb.cloneinfo_id_epoch = U64::new(next_obj_id);
            sb.cloneinfo_xid = U64::new(xid);
        }
        sb.formatted_by = make_modified_by(b"apfuse-rs", opts.now_ns, xid);
        sb.volname[..opts.name.len()].copy_from_slice(opts.name.as_bytes());
        sb.next_doc_id = U32::new(3);
        sb.role = U16::new(opts.role.0);
        sb.volume_group_id = volume_group_id;
        checksum::seal(&mut vol_sb_block);
    }
    txn.stage(vol_sb_paddr, vol_sb_block)?;

    // Register in container superblock and object map.
    txn.nxsb_mut().fs_oid[slot] = U64::new(vol_oid);
    txn.container_omap_put(vol_oid, vol_sb_paddr)?;

    // If grouping with an existing ungrouped peer volume, update its superblock
    // in the same atomic transaction.
    if let Some((peer_oid, old_peer_paddr, mut peer_sb)) = peer_update {
        let new_peer_paddr = txn.alloc(1)?;
        let mut peer_block = (*txn.read(old_peer_paddr)?).clone();
        peer_sb.o.xid = U64::new(xid);
        peer_sb.last_mod_time = U64::new(opts.now_ns);
        peer_block[..size_of::<ApfsSuperblock>()].copy_from_slice(pod::as_bytes(&*peer_sb));
        checksum::seal(&mut peer_block);
        txn.stage(new_peer_paddr, peer_block)?;
        txn.container_omap_put(peer_oid, new_peer_paddr)?;
        txn.free(old_peer_paddr, 1)?;
    }

    if opts.reserve_blocks != 0 {
        txn.set_reserves(new_reserved, new_charged);
    }

    #[cfg(feature = "encryption")]
    if let Some(e) = encryption {
        add_volume_key(&mut txn, cx, e, &vol_uuid)?;
    }

    let (_, next_cx) = txn.commit()?;
    next_cx.record_clean_unmount()?;
    Ok((vol_oid, next_cx))
}

/// `wrapped_meta_crypto_state` of a Data volume as macOS writes it.
#[cfg(feature = "encryption")]
const META_CRYPTO_MAJOR: u16 = 5;
#[cfg(feature = "encryption")]
const META_CRYPTO_CLASS: u32 = 6;

/// The container keybag as it is, or an empty one, read through the media key.
#[cfg(feature = "encryption")]
fn read_container_keybag(
    cx: &Container,
    encryption: &VolumeEncryption<'_>,
) -> Result<crate::keybag::Keybag> {
    let range = cx.superblock().keylocker;
    if range.is_empty() {
        return Ok(crate::keybag::Keybag::default());
    }
    let bs = cx.block_size();
    let mut buf = alloc::vec![0u8; range.len() as usize * bs];
    for (i, chunk) in buf.chunks_mut(bs).enumerate() {
        encryption
            .media_io
            .read_block(range.start() as u64 + i as u64, bs, chunk)
            .map_err(|_| Error::Io)?;
    }
    crate::keybag::Keybag::from_blocks(&buf, bs)
}

/// Blocks the keybag work of a new encrypted volume allocates.
#[cfg(feature = "encryption")]
fn keybag_room(cx: &Container, encryption: &VolumeEncryption<'_>) -> Result<u64> {
    let bs = cx.block_size();
    let mut bag = read_container_keybag(cx, encryption)?;
    bag.entries.push(crate::keybag::Entry {
        uuid: [0; 16],
        tag: crate::keybag::tag::VOLUME_KEY,
        data: encryption.volume_key.to_vec(),
    });
    let keys = bag.encode(crate::keybag::OBJECT_TYPE_KEYBAG, 0, 0, bs)?.len() / bs;
    Ok(keys as u64 + u64::from(cx.superblock().mkb_locker.is_empty()))
}

#[cfg(not(feature = "encryption"))]
fn keybag_room(_: &Container, _: &VolumeEncryption<'_>) -> Result<u64> {
    Ok(0)
}

/// File the new volume's key in the container keybag, rewritten copy on write
/// under the media key, making the media keybag first if there is none.
#[cfg(feature = "encryption")]
fn add_volume_key(
    txn: &mut crate::txn::Transaction,
    cx: &Container,
    encryption: &VolumeEncryption<'_>,
    vol_uuid: &[u8; 16],
) -> Result<()> {
    use crate::keybag::{Entry, Keybag, OBJECT_TYPE_KEYBAG, OBJECT_TYPE_MEDIA_KEYBAG, tag};
    let bs = txn.block_size();
    let xid = txn.xid();
    let container_uuid = cx.superblock().uuid;

    match (cx.superblock().mkb_locker.len(), encryption.new_media_key) {
        (0, Some(wrapped)) => {
            let media = Keybag {
                entries: alloc::vec![Entry {
                    uuid: container_uuid,
                    tag: tag::MEDIA_KEY,
                    data: wrapped.to_vec(),
                }],
            };
            let bytes = media.encode(OBJECT_TYPE_MEDIA_KEYBAG, 0, xid, bs)?;
            let at = txn.alloc(1)?;
            let mut block = txn.take_block();
            block.copy_from_slice(&bytes[..bs]);
            txn.stage(at, block)?;
            txn.nxsb_mut().mkb_locker = apfuse_core::nx::PRange {
                start_paddr: I64::new(at),
                block_count: U64::new(1),
            };
        }
        (0, None) => return Err(Error::Invalid("the container has no media key")),
        (_, Some(_)) => return Err(Error::Invalid("the container already has a media key")),
        (_, None) => {}
    }

    let mut bag = read_container_keybag(cx, encryption)?;
    if bag.find(vol_uuid, tag::VOLUME_KEY).is_some() {
        return Err(Error::Exists);
    }
    bag.entries.push(Entry {
        uuid: *vol_uuid,
        tag: tag::VOLUME_KEY,
        data: encryption.volume_key.to_vec(),
    });
    let bytes = bag.encode(OBJECT_TYPE_KEYBAG, 0, xid, bs)?;
    let blocks = (bytes.len() / bs) as u64;
    let at = txn.alloc(blocks)?;
    encryption
        .media_io
        .write_volume_blocks(at as u64, at as u64, &bytes)
        .map_err(|_| Error::Io)?;
    txn.nxsb_mut().keylocker = apfuse_core::nx::PRange {
        start_paddr: I64::new(at),
        block_count: U64::new(blocks),
    };
    Ok(())
}

/// Delete a volume from `cx`, reclaiming all metadata and data blocks owned by
/// it in one atomic transaction while preserving every other volume.
///
/// Volumes carrying snapshots or active encryption-rolling state are refused
/// without mutating the container.
pub fn delete_volume(cx: &Arc<Container>, selector: VolumeSelector) -> Result<Arc<Container>> {
    let (slot, vol_oid) = resolve_slot(cx, selector)?;
    let vol_sb_paddr = cx.resolve(cx.omap(), vol_oid)?;
    let sb = Volume::superblock_in_slot(cx, slot)?;
    crate::write::check_volume_write_features(&sb)?;

    if sb.num_snapshots.get() != 0 {
        return Err(Error::NotPermitted);
    }
    if sb.er_state_oid.get() != 0 {
        return Err(Error::Unsupported {
            feature: "deleting volume with active encryption roll",
            bits: 0,
        });
    }
    crate::write::check_no_revert(cx, &sb)?;
    let bs = cx.block_size() as u64;
    let total_blocks = cx.block_count();

    // Collect every physical block owned by this volume into a deduplicated RunSet
    // before opening or mutating any transaction state.
    let mut owned = RunSet::new();
    let mut add_run = |start: u64, count: u64| -> Result<()> {
        if count == 0 {
            return Ok(());
        }
        let end = start
            .checked_add(count)
            .ok_or(Error::Malformed("block range overflow"))?;
        if end > total_blocks {
            return Err(Error::OutOfBounds {
                paddr: start as Paddr,
            });
        }
        owned.insert(start, end);
        Ok(())
    };

    add_run(vol_sb_paddr as u64, 1)?;

    // Volume object map header, its B-tree nodes, and every virtual block it maps.
    let omap_hdr = sb.omap_oid.get() as Paddr;
    if omap_hdr != 0 {
        add_run(omap_hdr as u64, 1)?;
        let omap = cx.load_omap(omap_hdr)?;
        if omap.phys().snap_count.get() != 0 {
            return Err(Error::NotPermitted);
        }
        let omap_nodes = crate::write::physical_tree_nodes(omap.root_addr(), |at| {
            cx.read_checked(at, ObjType::INVALID)
        })?;
        for &node_paddr in &omap_nodes {
            add_run(node_paddr as u64, 1)?;
            let blk = cx.read_checked(node_paddr, ObjType::INVALID)?;
            let node = Node::new(&blk, 16, 16)
                .ok_or(Error::Malformed("malformed volume omap node"))?;
            if !node.is_leaf() {
                continue;
            }
            for i in 0..node.len() {
                let (_, v) = node
                    .entry(i)
                    .ok_or(Error::Malformed("volume omap entry missing"))?;
                let val = pod::read::<OmapVal>(v)
                    .ok_or(Error::Malformed("short volume omap value"))?;
                if val.is_deleted() || val.paddr.get() == 0 {
                    continue;
                }
                let size = u64::from(val.size.get());
                if size == 0 || !size.is_multiple_of(bs) {
                    return Err(Error::Malformed("unaligned volume omap object size"));
                }
                add_run(val.paddr.get() as u64, size / bs)?;
            }
        }
        let snap_tree = omap.phys().snapshot_tree_oid.get() as Paddr;
        if snap_tree != 0 {
            for node_paddr in crate::write::physical_tree_nodes(snap_tree, |at| {
                cx.read_checked(at, ObjType::INVALID)
            })? {
                add_run(node_paddr as u64, 1)?;
            }
        }
    }

    // Extent-reference tree nodes and every physical extent recorded inside.
    let extref_root = sb.extentref_tree_oid.get() as Paddr;
    if extref_root != 0 {
        let ext_nodes = crate::write::physical_tree_nodes(extref_root, |at| {
            cx.read_checked(at, ObjType::INVALID)
        })?;
        for &node_paddr in &ext_nodes {
            add_run(node_paddr as u64, 1)?;
            let blk = cx.read_checked(node_paddr, ObjType::INVALID)?;
            let node = Node::new(&blk, 0, 0)
                .ok_or(Error::Malformed("malformed extentref tree node"))?;
            if !node.is_leaf() {
                continue;
            }
            for i in 0..node.len() {
                let (k, v) = node
                    .entry(i)
                    .ok_or(Error::Malformed("extentref entry missing"))?;
                let jkey = pod::read::<JKey>(k)
                    .ok_or(Error::Malformed("short extentref key"))?;
                if jkey.rec_type() != RecType::EXTENT {
                    continue;
                }
                let pext = PhysExtVal::parse(v)
                    .ok_or(Error::Malformed("short extentref value"))?;
                if pext.len > 0 {
                    add_run(jkey.obj_id(), pext.len)?;
                }
            }
        }
    }

    // Snapshot metadata tree (physical). `snap_meta_ext_oid` is a virtual OID
    // mapped in the volume omap, so its backing block is already collected above.
    let snapmeta_root = sb.snap_meta_tree_oid.get() as Paddr;
    if snapmeta_root != 0 {
        for node_paddr in crate::write::physical_tree_nodes(snapmeta_root, |at| {
            cx.read_checked(at, ObjType::INVALID)
        })? {
            add_run(node_paddr as u64, 1)?;
        }
    }

    // Per-file-key upgrade rolling tree (physical, present on `incompat 0x40` volumes).
    let key_upgrade_root = sb.key_upgrade_tree_oid.get() as Paddr;
    if key_upgrade_root != 0 {
        let (_, nodes) = crate::write::key_upgrade_tree_nodes(key_upgrade_root, |at| {
            let expected = if at == key_upgrade_root {
                ObjType::BTREE
            } else {
                ObjType::BTREE_NODE
            };
            cx.read_checked(at, expected)
        })?;
        for node_paddr in nodes {
            add_run(node_paddr as u64, 1)?;
        }
    }

    // Sealed/fext physical tree and every non-hole file extent recorded inside.
    let has_fext_tree = sb.fext_tree_oid.get() != 0
        && (sb.fext_tree_type.get() & Storage::MASK) == Storage::PHYSICAL;
    if sb.is_sealed() && !has_fext_tree {
        return Err(Error::Malformed("sealed volume missing physical fext tree"));
    }
    if has_fext_tree {
        let fext_root = sb.fext_tree_oid.get() as Paddr;
        for node_paddr in crate::write::physical_tree_nodes(fext_root, |at| {
            let blk = cx.read_checked(at, ObjType::INVALID)?;
            if !apfuse_core::integrity::valid_tree_node(&blk, false, at == fext_root) {
                return Err(Error::Malformed("malformed fext tree node"));
            }
            Ok(blk)
        })? {
            add_run(node_paddr as u64, 1)?;
            let blk = cx.read_checked(node_paddr, ObjType::INVALID)?;
            if !apfuse_core::integrity::valid_tree_node(&blk, false, node_paddr == fext_root) {
                return Err(Error::Malformed("malformed fext tree node"));
            }
            let node = Node::new(&blk, 16, 16)
                .ok_or(Error::Malformed("malformed fext tree node"))?;
            if !node.is_leaf() {
                continue;
            }
            for i in 0..node.len() {
                let (k, v) = node
                    .entry(i)
                    .ok_or(Error::Malformed("fext entry missing"))?;
                let ext =
                    apfuse_core::integrity::SealedExtent::parse(k, v, bs as u32, total_blocks)
                        .ok_or(Error::Malformed("invalid fext extent record"))?;
                if ext.phys != 0 {
                    add_run(ext.phys, ext.len / bs)?;
                }
            }
        }
    }

    // Also walk fs_tree FILE_EXTENT records when extents are stored there
    // (non-fext volumes) and readable (unencrypted or unlocked), so any extent
    // absent from extentref_tree is still reclaimed. Deduplicated by RunSet.
    let can_walk_fs = !sb.is_encrypted() || {
        #[cfg(feature = "encryption")]
        {
            cx.volume_key().is_some() || cx.has_external_key()
        }
        #[cfg(not(feature = "encryption"))]
        {
            false
        }
    };
    if !has_fext_tree
        && sb.is_encrypted()
        && !can_walk_fs
        && !(extref_root != 0 && (sb.fs_flags.get() & fs_flag::ALWAYS_CHECK_EXTENTREF) != 0)
    {
        return Err(Error::NeedsKey);
    }
    if !has_fext_tree && can_walk_fs {
        let vol = Volume::open(cx, vol_oid)?;
        let tree = vol.fs_tree()?;
        let mut iter = tree.iter()?;
        while let Some(res) = iter.next_with(|k, v| -> Result<()> {
            let Some(jkey) = pod::read::<JKey>(k) else {
                return Ok(());
            };
            if jkey.rec_type() != RecType::FILE_EXTENT {
                return Ok(());
            }
            match FileExtent::from_catalog(k, v, bs, total_blocks) {
                Some(ext) if !ext.is_hole() => add_run(ext.phys, ext.len / bs),
                Some(_) => Ok(()),
                None => Err(Error::Malformed("invalid file extent record")),
            }
        })? {
            res?;
        }
    }

    let mut txn = cx.begin()?;
    let reserves = txn.volume_reserves();
    let policy = sb.space_policy();
    let vol_charged = policy.used.min(policy.reserve);
    let new_reserved = reserves
        .reserved
        .checked_sub(policy.reserve)
        .ok_or(Error::Malformed("volume reserve exceeds container reserve"))?;
    let new_charged = reserves
        .charged
        .checked_sub(vol_charged)
        .ok_or(Error::Malformed("volume reserve charge underflow"))?;

    // Release the deleted volume's unused reserve before container_omap_remove
    // allocates CoW blocks, so deleting a reserved volume in a tight container
    // does not deadlock with Error::NoSpace. If removal fails, txn is dropped.
    if policy.reserve != 0 {
        txn.set_reserves(new_reserved, new_charged);
    }
    txn.container_omap_remove(vol_oid)?;
    txn.nxsb_mut().fs_oid[slot] = U64::new(0);
    for (start, end) in owned.iter() {
        txn.free(start as Paddr, end - start)?;
    }

    let (_, next_cx) = txn.commit()?;
    next_cx.record_clean_unmount()?;
    Ok(next_cx)
}

/// Resize `cx` to `new_block_count` blocks (grow or shrink) in one atomic
/// transaction.
///
/// Growing extends the space manager and `nx_block_count` up to the underlying
/// device size. Shrinking refuses cleanly without modifying the container if
/// any allocated block, queued free run, container reservation, or volume
/// space reserve would be violated.
///
/// When `nx_max_file_systems` matches `default_max_file_systems(old_bytes)`,
/// resizing updates it to `default_max_file_systems(new_bytes)` clamped up to
/// the highest occupied volume slot so active volumes are never hidden. When
/// `nx_max_file_systems` differs from the old size-derived default, it is
/// preserved unchanged. Because the APFS superblock stores only the integer
/// limit without a separate explicit-override flag, an explicit limit that
/// happens to equal `default_max_file_systems(old_bytes)` is indistinguishable
/// on disk from a default-formatted container and will scale with size on
/// resize.
pub fn resize_container(cx: &Arc<Container>, new_block_count: u64) -> Result<Arc<Container>> {
    let bs = cx.block_size() as u64;
    let new_bytes = new_block_count
        .checked_mul(bs)
        .ok_or(Error::Invalid("container size overflow"))?;
    if new_bytes < NX_MINIMUM_CONTAINER_SIZE {
        return Err(Error::Invalid("container size below minimum"));
    }
    if let Some(dev_size) = cx.device().size()
        && new_bytes > dev_size
    {
        return Err(Error::Invalid("container size exceeds device size"));
    }
    if new_block_count == cx.block_count() {
        // An earlier resize may have stopped before its copy to block zero.
        let zero = cx.fetch(0)?;
        if pod::read::<NxSuperblock>(&zero)
            .is_none_or(|sb| sb.block_count.get() != new_block_count)
        {
            cx.record_clean_unmount()?;
        }
        return Ok(Arc::clone(cx));
    }

    let mut txn = cx.begin()?;
    txn.resize_space(new_block_count)?;
    let (_, next_cx) = txn.commit()?;
    next_cx.record_clean_unmount()?;
    Ok(next_cx)
}

fn resolve_slot(cx: &Container, selector: VolumeSelector) -> Result<(usize, Oid)> {
    use apfuse_core::volume_select::LookupError;
    selector
        .resolve(cx.superblock(), |slot, _| {
            Ok(Volume::superblock_in_slot(cx, slot)?.vol_uuid)
        })
        .map_err(|e| match e {
            LookupError::NotFound => Error::NotFound,
            LookupError::DuplicateUuid => Error::Malformed("duplicate volume UUID"),
            LookupError::Read(err) => err,
        })
}

fn write_block(dev: &dyn Device, paddr: u64, block: &Block) -> Result<()> {
    let off = paddr
        .checked_mul(block.len() as u64)
        .ok_or(Error::OutOfBounds {
            paddr: paddr as Paddr,
        })?;
    dev.write_at(off, block).map_err(|_| Error::Io)
}

fn make_modified_by(name: &[u8], timestamp: u64, xid: u64) -> ApfsModifiedBy {
    let mut id = [0u8; apfuse_core::volume::APFS_MODIFIED_NAMELEN];
    let n = name.len().min(id.len() - 1);
    id[..n].copy_from_slice(&name[..n]);
    ApfsModifiedBy {
        id,
        timestamp: U64::new(timestamp),
        last_xid: U64::new(xid),
    }
}

#[cfg(feature = "std")]
fn current_time_ns() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos() as u64)
}

#[cfg(not(feature = "std"))]
fn current_time_ns() -> u64 {
    0
}

fn generate_uuid() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    #[cfg(all(feature = "std", unix))]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom")
            && f.read_exact(&mut bytes).is_ok()
        {
            bytes[6] = (bytes[6] & 0x0f) | 0x40;
            bytes[8] = (bytes[8] & 0x3f) | 0x80;
            return bytes;
        }
    }
    static COUNTER: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(1);
    let mut s = current_time_ns()
        ^ COUNTER
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for chunk in bytes.chunks_exact_mut(8) {
        s = s.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        chunk.copy_from_slice(&z.to_le_bytes());
    }
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use std::sync::Mutex;

    use crate::allocator::{Allocator, fq_ip_node_limit, fq_main_node_limit};
    use crate::ops::NewFile;
    use crate::session::{Edit as SessionEdit, Session};
    use crate::space::SpaceMap;

    const FILE_MODE: NewFile = NewFile {
        mode: 0o100644,
        uid: 0,
        gid: 0,
        rdev: 0,
    };

    const DIR_MODE: NewFile = NewFile {
        mode: 0o040755,
        uid: 0,
        gid: 0,
        rdev: 0,
    };

    struct MemDev {
        data: Mutex<Vec<u8>>,
        read_only: core::sync::atomic::AtomicBool,
    }

    impl MemDev {
        fn new(size: usize) -> Arc<Self> {
            Arc::new(Self {
                data: Mutex::new(vec![0u8; size]),
                read_only: core::sync::atomic::AtomicBool::new(false),
            })
        }

        fn from_bytes(bytes: Vec<u8>) -> Arc<Self> {
            Arc::new(Self {
                data: Mutex::new(bytes),
                read_only: core::sync::atomic::AtomicBool::new(false),
            })
        }

        fn snapshot(&self) -> Vec<u8> {
            self.data.lock().unwrap().clone()
        }

        fn set_read_only(&self, ro: bool) {
            self.read_only
                .store(ro, core::sync::atomic::Ordering::SeqCst);
        }
    }

    impl Device for MemDev {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            let guard = self.data.lock().unwrap();
            let at = usize::try_from(offset)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
            let end = at
                .checked_add(buf.len())
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
            let src = guard
                .get(at..end)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
            buf.copy_from_slice(src);
            Ok(())
        }

        fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
            if self.read_only.load(core::sync::atomic::Ordering::SeqCst) {
                return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
            }
            let mut guard = self.data.lock().unwrap();
            let at = usize::try_from(offset)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
            let end = at
                .checked_add(buf.len())
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
            let dst = guard
                .get_mut(at..end)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
            dst.copy_from_slice(buf);
            Ok(())
        }

        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }

        fn size(&self) -> Option<u64> {
            Some(self.data.lock().unwrap().len() as u64)
        }
    }

    fn slot_sel(slot: usize) -> VolumeSelector {
        VolumeSelector {
            slot: Some(slot),
            uuid: None,
        }
    }

    fn check_invariants(cx: &Container) {
        Allocator::check_allocation(cx).expect("allocation map clean");
        Allocator::verified_reserves(cx).expect("reserves consistent");
        let sm_map = SpaceMap::open(cx, SD_MAIN).expect("open space map");
        let sm = cx.spaceman().expect("read spaceman");
        let bs = cx.block_size() as u32;
        let total_blocks = cx.block_count();
        let counted = sm_map.counted_free().expect("counted_free");
        let bitmaps = sm_map
            .counted_free_from_bitmaps()
            .expect("counted_free_from_bitmaps");
        assert_eq!(counted, bitmaps, "chunk headers vs bitmaps free count");
        assert_eq!(
            counted,
            sm.dev[SD_MAIN].free_count.get(),
            "spaceman free_count vs bitmaps"
        );
        assert_eq!(
            sm.fq[SFQ_IP].tree_node_limit.get(),
            fq_ip_node_limit(bs, sm.ip_block_count.get()),
            "SFQ_IP tree_node_limit"
        );
        assert_eq!(
            sm.fq[SFQ_MAIN].tree_node_limit.get(),
            fq_main_node_limit(bs, total_blocks),
            "SFQ_MAIN tree_node_limit"
        );
        assert_ne!(
            sm.dev[SD_TIER2].addr_offset.get(),
            0,
            "SD_TIER2 addr_offset must be initialised"
        );
        let expected_ip = (sm.dev[SD_MAIN].chunk_count.get()
            + u64::from(sm.dev[SD_MAIN].cib_count.get())
            + u64::from(sm.dev[SD_MAIN].cab_count.get()))
            * 3;
        assert_eq!(
            sm.ip_block_count.get(),
            expected_ip,
            "ip_block_count matches (chunks + cibs + cabs) * 3"
        );
    }

    fn write_file(
        cx: &Arc<Container>,
        vol_oid: Oid,
        parent: u64,
        name: &[u8],
        payload: &[u8],
    ) -> (u64, Arc<Container>) {
        let session = Session::open(Arc::clone(cx), vol_oid, None, false).expect("open session");
        let ino = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.create(txn, parent, name, FILE_MODE)
            })
            .expect("create file");
        if !payload.is_empty() {
            session
                .change(
                    SessionEdit::Write {
                        offset: 0,
                        len: payload.len(),
                    },
                    |w, txn| {
                        let written = w.write_at(txn, ino, 0, payload)?;
                        assert_eq!(written, payload.len());
                        Ok(())
                    },
                )
                .expect("write file data");
        }
        session.sync().expect("sync write");
        let next_cx = Arc::new(Container::open(Arc::clone(cx.device())).expect("reopen"));
        (ino, next_cx)
    }

    fn read_file(cx: &Container, vol_oid: Oid, parent: u64, name: &[u8]) -> Vec<u8> {
        let vol = Volume::open(cx, vol_oid).expect("open volume");
        let entry = vol
            .lookup(parent, name)
            .expect("lookup")
            .expect("entry present");
        let inode = vol.inode_required(entry.file_id()).expect("read inode");
        let size = inode.size() as usize;
        let mut buf = vec![0u8; size];
        let mut off = 0usize;
        while off < size {
            let n = vol
                .read(&inode, off as u64, &mut buf[off..])
                .expect("read file");
            assert!(n > 0, "short read");
            off += n;
        }
        buf
    }

    fn push_commits(mut cx: Arc<Container>, count: usize) -> Arc<Container> {
        for _ in 0..count {
            let txn = cx.begin().expect("begin empty txn");
            let (_, next) = txn.commit().expect("commit empty txn");
            next.record_clean_unmount().expect("clean unmount");
            cx = next;
        }
        cx
    }

    fn container_with_checkpoints() -> (Arc<MemDev>, apfuse_core::object::Xid) {
        let dev = MemDev::new(64 * 1024 * 1024);
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("Main")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let newest = push_commits(cx, 2).xid();
        (dev, newest)
    }

    #[test]
    fn torn_block_zero_does_not_hide_intact_checkpoints() {
        // The first sector says where the checkpoints are, so any other one
        // can be from an older write, or be damaged.
        for sector in 1..8 {
            let (dev, newest) = container_with_checkpoints();
            for byte in &mut dev.data.lock().unwrap()[sector * 512..(sector + 1) * 512] {
                *byte ^= 0xa5;
            }
            let cx = Container::open(dev.clone() as Arc<dyn Device>)
                .unwrap_or_else(|e| panic!("sector {sector}: {e:?}"));
            assert_eq!(cx.xid(), newest);

            // The next unmount repairs it, from the checkpoint.
            cx.record_clean_unmount().expect("rewrite block zero");
            let image = dev.snapshot();
            assert!(checksum::verify(&image[..4096]), "sector {sector}");
            let cx = Container::open(dev as Arc<dyn Device>).expect("repaired");
            assert_eq!(cx.xid(), newest);
        }
    }

    #[test]
    fn torn_block_zero_is_not_believed_about_anything_else() {
        let refused = |change: &dyn Fn(&mut NxSuperblock), seal: bool| {
            let (dev, _) = container_with_checkpoints();
            {
                let mut image = dev.data.lock().unwrap();
                let mut sb = *pod::read::<NxSuperblock>(&image[..4096]).unwrap();
                change(&mut sb);
                let bytes = pod::as_bytes(&sb);
                image[..bytes.len()].copy_from_slice(bytes);
                if seal {
                    checksum::seal(&mut image[..4096]);
                }
            }
            Container::open(dev as Arc<dyn Device>).err()
        };
        // Another container's identifier, a ring somewhere else, and a size
        // the device does not have.
        let damages: [&dyn Fn(&mut NxSuperblock); 3] = [
            &|sb| sb.uuid[3] ^= 1,
            &|sb| sb.xp_desc_base = (sb.xp_desc_base.get() + 1).into(),
            &|sb| sb.block_count = u64::MAX.into(),
        ];
        for (i, damage) in damages.iter().enumerate() {
            assert!(
                matches!(refused(damage, false), Some(Error::Checksum { paddr: 0 })),
                "damage {i}"
            );
            // With a right checksum it says what is wrong instead.
            assert!(
                matches!(refused(damage, true), Some(Error::Malformed(_))),
                "damage {i}, sealed"
            );
        }
    }

    /// Pages of a large device that were written; the rest read as zeros.
    struct SparseDev {
        size: u64,
        pages: Mutex<std::collections::HashMap<u64, Box<[u8; 4096]>>>,
    }

    impl Device for SparseDev {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            let pages = self.pages.lock().unwrap();
            let mut done = 0;
            while done < buf.len() {
                let at = offset + done as u64;
                let from = (at % 4096) as usize;
                let n = (4096 - from).min(buf.len() - done);
                match pages.get(&(at / 4096)) {
                    Some(page) => buf[done..done + n].copy_from_slice(&page[from..from + n]),
                    None => buf[done..done + n].fill(0),
                }
                done += n;
            }
            Ok(())
        }

        fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
            let mut pages = self.pages.lock().unwrap();
            let mut done = 0;
            while done < buf.len() {
                let at = offset + done as u64;
                let from = (at % 4096) as usize;
                let n = (4096 - from).min(buf.len() - done);
                let page = pages.entry(at / 4096).or_insert_with(|| Box::new([0; 4096]));
                page[from..from + n].copy_from_slice(&buf[done..done + n]);
                done += n;
            }
            Ok(())
        }

        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }

        fn size(&self) -> Option<u64> {
            Some(self.size)
        }
    }

    #[test]
    fn create_volume_refuses_a_uuid_in_use() {
        let dev = MemDev::new(16 * 1024 * 1024);
        let with_uuid = |name: &str, uuid| {
            let mut opts = VolumeOptions::new(name);
            opts.uuid = Some(uuid);
            opts
        };
        let cx = format_container(
            Arc::clone(&dev) as Arc<dyn Device>,
            FormatOptions {
                max_file_systems: Some(4),
                initial_volume: Some(with_uuid("First", [7; 16])),
                ..FormatOptions::default()
            },
        )
        .expect("format");

        let before = dev.snapshot();
        let refused = create_volume(&cx, with_uuid("Second", [7; 16]));
        assert!(matches!(refused, Err(Error::Exists)));
        assert!(dev.snapshot() == before, "a refusal writes nothing");

        // The first volume can still be named by its UUID.
        let (_, cx) = create_volume(&cx, with_uuid("Second", [8; 16])).expect("a free UUID");
        let by_uuid = VolumeSelector {
            slot: None,
            uuid: Some([7; 16]),
        };
        assert_eq!(resolve_slot(&cx, by_uuid).expect("still unique").0, 0);
    }

    #[test]
    fn mass_free_across_chunks_stays_within_the_pool_queue() {
        // 48 GB: 358 chunks, and one node for the internal pool's queue.
        let dev = Arc::new(SparseDev {
            size: 48_000_000_000,
            pages: Mutex::new(Default::default()),
        });
        let mut cx = format_container(dev.clone() as Arc<dyn Device>, FormatOptions::default())
            .expect("format");
        let sm = cx.spaceman().expect("spaceman");
        assert_eq!(sm.fq[SFQ_IP].tree_node_limit.get(), 1);
        let per_chunk = u64::from(sm.blocks_per_chunk.get());

        // Fill every whole chunk but the first, in order, so that neighbours
        // have neighbouring bitmap blocks.
        let mut txn = cx.begin().expect("begin fill");
        let starts: Vec<Paddr> = (1..cx.block_count() / per_chunk)
            .map(|_| txn.alloc_data(per_chunk).expect("a whole chunk"))
            .collect();
        assert_eq!(starts.len(), 356);
        cx = txn.commit().expect("commit fill").1;

        // One block from every other chunk, then one from each of the rest.
        for odd in [0, 1] {
            let mut txn = cx.begin().expect("begin free");
            for &at in starts.iter().skip(odd).step_by(2) {
                txn.free(at, 1).expect("free");
            }
            cx = txn.commit().expect("commit free").1;
        }

        // Reclaiming them retires 178 separate bitmap blocks in each of two
        // consecutive checkpoints. A failure repeats after a reopen.
        for i in 0..20 {
            let txn = cx.begin().expect("begin empty");
            cx = match txn.commit() {
                Ok((_, next)) => next,
                Err(first) => {
                    let again = Container::open(dev.clone() as Arc<dyn Device>)
                        .map(Arc::new)
                        .and_then(|cx| cx.begin())
                        .and_then(|txn| txn.commit())
                        .map(|(xid, _)| xid);
                    panic!("empty commit {i}: {first:?}; after a reopen: {again:?}");
                }
            };
        }
        let cx = Arc::new(Container::open(dev as Arc<dyn Device>).expect("reopen"));
        assert_eq!(cx.spaceman().unwrap().fq[SFQ_MAIN].count.get(), 0);
        check_invariants(&cx);
        push_commits(cx, 1);
    }

    /// Stands in for a key the enclave holds: XOR under a key byte and the
    /// block's number, so a block under the wrong key or tweak reads as noise.
    #[cfg(feature = "encryption")]
    struct StandInKey {
        dev: Arc<MemDev>,
        key: u8,
        bs: usize,
    }

    #[cfg(feature = "encryption")]
    impl StandInKey {
        fn cipher(&self, block: u64, buf: &mut [u8]) {
            for (i, chunk) in buf.chunks_mut(self.bs).enumerate() {
                let tweak = (block + i as u64).to_le_bytes();
                for (j, b) in chunk.iter_mut().enumerate() {
                    *b ^= self.key ^ tweak[j % 8] ^ (j as u8);
                }
            }
        }
    }

    #[cfg(feature = "encryption")]
    impl crate::device::KeyedIo for StandInKey {
        fn read_block(&self, paddr: u64, bs: usize, buf: &mut [u8]) -> std::io::Result<()> {
            self.dev.read_at(paddr * bs as u64, buf)?;
            self.cipher(paddr, buf);
            Ok(())
        }
        fn writes(&self) -> bool {
            true
        }
        fn write_volume_blocks(&self, paddr: u64, tweak: u64, buf: &[u8]) -> std::io::Result<()> {
            assert_eq!(paddr, tweak, "APFS ciphers a block under its own number");
            let mut sealed = buf.to_vec();
            self.cipher(tweak, &mut sealed);
            self.dev.write_at(paddr * self.bs as u64, &sealed)
        }
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn encrypted_data_volume_from_nothing() {
        use crate::keybag::{Keybag, OBJECT_TYPE_KEYBAG, tag};
        let dev = MemDev::new(64 * 1024 * 1024);
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions { max_file_systems: Some(4), ..FormatOptions::default() },
        )
        .expect("format");
        assert_eq!(cx.superblock().mkb_locker.len(), 0);
        let media = StandInKey { dev: dev.clone(), key: 0x5a, bs: 4096 };
        let data_key = StandInKey { dev: dev.clone(), key: 0xc3, bs: 4096 };
        let record = vec![0x30u8; 346];
        let wrapped = [0x77u8; 40];
        let uuid = [0x11u8; 16];
        let mut opts = VolumeOptions::new("Aurora - Data");
        opts.role = VolumeRole::DATA;
        opts.uuid = Some(uuid);
        opts.volume_group_id = Some(uuid);
        let enc = VolumeEncryption {
            volume_key: &record,
            volume_io: &data_key,
            media_io: &media,
            new_media_key: Some(&wrapped),
            key_os_version: 0x1a42_007b,
        };
        let (_, cx) = create_encrypted_volume(&cx, opts.clone(), &enc).expect("encrypted Data");
        check_invariants(&cx);

        // The media keybag: plain, one class key under the container's UUID,
        // its byte count including the locker header, as macOS writes it.
        let nx = cx.superblock();
        assert_eq!(nx.mkb_locker.len(), 1);
        let mut raw = vec![0u8; 4096];
        dev.read_at(nx.mkb_locker.start() as u64 * 4096, &mut raw).unwrap();
        assert!(apfuse_core::checksum::verify(&raw));
        assert_eq!(u32::from_le_bytes(raw[36..40].try_into().unwrap()), 80);
        let mkb = Keybag::from_blocks(&raw, 4096).unwrap();
        assert_eq!(mkb.entries.len(), 1);
        assert_eq!(mkb.entries[0].uuid, nx.uuid);
        assert_eq!(mkb.entries[0].tag, tag::MEDIA_KEY);
        assert_eq!(mkb.entries[0].data, wrapped);

        // The container keybag: only readable through the media key.
        assert_eq!(nx.keylocker.len(), 1);
        let first_bag = nx.keylocker.start();
        dev.read_at(first_bag as u64 * 4096, &mut raw).unwrap();
        assert!(Keybag::from_blocks(&raw, 4096).is_err());
        let mut bag = vec![0u8; 4096];
        crate::device::KeyedIo::read_block(&media, first_bag as u64, 4096, &mut bag).unwrap();
        let keys = Keybag::from_blocks(&bag, 4096).unwrap();
        assert_eq!(u32::from_le_bytes(bag[24..28].try_into().unwrap()), OBJECT_TYPE_KEYBAG);
        assert_eq!(keys.find(&uuid, tag::VOLUME_KEY).unwrap().data, record);

        // The volume: a key for each file, its tree node under its own key.
        let (slot, _) = *cx.volume_slots().last().unwrap();
        let sb = Volume::superblock_in_slot(&cx, slot).unwrap();
        assert_eq!(sb.vol_uuid, uuid);
        assert_eq!(sb.role(), VolumeRole::DATA);
        assert_eq!(sb.fs_flags.get(), 0);
        assert!(sb.is_encrypted());
        assert_eq!(sb.meta_crypto.major_version.get(), 5);
        assert_eq!(sb.meta_crypto.persistent_class.get(), 6);
        assert_eq!(sb.meta_crypto.key_os_version.get(), 0x1a42_007b);
        assert_eq!(sb.meta_crypto.key_revision.get(), 1);
        let omap = cx.read_checked(sb.omap_oid.get() as Paddr, ObjType::OMAP).unwrap();
        let tree = pod::get::<OmapPhys>(&omap).unwrap().tree_oid.get() as Paddr;
        let node = cx.read_checked(tree, ObjType::BTREE).unwrap();
        let leaf = Node::new(&node, 16, 16).unwrap();
        let (_, val) = leaf.entry(0).unwrap();
        let val = pod::get::<OmapVal>(val).unwrap();
        assert_eq!(val.flags.get(), apfuse_core::omap::omap_val_flag::ENCRYPTED);
        let at = val.paddr.get();
        dev.read_at(at as u64 * 4096, &mut raw).unwrap();
        assert!(!apfuse_core::checksum::verify(&raw));
        crate::device::KeyedIo::read_block(&data_key, at as u64, 4096, &mut raw).unwrap();
        assert!(apfuse_core::checksum::verify(&raw));
        let hdr = pod::get::<ObjPhys>(&raw).unwrap();
        assert_ne!(hdr.ty.get() & Storage::ENCRYPTED, 0);
        assert_eq!(Node::new(&raw, 0, 0).unwrap().len(), 4);

        // A second volume joins the keybag, which moves; no second media key.
        let mut second = VolumeOptions::new("Second");
        second.role = VolumeRole::DATA;
        second.uuid = Some([0x22; 16]);
        let enc2 = VolumeEncryption { new_media_key: None, ..enc };
        let twice = create_encrypted_volume(
            &cx,
            second.clone(),
            &VolumeEncryption { new_media_key: Some(&wrapped), ..enc2 },
        );
        assert!(matches!(twice, Err(Error::Invalid(_))), "{:?}", twice.map(|_| ()));
        let (_, cx) = create_encrypted_volume(&cx, second, &enc2).expect("second");
        check_invariants(&cx);
        let nx = cx.superblock();
        assert_ne!(nx.keylocker.start(), first_bag);
        crate::device::KeyedIo::read_block(&media, nx.keylocker.start() as u64, 4096, &mut bag).unwrap();
        let keys = Keybag::from_blocks(&bag, 4096).unwrap();
        assert_eq!(keys.all(tag::VOLUME_KEY).count(), 2);

        // The same UUID twice is refused before anything changes.
        let xid = cx.xid();
        assert!(create_encrypted_volume(&cx, opts, &enc2).is_err());
        assert_eq!(cx.xid(), xid);
    }

    #[cfg(feature = "encryption")]
    #[test]
    fn encrypted_volume_needs_a_media_key_and_a_uuid() {
        let dev = MemDev::new(64 * 1024 * 1024);
        let cx = format_container(dev.clone() as Arc<dyn Device>, FormatOptions::default())
            .expect("format");
        let k = StandInKey { dev: dev.clone(), key: 1, bs: 4096 };
        let record = [1u8; 64];
        let enc = VolumeEncryption {
            volume_key: &record,
            volume_io: &k,
            media_io: &k,
            new_media_key: None,
            key_os_version: 0,
        };
        let mut opts = VolumeOptions::new("D");
        opts.role = VolumeRole::DATA;
        assert!(matches!(create_encrypted_volume(&cx, opts.clone(), &enc), Err(Error::Invalid(_))));
        opts.uuid = Some([9; 16]);
        assert!(matches!(create_encrypted_volume(&cx, opts, &enc), Err(Error::Invalid(_))));
        assert_eq!(cx.superblock().mkb_locker.len(), 0);
        assert_eq!(cx.superblock().keylocker.len(), 0);
    }

    #[test]
    fn format_empty_and_add_first_volume() {
        let dev = MemDev::new(64 * 1024 * 1024);
        let cx = format_container(dev.clone() as Arc<dyn Device>, FormatOptions::default())
            .expect("format empty 64 MiB container");
        assert_eq!(cx.block_size(), 4096);
        assert_eq!(cx.block_count(), 16384);
        assert!(cx.volume_slots().is_empty());
        assert_eq!(cx.superblock().ephemeral_info[0].get(), (4u64 << 32) | (4 << 16) | 1);
        check_invariants(&cx);

        let (oid, cx) = create_volume(&cx, VolumeOptions::new("First")).expect("add first volume");
        check_invariants(&cx);
        assert_eq!(cx.volume_slots().len(), 1);

        let payload = b"hello from freshly formatted APFS container\n";
        let (_, cx) = write_file(&cx, oid, ino::ROOT_DIR, b"greeting.txt", payload);
        assert_eq!(read_file(&cx, oid, ino::ROOT_DIR, b"greeting.txt"), payload);
        check_invariants(&cx);
    }

    #[test]
    fn format_16k_blocks_and_case_sensitivity() {
        let dev = MemDev::new(64 * 1024 * 1024);
        let mut initial = VolumeOptions::new("CaseSens");
        initial.case_sensitive = true;
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                block_size: 16384,
                max_file_systems: Some(2),
                initial_volume: Some(initial),
                ..FormatOptions::default()
            },
        )
        .expect("format 16 KiB container");
        assert_eq!(cx.block_size(), 16384);
        assert_eq!(cx.block_count(), 4096);
        check_invariants(&cx);

        let cs_oid = cx.volume_slots()[0].1;
        let cs_sb = Volume::superblock_in_slot(&cx, 0).expect("cs sb");
        assert!(!cs_sb.is_case_insensitive());

        let (ci_oid, cx) =
            create_volume(&cx, VolumeOptions::new("CaseInsens")).expect("create case-insensitive");
        let ci_sb = Volume::superblock_in_slot(&cx, 1).expect("ci sb");
        assert!(ci_sb.is_case_insensitive());
        check_invariants(&cx);

        let (_, cx) = write_file(&cx, cs_oid, ino::ROOT_DIR, b"ReadMe.txt", b"exact");
        let (_, cx) = write_file(&cx, ci_oid, ino::ROOT_DIR, b"ReadMe.txt", b"folded");

        let cs_vol = Volume::open(&cx, cs_oid).expect("open cs");
        assert_eq!(
            cs_vol
                .lookup(ino::ROOT_DIR_PARENT, b"root")
                .unwrap()
                .expect("plain root drec")
                .file_id(),
            ino::ROOT_DIR
        );
        assert_eq!(
            cs_vol
                .lookup(ino::ROOT_DIR_PARENT, b"private-dir")
                .unwrap()
                .expect("plain private-dir drec")
                .file_id(),
            ino::PRIV_DIR
        );
        assert!(cs_vol.lookup(ino::ROOT_DIR, b"ReadMe.txt").unwrap().is_some());
        assert!(cs_vol.lookup(ino::ROOT_DIR, b"readme.txt").unwrap().is_none());

        let ci_vol = Volume::open(&cx, ci_oid).expect("open ci");
        assert_eq!(
            ci_vol
                .lookup(ino::ROOT_DIR_PARENT, b"root")
                .unwrap()
                .expect("hashed root drec")
                .file_id(),
            ino::ROOT_DIR
        );
        assert!(ci_vol.lookup(ino::ROOT_DIR, b"readme.txt").unwrap().is_some());
        assert_eq!(read_file(&cx, ci_oid, ino::ROOT_DIR, b"README.TXT"), b"folded");
    }

    #[test]
    fn format_reformats_dirty_image_and_refuses_invalid_options() {
        // Fill image with non-zero bytes and an older container with several checkpoints.
        let dev = MemDev::from_bytes(vec![0xA5u8; 32 * 1024 * 1024]);
        let cx = format_container(dev.clone() as Arc<dyn Device>, FormatOptions::default())
            .expect("first format");
        let cx = push_commits(cx, 5);
        assert!(cx.superblock().o.xid.get() > 1);

        // Invalid options must fail before writing any byte.
        let before = dev.snapshot();
        for bad in [
            FormatOptions {
                block_size: 3000,
                ..FormatOptions::default()
            },
            FormatOptions {
                block_size: 2048,
                ..FormatOptions::default()
            },
            FormatOptions {
                block_size: 131072,
                ..FormatOptions::default()
            },
            FormatOptions {
                block_count: Some(100),
                ..FormatOptions::default()
            },
            FormatOptions {
                block_count: Some(100_000),
                ..FormatOptions::default()
            },
            FormatOptions {
                max_file_systems: Some(0),
                ..FormatOptions::default()
            },
            FormatOptions {
                max_file_systems: Some(NX_MAX_FILE_SYSTEMS as u32 + 1),
                ..FormatOptions::default()
            },
        ] {
            let err = format_container(dev.clone() as Arc<dyn Device>, bad).unwrap_err();
            assert!(matches!(err, Error::Invalid(_)), "unexpected error: {err:?}");
            assert_eq!(dev.snapshot(), before, "failed format must not mutate image");
        }

        // Reformatting over the dirty multi-checkpoint image resets cleanly to XID 1.
        let cx = format_container(dev.clone() as Arc<dyn Device>, FormatOptions::default())
            .expect("reformat dirty image");
        assert_eq!(cx.superblock().o.xid.get(), 1);
        check_invariants(&cx);
    }

    #[test]
    fn volume_roles_groups_and_system_inode_space() {
        assert_eq!(parse_volume_role("none"), Some(VolumeRole::NONE));
        assert_eq!(parse_volume_role("S"), Some(VolumeRole::SYSTEM));
        assert_eq!(parse_volume_role("Data"), Some(VolumeRole::DATA));
        assert_eq!(parse_volume_role("preboot"), Some(VolumeRole::PREBOOT));
        assert_eq!(parse_volume_role("R"), Some(VolumeRole::RECOVERY));
        assert_eq!(parse_volume_role("vm"), Some(VolumeRole::VM));
        assert_eq!(parse_volume_role("bogus"), None);

        let dev = MemDev::new(64 * 1024 * 1024);
        let mut data_opts = VolumeOptions::new("DataVol");
        data_opts.role = VolumeRole::DATA;
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                max_file_systems: Some(5),
                initial_volume: Some(data_opts),
                ..FormatOptions::default()
            },
        )
        .expect("format with DataVol");

        // Join SystemVol into a volume group with DataVol atomically.
        let mut sys_opts = VolumeOptions::new("SystemVol");
        sys_opts.role = VolumeRole::SYSTEM;
        sys_opts.group_with = Some(slot_sel(0));
        let (sys_oid, cx) = create_volume(&cx, sys_opts).expect("create grouped SystemVol");

        let data_sb = Volume::superblock_in_slot(&cx, 0).expect("data sb");
        let sys_sb = Volume::superblock_in_slot(&cx, 1).expect("sys sb");
        assert_ne!(data_sb.volume_group_id, [0u8; 16]);
        assert_eq!(data_sb.volume_group_id, data_sb.vol_uuid);
        assert_eq!(sys_sb.volume_group_id, data_sb.volume_group_id);
        assert_ne!(data_sb.features.get() & vol_feature::VOLGRP_SYSTEM_INO_SPACE, 0);
        assert_ne!(sys_sb.features.get() & vol_feature::VOLGRP_SYSTEM_INO_SPACE, 0);
        assert_eq!(
            sys_sb.next_obj_id.get(),
            SYSTEM_INO_SPACE_BASE + FIRST_USER_ID,
            "grouped System volume must start at macOS SYSTEM_INO_SPACE_BASE + FIRST_USER_ID"
        );
        check_invariants(&cx);

        // Creating a file in SystemVol must allocate an inode in the 0x0fffffff_00000010+ space.
        let (sys_file_ino, cx) = write_file(&cx, sys_oid, ino::ROOT_DIR, b"mach_kernel", b"kernel");
        assert_eq!(sys_file_ino, SYSTEM_INO_SPACE_BASE + FIRST_USER_ID);
        assert_eq!(read_file(&cx, sys_oid, ino::ROOT_DIR, b"mach_kernel"), b"kernel");

        // Duplicate SYSTEM or DATA role in the same volume group must be refused without mutation.
        let before = dev.snapshot();
        let mut dup_sys = VolumeOptions::new("SystemDup");
        dup_sys.role = VolumeRole::SYSTEM;
        dup_sys.group_with = Some(slot_sel(0));
        assert!(matches!(create_volume(&cx, dup_sys), Err(Error::Exists)));
        assert_eq!(dev.snapshot(), before);

        let mut dup_data = VolumeOptions::new("DataDup");
        dup_data.role = VolumeRole::DATA;
        dup_data.volume_group_id = Some(data_sb.volume_group_id);
        assert!(matches!(create_volume(&cx, dup_data), Err(Error::Exists)));
        assert_eq!(dev.snapshot(), before);

        // Fill remaining 3 of 5 slots with Preboot, Recovery, VM.
        let mut cx = cx;
        for (name, role) in [
            ("Preboot", VolumeRole::PREBOOT),
            ("Recovery", VolumeRole::RECOVERY),
            ("VM", VolumeRole::VM),
        ] {
            let mut opts = VolumeOptions::new(name);
            opts.role = role;
            let (_, next) = create_volume(&cx, opts).expect("create auxiliary volume");
            cx = next;
        }
        check_invariants(&cx);

        // 6th volume exceeds max_file_systems=5 -> Error::NoSpace and zero byte mutation.
        let before = dev.snapshot();
        assert!(matches!(
            create_volume(&cx, VolumeOptions::new("Overflow")),
            Err(Error::NoSpace)
        ));
        assert_eq!(dev.snapshot(), before);
    }

    #[test]
    fn volume_reserves_quotas_and_rollback() {
        let dev = MemDev::new(32 * 1024 * 1024);
        let cx = format_container(dev.clone() as Arc<dyn Device>, FormatOptions::default())
            .expect("format");

        // Impossible reserve fails cleanly with zero byte mutation.
        let before = dev.snapshot();
        let mut huge = VolumeOptions::new("TooBig");
        huge.reserve_blocks = 1_000_000;
        assert!(matches!(create_volume(&cx, huge), Err(Error::NoSpace)));
        assert_eq!(dev.snapshot(), before);

        // Valid reserve + quota is tracked and cleaned up when deleted.
        let mut opts = VolumeOptions::new("Reserved");
        opts.reserve_blocks = 512;
        opts.quota_blocks = 1024;
        let (oid, cx) = create_volume(&cx, opts).expect("create reserved volume");
        let res = Allocator::verified_reserves(&cx).expect("verified reserves");
        assert_eq!(res.reserved, 512);
        assert_eq!(res.charged, 5);
        check_invariants(&cx);

        // Read-only I/O error during create_volume must fail cleanly without leaving corruption.
        dev.set_read_only(true);
        let before_ro = dev.snapshot();
        assert!(create_volume(&cx, VolumeOptions::new("ShouldFail")).is_err());
        assert_eq!(dev.snapshot(), before_ro);
        dev.set_read_only(false);

        let cx = delete_volume(&cx, slot_sel(0)).expect("delete reserved volume");
        let res = Allocator::verified_reserves(&cx).expect("verified reserves after delete");
        assert_eq!(res.reserved, 0);
        assert_eq!(res.charged, 0);
        assert!(Volume::open(&cx, oid).is_err());
        check_invariants(&cx);
    }

    #[test]
    fn delete_volume_refuses_snapshot_and_reclaims_populated_volume() {
        let dev = MemDev::new(64 * 1024 * 1024);
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                max_file_systems: Some(2),
                initial_volume: Some(VolumeOptions::new("Keep")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let keep_oid = cx.volume_slots()[0].1;
        let (drop_oid, cx) = create_volume(&cx, VolumeOptions::new("Drop")).expect("create Drop");

        let keep_data = vec![0x42u8; 64 * 1024];
        let drop_data = vec![0x7Au8; 512 * 1024];
        let (_, cx) = write_file(&cx, keep_oid, ino::ROOT_DIR, b"keep.bin", &keep_data);
        let (_, cx) = write_file(&cx, drop_oid, ino::ROOT_DIR, b"drop.bin", &drop_data);

        // Snapshot on Keep blocks deletion with zero byte mutation.
        let session = Session::open(Arc::clone(&cx), keep_oid, None, false).expect("open session");
        session.create_snapshot(b"snap-1").expect("create snapshot");
        session.sync().expect("sync snapshot");
        let cx = Arc::new(Container::open(dev.clone() as Arc<dyn Device>).expect("reopen"));

        let before = dev.snapshot();
        assert!(matches!(
            delete_volume(&cx, slot_sel(0)),
            Err(Error::NotPermitted)
        ));
        assert_eq!(dev.snapshot(), before);

        // Deleting Drop reclaims its 128+ blocks once retained checkpoints advance.
        let free_before_delete = SpaceMap::open(&cx, SD_MAIN)
            .unwrap()
            .counted_free_from_bitmaps()
            .unwrap();
        let cx = delete_volume(&cx, slot_sel(1)).expect("delete Drop");
        let cx = push_commits(cx, 6);
        let free_after_reclaim = SpaceMap::open(&cx, SD_MAIN)
            .unwrap()
            .counted_free_from_bitmaps()
            .unwrap();
        assert!(
            free_after_reclaim >= free_before_delete + 128,
            "expected >=128 blocks reclaimed: before={free_before_delete} after={free_after_reclaim}"
        );
        assert_eq!(read_file(&cx, keep_oid, ino::ROOT_DIR, b"keep.bin"), keep_data);
        check_invariants(&cx);
    }

    #[test]
    fn resize_grow_and_shrink_across_chunks_with_ip_relocation() {
        // 320 MiB backing store (81920 * 4 KiB blocks = 3 chunks of 32768 blocks),
        // starting formatted at 64 MiB (16384 blocks = 1 chunk).
        let dev = MemDev::new(320 * 1024 * 1024);
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                block_count: Some(16384),
                initial_volume: Some(VolumeOptions::new("Main")),
                ..FormatOptions::default()
            },
        )
        .expect("format 64 MiB in 320 MiB device");
        let vol_oid = cx.volume_slots()[0].1;
        let data_a = vec![0x11u8; 48 * 1024];
        let (_, cx) = write_file(&cx, vol_oid, ino::ROOT_DIR, b"before-grow.bin", &data_a);
        assert_eq!(cx.spaceman().unwrap().ip_block_count.get(), 6);
        check_invariants(&cx);

        // Grow 64 MiB -> 320 MiB (1 chunk -> 3 chunks, IP expands 6 -> 12 blocks and relocates).
        let cx = resize_container(&cx, 81920).expect("grow 16384 -> 81920");
        assert_eq!(cx.block_count(), 81920);
        assert_eq!(cx.spaceman().unwrap().ip_block_count.get(), 12);
        check_invariants(&cx);

        let data_b = vec![0x22u8; 64 * 1024];
        let (_, cx) = write_file(&cx, vol_oid, ino::ROOT_DIR, b"after-grow.bin", &data_b);
        check_invariants(&cx);

        // Shrink 320 MiB -> 192 MiB (3 chunks -> 2 chunks, IP shrinks 12 -> 9 and relocates).
        let cx = resize_container(&cx, 49152).expect("shrink 81920 -> 49152");
        assert_eq!(cx.block_count(), 49152);
        assert_eq!(cx.spaceman().unwrap().ip_block_count.get(), 9);
        check_invariants(&cx);

        // Drain pending free-queue runs from old IP, then shrink back to 64 MiB (1 chunk, IP=6).
        let cx = push_commits(cx, 6);
        let cx = resize_container(&cx, 16384).expect("shrink 49152 -> 16384");
        assert_eq!(cx.block_count(), 16384);
        assert_eq!(cx.spaceman().unwrap().ip_block_count.get(), 6);
        check_invariants(&cx);

        assert_eq!(read_file(&cx, vol_oid, ino::ROOT_DIR, b"before-grow.bin"), data_a);
        assert_eq!(read_file(&cx, vol_oid, ino::ROOT_DIR, b"after-grow.bin"), data_b);
    }

    #[test]
    fn resize_refusals_preserve_image_byte_for_byte() {
        let dev = MemDev::new(64 * 1024 * 1024);
        let mut opts = VolumeOptions::new("Main");
        opts.reserve_blocks = 8000;
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                block_count: Some(12000),
                initial_volume: Some(opts),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let vol_oid = cx.volume_slots()[0].1;

        // 1. Exceeds device size.
        let before = dev.snapshot();
        assert!(matches!(
            resize_container(&cx, 16385),
            Err(Error::Invalid(_))
        ));
        assert_eq!(dev.snapshot(), before);

        // 2. Below minimum container size.
        assert!(matches!(
            resize_container(&cx, 64),
            Err(Error::Invalid(_))
        ));
        assert_eq!(dev.snapshot(), before);

        // 3. Shrink would violate volume reserves (8000 blocks reserved).
        assert!(matches!(resize_container(&cx, 7000), Err(Error::NoSpace)));
        assert_eq!(dev.snapshot(), before);

        // 4. Occupied block in the trimmed tail refuses shrink cleanly.
        let mut fill = vec![0x55u8; 4 * 1024 * 1024];
        fill[0] = 0xAA;
        let (_, cx) = write_file(&cx, vol_oid, ino::ROOT_DIR, b"big.bin", &fill);
        let vol = Volume::open(&cx, vol_oid).expect("open");
        let entry = vol.lookup(ino::ROOT_DIR, b"big.bin").unwrap().unwrap();
        let inode = vol.inode_required(entry.file_id()).unwrap();
        let exts = vol.extent_map(inode.val().private_id).unwrap();
        let max_paddr = exts
            .iter()
            .map(|e| e.phys as u64 + e.len / 4096)
            .max()
            .unwrap();
        assert!(max_paddr > 1024);

        let target_too_small = max_paddr - 1;
        let before_occupied = dev.snapshot();
        assert!(
            resize_container(&cx, target_too_small).is_err(),
            "shrink past occupied extent must fail"
        );
        assert_eq!(dev.snapshot(), before_occupied);
    }

    #[test]
    fn preexisting_volumes_preserved_across_all_management_ops() {
        let dev = MemDev::new(192 * 1024 * 1024);
        let mut data_opts = VolumeOptions::new("DataVol");
        data_opts.role = VolumeRole::DATA;
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                block_count: Some(16384),
                max_file_systems: Some(5),
                initial_volume: Some(data_opts),
                ..FormatOptions::default()
            },
        )
        .expect("format DataVol");
        let data_oid = cx.volume_slots()[0].1;

        // Populate DataVol with a nested directory, multi-block file, xattr, and reflink clone.
        let orig_payload: Vec<u8> = (0..(32 * 1024)).map(|i| (i % 251) as u8).collect();
        {
            let session =
                Session::open(Arc::clone(&cx), data_oid, None, false).expect("open DataVol");
            let dir_ino = session
                .change(SessionEdit::Namespace, |w, txn| {
                    w.create(txn, ino::ROOT_DIR, b"nested", DIR_MODE)
                })
                .expect("mkdir");
            let file_ino = session
                .change(SessionEdit::Namespace, |w, txn| {
                    w.create(txn, dir_ino, b"orig.bin", FILE_MODE)
                })
                .expect("create orig");
            session
                .change(
                    SessionEdit::Write {
                        offset: 0,
                        len: orig_payload.len(),
                    },
                    |w, txn| {
                        w.write_at(txn, file_ino, 0, &orig_payload)?;
                        Ok(())
                    },
                )
                .expect("write orig");
            session
                .change(SessionEdit::Attribute { len: 15 }, |w, txn| {
                    w.set_xattr(txn, file_ino, b"com.apple.test", b"preserved-xattr", 0)
                })
                .expect("set xattr");
            session
                .change(SessionEdit::Namespace, |w, txn| {
                    w.clone_file(txn, file_ino, dir_ino, b"clone.bin")
                })
                .expect("clone_file");
            session.sync().expect("sync DataVol");
        }
        let cx = Arc::new(Container::open(dev.clone() as Arc<dyn Device>).expect("reopen"));

        // Add grouped SystemVol plus Preboot, Recovery, VM.
        let mut sys_opts = VolumeOptions::new("SystemVol");
        sys_opts.role = VolumeRole::SYSTEM;
        sys_opts.group_with = Some(slot_sel(0));
        let (sys_oid, cx) = create_volume(&cx, sys_opts).expect("create SystemVol");

        let mut preboot_opts = VolumeOptions::new("Preboot");
        preboot_opts.role = VolumeRole::PREBOOT;
        let (preboot_oid, cx) = create_volume(&cx, preboot_opts).expect("create Preboot");

        let mut rec_opts = VolumeOptions::new("Recovery");
        rec_opts.role = VolumeRole::RECOVERY;
        let (rec_oid, cx) = create_volume(&cx, rec_opts).expect("create Recovery");

        let mut vm_opts = VolumeOptions::new("VM");
        vm_opts.role = VolumeRole::VM;
        let (vm_oid, cx) = create_volume(&cx, vm_opts).expect("create VM");

        let (_, cx) = write_file(&cx, sys_oid, ino::ROOT_DIR, b"sys.txt", b"system-data");
        let (_, cx) = write_file(&cx, preboot_oid, ino::ROOT_DIR, b"boot.plist", b"preboot-ok");
        let (_, cx) = write_file(&cx, vm_oid, ino::ROOT_DIR, b"swapfile0", &[0x99u8; 128 * 1024]);

        // Grow across chunks, write into Recovery, shrink across chunks, delete VM, drain free queue.
        let cx = resize_container(&cx, 49152).expect("grow 64 -> 192 MiB");
        let (_, cx) = write_file(&cx, rec_oid, ino::ROOT_DIR, b"rec.img", b"recovery-ok");
        let cx = resize_container(&cx, 24576).expect("shrink 192 -> 96 MiB");
        let cx = delete_volume(&cx, slot_sel(4)).expect("delete VM");
        let cx = push_commits(cx, 6);
        check_invariants(&cx);

        // Verify DataVol's nested file, xattr, and reflink clone are completely preserved.
        let data_vol = Volume::open(&cx, data_oid).expect("open DataVol");
        let dir_entry = data_vol
            .lookup(ino::ROOT_DIR, b"nested")
            .unwrap()
            .expect("nested dir");
        assert_eq!(
            read_file(&cx, data_oid, dir_entry.file_id(), b"orig.bin"),
            orig_payload
        );
        assert_eq!(
            read_file(&cx, data_oid, dir_entry.file_id(), b"clone.bin"),
            orig_payload
        );
        let orig_entry = data_vol
            .lookup(dir_entry.file_id(), b"orig.bin")
            .unwrap()
            .unwrap();
        let mut xval = Vec::new();
        assert!(
            data_vol
                .xattr_read(orig_entry.file_id(), b"com.apple.test", &mut xval)
                .unwrap()
        );
        assert_eq!(xval, b"preserved-xattr");

        // Verify every other surviving volume is intact.
        assert_eq!(read_file(&cx, sys_oid, ino::ROOT_DIR, b"sys.txt"), b"system-data");
        assert_eq!(read_file(&cx, preboot_oid, ino::ROOT_DIR, b"boot.plist"), b"preboot-ok");
        assert_eq!(read_file(&cx, rec_oid, ino::ROOT_DIR, b"rec.img"), b"recovery-ok");
    }

    #[test]
    fn format_refuses_unserviceable_initial_volume_reserve_without_mutation() {
        let dev = MemDev::new(64 * 1024 * 1024); // 16,384 blocks of 4 KiB
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("Existing")),
                ..FormatOptions::default()
            },
        )
        .expect("initial format");
        let existing_oid = cx.volume_slots()[0].1;
        let _ = write_file(&cx, existing_oid, ino::ROOT_DIR, b"keep.txt", b"untouched");

        // Compute the exact available data budget on a fresh 16,384-block empty container.
        let empty_probe = MemDev::new(64 * 1024 * 1024);
        let empty_cx = format_container(
            empty_probe as Arc<dyn Device>,
            FormatOptions::default(),
        )
        .expect("probe empty format");
        let max_avail = empty_cx.begin().expect("begin").available_data();

        // Requesting reserve_blocks == total_blocks (16,384) or exact 1-block-over boundary
        // (max_avail, since 6 + (reserve - 5) == reserve + 1 > max_avail) must fail with
        // Error::NoSpace and leave the existing container byte-for-byte untouched.
        let before = dev.snapshot();
        for too_large in [16_384u64, max_avail] {
            let mut vopts = VolumeOptions::new("TooBig");
            vopts.reserve_blocks = too_large;
            vopts.quota_blocks = 0;
            let err = format_container(
                dev.clone() as Arc<dyn Device>,
                FormatOptions {
                    initial_volume: Some(vopts),
                    ..FormatOptions::default()
                },
            )
            .unwrap_err();
            assert!(matches!(err, Error::NoSpace), "expected NoSpace, got {err:?}");
            assert_eq!(
                dev.snapshot(),
                before,
                "failed format_container(reserve={too_large}) must not mutate existing container"
            );
        }

        // Existing container and file are still completely readable.
        let reopened = Container::open(dev.clone() as Arc<dyn Device>).expect("reopen existing");
        assert_eq!(
            read_file(&reopened, existing_oid, ino::ROOT_DIR, b"keep.txt"),
            b"untouched"
        );

        // Exact tight upper bound (reserve_blocks == max_avail - 1) succeeds cleanly.
        let mut tight = VolumeOptions::new("ExactFit");
        tight.reserve_blocks = max_avail - 1;
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(tight),
                ..FormatOptions::default()
            },
        )
        .expect("exact maximum initial reserve must succeed");
        check_invariants(&cx);
    }

    #[test]
    fn empty_container_free_queues_report_fixed_longest_key() {
        for bs in [4096u32, 16384u32] {
            let dev = MemDev::new(64 * 1024 * 1024);
            let cx = format_container(
                dev as Arc<dyn Device>,
                FormatOptions {
                    block_size: bs,
                    max_file_systems: Some(1),
                    initial_volume: None,
                    ..FormatOptions::default()
                },
            )
            .expect("format 0-volume container");
            assert!(cx.volume_slots().is_empty());
            check_invariants(&cx);

            let sm_blk = cx
                .ephemeral(cx.superblock().spaceman_oid.get())
                .expect("read spaceman");
            let sm = pod::get::<SpacemanPhys>(&sm_blk).expect("spaceman phys");
            for (idx, label) in [(SFQ_IP, "SFQ_IP"), (SFQ_MAIN, "SFQ_MAIN")] {
                let oid = sm.fq[idx].tree_oid.get();
                let fq_blk = cx.ephemeral(oid).expect("read free queue root");
                let info = pod::get::<BtreeInfo>(
                    &fq_blk[fq_blk.len() - apfuse_core::btree::BTREE_INFO_LEN..],
                )
                .expect("free queue BtreeInfo");
                assert_eq!(info.fixed.key_size.get(), 16, "{label} bs={bs} fixed key_size");
                assert_eq!(info.longest_key.get(), 16, "{label} bs={bs} longest_key");
                assert_eq!(info.longest_val.get(), 0, "{label} bs={bs} longest_val");
                assert_eq!(info.key_count.get(), 0, "{label} bs={bs} key_count");
            }
        }
    }

    fn is_block_allocated(cx: &Container, paddr: u64) -> bool {
        let map = SpaceMap::open(cx, SD_MAIN).expect("open SpaceMap");
        let mut found = None;
        map.chunks(|c| {
            if paddr >= c.addr && paddr < c.addr + u64::from(c.block_count) {
                let rel = (paddr - c.addr) as usize;
                let alloc = match map.bitmap(&c).expect("read chunk bitmap") {
                    None => false,
                    Some(bm) => (bm[rel / 8] >> (rel % 8)) & 1 != 0,
                };
                found = Some(alloc);
                false
            } else {
                true
            }
        })
        .expect("walk chunks");
        found.expect("paddr covered by chunk")
    }

    fn attach_snap_meta_ext(
        cx: &Arc<Container>,
        slot: usize,
        snap_ext_oid: Oid,
    ) -> (u64, Arc<Container>) {
        let vol_oid = cx.volume_oid(slot).expect("volume oid");
        let old_sb_paddr = cx.resolve(cx.omap(), vol_oid).expect("resolve vol sb");
        let mut sb = Volume::superblock_in_slot(cx, slot).expect("load vol sb");
        let old_omap_hdr_paddr = sb.omap_oid.get() as Paddr;
        let old_omap = cx.load_omap(old_omap_hdr_paddr).expect("load vol omap");

        let mut txn = cx.begin().expect("begin txn");
        let bs = txn.block_size();
        let xid = txn.xid();

        let sme_paddr = txn.alloc(1).expect("alloc snap_meta_ext block");
        let mut sme_blk = txn.take_block();
        {
            let hdr = pod::read_mut::<ObjPhys>(&mut sme_blk).expect("ObjPhys");
            *hdr = ObjPhys {
                cksum: U64::new(0),
                oid: U64::new(snap_ext_oid),
                xid: U64::new(xid),
                ty: U32::new(Storage::VIRTUAL | ObjType::SNAP_META_EXT.0),
                subtype: U32::new(0),
            };
            checksum::seal(&mut sme_blk);
        }
        txn.stage(sme_paddr, sme_blk).expect("stage snap_meta_ext");

        let omap_key = OmapKey::new(snap_ext_oid, xid);
        let omap_val = OmapVal {
            flags: U32::new(0),
            size: U32::new(bs as u32),
            paddr: I64::new(sme_paddr),
        };
        let (new_omap_tree_root, _) = crate::write::edit_physical_tree(
            &mut txn,
            vol_oid,
            old_omap.root_addr() as u64,
            ObjType::OMAP,
            pod::as_bytes(&omap_key),
            crate::btree_write::Edit::Put(pod::as_bytes(&omap_val)),
            crate::keys::omap(snap_ext_oid, xid),
        )
        .expect("insert snap_meta_ext into volume omap");

        let new_omap_hdr_paddr = txn.alloc(1).expect("alloc omap hdr");
        let mut omap_hdr_blk = (*txn.read(old_omap_hdr_paddr).expect("read omap hdr")).clone();
        {
            let hdr = pod::read_mut::<OmapPhys>(&mut omap_hdr_blk).expect("OmapPhys");
            hdr.o.oid = U64::new(new_omap_hdr_paddr as u64);
            hdr.o.xid = U64::new(xid);
            hdr.tree_oid = U64::new(new_omap_tree_root);
            checksum::seal(&mut omap_hdr_blk);
        }
        txn.stage(new_omap_hdr_paddr, omap_hdr_blk)
            .expect("stage omap hdr");
        txn.free(old_omap_hdr_paddr, 1).expect("free old omap hdr");

        let new_sb_paddr = txn.alloc(1).expect("alloc vol sb");
        let mut sb_blk = (*txn.read(old_sb_paddr).expect("read vol sb")).clone();
        sb.o.xid = U64::new(xid);
        sb.omap_oid = U64::new(new_omap_hdr_paddr as u64);
        sb.snap_meta_ext_oid = U64::new(snap_ext_oid);
        sb.fs_alloc_count = U64::new(sb.fs_alloc_count.get() + 1);
        sb_blk[..size_of::<ApfsSuperblock>()].copy_from_slice(pod::as_bytes(&*sb));
        checksum::seal(&mut sb_blk);
        txn.stage(new_sb_paddr, sb_blk).expect("stage vol sb");
        txn.container_omap_put(vol_oid, new_sb_paddr)
            .expect("update container omap");
        txn.free(old_sb_paddr, 1).expect("free old vol sb");

        let (_, next_cx) = txn.commit().expect("commit snap_meta_ext");
        next_cx.record_clean_unmount().expect("clean unmount");
        (sme_paddr as u64, next_cx)
    }

    #[test]
    fn delete_volume_treats_snap_meta_ext_oid_as_virtual() {
        let dev = MemDev::new(64 * 1024 * 1024);
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                max_file_systems: Some(2),
                initial_volume: Some(VolumeOptions::new("Keep")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let keep_oid = cx.volume_slots()[0].1;
        let keep_data = vec![0x5Au8; 64 * 1024];
        let (keep_ino, cx) = write_file(&cx, keep_oid, ino::ROOT_DIR, b"keep.bin", &keep_data);

        // Find a live physical data block belonging to Keep.
        let keep_vol = Volume::open(&cx, keep_oid).expect("open Keep");
        let keep_inode = keep_vol.inode_required(keep_ino).expect("Keep inode");
        let mut keep_paddr = None;
        keep_vol
            .extents(keep_inode.val().private_id, 0, |ext| {
                keep_paddr = Some(ext.phys);
                false
            })
            .expect("read Keep extents");
        let keep_paddr = keep_paddr.expect("Keep file has an extent");
        assert!(is_block_allocated(&cx, keep_paddr));

        // Case 1: Drop's virtual snap_meta_ext_oid happens to numerically match Keep's live paddr.
        // delete_volume must reclaim Drop's mapped physical block via the volume omap and must
        // NOT free keep_paddr as if snap_meta_ext_oid were a physical block number.
        let (_, cx) = create_volume(&cx, VolumeOptions::new("DropCollide")).expect("create Drop1");
        let (sme_paddr1, cx) = attach_snap_meta_ext(&cx, 1, keep_paddr);
        assert_ne!(sme_paddr1, keep_paddr);
        assert!(is_block_allocated(&cx, sme_paddr1));

        let cx = delete_volume(&cx, slot_sel(1)).expect("delete DropCollide");
        let cx = push_commits(cx, 6);
        assert!(
            is_block_allocated(&cx, keep_paddr),
            "sibling live block {keep_paddr} was erroneously freed via snap_meta_ext_oid"
        );
        assert!(
            !is_block_allocated(&cx, sme_paddr1),
            "virtual snap_meta_ext backing block {sme_paddr1} must be reclaimed via volume omap"
        );
        assert_eq!(read_file(&cx, keep_oid, ino::ROOT_DIR, b"keep.bin"), keep_data);
        check_invariants(&cx);

        // Case 2: Drop's virtual snap_meta_ext_oid exceeds container block_count.
        // delete_volume must succeed rather than failing with Error::OutOfBounds.
        let (_, cx) = create_volume(&cx, VolumeOptions::new("DropHighOid")).expect("create Drop2");
        let high_oid = cx.block_count() + 42;
        let (sme_paddr2, cx) = attach_snap_meta_ext(&cx, 1, high_oid);
        assert!(is_block_allocated(&cx, sme_paddr2));

        let cx = delete_volume(&cx, slot_sel(1)).expect("delete DropHighOid");
        let cx = push_commits(cx, 6);
        assert!(
            !is_block_allocated(&cx, sme_paddr2),
            "virtual snap_meta_ext backing block {sme_paddr2} must be reclaimed via volume omap"
        );
        assert_eq!(read_file(&cx, keep_oid, ino::ROOT_DIR, b"keep.bin"), keep_data);
        check_invariants(&cx);
    }

    #[test]
    fn resize_grow_across_chunk_boundary_relocates_ip_into_new_chunk() {
        // 34000 4 KiB blocks (~132.8 MiB): starts as 1 full chunk (32768 blocks),
        // grows across the chunk boundary into chunk 1 (32768..34000).
        let dev = MemDev::new(34000 * 4096);
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                block_count: Some(32768),
                initial_volume: Some(VolumeOptions::new("FullChunk")),
                ..FormatOptions::default()
            },
        )
        .expect("format 1-chunk container");
        let vol_oid = cx.volume_slots()[0].1;

        // Fill chunk 0 until fewer than 16 blocks remain free (using a direct
        // transaction so Session's checkpoint headroom does not leave a 250-block
        // gap), forcing relocated IP (ip_bm_blocks = 16, ip_blocks = 9) into
        // newly added chunk 1 (paddr >= 32768).
        let cx = {
            let mut txn = cx.begin().expect("begin fill txn");
            let mut w = crate::write::VolumeWriter::open(&cx, vol_oid).expect("open writer");
            let file_ino = w
                .create(&mut txn, ino::ROOT_DIR, b"fill.bin", FILE_MODE)
                .expect("create fill.bin");
            let mut offset = 0u64;
            for step_blocks in [16384u64, 8192, 4096, 2048, 1024, 512, 256, 128, 64, 32, 16, 8, 4, 2, 1] {
                loop {
                    // Leave a small margin (~10 blocks) so txn.commit() can write
                    // its own CoW metadata blocks while leaving < 16 blocks free.
                    if txn.free_blocks() < 12 + step_blocks {
                        break;
                    }
                    let len = step_blocks * 4096;
                    match w.allocate(&mut txn, file_ino, offset, len, false) {
                        Ok(()) => offset += len,
                        Err(Error::NoSpace) => break,
                        Err(e) => panic!("unexpected allocate error: {e:?}"),
                    }
                }
            }
            // Drain the remaining checkpoint headroom blocks in chunk 0 via
            // held writeback extents so fewer than 16 free blocks remain in
            // chunk 0 before growing across the chunk boundary.
            while txn.free_blocks() > 12 {
                let take = (txn.free_blocks() - 12).min(64);
                let Ok(paddr) = txn.hold(take) else {
                    break;
                };
                w.record_written(
                    &mut txn,
                    file_ino,
                    offset / 4096,
                    take,
                    paddr as u64,
                    offset + take * 4096,
                )
                .expect("record_written");
                offset += take * 4096;
            }
            w.finish(&mut txn).expect("finish writer");
            let (_, next) = txn.commit().expect("commit fill txn");
            next.record_clean_unmount().expect("clean unmount");
            next
        };

        let free_before = {
            let sm_blk = cx.ephemeral(cx.superblock().spaceman_oid.get()).expect("spaceman");
            pod::read::<SpacemanPhys>(&sm_blk).expect("SpacemanPhys").dev[SD_MAIN]
                .free_count
                .get()
        };
        assert!(
            free_before < 16,
            "expected chunk 0 to have < 16 free blocks before grow, got {free_before}"
        );

        let grown = resize_container(&cx, 34000).expect("grow across chunk boundary with full chunk 0");
        assert_eq!(grown.block_count(), 34000);
        let sm_blk = grown.ephemeral(grown.superblock().spaceman_oid.get()).expect("spaceman");
        let sm = pod::read::<SpacemanPhys>(&sm_blk).expect("SpacemanPhys");
        assert_eq!(sm.dev[SD_MAIN].chunk_count.get(), 2);
        assert_eq!(sm.ip_bm_tx_multiplier.get(), 16);
        assert_eq!(
            sm.ip_bm_block_count.get(),
            sm.ip_bm_tx_multiplier.get() * sm.ip_bm_size_in_blocks.get()
        );
        assert!(
            sm.ip_bm_base.get() >= 32768 || sm.ip_base.get() >= 32768,
            "relocated IP must land in newly added chunk 1 (ip_bm_base={}, ip_base={})",
            sm.ip_bm_base.get(),
            sm.ip_base.get()
        );
        check_invariants(&grown);
    }

    #[test]
    fn delete_volume_succeeds_for_reserved_volume_in_tight_container() {
        let dev = MemDev::new(64 * 1024 * 1024);
        let mut opts = VolumeOptions::new("Reserved");
        opts.reserve_blocks = 2000;
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                block_count: Some(4096),
                initial_volume: Some(opts),
                ..FormatOptions::default()
            },
        )
        .expect("format");

        // Shrink container until unreserved free space is 0 (free_blocks == protected),
        // which resize_container allows. Deleting the reserved volume must release
        // its unused reserve before container_omap_remove allocates CoW blocks.
        let (free_now, protected) = {
            let sm_blk = cx.ephemeral(cx.superblock().spaceman_oid.get()).expect("spaceman");
            let sm = pod::read::<SpacemanPhys>(&sm_blk).expect("SpacemanPhys");
            (
                sm.dev[SD_MAIN].free_count.get(),
                sm.fs_reserve_block_count
                    .get()
                    .saturating_sub(sm.fs_reserve_alloc_count.get()),
            )
        };
        assert!(free_now > protected);
        let target = cx.block_count() - (free_now - protected);
        let tight = resize_container(&cx, target).expect("shrink to reserve floor");
        let (free_after, prot_after) = {
            let sm_blk = tight
                .ephemeral(tight.superblock().spaceman_oid.get())
                .expect("spaceman");
            let sm = pod::read::<SpacemanPhys>(&sm_blk).expect("SpacemanPhys");
            (
                sm.dev[SD_MAIN].free_count.get(),
                sm.fs_reserve_block_count
                    .get()
                    .saturating_sub(sm.fs_reserve_alloc_count.get()),
            )
        };
        assert!(
            free_after - prot_after < 2,
            "expected < 2 unreserved free blocks, got free={free_after} protected={prot_after}"
        );

        let after = delete_volume(&tight, slot_sel(0)).expect("delete reserved volume");
        assert!(after.volume_slots().is_empty());
        check_invariants(&after);
    }

    #[test]
    fn delete_volume_reclaims_sealed_fext_tree_extents() {
        let dev = MemDev::new(64 * 1024 * 1024);
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                block_count: Some(4096),
                max_file_systems: Some(2),
                initial_volume: Some(VolumeOptions::new("Keep")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let (_, cx) = create_volume(&cx, VolumeOptions::new("Sealed")).expect("create Sealed");

        // Attach a physical fext_tree leaf holding a 2-block SealedExtent whose
        // physical blocks are absent from extentref_tree and fs_tree.
        let vol_oid = cx.volume_oid(1).expect("vol oid");
        let old_sb_paddr = cx.resolve(cx.omap(), vol_oid).expect("vol sb paddr");
        let mut sb = Volume::superblock_in_slot(&cx, 1).expect("vol sb");
        let (fext_root, data_paddr, cx) = {
            let mut txn = cx.begin().expect("begin");
            let bs = txn.block_size();
            let xid = txn.xid();
            let data_paddr = txn.alloc(2).expect("alloc sealed data");
            let fext_root = txn.alloc(1).expect("alloc fext root");

            let mut k = [0u8; 16];
            k[..8].copy_from_slice(&42u64.to_le_bytes());
            let mut v = [0u8; 16];
            v[..8].copy_from_slice(&((2 * bs) as u64).to_le_bytes());
            v[8..].copy_from_slice(&(data_paddr as u64).to_le_bytes());

            let entries = [(k.as_slice(), v.as_slice())];
            let mut fext_blk = txn.take_block();
            let info = BtreeInfo {
                fixed: BtreeInfoFixed {
                    flags: U32::new(tree_flag::PHYSICAL),
                    node_size: U32::new(bs as u32),
                    key_size: U32::new(16),
                    val_size: U32::new(16),
                },
                longest_key: U32::new(16),
                longest_val: U32::new(16),
                key_count: U64::new(1),
                node_count: U64::new(1),
            };
            let spec = NodeSpec {
                oid: fext_root as u64,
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
            build_btree_node(&mut fext_blk, &spec, entries.into_iter(), Some(&info))
                .expect("build fext root");
            checksum::seal(&mut fext_blk);
            txn.stage(fext_root, fext_blk).expect("stage fext root");

            let new_sb_paddr = txn.alloc(1).expect("alloc vol sb");
            let mut sb_blk = (*txn.read(old_sb_paddr).expect("read vol sb")).clone();
            sb.o.xid = U64::new(xid);
            sb.fext_tree_oid = U64::new(fext_root as u64);
            sb.fext_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
            sb.fs_alloc_count = U64::new(sb.fs_alloc_count.get() + 3);
            sb_blk[..size_of::<ApfsSuperblock>()].copy_from_slice(pod::as_bytes(&*sb));
            checksum::seal(&mut sb_blk);
            txn.stage(new_sb_paddr, sb_blk).expect("stage vol sb");
            txn.container_omap_put(vol_oid, new_sb_paddr)
                .expect("update omap");
            txn.free(old_sb_paddr, 1).expect("free old sb");
            let (_, next) = txn.commit().expect("commit fext");
            next.record_clean_unmount().expect("clean unmount");
            (fext_root as u64, data_paddr as u64, next)
        };

        assert!(is_block_allocated(&cx, fext_root));
        assert!(is_block_allocated(&cx, data_paddr));
        assert!(is_block_allocated(&cx, data_paddr + 1));

        let cx = delete_volume(&cx, slot_sel(1)).expect("delete sealed volume");
        let cx = push_commits(cx, 6);
        assert!(!is_block_allocated(&cx, fext_root), "fext_tree root must be freed");
        assert!(!is_block_allocated(&cx, data_paddr), "fext extent block 0 must be freed");
        assert!(
            !is_block_allocated(&cx, data_paddr + 1),
            "fext extent block 1 must be freed"
        );
        check_invariants(&cx);
    }

    #[test]
    fn delete_volume_rejects_wrong_subtype_fext_tree_leaf() {
        let dev = MemDev::new(64 * 1024 * 1024);
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                block_count: Some(4096),
                max_file_systems: Some(2),
                initial_volume: Some(VolumeOptions::new("Keep")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let (_, cx) = create_volume(&cx, VolumeOptions::new("BadFext")).expect("create BadFext");

        let vol_oid = cx.volume_oid(1).expect("vol oid");
        let old_sb_paddr = cx.resolve(cx.omap(), vol_oid).expect("vol sb paddr");
        let mut sb = Volume::superblock_in_slot(&cx, 1).expect("vol sb");
        let (fext_root, data_paddr, cx) = {
            let mut txn = cx.begin().expect("begin");
            let bs = txn.block_size();
            let xid = txn.xid();
            let fext_root = txn.alloc(1).expect("alloc fext root");
            let data_paddr = txn.alloc(2).expect("alloc data extent");

            let mut k = [0u8; 16];
            k[..8].copy_from_slice(&100u64.to_le_bytes());
            let mut v = [0u8; 16];
            v[..8].copy_from_slice(&((2 * bs) as u64).to_le_bytes());
            v[8..].copy_from_slice(&(data_paddr as u64).to_le_bytes());

            let entries = [(k.as_slice(), v.as_slice())];
            let mut fext_blk = txn.take_block();
            let info = BtreeInfo {
                fixed: BtreeInfoFixed {
                    flags: U32::new(tree_flag::PHYSICAL),
                    node_size: U32::new(bs as u32),
                    key_size: U32::new(16),
                    val_size: U32::new(16),
                },
                longest_key: U32::new(16),
                longest_val: U32::new(16),
                key_count: U64::new(1),
                node_count: U64::new(1),
            };
            // Valid physical B-tree framing and 16-byte records, but wrong subtype (OMAP).
            let spec = NodeSpec {
                oid: fext_root as u64,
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
            build_btree_node(&mut fext_blk, &spec, entries.into_iter(), Some(&info))
                .expect("build wrong-subtype root");
            checksum::seal(&mut fext_blk);
            txn.stage(fext_root, fext_blk).expect("stage root");

            let new_sb_paddr = txn.alloc(1).expect("alloc vol sb");
            let mut sb_blk = (*txn.read(old_sb_paddr).expect("read vol sb")).clone();
            sb.o.xid = U64::new(xid);
            sb.fext_tree_oid = U64::new(fext_root as u64);
            sb.fext_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
            sb.fs_alloc_count = U64::new(sb.fs_alloc_count.get() + 3);
            sb_blk[..size_of::<ApfsSuperblock>()].copy_from_slice(pod::as_bytes(&*sb));
            checksum::seal(&mut sb_blk);
            txn.stage(new_sb_paddr, sb_blk).expect("stage vol sb");
            txn.container_omap_put(vol_oid, new_sb_paddr)
                .expect("update omap");
            txn.free(old_sb_paddr, 1).expect("free old sb");
            let (_, next) = txn.commit().expect("commit bad fext");
            next.record_clean_unmount().expect("clean unmount");
            (fext_root as u64, data_paddr as u64, next)
        };

        let err = delete_volume(&cx, slot_sel(1)).unwrap_err();
        assert!(
            matches!(err, Error::Malformed(_)),
            "expected Malformed for wrong-subtype fext_tree leaf, got {err:?}"
        );
        assert!(is_block_allocated(&cx, fext_root));
        assert!(is_block_allocated(&cx, data_paddr));
        assert!(is_block_allocated(&cx, data_paddr + 1));
    }

    fn unsupported_volume(
        incompat: u64,
        rocompat: u64,
        locked: bool,
    ) -> (Arc<MemDev>, Arc<Container>) {
        let dev = MemDev::new(16 * 1024 * 1024);
        let cx = format_container(
            dev.clone(),
            FormatOptions {
                max_file_systems: Some(3),
                initial_volume: Some(VolumeOptions::new("Keep")),
                ..FormatOptions::default()
            },
        )
        .unwrap();
        let (oid, cx) = create_volume(&cx, VolumeOptions::new("Target")).unwrap();
        let bs = cx.block_size() as usize;
        let offset = cx.resolve(cx.omap(), oid).unwrap() as usize * bs;
        let mut image = dev.snapshot();
        let block = &mut image[offset..offset + bs];
        let sb = pod::read_mut::<ApfsSuperblock>(block).unwrap();
        sb.incompatible_features = U64::new(sb.incompatible_features.get() | incompat);
        sb.readonly_compatible_features = U64::new(rocompat);
        if locked {
            // Authoritative extentrefs allow deletion without opening the catalog.
            sb.fs_flags = U64::new(
                (sb.fs_flags.get() & !fs_flag::UNENCRYPTED) | fs_flag::ALWAYS_CHECK_EXTENTREF,
            );
        }
        checksum::seal(block);
        let dev = MemDev::from_bytes(image);
        let cx = Arc::new(Container::open(dev.clone()).unwrap());
        (dev, cx)
    }

    #[test]
    fn delete_volume_reclaims_key_upgrade_tree_blocks() {
        use apfuse_core::btree::{BtreeNodeHeader, NLoc, btnode};

        let dev = MemDev::new(16 * 1024 * 1024);
        let cx = format_container(
            dev.clone(),
            FormatOptions {
                max_file_systems: Some(3),
                initial_volume: Some(VolumeOptions::new("Keep")),
                ..FormatOptions::default()
            },
        )
        .unwrap();
        let (oid, cx) = create_volume(&cx, VolumeOptions::new("Hybrid")).unwrap();
        let bs = cx.block_size() as usize;
        let mut txn = cx.begin().unwrap();
        let ku_root = txn.alloc(1).unwrap();
        let mut block = txn.take_block();
        let xid = txn.xid();
        let hdr = BtreeNodeHeader {
            o: ObjPhys {
                cksum: U64::new(0),
                oid: U64::new(ku_root as u64),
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
                len: U16::new((bs - 56 - 32 - 40) as u16),
            },
            key_free_list: NLoc::default(),
            val_free_list: NLoc::default(),
        };
        block[..56].copy_from_slice(pod::as_bytes(&hdr));
        let info = BtreeInfo {
            fixed: BtreeInfoFixed {
                flags: U32::new(tree_flag::PHYSICAL),
                node_size: U32::new(bs as u32),
                key_size: U32::new(8),
                val_size: U32::new(24),
            },
            longest_key: U32::new(0),
            longest_val: U32::new(0),
            key_count: U64::new(0),
            node_count: U64::new(1),
        };
        block[bs - 40..].copy_from_slice(pod::as_bytes(&info));
        checksum::seal(&mut block);
        txn.stage(ku_root, block).unwrap();
        let (_, cx) = txn.commit().unwrap();
        cx.record_clean_unmount().unwrap();

        let sb_paddr = cx.resolve(cx.omap(), oid).unwrap() as usize;
        let mut image = dev.snapshot();
        let sb_blk = &mut image[sb_paddr * bs..(sb_paddr + 1) * bs];
        let sb = pod::read_mut::<ApfsSuperblock>(sb_blk).unwrap();
        sb.incompatible_features = U64::new(sb.incompatible_features.get() | vol_incompat::KEY_UPGRADE_TREE);
        sb.fs_flags = U64::new(
            (sb.fs_flags.get() & !fs_flag::CRYPTO_FLAGS)
                | fs_flag::HYBRID_PFK
                | fs_flag::ALWAYS_CHECK_EXTENTREF,
        );
        sb.key_upgrade_tree_type = U32::new(Storage::PHYSICAL | ObjType::BTREE.0);
        sb.key_upgrade_tree_oid = U64::new(ku_root as u64);
        sb.fs_alloc_count = U64::new(sb.fs_alloc_count.get() + 1);
        checksum::seal(sb_blk);

        let dev = MemDev::from_bytes(image);
        let cx = Arc::new(Container::open(dev.clone()).unwrap());
        assert!(is_block_allocated(&cx, ku_root as u64));
        let next = delete_volume(&cx, slot_sel(1)).unwrap();
        let next = push_commits(next, 6);
        assert!(!is_block_allocated(&next, ku_root as u64));
        check_invariants(&next);
    }

    #[test]
    fn delete_volume_refuses_unsupported_features() {
        for (incompat, rocompat, locked) in [
            (0x80, 0, true),
            (0x100, 0, true),
            (0, 1, false),
        ] {
            let (dev, cx) = unsupported_volume(incompat, rocompat, locked);
            let before = dev.snapshot();
            assert_eq!(delete_volume(&cx, slot_sel(1)).unwrap_err(), Error::ReadOnly);
            assert!(dev.snapshot() == before);
        }
    }

    #[test]
    fn group_with_refuses_to_rewrite_unsupported_peer() {
        for (incompat, rocompat) in [(0x80, 0), (0, 1)] {
            let (dev, cx) = unsupported_volume(incompat, rocompat, false);
            let mut opts = VolumeOptions::new("New");
            opts.group_with = Some(slot_sel(1));
            let before = dev.snapshot();
            assert_eq!(create_volume(&cx, opts).unwrap_err(), Error::ReadOnly);
            assert!(dev.snapshot() == before);

            // An unrelated volume can still join a group with the supported peer.
            let mut opts = VolumeOptions::new("New");
            opts.group_with = Some(slot_sel(0));
            let (_, next) = create_volume(&cx, opts).unwrap();
            let target = Volume::superblock_in_slot(&next, 1).unwrap();
            assert_eq!(target.volume_group_id, [0; 16]);
        }
    }

    #[test]
    fn delete_volume_refuses_locked_encrypted_volume_without_authoritative_extentref() {
        let dev = MemDev::new(64 * 1024 * 1024);
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                block_count: Some(4096),
                max_file_systems: Some(2),
                initial_volume: Some(VolumeOptions::new("Keep")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let (_, cx) = create_volume(&cx, VolumeOptions::new("Locked")).expect("create Locked");

        let rewrite_flags = |cx: &Arc<Container>, encrypted: bool, always_extref: bool| {
            let vol_oid = cx.volume_oid(1).expect("vol oid");
            let old_sb_paddr = cx.resolve(cx.omap(), vol_oid).expect("vol sb paddr");
            let mut sb = Volume::superblock_in_slot(cx, 1).expect("vol sb");
            let mut txn = cx.begin().expect("begin");
            let new_sb_paddr = txn.alloc(1).expect("alloc sb");
            let mut sb_blk = (*txn.read(old_sb_paddr).expect("read sb")).clone();
            sb.o.xid = U64::new(txn.xid());
            let mut flags = sb.fs_flags.get();
            if encrypted {
                flags &= !fs_flag::UNENCRYPTED;
            } else {
                flags |= fs_flag::UNENCRYPTED;
            }
            if always_extref {
                flags |= fs_flag::ALWAYS_CHECK_EXTENTREF;
            } else {
                flags &= !fs_flag::ALWAYS_CHECK_EXTENTREF;
            }
            sb.fs_flags = U64::new(flags);
            sb_blk[..size_of::<ApfsSuperblock>()].copy_from_slice(pod::as_bytes(&*sb));
            checksum::seal(&mut sb_blk);
            txn.stage(new_sb_paddr, sb_blk).expect("stage sb");
            txn.container_omap_put(vol_oid, new_sb_paddr)
                .expect("omap put");
            txn.free(old_sb_paddr, 1).expect("free old sb");
            let (_, next) = txn.commit().expect("commit");
            next.record_clean_unmount().expect("clean unmount");
            next
        };

        // Locked encrypted volume without ALWAYS_CHECK_EXTENTREF must be refused.
        let cx = rewrite_flags(&cx, true, false);
        let before = dev.snapshot();
        assert_eq!(delete_volume(&cx, slot_sel(1)).unwrap_err(), Error::NeedsKey);
        assert_eq!(dev.snapshot(), before);

        // With ALWAYS_CHECK_EXTENTREF set (and non-zero extentref_tree), extentref_tree
        // is authoritative so locked deletion succeeds cleanly.
        let cx = rewrite_flags(&cx, true, true);
        let cx = delete_volume(&cx, slot_sel(1)).expect("delete locked volume with authoritative extentref");
        assert_eq!(cx.volume_slots().len(), 1);
        check_invariants(&cx);
    }

    struct SparseMemDev {
        size: u64,
        pages: Mutex<std::collections::BTreeMap<u64, [u8; 4096]>>,
    }

    impl SparseMemDev {
        fn new(size: u64) -> Arc<Self> {
            Arc::new(Self {
                size,
                pages: Mutex::new(std::collections::BTreeMap::new()),
            })
        }
    }

    impl Device for SparseMemDev {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            let end = offset
                .checked_add(buf.len() as u64)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
            if end > self.size {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
            }
            let guard = self.pages.lock().unwrap();
            let mut pos = offset;
            let mut out = 0usize;
            while out < buf.len() {
                let page_idx = pos / 4096;
                let page_off = (pos % 4096) as usize;
                let take = (4096 - page_off).min(buf.len() - out);
                match guard.get(&page_idx) {
                    Some(page) => buf[out..out + take].copy_from_slice(&page[page_off..page_off + take]),
                    None => buf[out..out + take].fill(0),
                }
                pos += take as u64;
                out += take;
            }
            Ok(())
        }

        fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
            let end = offset
                .checked_add(buf.len() as u64)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
            if end > self.size {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof));
            }
            let mut guard = self.pages.lock().unwrap();
            let mut pos = offset;
            let mut inp = 0usize;
            while inp < buf.len() {
                let page_idx = pos / 4096;
                let page_off = (pos % 4096) as usize;
                let take = (4096 - page_off).min(buf.len() - inp);
                let page = guard.entry(page_idx).or_insert([0u8; 4096]);
                page[page_off..page_off + take].copy_from_slice(&buf[inp..inp + take]);
                pos += take as u64;
                inp += take;
            }
            Ok(())
        }

        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }

        fn size(&self) -> Option<u64> {
            Some(self.size)
        }

        fn is_read_only(&self) -> bool {
            false
        }
    }

    #[test]
    fn default_max_file_systems_matches_size_boundaries() {
        assert_eq!(default_max_file_systems(0), 1);
        assert_eq!(default_max_file_systems(64 << 20), 1);
        assert_eq!(default_max_file_systems((512 << 20) - 4096), 1);
        assert_eq!(default_max_file_systems(512 << 20), 1);
        assert_eq!(default_max_file_systems((512 << 20) + 4096), 2);
        assert_eq!(default_max_file_systems(1024 << 20), 2);
        assert_eq!(default_max_file_systems((1024 << 20) + 4096), 3);
        assert_eq!(default_max_file_systems(50u64 << 30), 100);
        assert_eq!(default_max_file_systems(100u64 << 30), 100);
        assert_eq!(default_max_file_systems(u64::MAX), 100);
    }

    #[test]
    fn format_and_resize_update_max_file_systems_across_512m_boundary() {
        // 1024 MiB sparse backing store (262,144 * 4 KiB blocks).
        let dev = SparseMemDev::new(1024 << 20);
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                block_count: Some(131_072), // 512 MiB
                initial_volume: Some(VolumeOptions::new("Vol0")),
                ..FormatOptions::default()
            },
        )
        .expect("format 512 MiB");
        assert_eq!(cx.superblock().max_file_systems.get(), 1);
        check_invariants(&cx);

        // Slot 1 is unavailable at 512 MiB default max_file_systems=1.
        assert!(matches!(
            create_volume(&cx, VolumeOptions::new("Blocked")),
            Err(Error::NoSpace)
        ));

        // Growing one block past 512 MiB raises nx_max_file_systems to 2.
        let cx = resize_container(&cx, 131_073).expect("grow to 512 MiB + 4 KiB");
        assert_eq!(cx.superblock().max_file_systems.get(), 2);
        check_invariants(&cx);

        // Growing to 1024 MiB keeps nx_max_file_systems at 2 and allows a second volume.
        let cx = resize_container(&cx, 262_144).expect("grow to 1024 MiB");
        assert_eq!(cx.superblock().max_file_systems.get(), 2);
        let (vol1_oid, cx) = create_volume(&cx, VolumeOptions::new("Vol1")).expect("create Vol1");
        let (_, cx) = write_file(&cx, vol1_oid, ino::ROOT_DIR, b"v1.txt", b"slot1-alive");
        check_invariants(&cx);

        // Shrinking back to 512 MiB while slot 1 is occupied must not hide slot 1.
        let cx = push_commits(cx, 6);
        let cx = resize_container(&cx, 131_072).expect("shrink to 512 MiB with 2 volumes");
        assert_eq!(cx.superblock().max_file_systems.get(), 2);
        assert_eq!(read_file(&cx, vol1_oid, ino::ROOT_DIR, b"v1.txt"), b"slot1-alive");
        check_invariants(&cx);

        // Even if slot 0 is deleted while slot 1 stays occupied, resizing preserves slot 1.
        let cx = resize_container(&cx, 262_144).expect("grow back to 1024 MiB");
        let cx = delete_volume(&cx, slot_sel(0)).expect("delete Vol0");
        let cx = push_commits(cx, 6);
        let cx = resize_container(&cx, 131_072).expect("shrink to 512 MiB with slot 1 occupied");
        assert_eq!(cx.superblock().max_file_systems.get(), 2);
        assert_eq!(read_file(&cx, vol1_oid, ino::ROOT_DIR, b"v1.txt"), b"slot1-alive");
        check_invariants(&cx);

        // Once slot 1 is deleted, shrinking to 512 MiB drops nx_max_file_systems back to 1.
        let cx = resize_container(&cx, 262_144).expect("grow to 1024 MiB");
        let cx = delete_volume(&cx, slot_sel(1)).expect("delete Vol1");
        let cx = push_commits(cx, 6);
        let cx = resize_container(&cx, 131_072).expect("shrink empty container to 512 MiB");
        assert_eq!(cx.superblock().max_file_systems.get(), 1);
        check_invariants(&cx);
    }

    #[test]
    fn resize_preserves_explicit_max_file_systems_override() {
        // 2048 MiB sparse backing store (524,288 * 4 KiB blocks).
        // Format at 768 MiB (196,608 blocks; size-derived default = 2) with explicit max=1.
        let dev = SparseMemDev::new(2048 << 20);
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                block_count: Some(196_608), // 768 MiB
                max_file_systems: Some(1),
                initial_volume: Some(VolumeOptions::new("Only")),
                ..FormatOptions::default()
            },
        )
        .expect("format 768 MiB with explicit max_file_systems=1");
        assert_eq!(cx.superblock().max_file_systems.get(), 1);
        check_invariants(&cx);

        // Same-bucket grow (768 MiB -> 1024 MiB; both default to 2) preserves explicit max=1
        // and continues to reject a second volume.
        let cx = resize_container(&cx, 262_144).expect("grow 768 MiB -> 1024 MiB");
        assert_eq!(cx.superblock().max_file_systems.get(), 1);
        assert!(matches!(
            create_volume(&cx, VolumeOptions::new("Rejected")),
            Err(Error::NoSpace)
        ));
        check_invariants(&cx);

        // Cross-bucket grow (1024 MiB -> 2048 MiB; default 2 -> 4) also preserves explicit max=1.
        let cx = resize_container(&cx, 524_288).expect("grow 1024 MiB -> 2048 MiB");
        assert_eq!(cx.superblock().max_file_systems.get(), 1);
        assert!(matches!(
            create_volume(&cx, VolumeOptions::new("StillRejected")),
            Err(Error::NoSpace)
        ));
        check_invariants(&cx);

        // Explicit higher override (64 MiB with max=5, 1 volume) is also preserved across resize.
        let small_dev = SparseMemDev::new(192 << 20);
        let cx = format_container(
            small_dev.clone() as Arc<dyn Device>,
            FormatOptions {
                block_count: Some(16_384), // 64 MiB (default=1)
                max_file_systems: Some(5),
                initial_volume: Some(VolumeOptions::new("One")),
                ..FormatOptions::default()
            },
        )
        .expect("format 64 MiB with explicit max_file_systems=5");
        let cx = resize_container(&cx, 49_152).expect("grow 64 MiB -> 192 MiB");
        assert_eq!(cx.superblock().max_file_systems.get(), 5);
        check_invariants(&cx);
    }

    /// Fails writes to block zero while armed; everything else reaches `inner`.
    struct FailBlockZero {
        inner: Arc<MemDev>,
        armed: core::sync::atomic::AtomicBool,
    }

    impl Device for FailBlockZero {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            self.inner.read_at(offset, buf)
        }
        fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
            if offset == 0 && self.armed.load(core::sync::atomic::Ordering::SeqCst) {
                return Err(std::io::Error::other("injected block zero failure"));
            }
            self.inner.write_at(offset, buf)
        }
        fn flush(&self) -> std::io::Result<()> {
            self.inner.flush()
        }
        fn size(&self) -> Option<u64> {
            self.inner.size()
        }
    }

    #[test]
    fn repeated_shrink_repairs_block_zero() {
        const OLD: u64 = 16384;
        const NEW: u64 = 12288;
        let mem = MemDev::new(OLD as usize * 4096);
        let dev = Arc::new(FailBlockZero {
            inner: Arc::clone(&mem),
            armed: core::sync::atomic::AtomicBool::new(false),
        });
        let cx = format_container(
            dev.clone() as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("Main")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let cx = push_commits(cx, 6);

        // The checkpoint lands, the copy to block zero does not.
        dev.armed.store(true, core::sync::atomic::Ordering::SeqCst);
        assert!(matches!(resize_container(&cx, NEW), Err(Error::Io)));
        drop(cx);
        dev.armed.store(false, core::sync::atomic::Ordering::SeqCst);

        // The user runs the same command again and is told it worked.
        let cx = Arc::new(Container::open(dev.clone() as Arc<dyn Device>).expect("reopen"));
        assert_eq!(cx.block_count(), NEW, "the ring already has the new size");
        drop(resize_container(&cx, NEW).expect("retry"));
        drop(cx);

        // Then the partition is cut to match.
        mem.data.lock().unwrap().truncate(NEW as usize * 4096);
        let cx = Container::open(mem.clone() as Arc<dyn Device>)
            .expect("container opens on the shrunk partition");
        assert_eq!(cx.block_count(), NEW);
    }
}
