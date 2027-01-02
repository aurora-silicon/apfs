// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The transaction session a mounted volume runs on.
//!
//! A published checkpoint never changes, which is what lets readers work from
//! one without coordinating. Writing produces the next one — but publishing a
//! checkpoint for every operation would cost two flushes each, so operations
//! accumulate in one open transaction and go out together: when the batch is
//! large or old, when the space it would free is wanted, or when the frontend
//! syncs.
//!
//! Readers see the open transaction as it stands. Its staged nodes and data
//! are read through the writer that staged them ([`TxnSource`]), so a read
//! after a write costs what a read before it does, and nothing is published or
//! rebuilt for it.
//!
//! Readers and the writer take the same lock, readers shared. That is what
//! keeps a reader from walking a tree while an operation rewrites a node in
//! place — which it may, since a block the transaction allocated itself is
//! reachable from nothing else. Under the lock the session runs the operation
//! it was handed and nothing else of the frontend's: whatever the frontend has
//! to do about an operation, it does once the session has returned.
//!
//! A frontend with a page cache — a kernel — writes file data itself, and the
//! session takes it in three steps. [`reserve`](Session::reserve) promises the
//! room for data as it is dirtied, so a write is refused for want of space
//! when it is made rather than lost when it is written back.
//! [`writeback_target`](Session::writeback_target) says where dirty blocks go:
//! where they lie, if this transaction allocated them itself, or otherwise to
//! blocks held for the write and allocated by nothing on disk.
//! [`written`](Session::written) names what landed. Held blocks are claimed
//! only then, by whatever transaction is open, so no checkpoint names data
//! that is not on the device, a commit never waits for data, and a crash
//! leaves held blocks as free as the disk always said they were.

use alloc::boxed::Box;
use alloc::vec::Vec;

use apfuse_core::object::{Oid, Paddr, Xid};
use apfuse_core::pod;
use apfuse_core::space_budget::VolumeReserves;
use apfuse_core::spaceman::SpacemanPhys;
use apfuse_core::volume::ApfsSuperblock;
use apfuse_core::{Error, Result};

use crate::cache::BlockCache;
use crate::clock;
use crate::collections::BTreeMap;
use crate::container::{Container, CxRef};
use crate::data::Target;
use crate::runs::RunSet;
use crate::snapshot::Snapshot;
use crate::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard, RwLockWriteGuard};
use crate::tree::{NodeSource, Tree};
use crate::txn::Transaction;
use crate::volume::{Mounted, Reader, View, Volume};
use crate::write::{TxnSource, VolumeWriter};

/// Blocks a transaction may hold before it is published. At 4 KiB blocks this
/// is 32 MiB of dirty metadata and data, which is about what a page cache
/// would hold back before writing out.
const DIRTY_LIMIT: usize = 8192;

/// How long an operation may sit unpublished, in nanoseconds. Long enough
/// that a burst of writes becomes one checkpoint, short enough that an idle
/// mount is durable.
const MAX_AGE: i64 = 500_000_000;

/// The most one writeback mapping reaches, in bytes. A page cache writes a
/// file back about this much at a time, and blocks held past what it writes
/// are only let go again.
const WRITEBACK_REACH: u64 = 16 << 20;

/// Staged blocks a quota-limited volume may hold and still try each operation
/// on a copy of the batch. The copy is of the staged index, so it is kept
/// small; a larger batch is published before the next operation instead.
const MAX_BRANCH_BLOCKS: usize = 256;

/// What kind of change an operation makes.
///
/// It decides how much room the operation has to show there is before it
/// starts, and what becomes of the batch if it fails part-way.
#[derive(Clone, Copy, Debug)]
pub enum Edit {
    /// Changes contents or attributes, taking a block or so of room.
    Data,
    /// Updates an inode's fixed metadata fields (mode, owner, timestamps,
    /// BSD flags) without allocating file data blocks. Updating the inode
    /// still copies B-tree and omap nodes, so a full volume flushes staged
    /// metadata before checkpoint headroom is exhausted.
    Metadata,
    /// Writes `len` bytes at `offset`, and needs room for all of them.
    Write { offset: u64, len: usize },
    /// Writes `len` bytes at `offset` to `inode`, isolating the batch if the
    /// file is macOS-compressed so an `ENOSPC` mid-expansion reverts cleanly.
    WriteInode { inode: u64, offset: u64, len: usize },
    /// Names file data the page cache wrote. Its room was promised when the
    /// data was dirtied, so it is not asked for again.
    Written,
    /// Adds or moves a name. Failing after it has started leaves the
    /// namespace half-changed, so the batch cannot be published.
    Namespace,
    /// Makes a file with attributes of its own from the start, such as an
    /// inherited access control list, of `attributes` bytes in all. Fails
    /// the way a namespace change does, so it is afforded all at once.
    Create { attributes: u64 },
    /// Create a regular file and its own key in one rollback candidate.
    CreateKeyed { attributes: u64 },
    /// Sets an attribute of `len` bytes, perhaps along with the inode's
    /// fields, as a change of mode with its access control list. One too
    /// big to sit in its record takes a stream of its own.
    Attribute { len: u64 },
    /// Removes a name. It frees room rather than taking it, and fails the way
    /// a namespace change does.
    Unlink,
    /// Gives room back: an attribute removed.
    Release,
    /// Punches a hole in `inode`. Gives room back on ordinary files, and
    /// isolates the batch if `inode` is macOS-compressed so an `ENOSPC`
    /// mid-expansion reverts cleanly.
    Punch { inode: u64 },
    /// Sets a file's length, which takes room only when it grows.
    SetSize { inode: u64, size: u64 },
    /// Preallocates or clears `[offset, offset + len)` of a file.
    Fallocate {
        inode: u64,
        offset: u64,
        len: u64,
        keep_size: bool,
        zero: bool,
    },
    /// Changes a file in a way that expands it first if macOS compressed it:
    /// readies it to be written. On a compressed file that rewrites the file,
    /// so it runs in a transaction of its own.
    Expand { inode: u64 },
    /// Compresses a regular file into `decmpfs` form. Runs in an isolated
    /// transaction so an `ENOSPC` mid-compression reverts cleanly.
    Compress { inode: u64 },
    /// Sets an extended attribute on `inode`, tracking both whether the
    /// attribute expands a compressed file and whether it is stored in a
    /// stream of its own (e.g. `com.apple.ResourceFork` or values larger than
    /// `MAX_EMBEDDED_SIZE`). Streamed attributes run isolated so an ENOSPC
    /// mid-stream reverts cleanly instead of breaking the session.
    SetXattr {
        inode: u64,
        len: u64,
        expands: bool,
        streamed: bool,
    },
    /// Creates a snapshot in its own isolated transaction.
    SnapshotCreate,
    /// Deletes a snapshot in its own isolated transaction.
    SnapshotDelete,
}

/// The room `len` bytes of attribute values take beyond their records: none
/// when they sit inline, and otherwise blocks for a stream, with the tree
/// nodes that name its extents.
fn attribute_room(len: u64, block_size: u64, streamed: bool) -> u64 {
    if !streamed && len <= apfuse_core::xattr_stream::MAX_EMBEDDED_SIZE as u64 {
        return 0;
    }
    let blocks = len.div_ceil(block_size).max(1) + 2;
    blocks + blocks / 64
}

/// What `statfs(2)` reports, in blocks of `block_size` bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Statfs {
    pub block_size: u32,
    pub blocks: u64,
    pub free: u64,
    /// What this volume can still take, after its quota and the room other
    /// volumes have reserved.
    pub available: u64,
    /// Files and directories on the volume.
    pub files: u64,
}

/// A mounted volume and the transaction open on it.
pub struct Session {
    state: RwLock<State>,
    /// Room promised to file data a page cache holds dirty. It has a lock of
    /// its own, so that data leaving the cache gives its share back without
    /// waiting for the volume.
    promised: Mutex<Reservations>,
    /// Shared metadata block cache, accessed directly by the kernel shrinker
    /// without contending on `state`.
    cache: Arc<BlockCache>,
    oid: Oid,
    read_only: bool,
    block_size: usize,
}

struct State {
    /// The last published checkpoint.
    cx: Arc<Container>,
    /// The volume as `cx` has it.
    vol: Volume<'static>,
    /// Boxed: the writer and its transaction are large, and publishing moves
    /// them out of here on a kernel stack that has the whole commit to come.
    open: Option<Box<Open>>,
    /// Blocks held for writes in flight while no transaction is open. An open
    /// transaction's allocator holds them instead.
    held: RunSet,
    /// Post-EOF logical block ranges per stream explicitly zero-initialized by
    /// this session (`FALLOC_FL_KEEP_SIZE`), preserved across checkpoints.
    prealloc: BTreeMap<u64, RunSet>,
    /// Why an operation failed part-way, once one has. What it half-wrote
    /// cannot be unwound, so nothing more is published from this session.
    broken: Option<Error>,
    /// Bumped whenever what a reader sees may have changed.
    generation: u64,
    /// Last transaction needed to reclaim previously released main-device
    /// blocks. Taken from the inherited queue when the first writer arrives.
    reclaim_until: Option<Xid>,
}

struct Open {
    txn: Transaction,
    writer: VolumeWriter,
    /// When it was opened, on the monotonic clock.
    since: i64,
    /// Where the container's map already says the volume superblock is. Once
    /// the transaction owns that block it stays put, so the map only has to be
    /// told once.
    mapped_at: Option<Paddr>,
}

/// Tree geometry used to size the metadata allowance for promised and held
/// page-cache writeback on quota-limited volumes.
#[derive(Clone, Copy, Debug)]
struct QuotaTreeState {
    block_size: u64,
    encrypted: bool,
    /// Free bytes in the fs-tree root while it is still a single leaf, or
    /// `None` once the tree has multiple levels.
    fs_leaf_free: Option<u64>,
    /// Upper bound on existing leaf count in a multi-level fs-tree.
    fs_leaves: u64,
    /// Free bytes in the extentref-tree root while it is still a single leaf,
    /// or `None` once multi-level.
    extref_leaf_free: Option<u64>,
    /// True if the volume currently has no extentref tree (`extentref_root == 0`)
    /// and the first extent writeback will allocate its root block.
    extref_missing: bool,
}

impl QuotaTreeState {
    fn from_view(view: &impl View) -> Result<Self> {
        let block_size = view.container().block_size() as u64;
        let encrypted = view.superblock().is_encrypted();
        let fs_tree = view.fs_tree()?;
        let fs_leaf_free = fs_tree.root_leaf_free_bytes().map(|n| n as u64);
        let fs_leaves = fs_tree.info().node_count.get().saturating_sub(1).max(1);
        let (extref_leaf_free, extref_missing) = match view.extentref_tree()? {
            Some(tree) => (tree.root_leaf_free_bytes().map(|n| n as u64), false),
            None => (Some(block_size.saturating_sub(128)), true),
        };
        Ok(Self {
            block_size,
            encrypted,
            fs_leaf_free,
            fs_leaves,
            extref_leaf_free,
            extref_missing,
        })
    }
}

/// The blocks of each file whose dirty data has been promised room.
#[derive(Default)]
struct Reservations {
    files: BTreeMap<u64, RunSet>,
    blocks: u64,
    runs: usize,
}

impl Reservations {
    /// What `blocks` promised blocks of `files` files cost, while `held`
    /// more are on their way to the device.
    ///
    /// Each block becomes one block of data. Naming them takes tree nodes:
    /// at worst about one for every 64 blocks a file is written in, and a
    /// few for each file's own records. The held blocks are already out of
    /// the free count, but the nodes that will name them are not.
    fn cost(blocks: u64, files: usize, held: u64) -> u64 {
        blocks + (blocks + held).div_ceil(64) + 4 * files as u64
    }

    fn total(&self, held: u64) -> u64 {
        Self::cost(self.blocks, self.files.len(), held)
    }

    /// Volume-quota blocks spoken for by `blocks` promised data blocks across
    /// `files` files and `runs` contiguous runs, plus `held` blocks in flight.
    ///
    /// Data blocks are accounted 1:1 (`blocks + held`), plus a metadata
    /// allowance sized to the extent, dstream, and extentref B-tree growth
    /// that writing those promises back can add to `fs_alloc_count`.
    fn quota_cost(
        blocks: u64,
        files: usize,
        runs: usize,
        held: u64,
        tree: QuotaTreeState,
    ) -> u64 {
        let data = blocks.saturating_add(held);
        if data == 0 {
            return 0;
        }
        // Each promised run becomes at least one extent, and long runs may
        // split under allocator fragmentation or `WRITEBACK_REACH`. Held
        // physical runs can coalesce across distinct files, so count held
        // blocks conservatively as individual extents while in flight.
        let promised_extents = (runs as u64)
            .max(files as u64)
            .saturating_add(blocks / 64);
        let extents = promised_extents.saturating_add(held);
        let file_streams = (files as u64).saturating_add(held);

        // First write to an empty file adds a `DSTREAM` xfield (~40 B) and a
        // `J_DSTREAM_ID` record (20 B) — plus a `J_CRYPTO` record (~80 B) on
        // encrypted volumes — alongside the 48 B `J_FILE_EXTENT` record.
        let per_file_fs: u64 = if tree.encrypted { 144 } else { 64 };
        let fs_bytes = file_streams
            .saturating_mul(per_file_fs)
            .saturating_add(extents.saturating_mul(48));
        // Extentref entries are fixed-size (8 B key + 16 B val + 4 B kvoff).
        let extref_bytes = extents.saturating_mul(28);

        // Effective half-leaf capacity after a split, minus alignment/TOC pad.
        let eff_half = (tree.block_size / 2).saturating_sub(256).max(1024);
        // Cushion for `BTREE_TOC_ENTRY_INCREMENT` (8 TOC slots) growth.
        let toc_margin: u64 = 128;

        let fs_blocks = match tree.fs_leaf_free {
            Some(free) => {
                if fs_bytes.saturating_add(toc_margin) <= free {
                    0
                } else {
                    2u64.saturating_add(fs_bytes.saturating_sub(free).div_ceil(eff_half))
                }
            }
            None => {
                // Distinct files may each hit a different pre-existing leaf
                // that is already nearly full (at most `min(file_streams,
                // fs_leaves)` initial splits), plus amortized splits from the
                // total bytes inserted.
                let cold_leaf_splits = file_streams.min(tree.fs_leaves);
                let leaves = cold_leaf_splits.saturating_add(fs_bytes / eff_half);
                // Cover parent index splits and volume omap entries for new nodes.
                leaves.saturating_add(leaves.div_ceil(16))
            }
        };

        let extref_blocks = {
            let base = u64::from(tree.extref_missing);
            let growth = match tree.extref_leaf_free {
                Some(free) => {
                    if extref_bytes.saturating_add(toc_margin) <= free {
                        0
                    } else {
                        2u64.saturating_add(extref_bytes.saturating_sub(free).div_ceil(eff_half))
                    }
                }
                None => {
                    let leaves = extref_bytes.div_ceil(eff_half);
                    leaves.saturating_add(leaves.div_ceil(32))
                }
            };
            base.saturating_add(growth)
        };

        data.saturating_add(fs_blocks).saturating_add(extref_blocks)
    }

    /// Blocks of `[first, end)` not promised to `ino` already.
    fn missing(&self, ino: u64, first: u64, end: u64) -> u64 {
        let promised = self.files.get(&ino).map_or(0, |r| r.count(first, end));
        end - first - promised
    }

    /// Where the run of blocks promised to `ino` from `first` ends, if not
    /// before `limit`.
    fn run_end(&self, ino: u64, first: u64, limit: u64) -> u64 {
        match self.files.get(&ino).map(|r| r.span(first, limit)) {
            Some((true, run)) => first + run,
            _ => first,
        }
    }

    fn runs_after(&self, ino: u64, unbacked: &[(u64, u64)]) -> usize {
        let existing = self.files.get(&ino);
        let added = unbacked
            .iter()
            .filter(|&&(a, b)| !existing.is_some_and(|r| r.touches(a, b)))
            .count();
        self.runs + added
    }

    fn add(&mut self, ino: u64, first: u64, end: u64) {
        let entry = self.files.entry(ino).or_default();
        let before = entry.run_count();
        self.blocks += entry.insert(first, end);
        let after = entry.run_count();
        self.runs = self.runs - before + after;
    }

    fn remove(&mut self, ino: u64, first: u64, end: u64) {
        if first >= end {
            return;
        }
        let Some(runs) = self.files.get_mut(&ino) else {
            return;
        };
        let before = runs.run_count();
        self.blocks -= runs.remove(first, end);
        let after = runs.run_count();
        self.runs = self.runs - before + after;
        if runs.is_empty() {
            self.files.remove(&ino);
        }
    }
}

impl Session {
    /// Mount a volume, or one of its snapshots.
    ///
    /// A snapshot is frozen, so it is read-only whatever was asked for.
    pub fn open(
        cx: Arc<Container>,
        oid: Oid,
        snapshot: Option<&Snapshot>,
        read_only: bool,
    ) -> Result<Self> {
        let (vol, read_only) = match snapshot {
            None => (
                Volume::mount(CxRef::owned(Arc::clone(&cx)), oid, cx.xid())?,
                read_only,
            ),
            Some(snap) => (
                crate::snapshot::mount(CxRef::owned(Arc::clone(&cx)), oid, snap)?,
                true,
            ),
        };
        if !read_only {
            if vol.superblock().is_sealed() {
                return Err(Error::ReadOnly);
            }
            let nx_rocompat = cx.superblock().unsupported_rocompat();
            if nx_rocompat != 0 {
                return Err(Error::Unsupported {
                    feature: "container read-only compatible",
                    bits: nx_rocompat,
                });
            }
            if cx.is_fusion() {
                return Err(Error::Unsupported {
                    feature: "writing a Fusion container",
                    bits: cx.superblock().incompatible_features.get(),
                });
            }
            let vol_rocompat = vol.superblock().unsupported_rocompat();
            if vol_rocompat != 0 {
                return Err(Error::Unsupported {
                    feature: "volume read-only compatible",
                    bits: vol_rocompat,
                });
            }
            if !vol.superblock().valid_key_upgrade_layout() {
                return Err(Error::Unsupported {
                    feature: "writing a volume with an unsupported key-upgrade layout",
                    bits: vol.superblock().incompatible_features.get(),
                });
            }
            crate::write::check_no_revert(&cx, vol.superblock())?;
        }
        let cache = Arc::clone(cx.cache());
        Ok(Self {
            block_size: cx.block_size(),
            state: crate::sync::rwlock(
                State {
                    cx,
                    vol,
                    open: None,
                    held: RunSet::new(),
                    prealloc: BTreeMap::new(),
                    broken: None,
                    generation: 0,
                    reclaim_until: None,
                },
                crate::sync::lock_class::SESSION_STATE,
            ),
            promised: crate::sync::mutex(
                Reservations::default(),
                crate::sync::lock_class::SESSION_PROMISED,
            ),
            cache,
            oid,
            read_only,
        })
    }

    #[inline]
    pub fn writable(&self) -> bool {
        !self.read_only
    }

    /// The container's block size, which never changes.
    #[inline]
    pub fn block_size(&self) -> usize {
        self.block_size
    }

    /// Number of metadata blocks currently resident in the container's block cache.
    #[inline]
    pub fn cache_resident(&self) -> usize {
        self.cache.resident()
    }

    /// Evict up to `max` unpinned metadata blocks from the container's block cache.
    #[inline]
    pub fn shrink_cache(&self, max: usize) -> usize {
        self.cache.shrink(max)
    }

    /// Whether an operation failed part-way, so that nothing more will be
    /// published from this session.
    pub fn is_broken(&self) -> bool {
        self.broken_by().is_some()
    }

    /// What broke the session, if something has: the error of the operation
    /// that failed part-way, or of the checkpoint that could not be written.
    pub fn broken_by(&self) -> Option<Error> {
        self.state.read().unwrap_or_else(|e| e.into_inner()).broken
    }

    /// Hold the volume still for reading.
    ///
    /// Operations wait until the guard is dropped, so a reader that is about
    /// to wait on something else should drop it first.
    pub fn read(&self) -> ReadGuard<'_> {
        ReadGuard {
            state: self.state.read().unwrap_or_else(|e| e.into_inner()),
            session: self,
        }
    }

    /// Take the state for writing, treating a panic that happened under it as
    /// having left the session broken.
    ///
    /// An operation that panics leaves a batch half-applied, and nothing can
    /// unwind it. A build that aborts on panic never gets here; one that
    /// unwinds must not publish what was left.
    fn write_state(&self) -> RwLockWriteGuard<'_, State> {
        match self.state.write() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                guard.break_with(Error::Io);
                guard
            }
        }
    }

    #[inline]
    fn promised(&self) -> MutexGuard<'_, Reservations> {
        self.promised.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The writable state, with a transaction open on it.
    fn editing(&self) -> Result<RwLockWriteGuard<'_, State>> {
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        let mut st = self.write_state();
        if st.broken.is_some() {
            return Err(Error::Io);
        }
        st.begin(self.oid)?;
        Ok(st)
    }

    /// Apply one operation, publishing the batch when it is full or old
    /// enough.
    ///
    /// `f` runs with the session held exclusively and must not call back into
    /// it. An operation that fails before changing anything is only refused,
    /// and the batch goes on; one that fails part-way loses the batch, and
    /// one that cannot be unpicked at all breaks the session.
    pub fn change<T>(
        &self,
        edit: Edit,
        f: impl FnOnce(&mut VolumeWriter, &mut Transaction) -> Result<T>,
    ) -> Result<T> {
        self.change_with(edit, None, f)
    }

    /// As [`change`](Self::change), for an operation its caller has already
    /// given a time: everything it stamps, it stamps with `time`, an APFS
    /// timestamp.
    pub fn change_at<T>(
        &self,
        edit: Edit,
        time: u64,
        f: impl FnOnce(&mut VolumeWriter, &mut Transaction) -> Result<T>,
    ) -> Result<T> {
        self.change_with(edit, Some(time), f)
    }

    fn change_with<T>(
        &self,
        edit: Edit,
        time: Option<u64>,
        f: impl FnOnce(&mut VolumeWriter, &mut Transaction) -> Result<T>,
    ) -> Result<T> {
        let mut st = self.editing()?;

        if st.open.as_ref().is_some_and(|o| o.txn.queue_pressure()) {
            st.drain_free_queue(self.oid)?;
        }

        let open = st.open.as_ref().expect("just opened");
        let limited = open.writer.sb.space_policy().quota != 0;
        let keyed_create = matches!(edit, Edit::CreateKeyed { .. });
        let isolated = keyed_create || limited
            || match edit {
                Edit::Expand { inode }
                | Edit::Punch { inode }
                | Edit::WriteInode { inode, .. }
                | Edit::Fallocate { inode, .. } => {
                    open.writer.reader(&open.txn).is_compressed(inode)?
                }
                Edit::SetSize { inode, size } => {
                    size > 0 && open.writer.reader(&open.txn).is_compressed(inode)?
                }
                Edit::Attribute { len } => {
                    len > apfuse_core::xattr_stream::MAX_EMBEDDED_SIZE as u64
                }
                Edit::SetXattr {
                    inode,
                    expands,
                    streamed,
                    ..
                } => {
                    streamed || (expands && open.writer.reader(&open.txn).is_compressed(inode)?)
                }
                Edit::SnapshotCreate | Edit::SnapshotDelete | Edit::Compress { .. } => true,
                _ => false,
            };
        // Preserve earlier accepted edits if the candidate exceeds its quota
        // after COW. Keep the staged index small enough to copy; publish a
        // larger batch before beginning a separate candidate.
        let branch = (keyed_create || limited)
            && !matches!(edit, Edit::SnapshotCreate | Edit::SnapshotDelete)
            && open.txn.staged().len() <= MAX_BRANCH_BLOCKS;
        // On a full volume (`available_data() == 0`), repeated zero-growth
        // edits (`Metadata`, `Unlink`, `Release`, `Punch`, `Written`, and
        // shrinking `SetSize`) skip `admit_growth()` and draw COW tree nodes
        // from the metadata reserve; flushing after a small handful of staged
        // blocks lets the checkpoint ring recycle before headroom runs out.
        const FULL_VOLUME_METADATA_STAGED: usize = 8;
        let flush_for_isolation =
            isolated && !branch && (open.txn.edits() != 0 || open.mapped_at.is_some());
        let full_vol_meta_edit = match edit {
            Edit::Metadata
            | Edit::Unlink
            | Edit::Release
            | Edit::Punch { .. }
            | Edit::Written => true,
            Edit::SetSize { inode, size } => {
                let reader = open.writer.reader(&open.txn);
                size <= reader.stat_size(&reader.inode_required(inode)?)?
            }
            _ => false,
        };
        let flush_for_full_metadata = full_vol_meta_edit
            && open.txn.available_data() == 0
            && open.txn.staged().len() >= FULL_VOLUME_METADATA_STAGED;
        if flush_for_isolation || flush_for_full_metadata {
            st.publish_or_revert(self.oid)?;
            st.begin(self.oid)?;
        }
        if matches!(edit, Edit::SnapshotDelete) {
            st.wait_for_queued(self.oid, DIRTY_LIMIT as u64)?;
        }
        let open = st.open.as_ref().expect("open for editing");
        let (needed, quota_needed) = match edit {
            Edit::Unlink
            | Edit::Release
            | Edit::Punch { .. }
            | Edit::Written
            | Edit::Metadata
            | Edit::SnapshotDelete => (0, 0),
            Edit::SetSize { inode, size } => {
                let reader = open.writer.reader(&open.txn);
                let n = if size <= reader.stat_size(&reader.inode_required(inode)?)? {
                    0
                } else {
                    1
                };
                (n, 0)
            }
            Edit::Write { offset, len } | Edit::WriteInode { offset, len, .. } => {
                let n = crate::data::write_block_budget(offset, len, self.block_size as u64);
                (n, 0)
            }
            Edit::Fallocate {
                inode,
                offset,
                len,
                keep_size,
                zero,
            } => open
                .writer
                .fallocate_space_budget(&open.txn, inode, offset, len, keep_size, zero)?,
            Edit::Data | Edit::Namespace | Edit::Expand { .. } | Edit::Compress { .. } => (1, 0),
            Edit::SnapshotCreate => {
                let ku = open.writer.key_upgrade_tree_node_budget(&open.txn)?;
                (8u64.saturating_add(ku), ku)
            }
            Edit::Create { attributes } | Edit::CreateKeyed { attributes } => {
                // Allow a leaf split for each of CRYPTO_STATE and DSTREAM_ID.
                let n = 1 + 2 * u64::from(keyed_create)
                    + attribute_room(attributes, self.block_size as u64, false);
                (n, 0)
            }
            Edit::Attribute { len } => {
                let n = attribute_room(len, self.block_size as u64, false).max(1);
                (n, 0)
            }
            Edit::SetXattr { len, streamed, .. } => {
                let n = attribute_room(len, self.block_size as u64, streamed).max(1);
                (n, 0)
            }
        };
        let namespace = matches!(edit, Edit::Namespace | Edit::Create { .. } | Edit::Unlink);
        if needed != 0 || quota_needed != 0 {
            st.admit_growth(self.oid, needed, quota_needed, &self.promised)?;
        }

        let open = st.open.as_mut().expect("just opened");
        let before = open.txn.edits();
        let mut mapped_at = open.mapped_at;
        let enforce_promised = limited && !matches!(edit, Edit::Written);
        let apply = |writer: &mut VolumeWriter, txn: &mut Transaction| {
            writer.time = time;
            let out = f(writer, txn);
            writer.time = None;
            let out = out?;
            if limited {
                stage_volume(writer, txn, &mut mapped_at)?;
                if enforce_promised {
                    let held = txn.held().blocks();
                    let need = {
                        let (blocks, files, runs) = {
                            let r = self.promised();
                            (r.blocks, r.files.len(), r.runs)
                        };
                        if blocks == 0 && held == 0 {
                            0
                        } else {
                            let tree = QuotaTreeState::from_view(&writer.source(txn))?;
                            Reservations::quota_cost(blocks, files, runs, held, tree)
                        }
                    };
                    if writer.quota_room()?.is_some_and(|room| room < need) {
                        return Err(Error::QuotaExceeded);
                    }
                }
            }
            Ok(out)
        };
        // Minting can fail after advancing the writer's next object ID but
        // before staging any blocks. Fork even an empty batch for this case.
        let result = if keyed_create || (branch && before != 0) {
            open.txn.attempt_volume_edit(&mut open.writer, apply)
        } else {
            apply(&mut open.writer, &mut open.txn)
        };
        let out = match result {
            Ok(out) => {
                open.mapped_at = mapped_at;
                out
            }
            Err(e) => {
                // Anything the attempt staged before failing is part of a
                // batch that cannot be unpicked, so the batch goes. An attempt
                // that changed nothing is only a refusal, and so is one that
                // stopped on a boundary it had marked as a state the volume
                // could be left in.
                let txn = &open.txn;
                let moved = txn.edits() != before;
                let clean = !moved || (txn.settled() >= before && txn.edits() == txn.settled());
                if isolated && (moved || (limited && before == 0)) {
                    if moved
                        && e.is_transient()
                        && !matches!(e, Error::NoSpace | Error::QuotaExceeded)
                    {
                        st.break_with(e);
                    } else {
                        st.revert();
                    }
                    return Err(e);
                }
                if (namespace && moved) || (e.is_transient() && !clean) {
                    st.break_with(e);
                    return Err(e);
                }
                // An attempt that got as far as changing records has moved the
                // volume on, whether or not it went on to succeed.
                if moved {
                    st.generation += 1;
                }
                return Err(e);
            }
        };

        // Overwriting committed extents can release as much as unlinking.
        // Capture the queue here, before publication retires its own metadata.
        st.reclaim_until = Some(st.open.as_ref().expect("just edited").txn.reclaim_until());
        st.generation += 1;
        // Snapshot edits must publish under the same write lock so no
        // concurrent edit can land in the snapshot's own transaction after
        // its frozen extentref tree has already been split off.
        let publish_now = matches!(edit, Edit::SnapshotCreate | Edit::SnapshotDelete);
        let pressured = st.open.as_ref().is_some_and(|o| o.txn.queue_pressure());
        let full = publish_now
            || st.open.as_ref().is_some_and(|o| {
                o.txn.staged().len() >= DIRTY_LIMIT || o.age() >= MAX_AGE
            });
        if publish_now {
            // The batch is this edit alone. One the free queue has no room
            // for is refused before the checkpoint is written, so dropping it
            // leaves the volume as it was.
            if let Err(e) = st.publish(self.oid) {
                if e == Error::NoSpace {
                    st.revert();
                } else {
                    st.break_with(e);
                }
                return Err(e);
            }
        }
        if pressured {
            st.drain_free_queue(self.oid)?;
        } else if full {
            st.publish_or_revert(self.oid)?;
        }
        Ok(out)
    }

    /// Publish whatever is open, for `fsync` and for unmounting.
    ///
    /// File data rewritten in place changes no record, so there can be nothing
    /// to publish and still data in the device's write cache. A commit flushes
    /// that cache before its superblock; without one it is flushed here.
    pub fn sync(&self) -> Result<()> {
        let mut st = self.write_state();
        if st.broken.is_some() {
            return Err(Error::Io);
        }
        // A refused operation can open a transaction without editing it, and
        // there is nothing in one to publish. Space reclamation publishes its
        // own deliberate empty checkpoints.
        if st
            .open
            .as_ref()
            .is_some_and(|o| o.mapped_at.is_none() && o.txn.edits() == 0)
        {
            st.close();
        }
        if st.open.is_some() {
            return st.publish_or_revert(self.oid);
        }
        let cx = Arc::clone(&st.cx);
        // The flush can take a while, and needs nothing the lock protects.
        drop(st);
        cx.device().flush().map_err(|_| Error::Io)
    }

    /// Publish an open transaction that has been sitting long enough.
    ///
    /// For a timer or a thread of the frontend's own: a mount that stops being
    /// written to should still become durable promptly.
    pub fn flush_idle(&self) -> Result<()> {
        match self.due_in() {
            Some(0) => self.sync(),
            _ => Ok(()),
        }
    }

    /// How long until the open transaction is old enough to publish, in
    /// nanoseconds, or `None` when nothing is open that will be.
    pub fn due_in(&self) -> Option<i64> {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        match &st.open {
            Some(open) if st.broken.is_none() => Some((MAX_AGE - open.age()).max(0)),
            _ => None,
        }
    }

    /// Publish what is open and record that the container was left in order,
    /// for an unmount: its newest checkpoint's superblock goes to block zero,
    /// where a mount looks first and a checker looks to see that the last
    /// writer finished.
    pub fn unmount(&self) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        self.sync()?;
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        st.cx.record_clean_unmount()
    }

    /// End a mount: publish what is open, sweep up what is still parked, then
    /// [`unmount`].
    ///
    /// The writes already accepted go first: a sweep that fails part-way
    /// breaks the session and drops the open batch. The next mount sweeps up
    /// what is left. Returns the first error.
    ///
    /// [`unmount`]: Self::unmount
    pub fn finish(&self) -> Result<()> {
        if self.read_only {
            return Ok(());
        }
        self.sync()?;
        let swept = self.reap_orphans();
        let published = self.unmount();
        swept.and(published)
    }

    /// Retire one bounded batch of extents from a parked orphan inode, or
    /// finish removing it once its stream is empty. Returns `Ok(None)` when
    /// more extents remain so callers (such as the kernel module) can yield
    /// outside `GFP_NOFS` between batches.
    pub fn reap_step(&self, id: u64) -> Result<Option<bool>> {
        self.change(Edit::Unlink, |w, txn| w.reap_batch(txn, id))
    }

    /// Take away a file whose last name has gone, once nothing holds it open.
    pub fn reap(&self, id: u64) -> Result<bool> {
        loop {
            if let Some(reaped) = self.reap_step(id)? {
                return Ok(reaped);
            }
        }
    }

    /// Remove a name, draining a regular file's extents in bounded batches if
    /// it lost its last link.
    pub fn unlink(&self, parent: u64, name: &[u8]) -> Result<()> {
        let parked = self.change(Edit::Unlink, |w, txn| {
            w.unlink_keeping(txn, parent, name, true)
        })?;
        if let Some(id) = parked {
            self.reap(id)?;
        }
        Ok(())
    }

    /// Set a file's length, shrinking fragmented streams in bounded batches.
    pub fn truncate(&self, id: u64, size: u64) -> Result<()> {
        while !self.change(Edit::SetSize { inode: id, size }, |w, txn| {
            w.truncate_batch(txn, id, size)
        })? {}
        Ok(())
    }

    /// List every snapshot on this volume, oldest first.
    pub fn snapshots(&self) -> Result<alloc::vec::Vec<Snapshot>> {
        let st = self.state.read().unwrap_or_else(|e| e.into_inner());
        match &st.open {
            Some(open) => open.writer.snapshots_here(&open.txn),
            None => st.vol.snapshots(),
        }
    }

    /// Create a named snapshot in its own checkpoint and publish it immediately.
    pub fn create_snapshot(&self, name: &[u8]) -> Result<apfuse_core::object::Xid> {
        self.change(Edit::SnapshotCreate, |w, txn| w.create_snapshot(txn, name))
    }

    /// Delete a named snapshot and publish the reclaimed state immediately.
    pub fn delete_snapshot(&self, name: &[u8]) -> Result<()> {
        self.change(Edit::SnapshotDelete, |w, txn| w.delete_snapshot(txn, name))
    }

    /// Sweep away what a session that ended badly left behind: files that were
    /// still open when their last name went, parked in the private directory.
    ///
    /// Returns how many there were.
    #[inline(never)]
    pub fn reap_orphans(&self) -> Result<usize> {
        let ids = self.read().volume().recovery_candidates()?;
        if ids.is_empty() {
            return Ok(0);
        }
        let mut taken = 0;
        for entry in &ids {
            let reaped = loop {
                if let Some(reaped) = self.change(Edit::Unlink, |w, txn| {
                    w.reap_recovered_batch(txn, entry)
                })? {
                    break reaped;
                }
            };
            if reaped {
                taken += 1;
            }
        }
        self.sync()?;
        Ok(taken)
    }

    /// The blocks a byte range of a file touches.
    fn blocks_of(&self, offset: u64, len: u64) -> (u64, u64) {
        let bs = self.block_size as u64;
        let first = offset / bs;
        if len == 0 {
            return (first, first);
        }
        (first, offset.saturating_add(len).div_ceil(bs))
    }

    /// Promise room for dirty data at `[offset, offset + len)` of file `ino`,
    /// or refuse with [`Error::NoSpace`].
    ///
    /// Only blocks not already promised to the file cost anything, so data
    /// dirtied again before it is written back is free. Blocks already backed
    /// by exclusive, unshared extents eligible for in-place writeback (within
    /// EOF, or within this session's `FALLOC_FL_KEEP_SIZE` preallocation) are
    /// also skipped while the volume has no snapshots, so writing into a
    /// preallocated file succeeds on a full volume; callers creating a
    /// snapshot must flush dirty data first so in-place targets do not become
    /// unreserved copy-on-write blocks. The promise lasts until
    /// [`writeback_target`](Self::writeback_target) turns it into held blocks
    /// or [`unreserve`](Self::unreserve) gives it back.
    pub fn reserve(&self, ino: u64, offset: u64, len: u64) -> Result<()> {
        let (first, end) = self.blocks_of(offset, len);
        if first == end || self.promised().missing(ino, first, end) == 0 {
            return Ok(());
        }
        let mut st = self.editing()?;
        let until = st
            .open
            .as_ref()
            .map_or(0, |o| o.txn.reclaim_until())
            .max(st.reclaim_until.unwrap_or(0));
        loop {
            let open = st.open.as_ref().expect("open for editing");
            let txn = &open.txn;
            // Asked again after each checkpoint: blocks unshared in the last
            // transaction may be rewritten in place from then on.
            let unbacked = open.writer.unbacked_blocks(txn, ino, first, end)?;
            if unbacked.is_empty() {
                return Ok(());
            }
            let held = txn.held().blocks();
            let quota_room = open.writer.quota_room()?;
            let quota_tree = if quota_room.is_some() {
                Some(QuotaTreeState::from_view(&open.writer.source(txn))?)
            } else {
                None
            };
            let (space, quota) = {
                let mut r = self.promised();
                let want: u64 = unbacked.iter().map(|&(a, b)| r.missing(ino, a, b)).sum();
                if want == 0 {
                    return Ok(());
                }
                let files = r.files.len() + usize::from(!r.files.contains_key(&ino));
                let runs = r.runs_after(ino, &unbacked);
                let space = txn.available_data() >= Reservations::cost(r.blocks + want, files, held);
                let quota = match (quota_room, quota_tree) {
                    (Some(room), Some(tree)) => {
                        room >= Reservations::quota_cost(r.blocks + want, files, runs, held, tree)
                    }
                    _ => true,
                };
                if space && quota {
                    for &(a, b) in &unbacked {
                        r.add(ino, a, b);
                    }
                    return Ok(());
                }
                (space, quota)
            };
            // Publishing brings back released blocks, which helps a full
            // container but not a used-up quota, and it makes blocks unshared
            // in this transaction rewritable, which helps both. The next
            // transaction starts with none unshared, so this ends.
            let over_quota = space && !quota;
            if !open.writer.has_unshared() && (over_quota || !txn.may_reclaim(until)) {
                return Err(if space {
                    Error::QuotaExceeded
                } else {
                    Error::NoSpace
                });
            }
            st.publish_or_revert(self.oid)?;
            st.begin(self.oid)?;
        }
    }

    /// Give back what was promised to the blocks `[offset, offset + len)` of
    /// file `ino` touches, for data that will not be written after all.
    pub fn unreserve(&self, ino: u64, offset: u64, len: u64) {
        let (first, end) = self.blocks_of(offset, len);
        if first >= end {
            return;
        }
        self.promised().remove(ino, first, end);
    }

    /// How many blocks of file `ino` hold dirty data promised room that are
    /// not already backed by allocated extents on disk, which a file's block
    /// count includes until the data is written back.
    ///
    /// Overwrites of existing extents and writes into preallocated ranges are
    /// excluded so `stat(2)` does not double-count blocks already included in
    /// the inode's allocated size.
    pub fn promised_blocks(&self, ino: u64) -> u64 {
        let (total, runs): (u64, Vec<(u64, u64)>) = {
            let promised = self.promised();
            let Some(set) = promised.files.get(&ino) else {
                return 0;
            };
            if set.is_empty() {
                return 0;
            }
            (set.blocks(), set.iter().collect())
        };
        let bs = self.block_size() as u64;
        let held = self.read();
        let vol = held.volume();
        let Ok(Some(inode)) = vol.inode(ino) else {
            return total;
        };
        let stream = inode.val().private_id;
        let mut already = 0u64;
        for (first, end) in runs {
            let from = first.saturating_mul(bs);
            let to = end.saturating_mul(bs);
            let _ = vol.extents(stream, from, |ext| {
                if ext.logical >= to {
                    return false;
                }
                if !ext.is_hole() {
                    let lo = ext.logical.max(from);
                    let hi = ext.end().min(to);
                    if hi > lo {
                        already += (hi - lo) / bs;
                    }
                }
                true
            });
        }
        total.saturating_sub(already)
    }

    /// Where the page cache is to write the dirty data of file `ino` at
    /// `[offset, offset + len)`, or the first part of it: see
    /// [`VolumeWriter::writeback_target`]. What was promised to those blocks
    /// is spent.
    ///
    /// The answer may run on past the range, through blocks promised to the
    /// file and so dirty too, as far as `limit`: one mapping then serves the
    /// writeback of many pages.
    pub fn writeback_target(&self, ino: u64, offset: u64, len: u64, limit: u64) -> Result<Target> {
        let (first, end) = self.blocks_of(offset, len);
        if first == end {
            return Err(Error::Invalid("zero-length writeback"));
        }
        let limit = self
            .blocks_of(offset, limit.saturating_sub(offset).min(WRITEBACK_REACH))
            .1
            .max(end);
        let mut st = self.editing()?;
        let until = st
            .open
            .as_ref()
            .map_or(0, |o| o.txn.reclaim_until())
            .max(st.reclaim_until.unwrap_or(0));
        let target = loop {
            let run_end = end.max(self.promised().run_end(ino, first, limit));
            let need_reclaim = {
                let open = st.open.as_ref().expect("just opened");
                open.txn.may_reclaim(until) && open.txn.available_data() < run_end - first
            };
            if need_reclaim {
                st.publish_or_revert(self.oid)?;
                st.begin(self.oid)?;
                continue;
            }
            let open = st.open.as_mut().expect("just opened");
            match open
                .writer
                .writeback_target(&mut open.txn, ino, first, run_end - first)
            {
                Ok(target) => break target,
                Err(Error::NoSpace) if open.txn.may_reclaim(until) => {
                    st.publish_or_revert(self.oid)?;
                    st.begin(self.oid)?;
                }
                Err(e) => return Err(e),
            }
        };
        self.promised()
            .remove(ino, target.first, target.first + target.count);
        Ok(target)
    }

    /// Name the `count` blocks of file `ino` from logical block `first`, which
    /// the page cache wrote to the device from block `paddr`. `size` is the
    /// file's length in the page cache. See [`VolumeWriter::record_written`].
    ///
    /// Whatever held blocks a failure leaves unclaimed are let go.
    pub fn written(&self, ino: u64, first: u64, count: u64, paddr: u64, size: u64) -> Result<()> {
        self.change(Edit::Written, |w, txn| {
            w.record_written(txn, ino, first, count, paddr, size)
        })
        .inspect_err(|_| self.release(paddr, count))
    }

    /// Let go of held blocks whose write failed or was never made.
    pub fn release(&self, paddr: u64, count: u64) {
        let mut st = self.write_state();
        match &mut st.open {
            Some(open) => open.txn.release_held(paddr as Paddr, count),
            None => {
                st.held.remove(paddr, paddr + count);
            }
        }
    }

    /// Release unused held blocks from a speculative writeback mapping, and
    /// when `restore_promised` is true atomically restore their logical range
    /// to `promised` under the same session write lock so `statfs` and
    /// `admit_growth` never see still-dirty page-cache blocks as free.
    pub fn release_unused(
        &self,
        ino: u64,
        logical_first: u64,
        paddr: u64,
        count: u64,
        restore_promised: bool,
    ) {
        if count == 0 {
            return;
        }
        let mut st = self.write_state();
        if restore_promised {
            self.promised()
                .add(ino, logical_first, logical_first + count);
        }
        match &mut st.open {
            Some(open) => open.txn.release_held(paddr as Paddr, count),
            None => {
                st.held.remove(paddr, paddr + count);
            }
        }
    }
}

/// A reader's hold on a [`Session`]: nothing changes until it is dropped.
pub struct ReadGuard<'a> {
    state: RwLockReadGuard<'a, State>,
    session: &'a Session,
}

impl ReadGuard<'_> {
    /// The volume as it now stands, the open transaction's work included.
    pub fn volume(&self) -> Reader<Current<'_>> {
        Reader(match &self.state.open {
            Some(open) => Current::Open(open.writer.source(&open.txn)),
            None => Current::Published(&self.state.vol.0),
        })
    }

    /// The volume as the last published checkpoint has it.
    #[inline]
    pub fn published(&self) -> &Volume<'static> {
        &self.state.vol
    }

    /// What [`volume`](Self::volume) shows, for a cache keyed on it.
    ///
    /// The transaction identifier does not change between the operations of
    /// one batch, so it cannot stand for this on its own.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.state.generation
    }

    /// Space and file counts for `statfs(2)`. Room promised to dirty data and
    /// held for writes in flight is not free.
    pub fn statfs(&self) -> Result<Statfs> {
        let st = &*self.state;
        // Released blocks count as free: they come back within a few
        // checkpoints, and a writer short of room publishes those.
        let (free, reserves, policy) = match &st.open {
            Some(open) => (
                open.txn
                    .free_blocks()
                    .saturating_add(open.txn.queued_blocks()),
                open.txn.volume_reserves(),
                open.writer.sb.space_policy(),
            ),
            None => {
                let oid = st.cx.superblock().spaceman_oid.get();
                let block = st.cx.ephemeral(oid).ok_or(Error::NoMapping {
                    oid,
                    xid: st.cx.xid(),
                })?;
                let sm = pod::read::<SpacemanPhys>(&block)
                    .ok_or(Error::Malformed("short space manager"))?;
                let reserves = VolumeReserves {
                    reserved: sm.fs_reserve_block_count.get(),
                    charged: sm.fs_reserve_alloc_count.get(),
                };
                // Volume quotas and sibling reservations describe the live
                // container, even for a read-only view of an earlier snapshot.
                let policy = if self.session.writable() {
                    st.vol.superblock().space_policy()
                } else {
                    Volume::superblock_in_slot(&st.cx, st.vol.superblock().fs_index.get() as usize)?
                        .space_policy()
                };
                (
                    sm.total_free_blocks()
                        .saturating_add(sm.fq[apfuse_core::spaceman::SFQ_MAIN].count.get()),
                    reserves,
                    policy,
                )
            }
        };
        let held = st.held().blocks();
        let promised_total = self.session.promised().total(held);
        let taken = held.saturating_add(promised_total);
        let container_policy = apfuse_core::space_budget::VolumeSpace {
            quota: 0,
            ..policy
        };
        let container_avail = if self.session.writable() {
            container_policy.available(reserves, st.cx.block_count(), free)
        } else {
            container_policy.available_with_margin(reserves, free, 0)
        }
        .ok_or(Error::Malformed("invalid volume reserves"))?;
        let mut available = container_avail.saturating_sub(taken);
        if policy.quota != 0 {
            let quota_room = match &st.open {
                Some(open) => open.writer.quota_room()?.unwrap_or(u64::MAX),
                None => policy.quota.saturating_sub(policy.used),
            };
            let quota_taken = {
                let (blocks, files, runs) = {
                    let r = self.session.promised();
                    (r.blocks, r.files.len(), r.runs)
                };
                if blocks == 0 && held == 0 {
                    0
                } else {
                    let tree = QuotaTreeState::from_view(&self.volume().0)?;
                    Reservations::quota_cost(blocks, files, runs, held, tree)
                }
            };
            available = available.min(quota_room.saturating_sub(quota_taken));
        }
        let vol = self.volume();
        let sb = vol.superblock();
        Ok(Statfs {
            block_size: st.cx.block_size() as u32,
            blocks: st.cx.block_count(),
            free: free.saturating_sub(taken),
            available,
            files: sb.num_files.get().saturating_add(sb.num_directories.get()),
        })
    }
}

/// What a reader sees: the last published checkpoint, or the open
/// transaction's work over it.
pub enum Current<'a> {
    Published(&'a Mounted<'static>),
    Open(TxnSource<'a>),
}

impl View for Current<'_> {
    #[inline]
    fn superblock(&self) -> &ApfsSuperblock {
        match self {
            Self::Published(v) => v.superblock(),
            Self::Open(t) => t.superblock(),
        }
    }
    #[inline]
    fn container(&self) -> &Container {
        match self {
            Self::Published(v) => v.container(),
            Self::Open(t) => t.container(),
        }
    }
    #[inline]
    fn xid(&self) -> Xid {
        match self {
            Self::Published(v) => v.xid(),
            Self::Open(t) => t.xid(),
        }
    }
    #[inline]
    fn fs_tree(&self) -> Result<Tree<'_, dyn NodeSource + '_>> {
        match self {
            Self::Published(v) => v.fs_tree(),
            Self::Open(t) => t.fs_tree(),
        }
    }
    #[inline]
    fn fext_tree(&self) -> Result<Option<Tree<'_, dyn NodeSource + '_>>> {
        match self {
            Self::Published(v) => v.fext_tree(),
            Self::Open(t) => t.fext_tree(),
        }
    }
    #[inline]
    fn extentref_tree(&self) -> Result<Option<Tree<'_, dyn NodeSource + '_>>> {
        match self {
            Self::Published(v) => v.extentref_tree(),
            Self::Open(t) => t.extentref_tree(),
        }
    }
    #[inline]
    fn is_seal_verified(&self) -> bool {
        match self {
            Self::Published(v) => v.is_seal_verified(),
            Self::Open(_) => false,
        }
    }
    #[inline]
    fn read_data(&self, at: u64, buf: &mut [u8]) -> Result<()> {
        match self {
            Self::Published(v) => v.read_data(at, buf),
            Self::Open(t) => t.read_data(at, buf),
        }
    }
    #[cfg(feature = "encryption")]
    #[inline]
    fn read_volume_data(&self, at: u64, crypto_at: u64, buf: &mut [u8]) -> Result<()> {
        match self {
            Self::Published(v) => v.read_volume_data(at, crypto_at, buf),
            Self::Open(t) => t.read_volume_data(at, crypto_at, buf),
        }
    }
}

impl Open {
    /// How long the transaction has been open, in nanoseconds.
    #[inline]
    fn age(&self) -> i64 {
        clock::monotonic_nanos().saturating_sub(self.since)
    }
}

impl State {
    /// Open a transaction if there is not one already. It takes over the
    /// blocks held for writes in flight.
    fn begin(&mut self, oid: Oid) -> Result<()> {
        if self.open.is_some() {
            return Ok(());
        }
        let (mut writer, mut txn) = VolumeWriter::begin(&self.cx, oid)?;
        writer.prealloc = self.prealloc.clone();
        txn.adopt_held(core::mem::take(&mut self.held));
        self.reclaim_until
            .get_or_insert_with(|| txn.reclaim_until());
        self.open = Some(Box::new(Open {
            txn,
            writer,
            since: clock::monotonic_nanos(),
            mapped_at: None,
        }));
        Ok(())
    }

    /// The blocks held for writes in flight.
    fn held(&self) -> &RunSet {
        match &self.open {
            Some(open) => open.txn.held(),
            None => &self.held,
        }
    }

    /// Make room for `needed` blocks beyond what is promised to dirty data,
    /// publishing checkpoints for as long as that lets released blocks come
    /// back.
    fn admit_growth(
        &mut self,
        oid: Oid,
        needed: u64,
        quota_needed: u64,
        promised: &Mutex<Reservations>,
    ) -> Result<()> {
        let until = self.reclaim_until.unwrap_or(0);
        loop {
            let open = self.open.as_ref().expect("open for editing");
            let txn = &open.txn;
            let held = txn.held().blocks();
            let spoken_for = promised.lock().unwrap_or_else(|e| e.into_inner()).total(held);
            let want = needed.saturating_add(spoken_for);
            let space = txn.available_data() >= want;
            // Blocks held for writes in flight are already out of the free
            // count, but become the volume's, and count against its quota,
            // only when their data lands, alongside the tree growth needed to
            // record them.
            let quota = match open.writer.quota_room()? {
                None => true,
                Some(room) => {
                    let (blocks, files, runs) = {
                        let r = promised.lock().unwrap_or_else(|e| e.into_inner());
                        (r.blocks, r.files.len(), r.runs)
                    };
                    let promised_quota = if blocks == 0 && held == 0 {
                        0
                    } else {
                        let tree = QuotaTreeState::from_view(&open.writer.source(txn))?;
                        Reservations::quota_cost(blocks, files, runs, held, tree)
                    };
                    room >= quota_needed.saturating_add(promised_quota)
                }
            };
            if space && quota {
                return Ok(());
            }
            if space && !quota {
                return Err(Error::QuotaExceeded);
            }
            if !txn.may_reclaim(until) {
                return Err(if space { Error::QuotaExceeded } else { Error::NoSpace });
            }
            // Only previously queued releases can extend this deadline.
            // Metadata retired by these checkpoints cannot keep the loop alive.
            self.publish_or_revert(oid)?;
            self.begin(oid)?;
        }
    }

    /// Publish checkpoints until `room` blocks are free or everything released
    /// before now has come back. Deleting a snapshot copies every record node
    /// it touches before it gives anything back, so a full container needs
    /// what is already queued. It is not an error if that is less than `room`:
    /// a small snapshot needs far less.
    fn wait_for_queued(&mut self, oid: Oid, room: u64) -> Result<()> {
        let until = self
            .open
            .as_ref()
            .map_or(0, |o| o.txn.reclaim_until())
            .max(self.reclaim_until.unwrap_or(0));
        while self
            .open
            .as_ref()
            .is_some_and(|o| o.txn.available_data() < room && o.txn.may_reclaim(until))
        {
            self.publish_or_revert(oid)?;
            self.begin(oid)?;
        }
        Ok(())
    }

    /// Advance checkpoints until the main free queue is below pressure or
    /// all currently queued releases have been reclaimed. Publishing a single
    /// checkpoint is not enough because released runs remain queued for
    /// `RETAINED_CHECKPOINTS` checkpoints before `Allocator::load` reclaims
    /// them; sustained releases across consecutive transactions would
    /// otherwise exceed the free queue's `tree_node_limit`.
    fn drain_free_queue(&mut self, oid: Oid) -> Result<()> {
        let until = self
            .open
            .as_ref()
            .map_or(0, |o| o.txn.reclaim_until())
            .max(self.reclaim_until.unwrap_or(0));
        self.publish_or_revert(oid)?;
        loop {
            self.begin(oid)?;
            let open = self.open.as_ref().expect("open for draining");
            if !open.txn.queue_pressure() || !open.txn.may_reclaim(until) {
                self.reclaim_until = Some(open.txn.reclaim_until());
                return Ok(());
            }
            self.publish_or_revert(oid)?;
        }
    }

    fn publish_or_revert(&mut self, oid: Oid) -> Result<()> {
        self.publish(oid).inspect_err(|&e| self.break_with(e))
    }

    /// Give up the open batch and take no more changes, saying why once.
    fn break_with(&mut self, e: Error) {
        if self.broken.is_none() {
            crate::report::broken(&e);
            self.broken = Some(e);
        }
        self.revert();
    }

    /// Write the open transaction out as a checkpoint, and read from that.
    fn publish(&mut self, oid: Oid) -> Result<()> {
        let Some(open) = self.open.as_mut() else {
            return Ok(());
        };
        stage_volume(&mut open.writer, &mut open.txn, &mut open.mapped_at)?;
        let mut open = self.open.take().expect("checked just above");
        self.held = open.txn.take_held();
        let (xid, next) = open.txn.commit()?;
        self.prealloc = open.writer.prealloc;
        self.adopt(next, oid, xid)
    }

    /// Read from the checkpoint just published. A frame of its own: the
    /// volume superblock it builds is large, and has no business on the stack
    /// while a commit runs below it.
    #[inline(never)]
    fn adopt(&mut self, next: Arc<Container>, oid: Oid, xid: Xid) -> Result<()> {
        self.vol = Volume::mount(CxRef::owned(Arc::clone(&next)), oid, xid)?;
        self.cx = next;
        Ok(())
    }

    /// Drop the open transaction, keeping the blocks it held.
    fn close(&mut self) {
        if let Some(mut open) = self.open.take() {
            self.held = open.txn.take_held();
        }
    }

    /// Go back to the last published checkpoint, dropping whatever is open.
    fn revert(&mut self) {
        self.close();
        self.generation += 1;
    }
}

/// Leave the volume superblock behind the operations applied so far, and point
/// the container's map at it the first time it moves.
#[inline(never)]
fn stage_volume(
    writer: &mut VolumeWriter,
    txn: &mut Transaction,
    mapped: &mut Option<Paddr>,
) -> Result<()> {
    let (oid, paddr) = writer.finish(txn)?;
    if *mapped != Some(paddr) {
        txn.container_omap_put(oid, paddr)?;
        *mapped = Some(paddr);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Reservations;

    #[test]
    fn reservations_empty_remove_does_not_split_run() {
        let mut r = Reservations::default();
        r.add(1, 0, 3);
        assert_eq!(r.blocks, 3);
        assert_eq!(r.runs, 1);

        r.remove(1, 1, 1);
        assert_eq!(r.blocks, 3);
        assert_eq!(r.runs, 1);
        assert_eq!(
            r.files
                .get(&1)
                .expect("entry")
                .iter()
                .collect::<alloc::vec::Vec<_>>(),
            alloc::vec![(0, 3)]
        );

        r.remove(1, 2, 1);
        assert_eq!(r.blocks, 3);
        assert_eq!(r.runs, 1);
    }
}
