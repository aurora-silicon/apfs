// SPDX-License-Identifier: GPL-2.0-only
//! File contents.
//!
//! Most files are mapped: the engine says where a range of the file is on
//! the device and the page cache reads it there. Two kinds cannot be, and
//! are copied out through a `Reader` instead: a file macOS compressed into
//! an attribute, and any file on a sealed volume, whose bytes have to be
//! checked against the seal before anything sees them.
//!
//! Writing goes through the page cache too, in the session's three steps:
//! room is reserved as data is dirtied, writeback asks where each run goes,
//! and the completed write is recorded. See `apfuse_fs::session`.

use alloc::boxed::Box;
use core::ffi::c_void;
use core::ptr;

use apfuse_core::Error;
use apfuse_core::jrec::{self, PhysExtVal, RecType, pext_kind};
use apfuse_fs::decmpfs::{Compressed, Pieces};
use apfuse_fs::inode::Inode;
use apfuse_fs::keys;
use apfuse_fs::session::{Current, Edit};
use apfuse_fs::volume::Reader as VolumeReader;

use crate::errno::{Errno, KResult, count, status};
use crate::inode::{InodeAttr, Time, attr_of, reply};
use crate::mount::Engine;

/// One stretch of a data stream: where it starts in the file, how long it
/// runs, and where it is on the device.
#[repr(C)]
pub struct Extent {
    logical: u64,
    len: u64,
    /// Device byte address, zero for a hole. Block zero holds the container
    /// superblock, so no file's data is ever there.
    addr: u64,
    /// On an encrypted volume, the key a mapped extent is read with, and the
    /// DUN of its first byte; null for plaintext and in a report.
    key: *const c_void,
    dun: u64,
    flags: u32,
}

/// Another file, or a snapshot, holds the same blocks.
const EXTENT_SHARED: u32 = 1 << 0;
/// The blocks are held for a write in flight, and the file does not name
/// them until it lands.
const EXTENT_HELD: u32 = 1 << 1;

/// `fallocate(2)` modes.
const FALLOC_KEEP_SIZE: u32 = 0x01;
const FALLOC_PUNCH_HOLE: u32 = 0x02;
const FALLOC_ZERO_RANGE: u32 = 0x10;

/// How much of a range one change preallocates or clears. Each block of it
/// is written, and doing all of a large request in one transaction would
/// hold the volume for as long as that takes; the session may publish
/// between pieces.
const FALLOC_CHUNK: u64 = 64 << 20;

impl Extent {
    fn hole(logical: u64, len: u64) -> Self {
        Self {
            logical,
            len,
            addr: 0,
            key: ptr::null(),
            dun: 0,
            flags: 0,
        }
    }
}

/// A file being read through the engine.
pub enum Reader {
    /// The contents are in an attribute; `pieces` holds the chunk expanded
    /// last, which the next read of the file usually wants again.
    Compressed {
        inode: Inode,
        header: Compressed,
        pieces: Box<Pieces>,
    },
    /// An ordinary data stream on a sealed volume.
    Stream { id: u64, size: u64 },
}

impl Engine {
    /// The stretch of file `ino` covering `pos`: an extent, or the hole up to
    /// the next one, which after the last extent runs on without end.
    ///
    /// Reads and writes see nothing past the block the recorded length ends
    /// in: a stream can reach further, and what lies there is not the
    /// file's. With `report`, for FIEMAP and the like, those extents are
    /// shown; the stretch starts at the block holding `pos` and ends where its
    /// blocks stop or start being shared, and says which they are.
    fn map(&self, ino: u64, pos: u64, report: bool) -> KResult<Extent> {
        let held = self.session.read();
        let vol = held.volume();
        let inode = vol.inode(ino)?.ok_or(Errno::NOENT)?;
        let stream = inode.val().private_id;
        let end = if report {
            u64::MAX
        } else {
            inode
                .size()
                .checked_next_multiple_of(self.block_size)
                .ok_or(Errno::FSCORRUPTED)?
        };
        if pos >= end {
            return Ok(Extent::hole(pos, u64::MAX - pos));
        }
        let mut found = None;
        vol.extents(stream, pos, |e| {
            found = Some(e);
            false
        })?;
        let bs = self.block_size;
        let e = match found {
            Some(e) if e.logical <= pos => e,
            Some(e) => return Ok(Extent::hole(pos, e.logical.min(end) - pos)),
            None => return Ok(Extent::hole(pos, end - pos)),
        };
        if e.is_hole() {
            return Ok(Extent::hole(e.logical, e.end().min(end) - e.logical));
        }
        if !report {
            let addr = e.phys.checked_mul(bs).ok_or(Errno::FSCORRUPTED)?;
            let (key, dun) = self.extent_key(&vol, &e)?;
            return Ok(Extent {
                logical: e.logical,
                len: e.end().min(end) - e.logical,
                addr,
                key,
                dun,
                flags: 0,
            });
        }
        let skip = (pos - e.logical) / bs;
        let logical = e.logical + skip * bs;
        let phys = e.phys + skip;
        let (shared, blocks) = self.sharing(&vol, stream, phys, e.len.div_ceil(bs) - skip)?;
        Ok(Extent {
            logical,
            len: blocks.saturating_mul(bs).min(e.end() - logical),
            addr: phys.checked_mul(bs).ok_or(Errno::FSCORRUPTED)?,
            key: ptr::null(),
            dun: 0,
            flags: if shared { EXTENT_SHARED } else { 0 },
        })
    }

    /// Whether the `count` blocks from `phys` belong to more than this file,
    /// and for how many of them that holds.
    ///
    /// Everything a snapshot saw is shared with it, and so is a data stream
    /// that several inodes claim whole; otherwise the extent reference tree
    /// counts each run's owners.
    fn sharing(
        &self,
        vol: &VolumeReader<Current<'_>>,
        stream: u64,
        phys: u64,
        count: u64,
    ) -> KResult<(bool, u64)> {
        if self.snapshot || vol.superblock().num_snapshots.get() != 0 {
            return Ok((true, count));
        }
        match vol.dstream_refcount(stream) {
            Ok(1) | Err(Error::NoMapping { .. }) => {}
            Ok(_) => return Ok((true, count)),
            Err(e) => return Err(e.into()),
        }
        let Some(tree) = vol.extentref_tree()? else {
            return Ok((false, count));
        };
        let cur = tree
            .seek(keys::fs_head(phys, RecType::EXTENT))?
            .ok_or(Errno::FSCORRUPTED)?;
        let (k, v) = cur.entry()?.ok_or(Errno::FSCORRUPTED)?;
        let start = jrec::key_header(k)
            .filter(|h| h.rec_type() == RecType::EXTENT)
            .map(|h| h.obj_id())
            .ok_or(Errno::FSCORRUPTED)?;
        let run = PhysExtVal::parse(v).ok_or(Errno::FSCORRUPTED)?;
        let within = (start <= phys)
            .then(|| (start + run.len).saturating_sub(phys))
            .filter(|&n| n > 0)
            .ok_or(Errno::FSCORRUPTED)?;
        // Only a snapshot writes the other kinds of record, and a volume
        // with one was answered above; be cautious about one left behind.
        let shared = run.refcnt > 1 || run.kind != pext_kind::NEW;
        Ok((shared, within.min(count)))
    }

    fn reader(&self, ino: u64) -> KResult<Reader> {
        let held = self.session.read();
        let vol = held.volume();
        let inode = vol.inode(ino)?.ok_or(Errno::NOENT)?;
        Ok(match vol.compression(&inode)? {
            Some(header) => Reader::Compressed {
                inode,
                header,
                pieces: Box::default(),
            },
            None => Reader::Stream {
                id: inode.val().private_id,
                size: inode.size(),
            },
        })
    }

    fn read(&self, reader: &mut Reader, pos: u64, out: &mut [u8]) -> KResult<usize> {
        let held = self.session.read();
        let vol = held.volume();
        let n = match reader {
            Reader::Compressed {
                inode,
                header,
                pieces,
            } => vol.read_compressed_with(inode, header, pieces, pos, out)?,
            Reader::Stream { id, size } => vol.read_stream(*id, *size, pos, out)?,
        };
        Ok(n)
    }

    /// Expand a compressed file and give it a data stream of its own, so the
    /// page cache can write its blocks.
    fn make_writable(&self, ino: u64) -> KResult<InodeAttr> {
        Ok(self.session.change(Edit::Expand { inode: ino }, |w, txn| {
            w.make_writable(txn, ino)?;
            Ok(attr_of(&w.reader(txn), ino))
        })??)
    }

    /// How many blocks of file `ino` hold dirty data the page cache has yet to
/// write back, which `stat` counts as the file's.
///
/// # Safety
/// `engine` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_promised(engine: *const Engine, ino: u64) -> u64 {
    // SAFETY: per the contract above.
    unsafe { (*engine).session.promised_blocks(ino) }
}

/// Where the dirty data of file `ino` at `[pos, pos + len)`, or the first
    /// part of it, is to be written. The answer may run on through more of
    /// the file's dirty blocks, up to `limit`.
    fn writeback_map(&self, ino: u64, pos: u64, len: u64, limit: u64) -> KResult<Extent> {
        let bs = self.block_size;
        let t = self.session.writeback_target(ino, pos, len, limit)?;
        let (key, dun) = match &self.cipher {
            Some(cipher) => {
                let res = {
                    let guard = self.session.read();
                    cipher.data_key(&guard.volume(), &t)
                };
                match res {
                    Ok(pair) => pair,
                    Err(err) => {
                        if t.held {
                            self.session
                                .release_unused(ino, t.first, t.paddr, t.count, true);
                        }
                        return Err(err);
                    }
                }
            }
            None => (ptr::null(), 0),
        };
        Ok(Extent {
            logical: t.first * bs,
            len: t.count * bs,
            addr: t.paddr * bs,
            key,
            dun,
            flags: if t.held { EXTENT_HELD } else { 0 },
        })
    }

    /// Record the data written for `[pos, pos + len)` of file `ino` from
    /// device byte `addr`, with `size` the file's length in the page cache.
    fn written(&self, ino: u64, pos: u64, len: u64, addr: u64, size: u64) -> KResult<InodeAttr> {
        let bs = self.block_size;
        self.session
            .written(ino, pos / bs, len.div_ceil(bs), addr / bs, size)?;
        attr_of(&self.session.read().volume(), ino)
    }

    /// Put blocks under, punch out, or clear a range of file `ino`, as
    /// `fallocate(2)` asks with `mode`.
    fn fallocate(&self, ino: u64, mode: u32, pos: u64, len: u64, time: u64) -> KResult<InodeAttr> {
        let keep = mode & FALLOC_KEEP_SIZE != 0;
        let end = pos.checked_add(len).ok_or(Errno::INVAL)?;
        match mode & !FALLOC_KEEP_SIZE {
            FALLOC_PUNCH_HOLE if keep => {
                let mut at = pos;
                while at < end {
                    at = self
                        .session
                        .change_at(Edit::Punch { inode: ino }, time, |w, txn| {
                            w.punch_hole_batch(txn, ino, at, end - at)
                        })?;
                }
            }
            0 | FALLOC_ZERO_RANGE => {
                let zero = mode & FALLOC_ZERO_RANGE != 0;
                let mut at = pos;
                while at < end {
                    let n = (end - at).min(FALLOC_CHUNK);
                    let whole = at == pos && n < len;
                    let edit = Edit::Fallocate {
                        inode: ino,
                        offset: at,
                        len: if whole { len } else { n },
                        keep_size: keep,
                        zero,
                    };
                    self.session.change_at(edit, time, |w, txn| {
                        // The whole request is afforded before its first
                        // piece takes anything.
                        if zero {
                            if whole {
                                w.check_zero_range_space(txn, ino, at, len, keep)?;
                            }
                            w.zero_range(txn, ino, at, n, keep)
                        } else {
                            if whole {
                                w.check_allocate_space(txn, ino, at, len, keep)?;
                            }
                            w.allocate(txn, ino, at, n, keep)
                        }
                    })?;
                    at += n;
                }
            }
            _ => return Err(Errno::OPNOTSUPP),
        }
        attr_of(&self.session.read().volume(), ino)
    }

    /// Share up to one bounded batch of `len` bytes of `src` from `src_pos`
    /// with `dst` at `dst_pos`. Returns how many bytes were shared in this
    /// batch, and what `dst` has then.
    fn clone(
        &self,
        src: (u64, u64),
        dst: (u64, u64),
        len: u64,
        time: u64,
    ) -> KResult<(u64, InodeAttr)> {
        Ok(self.session.change_at(Edit::Data, time, |w, txn| {
            let shared = w.clone_range_batch(txn, src.0, src.1, dst.0, dst.1, len)?;
            Ok(attr_of(&w.reader(txn), dst.0).map(|attr| (shared, attr)))
        })??)
    }
}

/// # Safety
/// `engine` is open and `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_map(
    engine: *const Engine,
    ino: u64,
    pos: u64,
    report: bool,
    out: *mut Extent,
) -> i32 {
    // SAFETY: per the contract above.
    unsafe { reply((*engine).map(ino, pos, report), out) }
}

/// # Safety
/// `engine` is open and `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_reader_open(
    engine: *const Engine,
    ino: u64,
    out: *mut *mut Reader,
) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    status(engine.reader(ino).map(|r| {
        // SAFETY: per the contract above.
        unsafe { out.write(Box::into_raw(Box::new(r))) }
    }))
}

/// Read up to `len` bytes at `pos`, returning how many there were: fewer only
/// at the end of the file.
///
/// # Safety
/// `engine` is open, `reader` came from it and is used by one task at a time,
/// and `buf` is valid for writes of `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_reader_read(
    engine: *const Engine,
    reader: *mut Reader,
    pos: u64,
    buf: *mut c_void,
    len: usize,
) -> isize {
    // SAFETY: per the contract above.
    let (engine, reader, out) = unsafe {
        (
            &*engine,
            &mut *reader,
            core::slice::from_raw_parts_mut(buf.cast(), len),
        )
    };
    count(engine.read(reader, pos, out))
}

/// # Safety
/// `reader` came from `apfs_engine_reader_open`, and nothing uses it
/// afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_reader_close(reader: *mut Reader) {
    // SAFETY: per the contract above.
    drop(unsafe { Box::from_raw(reader) });
}

/// Ready file `ino` for the page cache to write: expand it if it is
/// compressed, and give it a data stream of its own if it shares one.
///
/// # Safety
/// `engine` is open and `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_make_writable(
    engine: *const Engine,
    ino: u64,
    out: *mut InodeAttr,
) -> i32 {
    // SAFETY: per the contract above.
    unsafe { reply((*engine).make_writable(ino), out) }
}

/// Promise room for dirty data at `[pos, pos + len)` of file `ino`: zero, or
/// -ENOSPC when there is none.
///
/// # Safety
/// `engine` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_reserve(engine: *const Engine, ino: u64, pos: u64, len: u64) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    status(engine.session.reserve(ino, pos, len).map_err(Errno::from))
}

/// Give back the room promised to the blocks `[pos, pos + len)` of file
/// `ino` touches, for dirty data that will not be written.
///
/// # Safety
/// `engine` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_unreserve(engine: *const Engine, ino: u64, pos: u64, len: u64) {
    // SAFETY: per the contract above.
    unsafe { (*engine).session.unreserve(ino, pos, len) }
}

/// Where the dirty data of file `ino` at `[pos, pos + len)`, or the first
/// part of it, is to be written: blocks held for it (`APFS_EXTENT_HELD`), to
/// be named once the write lands, or blocks the file already has that may be
/// written again where they lie. The answer may run on through more of the
/// file's dirty blocks, as far as `limit`.
///
/// # Safety
/// `engine` is open and `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_writeback_map(
    engine: *const Engine,
    ino: u64,
    pos: u64,
    len: u64,
    limit: u64,
    out: *mut Extent,
) -> i32 {
    // SAFETY: per the contract above.
    unsafe { reply((*engine).writeback_map(ino, pos, len, limit), out) }
}

/// Record that the data of file `ino` at `[pos, pos + len)` has landed at
/// device byte `addr`, with `size` the file's length in the page cache. The
/// inode's attributes afterwards go to `out`. On failure the blocks held for
/// it are let go and the file keeps what it had.
///
/// # Safety
/// `engine` is open and `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_written(
    engine: *const Engine,
    ino: u64,
    pos: u64,
    len: u64,
    addr: u64,
    size: u64,
    out: *mut InodeAttr,
) -> i32 {
    // SAFETY: per the contract above.
    unsafe { reply((*engine).written(ino, pos, len, addr, size), out) }
}

/// Let go of blocks held for a write that failed or was never made.
///
/// # Safety
/// `engine` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_release(engine: *const Engine, addr: u64, len: u64) {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    let bs = engine.block_size;
    engine.session.release(addr / bs, len.div_ceil(bs));
}

/// Let go of unused blocks from a speculative writeback mapping, optionally
/// restoring their logical range to the session's promised reservations under
/// the same write lock.
///
/// # Safety
/// `engine` is open.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_release_unused(
    engine: *const Engine,
    ino: u64,
    pos: u64,
    addr: u64,
    len: u64,
    restore_promised: bool,
) {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    let bs = engine.block_size;
    engine
        .session
        .release_unused(ino, pos / bs, addr / bs, len.div_ceil(bs), restore_promised);
}

/// `fallocate(2)` on file `ino` at `time`, whose page cache holds nothing
/// dirty in the range. Its attributes afterwards go to `out`.
///
/// # Safety
/// `engine` is open and `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_fallocate(
    engine: *const Engine,
    ino: u64,
    mode: u32,
    pos: u64,
    len: u64,
    time: Time,
    out: *mut InodeAttr,
) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    let r = time
        .stamp()
        .and_then(|time| engine.fallocate(ino, mode, pos, len, time));
    // SAFETY: per the contract above.
    unsafe { reply(r, out) }
}

/// Share whole blocks of `src` with `dst`, as FICLONERANGE asks. Returns how
/// many bytes were shared, with what `dst` has then in `out`, or a negative
/// errno: -EOPNOTSUPP when they cannot be and should be copied instead.
///
/// # Safety
/// `engine` is open and `out` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_clone(
    engine: *const Engine,
    src: u64,
    src_pos: u64,
    dst: u64,
    dst_pos: u64,
    len: u64,
    time: Time,
    out: *mut InodeAttr,
) -> i64 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    let r = time
        .stamp()
        .and_then(|time| engine.clone((src, src_pos), (dst, dst_pos), len, time))
        .and_then(|(n, attr)| Ok((i64::try_from(n).map_err(|_| Errno::OVERFLOW)?, attr)));
    match r {
        Ok((n, attr)) => {
            // SAFETY: per the contract above.
            unsafe { out.write(attr) };
            n
        }
        Err(e) => i64::from(status(Err(e))),
    }
}
