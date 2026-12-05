// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Serving APFS through the FUSE protocol.

use std::fs::File;
use std::io;

use apfuse_core::jrec::{dt, ino};
use apfuse_core::xfield::ApfsDevice;
use apfuse_fs::dir::Cookie;
use apfuse_fs::file::Extent;
use apfuse_fs::inode::{Inode, Stat};
use apfuse_fs::ops::Rename;
use apfuse_fs::session::Edit;
use apfuse_fs::volume::{Reader, View};

use crate::mount::Mount;

use crate::abi::{self, opcode};
use crate::pod;
use crate::session;

/// How long the kernel may trust an attribute or a name.
///
/// Nothing outside this mount can change the volume, and the kernel already
/// invalidates what it changes itself, so the caches never need revalidating;
/// a long timeout removes most upcalls.
const CACHE_SECONDS: u64 = 86_400;

/// Nanoseconds per second, for splitting APFS timestamps.
use apfuse_core::timestamp;

/// FUSE numbers the root 1; APFS numbers it 2.
#[inline]
fn to_fuse_ino(apfs: u64) -> u64 {
    if apfs == ino::ROOT_DIR {
        abi::FUSE_ROOT_ID
    } else {
        apfs
    }
}

#[inline]
fn to_apfs_ino(fuse: u64) -> u64 {
    if fuse == abi::FUSE_ROOT_ID {
        ino::ROOT_DIR
    } else {
        fuse
    }
}

fn attr_of(vol: &Reader<impl View>, inode: &Inode) -> Result<abi::Attr, i32> {
    let stat = vol.stat(inode).map_err(errno)?;
    attr_from(&stat, vol.container().block_size())
}

/// What a reply to an operation that made or linked `id` carries about it.
fn stat_of(vol: &Reader<impl View>, id: u64) -> apfuse_core::Result<Stat> {
    vol.stat(&vol.inode_required(id)?)
}

/// A time as `statx` carries it, from the nanoseconds an inode holds.
fn sx_time(ns: u64) -> abi::SxTime {
    let (sec, nsec) = timestamp::decode(ns);
    abi::SxTime {
        sec,
        nsec,
        reserved: 0,
    }
}

fn attr_from(stat: &Stat, block_size: usize) -> Result<abi::Attr, i32> {
    let (atime, atimensec) = timestamp::decode(stat.atime);
    let (mtime, mtimensec) = timestamp::decode(stat.mtime);
    let (ctime, ctimensec) = timestamp::decode(stat.ctime);
    Ok(abi::Attr {
        ino: to_fuse_ino(stat.id),
        size: stat.size,
        // `st_blocks` counts 512-byte units, and reports what the file
        // occupies rather than its logical length, so a sparse file is honest.
        blocks: stat.allocated.div_ceil(512),
        atime: atime as u64,
        mtime: mtime as u64,
        ctime: ctime as u64,
        atimensec,
        mtimensec,
        ctimensec,
        mode: stat.mode as u32,
        nlink: stat.nlink,
        uid: stat.uid,
        gid: stat.gid,
        rdev: ApfsDevice(stat.rdev).to_linux().ok_or(libc::EOVERFLOW)?,
        blksize: block_size as u32,
        flags: 0,
    })
}

fn entry_from(stat: &Stat, block_size: usize, cache_names: bool) -> Result<abi::EntryOut, i32> {
    Ok(abi::EntryOut {
        nodeid: to_fuse_ino(stat.id),
        generation: 0,
        entry_valid: if cache_names { CACHE_SECONDS } else { 0 },
        attr_valid: CACHE_SECONDS,
        entry_valid_nsec: 0,
        attr_valid_nsec: 0,
        attr: attr_from(stat, block_size)?,
    })
}

fn entry_of(
    vol: &Reader<impl View>,
    inode: &Inode,
    cache_names: bool,
) -> Result<abi::EntryOut, i32> {
    Ok(abi::EntryOut {
        nodeid: to_fuse_ino(inode.id),
        generation: 0,
        entry_valid: if cache_names { CACHE_SECONDS } else { 0 },
        attr_valid: CACHE_SECONDS,
        entry_valid_nsec: 0,
        attr_valid_nsec: 0,
        attr: attr_of(vol, inode)?,
    })
}

/// Map a driver error onto the errno the kernel expects.
fn errno(e: apfuse_core::Error) -> i32 {
    use apfuse_core::Error::*;
    match e {
        NoMapping { .. } | NotFound => libc::ENOENT,
        NoAttribute => libc::ENODATA,
        Unsupported { .. } => libc::EOPNOTSUPP,
        NeedsKey => libc::EACCES,
        Io => libc::EIO,
        Exists => libc::EEXIST,
        NotEmpty => libc::ENOTEMPTY,
        NotDir => libc::ENOTDIR,
        IsDir => libc::EISDIR,
        NotPermitted => libc::EPERM,
        NoSpace => libc::ENOSPC,
        QuotaExceeded => libc::EDQUOT,
        ReadOnly => libc::EROFS,
        FileName(apfuse_core::directory::NameError::TooLong) => libc::ENAMETOOLONG,
        FileName(apfuse_core::directory::NameError::InvalidEncoding) => libc::EILSEQ,
        FileName(apfuse_core::directory::NameError::InvalidComponent) | Invalid(_) => libc::EINVAL,
        _ => libc::EIO,
    }
}

/// A worker's memory of the files it has recently read.
///
/// With `FUSE_NO_OPEN_SUPPORT` the kernel sends no open, so there is no handle
/// to hang per-file state on and every read would otherwise re-walk the tree
/// for the inode and its extents. A small direct-mapped table per worker gets
/// that back without any locking: a tree of small files is read one file at a
/// time, so even a few entries hit almost always.
pub struct OpenFiles {
    slots: Box<[Option<Cached>]>,
    mask: usize,
    /// The state the entries came from. Every operation publishes a new one
    /// and everything cached from the old is stale.
    generation: u64,
}

struct Cached {
    ino: u64,
    file: apfuse_fs::inode::OpenFile,
}

impl OpenFiles {
    pub fn new(entries: usize) -> Self {
        let n = entries.next_power_of_two();
        Self {
            slots: (0..n).map(|_| None).collect(),
            mask: n - 1,
            generation: u64::MAX,
        }
    }

    fn get<'a>(
        &'a mut self,
        vol: &Reader<impl View>,
        generation: u64,
        ino: u64,
    ) -> Result<&'a mut Cached, i32> {
        if self.generation != generation {
            self.slots.iter_mut().for_each(|s| *s = None);
            self.generation = generation;
        }
        let i = (ino as usize).wrapping_mul(0x9E37_79B9) & self.mask;
        if self.slots[i].as_ref().is_none_or(|c| c.ino != ino) {
            let file = vol.open_file(ino).map_err(errno)?.ok_or(libc::ENOENT)?;
            self.slots[i] = Some(Cached { ino, file });
        }
        Ok(self.slots[i].as_mut().expect("just populated"))
    }
}

/// Per-opcode request counts and service time.
///
/// A FUSE filesystem's cost is dominated by how many round trips it takes to
/// answer a workload, not by what each one computes, so the first question
/// about any slow workload is which opcode it is spending its requests on.
pub struct Stats {
    pub enabled: bool,
    counts: [std::sync::atomic::AtomicU64; 64],
    nanos: [std::sync::atomic::AtomicU64; 64],
    bytes: std::sync::atomic::AtomicU64,
}

impl Stats {
    pub fn new(enabled: bool) -> Self {
        Self {
            enabled,
            counts: std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0)),
            nanos: std::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0)),
            bytes: std::sync::atomic::AtomicU64::new(0),
        }
    }

    #[inline]
    pub fn record(&self, opcode: u32, elapsed: std::time::Duration, bytes: usize) {
        use std::sync::atomic::Ordering::Relaxed;
        let i = (opcode as usize).min(63);
        self.counts[i].fetch_add(1, Relaxed);
        self.nanos[i].fetch_add(elapsed.as_nanos() as u64, Relaxed);
        self.bytes.fetch_add(bytes as u64, Relaxed);
    }

    /// Write the histogram out, busiest opcode first.
    pub fn report(&self, out: &mut impl std::io::Write) -> io::Result<()> {
        use std::sync::atomic::Ordering::Relaxed;
        if !self.enabled {
            return Ok(());
        }
        let mut rows: Vec<(usize, u64, u64)> = (0..64)
            .map(|i| (i, self.counts[i].load(Relaxed), self.nanos[i].load(Relaxed)))
            .filter(|&(_, n, _)| n > 0)
            .collect();
        rows.sort_by_key(|&(_, n, _)| std::cmp::Reverse(n));
        writeln!(
            out,
            "{:<16} {:>10} {:>12} {:>10}",
            "opcode", "requests", "total ms", "us each"
        )?;
        for (op, n, ns) in rows {
            writeln!(
                out,
                "{:<16} {n:>10} {:>12.1} {:>10.2}",
                opcode::name(op as u32),
                ns as f64 / 1e6,
                ns as f64 / n as f64 / 1e3,
            )?;
        }
        writeln!(out, "payload bytes: {}", self.bytes.load(Relaxed))
    }
}

/// What the kernel and this server agreed on at initialisation.
///
/// The exchange happens on whichever worker picks it up, so the outcome is
/// shared: every worker has to answer consistently afterwards.
#[derive(Default)]
pub struct Negotiated {
    flags: std::sync::atomic::AtomicU64,
    /// Whether the mount asked for its requests on a ring, and whether the
    /// kernel agreed once it said what it supports.
    wanted: std::sync::atomic::AtomicBool,
    /// Set only after the `FUSE_INIT` reply has been written to `/dev/fuse`,
    /// so ring workers do not race `CMD_REGISTER` ahead of the kernel's
    /// `process_init_reply`.
    ring_ready: std::sync::atomic::AtomicBool,
}

impl Negotiated {
    #[inline]
    fn has(&self, flag: u32) -> bool {
        self.flags.load(std::sync::atomic::Ordering::Acquire) & u64::from(flag) != 0
    }

    fn has_extended(&self, flag: u32) -> bool {
        self.flags.load(std::sync::atomic::Ordering::Acquire) & (u64::from(flag) << 32) != 0
    }

    fn set(&self, flags: u32, extended: u32) {
        self.flags.store(
            u64::from(flags) | (u64::from(extended) << 32),
            std::sync::atomic::Ordering::Release,
        );
    }

    fn mark_init_sent(&self) {
        if self.has_extended(abi::OVER_IO_URING_2) {
            self.ring_ready
                .store(true, std::sync::atomic::Ordering::Release);
        }
    }

    fn file_open_flags(&self, flags: u32) -> u32 {
        if flags as i32 & libc::O_ACCMODE != libc::O_RDONLY
            && self.has_extended(abi::DIRECT_IO_ALLOW_MMAP_2)
        {
            abi::open_flag::DIRECT_IO
        } else {
            abi::open_flag::KEEP_CACHE
        }
    }

    /// Whether the mount was told to carry requests on a ring.
    pub fn want_ring(&self) {
        self.wanted
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn wants_ring(&self) -> bool {
        self.wanted.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether the kernel agreed to it and the `FUSE_INIT` reply has been sent.
    pub fn ring_agreed(&self) -> bool {
        self.ring_ready.load(std::sync::atomic::Ordering::Acquire)
    }
}

/// Serve requests until the connection closes.
///
/// Workers share one `Volume`, so they also share its object map cache; a
/// volume per thread would give each its own and lose most of the hits.
pub fn serve(dev: &File, mount: &Mount, agreed: &Negotiated, stats: &Stats) -> io::Result<()> {
    let mut buf = vec![0u8; session::buffer_len()];
    let mut reply = Vec::with_capacity(session::buffer_len());
    let mut data = vec![0u8; session::max_write()];
    let mut open_files = OpenFiles::new(256);

    while let Some(n) = session::recv(dev, &mut buf)? {
        if n < abi::IN_HEADER_LEN {
            continue;
        }
        let Some(hdr) = session::header(&buf) else {
            continue;
        };
        // The header's length must not be trusted over what was actually read.
        let end = (hdr.len as usize).clamp(abi::IN_HEADER_LEN, n);
        // From protocol 7.38 a request may carry extensions after its body —
        // a security context, a list of supplementary groups. None are asked
        // for here, but the length is honoured rather than assumed, so that
        // what each handler parses is its own arguments and nothing else.
        let end = end
            .saturating_sub(hdr.total_extlen as usize * 8)
            .max(abi::IN_HEADER_LEN);
        let body = &buf[abi::IN_HEADER_LEN..end];
        reply.clear();

        let started = stats.enabled.then(std::time::Instant::now);
        let outcome = match dispatch(
            mount,
            agreed,
            &mut open_files,
            &hdr,
            body,
            &mut reply,
            &mut data,
        ) {
            Ok(Handled::None) => Ok(()),
            Ok(Handled::Data(n)) => session::send(dev, hdr.unique, 0, &data[..n], &[]),
            Ok(Handled::Ok) => {
                let res = session::send(dev, hdr.unique, 0, &reply, &[]);
                if res.is_ok() && hdr.opcode == opcode::INIT {
                    agreed.mark_init_sent();
                }
                res
            }
            Err(e) => session::send_error(dev, hdr.unique, e),
        };
        if let Some(t) = started {
            stats.record(hdr.opcode, t.elapsed(), reply.len());
        }
        // A reply the kernel refuses is one request going wrong, not a reason
        // to abandon the mount; only a severed connection ends the loop.
        if let Err(e) = outcome
            && matches!(e.raw_os_error(), Some(libc::ENODEV))
        {
            return Ok(());
        }
    }
    Ok(())
}

pub enum Handled {
    /// `reply` holds the response body.
    Ok,
    /// The handler filled the data buffer, and this is how much of it.
    Data(usize),
    /// The request expects no reply at all.
    None,
}

/// Serve one request that arrived on a ring rather than on the device.
///
/// The same dispatcher either way: only how the request got here and where
/// its answer goes are different.
#[allow(
    clippy::too_many_arguments,
    reason = "one dispatcher, all of its state"
)]
pub fn dispatch_ring(
    mount: &Mount,
    agreed: &Negotiated,
    open_files: &mut OpenFiles,
    hdr: &abi::InHeader,
    body: &[u8],
    reply: &mut Vec<u8>,
    data: &mut [u8],
) -> Result<Handled, i32> {
    dispatch(mount, agreed, open_files, hdr, body, reply, data)
}

#[allow(
    clippy::too_many_arguments,
    reason = "one dispatcher, all of its state"
)]
fn dispatch(
    mount: &Mount,
    agreed: &Negotiated,
    open_files: &mut OpenFiles,
    hdr: &abi::InHeader,
    body: &[u8],
    reply: &mut Vec<u8>,
    data: &mut [u8],
) -> Result<Handled, i32> {
    let nodeid = to_apfs_ino(hdr.nodeid);
    if is_write(hdr.opcode) {
        return dispatch_write(mount, agreed, hdr, body, reply);
    }
    // Before the read view is taken: taking away a file the kernel has
    // finished with needs the write side, and the lock is not reentrant.
    if matches!(hdr.opcode, opcode::FORGET | opcode::BATCH_FORGET) {
        if hdr.opcode == opcode::FORGET {
            // The kernel is done with this inode. If its last name went while
            // the kernel still had it, this is when what is left of it goes.
            mount.forget(
                nodeid,
                pod::read::<abi::ForgetIn>(body)
                    .ok_or(libc::EINVAL)?
                    .nlookup,
            );
        } else {
            let count = pod::read::<abi::BatchForgetIn>(body).map_or(0, |b| b.count) as usize;
            let mut at = size_of::<abi::BatchForgetIn>();
            for _ in 0..count {
                let Some(one) = body.get(at..).and_then(pod::read::<abi::ForgetOne>) else {
                    break;
                };
                mount.forget(to_apfs_ino(one.nodeid), one.nlookup);
                at += size_of::<abi::ForgetOne>();
            }
        }
        return Ok(Handled::None);
    }
    // Namespaces APFS does not use are answered without looking at the volume
    // at all; tools ask about them constantly.
    if hdr.opcode == opcode::GETXATTR {
        use apfuse_fs::xattr::Visibility;
        let name = trim_nul(body.get(8..).ok_or(libc::EINVAL)?);
        match apfuse_fs::xattr::visibility(name) {
            Visibility::Hidden => return Err(libc::ENODATA),
            Visibility::Denied => return Err(libc::EPERM),
            Visibility::Public => {}
        }
    }
    let held = mount.session.read();
    let vol = &held.volume();

    match hdr.opcode {
        opcode::INIT => {
            let init: abi::InitIn = pod::read(body).ok_or(libc::EINVAL)?;
            if init.major != abi::FUSE_KERNEL_VERSION {
                return Err(libc::EPROTO);
            }
            // From 7.36 the kernel offers a second word of flags after the
            // first four fields. Nothing above bit thirty-two is asked for
            // yet, but what it offered is read rather than guessed at, so the
            // reply says no to things it actually named.
            let offered2: u32 = if init.minor >= 36 && init.flags & abi::INIT_EXT != 0 {
                body.get(16..20)
                    .and_then(|b| b.try_into().ok())
                    .map_or(0, u32::from_ne_bytes)
            } else {
                0
            };
            let mut flags = abi::init_flag::ASYNC_READ
                | abi::init_flag::BIG_WRITES
                | abi::init_flag::DONT_MASK
                | abi::init_flag::AUTO_INVAL_DATA
                | abi::init_flag::PARALLEL_DIROPS
                | abi::init_flag::CACHE_SYMLINKS
                | abi::init_flag::MAX_PAGES
                | abi::init_flag::ASYNC_DIO;
            // Readdirplus saves a lookup per entry, and the kernel is not
            // asked to guess when it is worth it: `ls -lR` over a tree the
            // kernel has not seen sends eighteen thousand lookups when it
            // guesses wrong, against sixteen hundred readdirs when it does
            // not have to.
            if init.flags & abi::init_flag::DO_READDIRPLUS != 0 {
                flags |= abi::init_flag::DO_READDIRPLUS;
            }
            // There is no per-open state to keep, so let the kernel stop
            // sending open and release. Over a tree of small files that is two
            // fewer round trips each, which is most of what reading one costs.
            flags |= abi::init_flag::NO_OPEN_SUPPORT | abi::init_flag::NO_OPENDIR_SUPPORT;
            // A writeback cache is deliberately not asked for. It would let
            // the kernel coalesce small writes, but it also makes the kernel
            // flush timestamps through `setattr` after every file and costs
            // read-heavy workloads three to four times their runtime — and
            // writing data straight to the device already made large writes
            // cheap without it.
            // The kernel otherwise reads `security.capability` before every
            // write to decide whether to clear a set-user-ID bit, which is a
            // round trip per file written. Version two of this says the
            // filesystem does that itself, and it does — see `drop_setid`.
            flags |= abi::init_flag::HANDLE_KILLPRIV_V2;
            // Carrying requests on an io_uring is asked for here and set up
            // once the connection is initialised. The second word of flags is
            // only read when the first says it is there.
            let mut flags2 = 0;
            if agreed.wants_ring() && offered2 & abi::OVER_IO_URING_2 != 0 {
                flags |= abi::INIT_EXT;
                flags2 |= abi::OVER_IO_URING_2;
            }

            // A cached write-through WRITE has already copied the caller's
            // bytes into kernel folios by the time we can return EDQUOT.
            // Negotiate direct writable handles on space-limited volumes when shared
            // mmap is also supported. Read-only handles retain the page cache.
            if mount.policy_writes
                && offered2 & abi::DIRECT_IO_ALLOW_MMAP_2 != 0
            {
                flags &= !abi::init_flag::NO_OPEN_SUPPORT;
                flags |= abi::INIT_EXT;
                flags2 |= abi::DIRECT_IO_ALLOW_MMAP_2;
            }

            // Only what the kernel offered: a flag it did not name means
            // nothing to it, and answering with one is a protocol error even
            // where it is harmless.
            flags &= init.flags;
            let out = abi::InitOut {
                major: abi::FUSE_KERNEL_VERSION,
                minor: abi::FUSE_KERNEL_MINOR_VERSION.min(init.minor),
                max_readahead: init.max_readahead,
                flags: flags & init.flags,
                max_background: 64,
                congestion_threshold: 48,
                max_write: session::max_write() as u32,
                time_gran: 1,
                max_pages: session::max_pages() as u16,
                map_alignment: 0,
                flags2,
                unused: [0; 7],
            };
            agreed.set(out.flags, out.flags2);
            pod::push(reply, &out);
            Ok(Handled::Ok)
        }

        opcode::DESTROY => Ok(Handled::Ok),
        opcode::INTERRUPT => Ok(Handled::None),

        opcode::LOOKUP => {
            let name = trim_nul(body);
            let Some(entry) = vol.lookup(nodeid, name).map_err(errno)? else {
                // A name that is not there is worth saying so about: the
                // kernel caches the answer and stops asking, which is most of
                // what a build tool's failed probes cost.
                pod::push(
                    reply,
                    &abi::EntryOut {
                        nodeid: 0,
                        generation: 0,
                        entry_valid: if mount.cache_names { CACHE_SECONDS } else { 0 },
                        attr_valid: CACHE_SECONDS,
                        entry_valid_nsec: 0,
                        attr_valid_nsec: 0,
                        attr: abi::Attr::default(),
                    },
                );
                return Ok(Handled::Ok);
            };
            let inode = vol
                .inode(entry.file_id())
                .map_err(errno)?
                .ok_or(libc::ENOENT)?;
            let entry = entry_of(vol, &inode, mount.cache_names)?;
            mount.remember(inode.id);
            pod::push(reply, &entry);
            Ok(Handled::Ok)
        }

        opcode::GETATTR => {
            let inode = vol.inode(nodeid).map_err(errno)?.ok_or(libc::ENOENT)?;
            let out = abi::AttrOut {
                attr_valid: CACHE_SECONDS,
                attr_valid_nsec: 0,
                dummy: 0,
                attr: attr_of(vol, &inode)?,
            };
            pod::push(reply, &out);
            Ok(Handled::Ok)
        }

        opcode::STATX => {
            // `fuse_attr` carries three times and no more, so a caller asking
            // when a file was made gets nothing back through `getattr`. macOS
            // records that in every inode and this driver keeps it; from
            // protocol 7.39 there is somewhere to put it.
            let _req: abi::StatxIn = pod::read(body).ok_or(libc::EINVAL)?;
            let inode = vol.inode(nodeid).map_err(errno)?.ok_or(libc::ENOENT)?;
            let stat = vol.stat(&inode).map_err(errno)?;
            ApfsDevice(stat.rdev).to_linux().ok_or(libc::EOVERFLOW)?;
            let out = abi::StatxOut {
                attr_valid: CACHE_SECONDS,
                attr_valid_nsec: 0,
                flags: 0,
                spare: [0; 2],
                stat: abi::Statx {
                    mask: abi::statx::BASIC_STATS | abi::statx::BTIME,
                    blksize: vol.container().block_size() as u32,
                    attributes: 0,
                    nlink: stat.nlink,
                    uid: stat.uid,
                    gid: stat.gid,
                    mode: stat.mode,
                    spare0: 0,
                    ino: to_fuse_ino(stat.id),
                    size: stat.size,
                    blocks: stat.allocated.div_ceil(512),
                    attributes_mask: 0,
                    atime: sx_time(stat.atime),
                    btime: sx_time(stat.crtime),
                    ctime: sx_time(stat.ctime),
                    mtime: sx_time(stat.mtime),
                    rdev_major: ApfsDevice(stat.rdev).major(),
                    rdev_minor: ApfsDevice(stat.rdev).minor(),
                    dev_major: 0,
                    dev_minor: 0,
                    spare2: [0; 14],
                },
            };
            pod::push(reply, &out);
            Ok(Handled::Ok)
        }

        opcode::READLINK => {
            let target = vol.readlink(nodeid).map_err(errno)?.ok_or(libc::EINVAL)?;
            // The kernel reads a link into one page and refuses anything that
            // does not fit, which would otherwise fail the whole reply.
            if target.len() >= session::page_size() {
                return Err(libc::ENAMETOOLONG);
            }
            reply.extend_from_slice(&target);
            Ok(Handled::Ok)
        }

        // Answering ENOSYS is what tells the kernel to stop asking. It only
        // does so when it advertised support for going without.
        opcode::OPEN if agreed.has(abi::init_flag::NO_OPEN_SUPPORT) => Err(libc::ENOSYS),
        opcode::OPENDIR if agreed.has(abi::init_flag::NO_OPENDIR_SUPPORT) => Err(libc::ENOSYS),

        opcode::OPEN => {
            let arg: abi::OpenIn = pod::read(body).ok_or(libc::EINVAL)?;
            let out = abi::OpenOut {
                fh: 0,
                open_flags: agreed.file_open_flags(arg.flags),
                backing_id: 0,
            };
            pod::push(reply, &out);
            Ok(Handled::Ok)
        }

        opcode::OPENDIR => {
            let out = abi::OpenOut {
                fh: 0,
                open_flags: abi::open_flag::CACHE_DIR,
                backing_id: 0,
            };
            pod::push(reply, &out);
            Ok(Handled::Ok)
        }

        // Nothing is buffered on a read-only volume, and answering ENOSYS is
        // what stops the kernel sending flush on every close.
        opcode::FLUSH => Err(libc::ENOSYS),

        opcode::RELEASE | opcode::RELEASEDIR => Ok(Handled::Ok),

        opcode::ACCESS => Ok(Handled::Ok),

        opcode::READ => {
            let req: abi::ReadIn = pod::read(body).ok_or(libc::EINVAL)?;
            let cached = open_files.get(vol, held.generation(), nodeid)?;
            let want = (req.size as usize).min(data.len());
            let n = match cached.file.compressed {
                Some(c) => vol
                    .read_compressed_with(
                        &cached.file.inode,
                        &c,
                        &mut cached.file.pieces,
                        req.offset,
                        &mut data[..want],
                    )
                    .map_err(errno)?,
                None => vol
                    .read_mapped_stream(
                        cached.file.inode.val().private_id,
                        &cached.file.extents,
                        cached.file.size,
                        req.offset,
                        &mut data[..want],
                    )
                    .map_err(errno)?,
            };
            Ok(Handled::Data(n))
        }

        opcode::LSEEK => {
            let req: abi::LseekIn = pod::read(body).ok_or(libc::EINVAL)?;
            let want_data = match req.whence {
                abi::seek::DATA => true,
                abi::seek::HOLE => false,
                // Everything else the kernel works out for itself.
                _ => return Err(libc::ENOSYS),
            };
            let cached = open_files.get(vol, held.generation(), nodeid)?;
            // The length the file reads as, which for a compressed one is not
            // its data stream's: answering from that would say every offset is
            // past the end, and a caller that asks where the data starts and
            // is told there is none writes out a file of zeros.
            let size = cached
                .file
                .compressed
                .as_ref()
                .map_or(cached.file.size, |c| c.size);
            if req.offset >= size {
                return Err(libc::ENXIO);
            }
            let at = match cached.file.compressed {
                // Every byte of a compressed file is data: the bytes are held
                // somewhere the extent map is not, and there is no hole in it.
                Some(_) if want_data => Some(req.offset),
                Some(_) => Some(size),
                None => seek_in(&cached.file.extents, size, req.offset, want_data),
            };
            let offset = at.ok_or(libc::ENXIO)?;
            pod::push(reply, &abi::LseekOut { offset });
            Ok(Handled::Ok)
        }

        opcode::READDIR | opcode::READDIRPLUS => {
            let req: abi::ReadIn = pod::read(body).ok_or(libc::EINVAL)?;
            let plus = hdr.opcode == opcode::READDIRPLUS;
            read_dir(
                vol,
                nodeid,
                req.offset,
                req.size as usize,
                plus,
                mount,
                reply,
            )?;
            Ok(Handled::Ok)
        }

        opcode::GETXATTR => {
            let req: abi::GetxattrIn = pod::read(body).ok_or(libc::EINVAL)?;
            let name = trim_nul(&body[8..]);
            // Answer a size probe, and refuse an undersized buffer, from the
            // record alone: reading a resource fork to say how long it is
            // would move megabytes to produce eight bytes.
            if apfuse_fs::decmpfs::holds_contents(name)
                && vol.is_compressed(nodeid).map_err(errno)?
            {
                return Err(libc::ENODATA);
            }
            let attr = vol
                .xattr(nodeid, name)
                .map_err(errno)?
                .ok_or(libc::ENODATA)?;
            let len = checked_xattr_len(attr.len())?;
            if req.size == 0 {
                pod::push(
                    reply,
                    &abi::GetxattrOut {
                        size: len,
                        padding: 0,
                    },
                );
                return Ok(Handled::Ok);
            }
            if u64::from(len) > req.size as u64 {
                return Err(libc::ERANGE);
            }
            if !vol.xattr_read(nodeid, name, reply).map_err(errno)? {
                return Err(libc::ENODATA);
            }
            Ok(Handled::Ok)
        }

        opcode::LISTXATTR => {
            let req: abi::GetxattrIn = pod::read(body).ok_or(libc::EINVAL)?;
            // Built straight into the reply buffer. `ls -l` asks this of every
            // file it lists, so the handler is on the hot path for any
            // directory listing and must not allocate.
            vol.xattr_list(nodeid, |n| {
                reply.extend_from_slice(n);
                reply.push(0);
                true
            })
            .map_err(errno)?;
            let len = reply.len();
            if req.size == 0 {
                reply.clear();
                pod::push(
                    reply,
                    &abi::GetxattrOut {
                        size: len as u32,
                        padding: 0,
                    },
                );
            } else if len > req.size as usize {
                return Err(libc::ERANGE);
            }
            Ok(Handled::Ok)
        }

        opcode::STATFS => {
            let space = held.statfs().map_err(errno)?;
            let out = abi::Kstatfs {
                blocks: space.blocks,
                bfree: space.free,
                bavail: space.available,
                files: space.files,
                ffree: 0,
                bsize: space.block_size,
                namelen: 255,
                frsize: space.block_size,
                padding: 0,
                spare: [0; 6],
            };
            pod::push(reply, &out);
            Ok(Handled::Ok)
        }

        _ => Err(libc::ENOSYS),
    }
}

/// Where the next stretch of data, or the next hole, begins at or after `from`.
///
/// A record with no blocks under it is a hole, and so is a stretch of the file
/// no record covers at all. Every file ends in a hole, which is why looking for
/// one always has an answer and looking for data does not.
fn seek_in(extents: &[Extent], size: u64, from: u64, want_data: bool) -> Option<u64> {
    let mut at = from;
    let start = extents.partition_point(|e| e.end() <= from);
    for e in &extents[start..] {
        if at >= size {
            break;
        }
        if e.logical > at {
            if !want_data {
                return Some(at);
            }
            at = e.logical;
            if at >= size {
                break;
            }
        }
        if e.is_hole() != want_data {
            return Some(at);
        }
        at = e.end();
    }
    match (at < size, want_data) {
        // Nothing covers the rest of the file, so the rest of it is a hole.
        (true, false) => Some(at),
        (true, true) => None,
        (false, true) => None,
        (false, false) => Some(size),
    }
}

/// Whether an opcode changes the volume, and so must take the write side.
fn is_write(opcode: u32) -> bool {
    matches!(
        opcode,
        opcode::MKNOD
            | opcode::MKDIR
            | opcode::CREATE
            | opcode::SYMLINK
            | opcode::LINK
            | opcode::UNLINK
            | opcode::RMDIR
            | opcode::RENAME
            | opcode::RENAME2
            | opcode::WRITE
            | opcode::SETATTR
            | opcode::FALLOCATE
            | opcode::SETXATTR
            | opcode::REMOVEXATTR
            | opcode::FSYNC
            | opcode::FSYNCDIR
            | opcode::SYNCFS
            | opcode::COPY_FILE_RANGE
    )
}

/// Everything that changes the volume.
///
/// These take the mount's write side, so none of them may hold a read view.
fn dispatch_write(
    mount: &Mount,
    agreed: &Negotiated,
    hdr: &abi::InHeader,
    body: &[u8],
    reply: &mut Vec<u8>,
) -> Result<Handled, i32> {
    let nodeid = to_apfs_ino(hdr.nodeid);
    match hdr.opcode {
        opcode::MKNOD => {
            let arg: abi::MknodIn = pod::read(body).ok_or(libc::EINVAL)?;
            let name = trim_nul(body.get(16..).ok_or(libc::EINVAL)?);
            let rdev = if matches!(arg.mode & libc::S_IFMT, libc::S_IFCHR | libc::S_IFBLK) {
                ApfsDevice::from_linux(arg.rdev).ok_or(libc::EOVERFLOW)?.0
            } else {
                0
            };
            let attrs = new_file(arg.mode, arg.umask, rdev, hdr);
            let stat = mount
                .change(Edit::Namespace, |w, txn| {
                    let id = w.create(txn, nodeid, name, attrs)?;
                    stat_of(&w.reader(txn), id)
                })
                .map_err(errno)?;
            mount.remember(stat.id);
            pod::push(
                reply,
                &entry_from(&stat, mount.session.block_size(), mount.cache_names)?,
            );
            Ok(Handled::Ok)
        }

        opcode::MKDIR => {
            let arg: abi::MkdirIn = pod::read(body).ok_or(libc::EINVAL)?;
            let name = trim_nul(body.get(8..).ok_or(libc::EINVAL)?);
            let attrs = new_file(0o040000 | (arg.mode & 0o7777), arg.umask, 0, hdr);
            let stat = mount
                .change(Edit::Namespace, |w, txn| {
                    let id = w.create(txn, nodeid, name, attrs)?;
                    stat_of(&w.reader(txn), id)
                })
                .map_err(errno)?;
            mount.remember(stat.id);
            pod::push(
                reply,
                &entry_from(&stat, mount.session.block_size(), mount.cache_names)?,
            );
            Ok(Handled::Ok)
        }

        opcode::CREATE => {
            let arg: abi::CreateIn = pod::read(body).ok_or(libc::EINVAL)?;
            let name = trim_nul(body.get(16..).ok_or(libc::EINVAL)?);
            let attrs = new_file(0o100000 | (arg.mode & 0o7777), arg.umask, 0, hdr);
            let stat = mount
                .change(Edit::Namespace, |w, txn| {
                    let id = w.create(txn, nodeid, name, attrs)?;
                    stat_of(&w.reader(txn), id)
                })
                .map_err(errno)?;
            mount.remember(stat.id);
            pod::push(
                reply,
                &entry_from(&stat, mount.session.block_size(), mount.cache_names)?,
            );
            pod::push(
                reply,
                &abi::OpenOut {
                    fh: 0,
                    open_flags: agreed.file_open_flags(arg.flags),
                    backing_id: 0,
                },
            );
            Ok(Handled::Ok)
        }

        opcode::SYMLINK => {
            let (name, target) = two_names(body).ok_or(libc::EINVAL)?;
            let (uid, gid) = (hdr.uid, hdr.gid);
            let stat = mount
                .change(Edit::Namespace, |w, txn| {
                    let file = apfuse_fs::ops::NewFile {
                        mode: 0o777,
                        uid,
                        gid,
                        rdev: 0,
                    };
                    let id = w.symlink(txn, nodeid, name, target, file)?;
                    stat_of(&w.reader(txn), id)
                })
                .map_err(errno)?;
            mount.remember(stat.id);
            pod::push(
                reply,
                &entry_from(&stat, mount.session.block_size(), mount.cache_names)?,
            );
            Ok(Handled::Ok)
        }

        opcode::LINK => {
            let arg: abi::LinkIn = pod::read(body).ok_or(libc::EINVAL)?;
            let name = trim_nul(body.get(8..).ok_or(libc::EINVAL)?);
            let target = to_apfs_ino(arg.oldnodeid);
            let stat = mount
                .change(Edit::Namespace, |w, txn| {
                    w.link(txn, target, nodeid, name)?;
                    stat_of(&w.reader(txn), target)
                })
                .map_err(errno)?;
            mount.remember(stat.id);
            pod::push(
                reply,
                &entry_from(&stat, mount.session.block_size(), mount.cache_names)?,
            );
            Ok(Handled::Ok)
        }

        opcode::UNLINK | opcode::RMDIR => {
            let name = trim_nul(body);
            let want_dir = hdr.opcode == opcode::RMDIR;
            mount
                .change(Edit::Unlink, |w, txn| {
                    // The kernel picked the call from its own cache; check the
                    // record itself so the errno matches what the caller did.
                    match w.lookup(txn, nodeid, name)? {
                        None => return Err(apfuse_core::Error::NotFound),
                        Some((_, ty)) if (ty == apfuse_core::jrec::dt::DIR) != want_dir => {
                            return Err(if want_dir {
                                apfuse_core::Error::NotDir
                            } else {
                                apfuse_core::Error::IsDir
                            });
                        }
                        Some(_) => {}
                    }
                    // A name can go while something still holds the file
                    // open, and reads through that handle have to keep
                    // working. The kernel says when it is done with an inode
                    // by forgetting it, which is when what is left goes.
                    w.unlink_keeping(txn, nodeid, name, !want_dir)
                })
                .map_err(errno)?
                .inspect(|&id| mount.park(id));
            Ok(Handled::Ok)
        }

        opcode::RENAME | opcode::RENAME2 => {
            let (head, flags) = if hdr.opcode == opcode::RENAME {
                let arg: abi::RenameIn = pod::read(body).ok_or(libc::EINVAL)?;
                (arg.newdir, 0)
            } else {
                let arg: abi::Rename2In = pod::read(body).ok_or(libc::EINVAL)?;
                (arg.newdir, arg.flags)
            };
            let how = match flags {
                0 => Rename::Replace,
                abi::rename_flag::NOREPLACE => Rename::NoReplace,
                abi::rename_flag::EXCHANGE => Rename::Exchange,
                _ => return Err(libc::EINVAL),
            };
            let at = if hdr.opcode == opcode::RENAME { 8 } else { 16 };
            let (from, to) = two_names(body.get(at..).ok_or(libc::EINVAL)?).ok_or(libc::EINVAL)?;
            let newdir = to_apfs_ino(head);
            mount
                .change(Edit::Namespace, |w, txn| {
                    w.rename_keeping(txn, nodeid, from, newdir, to, how, true)
                })
                .map_err(errno)?
                .inspect(|&id| mount.park(id));
            Ok(Handled::Ok)
        }

        opcode::WRITE => {
            let arg: abi::WriteIn = pod::read(body).ok_or(libc::EINVAL)?;
            let at = abi::WRITE_IN_LEN;
            let end = at
                .checked_add(arg.size as usize)
                .filter(|&e| e <= body.len())
                .ok_or(libc::EINVAL)?;
            let bytes = &body[at..end];
            let kill = arg.write_flags & abi::write_flag::KILL_SUIDGID != 0;
            let written = mount
                .change(
                    Edit::WriteInode {
                        inode: nodeid,
                        offset: arg.offset,
                        len: bytes.len(),
                    },
                    |w, txn| {
                        // Having agreed to do this rather than be asked, the write
                        // is where it happens.
                        if kill {
                            w.drop_setid(txn, nodeid)?;
                        }
                        w.write_at(txn, nodeid, arg.offset, bytes)
                    },
                )
                .map_err(errno)?;
            pod::push(
                reply,
                &abi::WriteOut {
                    size: written as u32,
                    padding: 0,
                },
            );
            Ok(Handled::Ok)
        }

        opcode::SETATTR => {
            let arg: abi::SetattrIn = pod::read(body).ok_or(libc::EINVAL)?;
            let now = apfuse_fs::ops::now();
            let stamp = |secs: u64, nsecs: u32| {
                if nsecs >= timestamp::NANOS_PER_SECOND {
                    return Err(libc::EINVAL);
                }
                Ok(timestamp::encode(secs as i64, nsecs))
            };
            let set = apfuse_fs::ops::SetAttr {
                mode: (arg.valid & abi::fattr::MODE != 0).then_some(arg.mode as u16),
                uid: (arg.valid & abi::fattr::UID != 0).then_some(arg.uid),
                gid: (arg.valid & abi::fattr::GID != 0).then_some(arg.gid),
                bsd_flags: None,
                atime: if arg.valid & abi::fattr::ATIME_NOW != 0 {
                    Some(now)
                } else {
                    (arg.valid & abi::fattr::ATIME != 0)
                        .then(|| stamp(arg.atime, arg.atimensec))
                        .transpose()?
                },
                mtime: if arg.valid & abi::fattr::MTIME_NOW != 0 {
                    Some(now)
                } else {
                    (arg.valid & abi::fattr::MTIME != 0)
                        .then(|| stamp(arg.mtime, arg.mtimensec))
                        .transpose()?
                },
                ctime: (arg.valid & abi::fattr::CTIME != 0)
                    .then(|| stamp(arg.ctime, arg.ctimensec))
                    .transpose()?,
                crtime: None,
            };
            let size = (arg.valid & abi::fattr::SIZE != 0).then_some(arg.size);
            let kill = arg.valid & abi::fattr::KILL_SUIDGID != 0;
            let stat = loop {
                if let Some(stat) = mount
                    .change(
                        size.map_or(Edit::Metadata, |size| Edit::SetSize {
                            inode: nodeid,
                            size,
                        }),
                        |w, txn| {
                            if let Some(size) = size
                                && !w.truncate_batch(txn, nodeid, size)?
                            {
                                return Ok(None);
                            }
                            if kill {
                                w.drop_setid(txn, nodeid)?;
                            }
                            w.setattr(txn, nodeid, &set).map(Some)
                        },
                    )
                    .map_err(errno)?
                {
                    break stat;
                }
            };
            pod::push(
                reply,
                &abi::AttrOut {
                    attr_valid: CACHE_SECONDS,
                    attr_valid_nsec: 0,
                    dummy: 0,
                    attr: attr_from(&stat, mount.session.block_size())?,
                },
            );
            Ok(Handled::Ok)
        }

        opcode::FALLOCATE => {
            use abi::falloc;

            let arg: abi::FallocateIn = pod::read(body).ok_or(libc::EINVAL)?;
            const KNOWN: u32 = falloc::KEEP_SIZE | falloc::PUNCH_HOLE | falloc::ZERO_RANGE;
            if arg.mode & !KNOWN != 0 {
                return Err(libc::EOPNOTSUPP);
            }
            // Punching keeps the length by definition, and the two ways of
            // clearing a range are not one operation.
            let punch = arg.mode & falloc::PUNCH_HOLE != 0;
            let zero = arg.mode & falloc::ZERO_RANGE != 0;
            if punch && (zero || arg.mode & falloc::KEEP_SIZE == 0) {
                return Err(libc::EINVAL);
            }
            let end = arg.offset.checked_add(arg.length).ok_or(libc::EINVAL)?;
            let keep = arg.mode & falloc::KEEP_SIZE != 0;
            // FUSE_FALLOCATE carries no kill flag even when HANDLE_KILLPRIV_V2
            // suppresses setattr's ATTR_KILL_*, so drop setid bits for
            // unprivileged callers here just as WRITE does with KILL_SUIDGID.
            let kill = hdr.uid != 0;
            if punch {
                let mut at = arg.offset;
                while at < end {
                    let first = at == arg.offset;
                    at = mount
                        .change(Edit::Punch { inode: nodeid }, |w, txn| {
                            if kill && first {
                                w.drop_setid(txn, nodeid)?;
                            }
                            w.punch_hole_batch(txn, nodeid, at, end - at)
                        })
                        .map_err(errno)?;
                }
                return Ok(Handled::Ok);
            }
            // Reserving and zeroing both write every block of the range, and
            // the range is whatever the caller asked for. Doing it in one
            // transaction would hold the volume — and the memory for every
            // block of it — for as long as that takes, so it goes a piece at a
            // time and the mount publishes between them.
            const CHUNK: u64 = 64 << 20;
            let mut at = arg.offset;
            while at < end {
                // A quota refusal in a later job must not publish a prefix of
                // this syscall. The writer still streams its data in pieces.
                let n = if mount.quota_limited {
                    end - at
                } else {
                    (end - at).min(CHUNK)
                };
                let first = at == arg.offset;
                let whole = first && n < arg.length;
                let edit = Edit::Fallocate {
                    inode: nodeid,
                    offset: at,
                    len: if whole { arg.length } else { n },
                    keep_size: keep,
                    zero,
                };
                mount
                    .change(edit, |w, txn| {
                        if zero {
                            if whole {
                                w.check_zero_range_space(txn, nodeid, at, arg.length, keep)?;
                            }
                            if kill && first {
                                w.drop_setid(txn, nodeid)?;
                            }
                            w.zero_range(txn, nodeid, at, n, keep)
                        } else {
                            if whole {
                                w.check_allocate_space(txn, nodeid, at, arg.length, keep)?;
                            }
                            if kill && first {
                                w.drop_setid(txn, nodeid)?;
                            }
                            w.allocate(txn, nodeid, at, n, keep)
                        }
                    })
                    .map_err(errno)?;
                at += n;
            }
            Ok(Handled::Ok)
        }

        opcode::SETXATTR => {
            let arg: abi::SetxattrIn = pod::read(body).ok_or(libc::EINVAL)?;
            let rest = body.get(8..).ok_or(libc::EINVAL)?;
            let split = rest.iter().position(|&c| c == 0).ok_or(libc::EINVAL)?;
            let name = &rest[..split];
            let value = rest
                .get(split + 1..split + 1 + arg.size as usize)
                .ok_or(libc::EINVAL)?;
            writable_xattr(name)?;
            let edit = Edit::SetXattr {
                inode: nodeid,
                len: value.len() as u64,
                expands: apfuse_fs::decmpfs::holds_contents(name),
                streamed: apfuse_core::xattr_stream::requires_stream(
                    name,
                    value.len(),
                    apfuse_core::jrec::XATTR_MAX_EMBEDDED_SIZE,
                ),
            };
            mount
                .change(edit, |w, txn| w.set_linux_xattr(txn, nodeid, name, value, arg.flags))
                .map_err(errno)?;
            Ok(Handled::Ok)
        }

        opcode::REMOVEXATTR => {
            let name = trim_nul(body);
            writable_xattr(name)?;
            mount
                .change(Edit::Release, |w, txn| {
                    // Hidden means hidden: macOS reports no such attribute
                    // rather than taking a compressed file's contents away.
                    if apfuse_fs::decmpfs::holds_contents(name)
                        && w.reader(txn).is_compressed(nodeid)?
                    {
                        return Err(apfuse_core::Error::NoAttribute);
                    }
                    w.remove_xattr(txn, nodeid, name)
                })
                .map_err(errno)?;
            Ok(Handled::Ok)
        }

        opcode::COPY_FILE_RANGE => {
            let arg: abi::CopyFileRangeIn = pod::read(body).ok_or(libc::EINVAL)?;
            let to = to_apfs_ino(arg.nodeid_out);
            let bs = mount.session.block_size() as u64;
            // Only whole blocks can be shared; a caller that asked for less
            // than one gets the ordinary copy it would have done anyway.
            let len = arg.len.min(u64::from(u32::MAX)) / bs * bs;
            if len == 0 || !arg.off_in.is_multiple_of(bs) || !arg.off_out.is_multiple_of(bs) {
                return Err(libc::EOPNOTSUPP);
            }
            let shared = mount
                .change(Edit::Data, |w, txn| {
                    w.clone_range_batch(txn, nodeid, arg.off_in, to, arg.off_out, len)
                })
                .map_err(errno)?;
            pod::push(
                reply,
                &abi::WriteOut {
                    size: shared as u32,
                    padding: 0,
                },
            );
            Ok(Handled::Ok)
        }

        opcode::FSYNC | opcode::FSYNCDIR | opcode::SYNCFS => {
            mount.session.sync().map_err(errno)?;
            Ok(Handled::Ok)
        }

        _ => Err(libc::ENOSYS),
    }
}

/// Build a `readdir` or `readdirplus` reply.
///
/// `.` and `..` are synthesised: APFS stores neither, and the kernel expects
/// both. They occupy the first two offsets, so a stored cookie is shifted past
/// them.
fn read_dir(
    vol: &Reader<impl View>,
    dir: u64,
    offset: u64,
    limit: usize,
    plus: bool,
    mount: &Mount,
    reply: &mut Vec<u8>,
) -> Result<(), i32> {
    let inode = vol.inode(dir).map_err(errno)?.ok_or(libc::ENOENT)?;
    let parent = inode.val().parent_id;

    let mut remembered = Vec::new();
    let mut push = |reply: &mut Vec<u8>,
                    name: &[u8],
                    ino: u64,
                    ty: u32,
                    off: u64,
                    entry: Option<&Inode>|
     -> Result<bool, i32> {
        let need = if plus { abi::ENTRY_OUT_LEN } else { 0 } + abi::dirent_size(name.len());
        if reply.len() + need > limit {
            return Ok(false);
        }
        if plus {
            match entry {
                Some(i) => {
                    // An unrepresentable device may still be listed. A zero
                    // nodeid leaves its later LOOKUP to report EOVERFLOW.
                    let entry = match entry_of(vol, i, mount.cache_names) {
                        Ok(entry) => entry,
                        Err(libc::EOVERFLOW) => abi::EntryOut::default(),
                        Err(e) => return Err(e),
                    };
                    if mount.session.writable() && entry.nodeid != 0 {
                        remembered.push(i.id);
                    }
                    pod::push(reply, &entry);
                }
                // A synthesised entry the kernel should not cache as a name.
                None => pod::push(reply, &abi::EntryOut::default()),
            }
        }
        pod::push(
            reply,
            &abi::Dirent {
                ino: to_fuse_ino(ino),
                off,
                namelen: name.len() as u32,
                ty,
            },
        );
        reply.extend_from_slice(name);
        let pad = abi::dirent_size(name.len()) - abi::DIRENT_LEN - name.len();
        reply.extend(std::iter::repeat_n(0u8, pad));
        Ok(true)
    };

    if offset < 1 && !push(reply, b".", dir, dt::DIR as u32, 1, None)? {
        return Ok(());
    }
    if offset < 2 && !push(reply, b"..", parent, dt::DIR as u32, 2, None)? {
        return Ok(());
    }

    let from = Cookie(offset.saturating_sub(2));
    let mut err = None;
    vol.readdir(dir, from, |name, val, cookie| {
        let inode = if plus {
            match vol.inode(val.file_id) {
                Ok(Some(i)) => Some(i),
                Ok(None) => {
                    err = Some(libc::EIO);
                    return false;
                }
                Err(e) => {
                    err = Some(errno(e));
                    return false;
                }
            }
        } else {
            None
        };
        match push(
            reply,
            name,
            val.file_id,
            val.file_type() as u32,
            cookie.0 + 2,
            inode.as_ref(),
        ) {
            Ok(true) => {}
            Ok(false) => return false,
            Err(e) => {
                err = Some(e);
                return false;
            }
        }
        true
    })
    .map_err(errno)?;
    match err {
        Some(e) => Err(e),
        None => {
            for id in remembered {
                mount.remember(id);
            }
            Ok(())
        }
    }
}

/// FUSE passes names NUL-terminated; the trailing byte is not part of them.
#[inline]
/// Refuse to touch the attributes the filesystem keeps for itself.
fn writable_xattr(name: &[u8]) -> Result<(), i32> {
    use apfuse_fs::xattr::Visibility;
    if name.len() > apfuse_fs::xattr::XATTR_NAME_MAX {
        return Err(libc::ERANGE);
    }
    match apfuse_fs::xattr::visibility(name) {
        Visibility::Public => Ok(()),
        _ => Err(libc::EPERM),
    }
}

/// The two NUL-terminated names a rename or a symlink carries.
fn two_names(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let i = b.iter().position(|&c| c == 0)?;
    let rest = b.get(i + 1..)?;
    let j = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
    Some((&b[..i], &rest[..j]))
}

/// Attributes for a file the kernel is asking to create.
///
/// The mount advertises `FUSE_DONT_MASK`, so the kernel leaves the umask to
/// the filesystem and passes it along instead.
fn new_file(mode: u32, umask: u32, rdev: u32, hdr: &abi::InHeader) -> apfuse_fs::ops::NewFile {
    apfuse_fs::ops::NewFile {
        mode: (mode & !umask) as u16,
        uid: hdr.uid,
        gid: hdr.gid,
        rdev,
    }
}

fn checked_xattr_len(len: u64) -> Result<u32, i32> {
    if len > apfuse_fs::xattr::XATTR_MAX_SIZE {
        return Err(libc::EIO);
    }
    u32::try_from(len).map_err(|_| libc::E2BIG)
}

fn trim_nul(b: &[u8]) -> &[u8] {
    match b.iter().position(|&c| c == 0) {
        Some(i) => &b[..i],
        None => b,
    }
}

/// Tell the kernel to forget names it has cached for entries that have gone.
///
/// A case-folding volume can remove an entry under a spelling nobody asked
/// for, and the kernel only forgets the spelling it was given. This cannot be
/// sent from inside the request that removed it: the kernel holds the
/// directory while it waits for the reply, and this message wants the same
/// lock. It goes out from the thread that publishes idle transactions instead.
pub fn send_forgotten(dev: &File, mount: &Mount) {
    while mount.running() {
        for (parent, name) in mount.wait_forgotten() {
            let head = abi::NotifyInvalEntryOut {
                parent: to_fuse_ino(parent),
                namelen: name.len() as u32,
                flags: 0,
            };
            let mut tail = name;
            tail.push(0);
            let _ = session::send(
                dev,
                0,
                abi::notify::INVAL_ENTRY,
                &pod::bytes_of(&head),
                &tail,
            );
        }
    }
}

#[cfg(test)]
mod negotiated_tests {
    use super::*;

    #[test]
    fn ring_agreed_waits_until_init_reply_is_sent() {
        let agreed = Negotiated::default();
        agreed.want_ring();
        agreed.set(abi::INIT_EXT, abi::OVER_IO_URING_2);
        assert!(
            !agreed.ring_agreed(),
            "ring_agreed must stay false until FUSE_INIT reply has been sent"
        );
        agreed.mark_init_sent();
        assert!(agreed.ring_agreed());

        // Without OVER_IO_URING_2 negotiated, mark_init_sent leaves ring_agreed false.
        let plain = Negotiated::default();
        plain.want_ring();
        plain.set(0, 0);
        plain.mark_init_sent();
        assert!(!plain.ring_agreed());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_xattr_len_rejects_oversized_and_u32_wrapping_streams() {
        assert_eq!(checked_xattr_len(0), Ok(0));
        assert_eq!(
            checked_xattr_len(apfuse_fs::xattr::XATTR_MAX_SIZE),
            Ok(apfuse_fs::xattr::XATTR_MAX_SIZE as u32)
        );
        assert_eq!(
            checked_xattr_len(apfuse_fs::xattr::XATTR_MAX_SIZE + 1),
            Err(libc::EIO)
        );
        assert_eq!(checked_xattr_len(1u64 << 32), Err(libc::EIO));
        assert_eq!(checked_xattr_len((1u64 << 32) + 8), Err(libc::EIO));
    }

    #[test]
    fn statx_propagates_vol_stat_errors_instead_of_caching_zero_size() {
        use apfuse_core::jrec::ino::ROOT_DIR;
        use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};
        use std::sync::{Arc, Mutex};

        struct Mem(Mutex<Vec<u8>>);
        impl apfuse_fs::Device for Mem {
            fn size(&self) -> Option<u64> {
                Some(self.0.lock().unwrap().len() as u64)
            }
            fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
                let g = self.0.lock().unwrap();
                buf.copy_from_slice(&g[offset as usize..offset as usize + buf.len()]);
                Ok(())
            }
            fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
                let mut g = self.0.lock().unwrap();
                g[offset as usize..offset as usize + buf.len()].copy_from_slice(buf);
                Ok(())
            }
            fn flush(&self) -> io::Result<()> {
                Ok(())
            }
        }

        let dev = Arc::new(Mem(Mutex::new(vec![0u8; 8 * 1024 * 1024])));
        let cx = format_container(
            Arc::clone(&dev) as Arc<dyn apfuse_fs::Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("StatxTest")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        drop(cx);

        let mount = Mount::open_at(
            dev as Arc<dyn apfuse_fs::Device>,
            apfuse_core::volume_select::VolumeSelector {
                slot: Some(0),
                uuid: None,
            },
            false,
            false,
            None,
        )
        .expect("open mount");
        // Create a UF_COMPRESSED inode whose com.apple.decmpfs xattr is
        // missing so vol.stat() returns Error::Malformed.
        let id = mount
            .change(Edit::Namespace, |w, txn| {
                let id = w.create(
                    txn,
                    ROOT_DIR,
                    b"broken-compressed",
                    apfuse_fs::ops::NewFile {
                        mode: 0o100644,
                        uid: 0,
                        gid: 0,
                        rdev: 0,
                    },
                )?;
                let mut valid = Vec::with_capacity(18);
                valid.extend_from_slice(&0x636d_7066u32.to_le_bytes());
                valid.extend_from_slice(&3u32.to_le_bytes());
                valid.extend_from_slice(&1u64.to_le_bytes());
                valid.push(0xff);
                valid.push(b'a');
                w.set_xattr(txn, id, b"com.apple.decmpfs", &valid, 0)?;
                w.setattr(
                    txn,
                    id,
                    &apfuse_fs::ops::SetAttr {
                        bsd_flags: Some(apfuse_fs::decmpfs::UF_COMPRESSED),
                        ..Default::default()
                    },
                )?;
                w.remove_xattr(txn, id, b"com.apple.decmpfs")?;
                Ok(id)
            })
            .expect("seed broken compressed inode");

        let agreed = Negotiated::default();
        let mut open_files = OpenFiles::new(16);
        let mut reply = Vec::new();
        let mut data = Vec::new();
        let statx_in = abi::StatxIn {
            getattr_flags: 0,
            reserved: 0,
            fh: 0,
            sx_flags: 0,
            sx_mask: abi::statx::BASIC_STATS,
        };
        let hdr = abi::InHeader {
            len: (abi::IN_HEADER_LEN + size_of::<abi::StatxIn>()) as u32,
            opcode: opcode::STATX,
            unique: 1,
            nodeid: to_fuse_ino(id),
            uid: 0,
            gid: 0,
            pid: 1,
            total_extlen: 0,
            padding: 0,
        };
        assert!(matches!(
            dispatch(
                &mount,
                &agreed,
                &mut open_files,
                &hdr,
                &pod::bytes_of(&statx_in),
                &mut reply,
                &mut data,
            ),
            Err(libc::EIO)
        ));
    }
}
