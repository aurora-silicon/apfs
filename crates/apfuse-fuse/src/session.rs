// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The `/dev/fuse` connection: mounting, request framing, replies.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::abi::{self, InHeader, OutHeader};

/// Target size for one request, before rounding to whole pages. One mebibyte
/// is what libfuse negotiates and what the kernel's readahead is tuned around.
const TARGET_MAX_WRITE: usize = 1 << 20;

/// The kernel's page size.
///
/// It is not always 4 KiB — Apple Silicon runs Linux with 16 KiB pages — and
/// the kernel sizes reads in pages, so a server that assumes otherwise
/// advertises a smaller buffer than it will be asked to fill and returns short
/// reads, which the kernel reads as end of file.
pub fn page_size() -> usize {
    // SAFETY: `sysconf` takes a name and returns a long; no pointers involved.
    let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if n > 0 { n as usize } else { 4096 }
}

/// Pages in the largest request, and so the value to advertise as `max_pages`.
pub fn max_pages() -> usize {
    TARGET_MAX_WRITE.div_ceil(page_size()).max(1)
}

/// Largest payload a request or reply may carry.
pub fn max_write() -> usize {
    max_pages() * page_size()
}

/// Size of a worker's request buffer: the payload plus room for the headers
/// that precede it.
pub fn buffer_len() -> usize {
    max_write() + page_size().max(4096)
}

pub struct Session {
    dev: File,
    mountpoint: std::path::PathBuf,
}

impl Session {
    /// Mount `mountpoint`, returning the connection to serve it on.
    ///
    /// This uses `mount(2)` directly rather than `fusermount`, so it needs the
    /// privilege to mount but pulls in nothing from libfuse.
    pub fn mount(mountpoint: &Path, read_only: bool, allow_other: bool) -> io::Result<Self> {
        let dev = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/fuse")?;

        // SAFETY: both calls just read the current process's ids.
        let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
        let mut opts = format!(
            "fd={},rootmode={:o},user_id={uid},group_id={gid},default_permissions",
            dev.as_raw_fd(),
            libc::S_IFDIR,
        );
        if allow_other {
            opts.push_str(",allow_other");
        }
        opts.push('\0');

        let mut flags = libc::MS_NOSUID | libc::MS_NODEV;
        if read_only {
            flags |= libc::MS_RDONLY;
        }

        let target = cstring(mountpoint.as_os_str().as_encoded_bytes())?;
        install_wake_pipe()?;
        let source = c"apfuse";
        let fstype = c"fuse";
        // SAFETY: every pointer is a live NUL-terminated string, and `opts`
        // outlives the call.
        let rc = unsafe {
            libc::mount(
                source.as_ptr(),
                target.as_ptr(),
                fstype.as_ptr(),
                flags,
                opts.as_ptr().cast(),
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        detach_on_termination(&target);
        Ok(Self {
            dev,
            mountpoint: mountpoint.to_path_buf(),
        })
    }

    /// A second handle on the same connection, for another worker thread.
    pub fn try_clone(&self) -> io::Result<File> {
        self.dev.try_clone()
    }

    /// The connection itself, for a transport that names it in every command
    /// rather than reading and writing it.
    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.dev.as_raw_fd()
    }

    pub fn unmount(&self) -> io::Result<()> {
        TERMINATING.store(true, std::sync::atomic::Ordering::Release);
        wake_workers();
        let target = cstring(self.mountpoint.as_os_str().as_encoded_bytes())?;
        // SAFETY: `target` is a live NUL-terminated string.
        let rc = unsafe { libc::umount2(target.as_ptr(), libc::MNT_DETACH) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

/// The mount point, kept for the signal handler, which may only touch data it
/// can reach without allocating.
static MOUNTED: std::sync::Mutex<Option<std::ffi::CString>> = std::sync::Mutex::new(None);
static MOUNTED_PTR: std::sync::atomic::AtomicPtr<libc::c_char> =
    std::sync::atomic::AtomicPtr::new(std::ptr::null_mut());
/// Set on the first termination signal so `apfuse-mount` detaches the mount
/// and runs its clean shutdown path (flushing buffered writes, reaping orphans,
/// and marking the container cleanly unmounted). A second signal bypasses the
/// graceful drain and terminates immediately.
static TERMINATING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// Self-pipe used by the signal handler and `Session::unmount()` to wake all
/// idle `/dev/fuse` worker threads out of `poll()` even when a lazy detach
/// (`MNT_DETACH`) leaves the FUSE connection alive due to an open file.
static WAKE_RD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);
static WAKE_WR: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

fn install_wake_pipe() -> io::Result<()> {
    let mut fds = [-1 as libc::c_int; 2];
    // SAFETY: `fds` is a valid 2-element output buffer for `pipe2`.
    let rc = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let old_rd = WAKE_RD.swap(fds[0], std::sync::atomic::Ordering::AcqRel);
    let old_wr = WAKE_WR.swap(fds[1], std::sync::atomic::Ordering::AcqRel);
    // SAFETY: closing previously installed pipe descriptors if any.
    unsafe {
        if old_rd >= 0 {
            libc::close(old_rd);
        }
        if old_wr >= 0 {
            libc::close(old_wr);
        }
    }
    Ok(())
}

/// Whether a termination signal or `Session::unmount()` has requested a clean
/// shutdown.
pub fn is_terminating() -> bool {
    TERMINATING.load(std::sync::atomic::Ordering::Acquire)
}

/// Read end of the shutdown wake pipe, or `-1` if no session has installed one.
pub fn wake_fd() -> libc::c_int {
    WAKE_RD.load(std::sync::atomic::Ordering::Acquire)
}

/// Async-signal-safe wakeup for all workers waiting in `recv()`.
fn wake_workers() {
    let wr = WAKE_WR.load(std::sync::atomic::Ordering::Acquire);
    if wr >= 0 {
        let byte: u8 = 1;
        // SAFETY: `write(2)` is async-signal-safe; `wr` is a non-blocking pipe
        // write end kept open for the lifetime of the mount.
        unsafe {
            libc::write(wr, (&byte as *const u8).cast(), 1);
        }
    }
}

extern "C" fn detach_on_signal(sig: libc::c_int) {
    let target = MOUNTED_PTR.load(std::sync::atomic::Ordering::Acquire);
    if !target.is_null() {
        // SAFETY: the pointer refers to a NUL-terminated string kept alive by
        // `MOUNTED` for the rest of the process, and `umount2` is async-signal-safe.
        unsafe { libc::umount2(target, libc::MNT_DETACH) };
    }
    let already_terminating = TERMINATING.swap(true, std::sync::atomic::Ordering::AcqRel);
    wake_workers();
    if !already_terminating {
        // Wake every idle worker out of `poll()` so `main` exits the worker
        // scope, flushes any open read-write transaction, and cleanly unmounts
        // even if another process still holds an open fd on the detached mount.
        return;
    }
    // Second signal: restore default action and re-raise as an escape hatch.
    // SAFETY: both calls take integers only and are async-signal-safe.
    unsafe {
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Arrange for the mount to be detached if the server is killed.
fn detach_on_termination(target: &std::ffi::CStr) {
    let owned = target.to_owned();
    let ptr = owned.as_ptr().cast_mut();
    *MOUNTED.lock().expect("mount point lock") = Some(owned);
    MOUNTED_PTR.store(ptr, std::sync::atomic::Ordering::Release);
    TERMINATING.store(false, std::sync::atomic::Ordering::Release);
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        // SAFETY: installing a handler that only calls async-signal-safe
        // functions on data that outlives the process.
        unsafe { libc::signal(sig, detach_on_signal as *const () as libc::sighandler_t) };
    }
}

fn cstring(bytes: &[u8]) -> io::Result<std::ffi::CString> {
    std::ffi::CString::new(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL"))
}

impl Drop for Session {
    fn drop(&mut self) {
        // Leaving the mount attached to a dead server wedges the directory
        // until someone unmounts it by hand.
        let _ = self.unmount();
    }
}

/// Read one request. Returns the number of bytes placed in `buf`, or `None`
/// when the connection has been torn down or a termination signal arrived.
pub fn recv(dev: &File, buf: &mut [u8]) -> io::Result<Option<usize>> {
    loop {
        if TERMINATING.load(std::sync::atomic::Ordering::Acquire) {
            return Ok(None);
        }
        let wake_rd = WAKE_RD.load(std::sync::atomic::Ordering::Acquire);
        let mut fds = [
            libc::pollfd {
                fd: dev.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: wake_rd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds: libc::nfds_t = if wake_rd >= 0 { 2 } else { 1 };
        // SAFETY: `fds` has at least `nfds` initialized `pollfd` entries.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), nfds, -1) };
        if ready < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(err);
        }
        if TERMINATING.load(std::sync::atomic::Ordering::Acquire)
            || (nfds == 2
                && (fds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0)
        {
            return Ok(None);
        }
        // SAFETY: `buf` is a live, writable slice of `buf.len()` bytes.
        let n = unsafe { libc::read(dev.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
        if n >= 0 {
            return Ok(Some(n as usize));
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            // A request was cancelled between queueing and delivery, or another
            // worker claimed it before our non-blocking read.
            Some(libc::EINTR) | Some(libc::EAGAIN) => continue,
            // The filesystem has been unmounted.
            Some(libc::ENODEV) => return Ok(None),
            _ => return Err(err),
        }
    }
}

/// Send `error` (a negative errno, or zero) plus an optional payload.
pub fn send(dev: &File, unique: u64, error: i32, body: &[u8], tail: &[u8]) -> io::Result<()> {
    let len = abi::OUT_HEADER_LEN + body.len() + tail.len();
    let header = OutHeader {
        len: len as u32,
        error,
        unique,
    };
    let head = crate::pod::bytes_of(&header);

    let iov = [
        libc::iovec {
            iov_base: head.as_ptr() as *mut libc::c_void,
            iov_len: head.len(),
        },
        libc::iovec {
            iov_base: body.as_ptr() as *mut libc::c_void,
            iov_len: body.len(),
        },
        libc::iovec {
            iov_base: tail.as_ptr() as *mut libc::c_void,
            iov_len: tail.len(),
        },
    ];
    let count = 1 + usize::from(!body.is_empty()) + usize::from(!tail.is_empty());
    // Only leading, non-empty runs may be passed, so compact first.
    let mut compact = [iov[0]; 3];
    let mut n = 1;
    for v in &iov[1..] {
        if v.iov_len > 0 {
            compact[n] = *v;
            n += 1;
        }
    }
    debug_assert_eq!(n, count);

    writev_retry(|| {
        // SAFETY: every iovec points at a live slice for the duration of the call.
        let written = unsafe { libc::writev(dev.as_raw_fd(), compact.as_ptr(), n as i32) };
        if written < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    })
}

fn writev_retry(mut op: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    loop {
        match op() {
            Ok(()) => return Ok(()),
            Err(err) => match err.raw_os_error() {
                // Retry on signal interruption so the FUSE reply is never
                // dropped and the waiting kernel task never hangs.
                Some(libc::EINTR) => continue,
                // The kernel drops replies to interrupted requests; that is not
                // a failure of the filesystem.
                Some(libc::ENOENT) | Some(libc::ENODEV) => return Ok(()),
                _ => return Err(err),
            },
        }
    }
}

/// Reply with just an errno.
#[inline]
pub fn send_error(dev: &File, unique: u64, errno: i32) -> io::Result<()> {
    send(dev, unique, -errno, &[], &[])
}

/// Parse the fixed header at the front of a request.
#[inline]
pub fn header(buf: &[u8]) -> Option<InHeader> {
    crate::pod::read(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writev_retry_loops_past_eintr_and_swallows_enoent_enodev() {
        let mut calls = 0usize;
        let mut outcomes = [
            Err(io::Error::from_raw_os_error(libc::EINTR)),
            Err(io::Error::from_raw_os_error(libc::EINTR)),
            Ok(()),
        ]
        .into_iter();
        writev_retry(|| {
            calls += 1;
            outcomes.next().unwrap()
        })
        .expect("EINTR must retry until success");
        assert_eq!(calls, 3);

        for ok_err in [libc::ENOENT, libc::ENODEV] {
            writev_retry(|| Err(io::Error::from_raw_os_error(ok_err)))
                .expect("ENOENT/ENODEV are clean");
        }
        let err = writev_retry(|| Err(io::Error::from_raw_os_error(libc::EIO)))
            .expect_err("other errors must propagate");
        assert_eq!(err.raw_os_error(), Some(libc::EIO));
    }

    #[test]
    fn recv_wakes_immediately_on_termination_even_while_dev_stays_open() {
        use std::os::fd::FromRawFd;

        // Simulate a live /dev/fuse descriptor whose connection stays open
        // (e.g. another process holds an open file across MNT_DETACH).
        let mut dev_fds = [-1 as libc::c_int; 2];
        // SAFETY: valid 2-element pipe buffer.
        assert_eq!(
            unsafe { libc::pipe2(dev_fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
            0
        );
        // SAFETY: fresh valid pipe descriptors.
        let dev_rd = unsafe { File::from_raw_fd(dev_fds[0]) };
        let _dev_wr = unsafe { File::from_raw_fd(dev_fds[1]) };

        TERMINATING.store(false, std::sync::atomic::Ordering::Release);
        install_wake_pipe().expect("wake pipe");

        let handle = std::thread::spawn(move || {
            let mut buf = [0u8; 64];
            recv(&dev_rd, &mut buf)
        });

        // Give the worker thread a moment to block in `poll()`.
        std::thread::sleep(std::time::Duration::from_millis(20));

        // Simulate first termination signal while `_dev_wr` remains open.
        TERMINATING.store(true, std::sync::atomic::Ordering::Release);
        wake_workers();

        let res = handle.join().expect("worker joined");
        assert_eq!(res.expect("recv clean"), None);
    }
}
