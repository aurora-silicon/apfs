// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Just enough io_uring to carry FUSE requests.
//!
//! The kernel can hand a filesystem its requests through an io_uring instead
//! of through reads and writes on `/dev/fuse`. The saving is not in the work
//! either side does — it is the same work — but in what it costs to cross
//! between them: a read and a write per request, each a system call and a
//! scheduling decision, become a submission and a completion on a shared ring.
//!
//! Nothing here is a general io_uring binding. It is the four operations this
//! transport needs: make a ring, put a command on it, wait for one to finish,
//! and take it off.

use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

const SYS_IO_URING_SETUP: libc::c_long = 425;
const SYS_IO_URING_ENTER: libc::c_long = 426;

/// Submission entries are 128 bytes rather than 64, which is what makes room
/// for the eighty-byte command area a `URING_CMD` carries.
const SETUP_SQE128: u32 = 1 << 10;
/// Ask for the completion ring to be sized generously; the kernel will not
/// give more than it wants to.
const SETUP_CQSIZE: u32 = 1 << 3;
/// A kernel thread watches the submission queue, so putting work on it costs
/// no system call at all.
const SETUP_SQPOLL: u32 = 1 << 1;

/// The polling thread has gone to sleep and has to be woken.
const SQ_NEED_WAKEUP: u32 = 1 << 0;
const ENTER_SQ_WAKEUP: u32 = 1 << 1;

/// How long the polling thread waits with nothing to do before parking. Long
/// enough to cover the gap between one request and the next, short enough that
/// an idle mount is not a processor burning.
const SQ_IDLE_MS: u32 = 50;

/// How long to look at the completion queue before asking the kernel to wait.
/// A request answered is usually followed by the next one within microseconds,
/// because the program that made it is waiting on the answer; spinning over
/// that gap turns two system calls per request into none.
const SPIN: u32 = 20_000;

const OFF_SQ_RING: i64 = 0;
const OFF_CQ_RING: i64 = 0x800_0000;
const OFF_SQES: i64 = 0x1000_0000;

const ENTER_GETEVENTS: u32 = 1 << 0;

/// `IORING_OP_POLL_ADD`.
pub const OP_POLL_ADD: u8 = 6;
/// `IORING_OP_URING_CMD`.
pub const OP_URING_CMD: u8 = 46;

/// The submission entry, at the offsets the kernel reads them from.
///
/// Written field by field rather than as a structure: the layout is the
/// kernel's, it is full of unions, and only these fields mean anything here.
pub struct Sqe<'a>(&'a mut [u8]);

impl Sqe<'_> {
    pub fn prepare(&mut self, op: u8, fd: RawFd, cmd_op: u32, user_data: u64) {
        self.0.fill(0);
        self.0[0] = op;
        self.0[4..8].copy_from_slice(&fd.to_ne_bytes());
        // The command's own opcode shares its place with the offset a read or
        // a write would have — not with their flags, which sit further on and
        // have to stay zero. Putting it in the wrong one of those two is not
        // an error the filesystem ever sees: io_uring reads the flags first,
        // finds a value it does not recognise, and refuses the command before
        // anyone is asked about it.
        self.0[8..12].copy_from_slice(&cmd_op.to_ne_bytes());
        self.0[32..40].copy_from_slice(&user_data.to_ne_bytes());
    }

    /// Prepare an `IORING_OP_POLL_ADD` entry watching `fd` for `events`.
    pub fn prepare_poll_add(&mut self, fd: RawFd, events: u16, user_data: u64) {
        self.0.fill(0);
        self.0[0] = OP_POLL_ADD;
        self.0[4..8].copy_from_slice(&fd.to_ne_bytes());
        self.0[28..30].copy_from_slice(&events.to_ne_bytes());
        self.0[32..40].copy_from_slice(&user_data.to_ne_bytes());
    }

    /// Where the kernel should look for this command's buffers, and how many.
    pub fn set_addr_len(&mut self, addr: u64, len: u32) {
        self.0[16..24].copy_from_slice(&addr.to_ne_bytes());
        self.0[24..28].copy_from_slice(&len.to_ne_bytes());
    }

    /// The eighty bytes a command carries with it, which for this one is a
    /// `fuse_uring_cmd_req`.
    pub fn cmd(&mut self) -> &mut [u8] {
        &mut self.0[48..128]
    }
}

/// One completed command: the value that was submitted with it, and how it
/// went.
#[derive(Clone, Copy, Debug)]
pub struct Cqe {
    pub user_data: u64,
    pub res: i32,
}

struct Map {
    ptr: *mut libc::c_void,
    len: usize,
}

impl Map {
    fn new(fd: RawFd, offset: i64, len: usize) -> io::Result<Self> {
        // SAFETY: a fresh mapping of a ring the kernel just made, with a
        // length the kernel just reported.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                fd,
                offset,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { ptr, len })
    }

    #[inline]
    fn at(&self, off: u32) -> *mut u8 {
        // SAFETY: offsets come from the kernel's own description of the ring.
        unsafe { self.ptr.cast::<u8>().add(off as usize) }
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        // SAFETY: this mapping, made here, unmapped once.
        unsafe { libc::munmap(self.ptr, self.len) };
    }
}

// SAFETY: the mapping is shared memory whose access is synchronised by the
// ring's own head and tail, and each ring belongs to one thread.
unsafe impl Send for Map {}

/// A submission and completion ring pair.
pub struct Ring {
    fd: OwnedFd,
    sq: Map,
    sqes: Map,
    cq: Map,
    sq_tail: *mut u32,
    sq_ring_mask: u32,
    sq_array: *mut u32,
    sq_flags: *mut u32,
    polled: bool,
    cq_head: *mut u32,
    cq_tail: *mut u32,
    cq_ring_mask: u32,
    cqes: *mut u8,
    /// How many entries are on the ring but not yet handed to the kernel,
    /// and where the tail will be once they are.
    pending: u32,
    next_tail: u32,
}

// SAFETY: as `Map`; a ring is owned by one thread at a time.
unsafe impl Send for Ring {}

#[repr(C)]
#[derive(Default)]
struct Params {
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    sq_thread_cpu: u32,
    sq_thread_idle: u32,
    features: u32,
    wq_fd: u32,
    resv: [u32; 3],
    sq_off: [u32; 8],
    sq_user_addr: u64,
    cq_off: [u32; 8],
    cq_user_addr: u64,
}

// The named fields of the kernel's ring descriptions.
const SQ_HEAD: usize = 0;
const SQ_TAIL: usize = 1;
const SQ_RING_MASK: usize = 2;
const SQ_FLAGS: usize = 4;
const SQ_ARRAY: usize = 6;
const CQ_HEAD: usize = 0;
const CQ_TAIL: usize = 1;
const CQ_RING_MASK: usize = 2;
const CQ_CQES: usize = 5;

impl Ring {
    /// Make a ring with room for `entries` commands in flight.
    ///
    /// With `polled`, a kernel thread watches the submission queue and work
    /// put on it needs no system call; without, each batch costs one.
    pub fn new(entries: u32, polled: bool) -> io::Result<Self> {
        let mut p = Params {
            flags: SETUP_SQE128 | SETUP_CQSIZE | if polled { SETUP_SQPOLL } else { 0 },
            cq_entries: entries * 2,
            sq_thread_idle: SQ_IDLE_MS,
            ..Default::default()
        };
        // SAFETY: the parameter block is ours and correctly sized.
        let fd = unsafe {
            libc::syscall(
                SYS_IO_URING_SETUP,
                entries as libc::c_uint,
                std::ptr::addr_of_mut!(p),
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a file descriptor the kernel just returned, owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };

        let sq_len = (p.sq_off[SQ_ARRAY] + p.sq_entries * 4) as usize;
        let cq_len = (p.cq_off[CQ_CQES] + p.cq_entries * 16) as usize;
        let sq = Map::new(fd.as_raw_fd(), OFF_SQ_RING, sq_len)?;
        let cq = Map::new(fd.as_raw_fd(), OFF_CQ_RING, cq_len)?;
        let sqes = Map::new(fd.as_raw_fd(), OFF_SQES, p.sq_entries as usize * 128)?;

        // Read before the mappings are handed over to the structure.
        // SAFETY: offsets the kernel just described, into mappings it made.
        let start_tail = unsafe { *sq.at(p.sq_off[SQ_TAIL]).cast::<u32>() };
        let sq_ring_mask = unsafe { *sq.at(p.sq_off[SQ_RING_MASK]).cast::<u32>() };
        let cq_ring_mask = unsafe { *cq.at(p.cq_off[CQ_RING_MASK]).cast::<u32>() };

        Ok(Self {
            sq_tail: sq.at(p.sq_off[SQ_TAIL]).cast(),
            sq_ring_mask,
            sq_array: sq.at(p.sq_off[SQ_ARRAY]).cast(),
            sq_flags: sq.at(p.sq_off[SQ_FLAGS]).cast(),
            polled,
            cq_head: cq.at(p.cq_off[CQ_HEAD]).cast(),
            cq_tail: cq.at(p.cq_off[CQ_TAIL]).cast(),
            cq_ring_mask,
            cqes: cq.at(p.cq_off[CQ_CQES]),
            sq,
            cq,
            sqes,
            pending: 0,
            next_tail: start_tail,
            fd,
        })
    }

    /// Put one command on the ring, to be submitted later.
    ///
    /// The entry is filled in and only then published, and on a machine that
    /// reorders writes those two have to be kept in that order — otherwise
    /// the kernel can be told there is a command to run before the bytes of
    /// it have arrived, and it runs whatever was in the slot before.
    pub fn slot(&mut self) -> Sqe<'_> {
        // The tail the kernel can see only moves on submission, so where the
        // next entry goes is counted here rather than read back from it.
        let tail = self.next_tail;
        let at = tail & self.sq_ring_mask;
        // SAFETY: `at` is masked into the ring, and the entries are 128 bytes.
        let sqe =
            unsafe { std::slice::from_raw_parts_mut(self.sqes.at(0).add(at as usize * 128), 128) };
        // SAFETY: the array is `sq_entries` long and `at` is inside it.
        unsafe { std::ptr::write_volatile(self.sq_array.add(at as usize), at) };
        self.next_tail = tail.wrapping_add(1);
        self.pending += 1;
        Sqe(sqe)
    }

    #[inline]
    fn tail(&self) -> &std::sync::atomic::AtomicU32 {
        // SAFETY: the kernel's own tail, shared with this process.
        unsafe { &*self.sq_tail.cast::<std::sync::atomic::AtomicU32>() }
    }

    #[inline]
    fn cq(&self, p: *mut u32) -> &std::sync::atomic::AtomicU32 {
        // SAFETY: as above, for the completion ring.
        unsafe { &*p.cast::<std::sync::atomic::AtomicU32>() }
    }

    /// Hand everything queued to the kernel, and wait for `want` completions.
    pub fn submit_and_wait(&mut self, want: u32) -> io::Result<()> {
        // Everything written into the entries above becomes visible before the
        // tail that points at them.
        self.tail()
            .store(self.next_tail, std::sync::atomic::Ordering::Release);
        let to_submit = std::mem::take(&mut self.pending);
        if to_submit == 0 && want == 0 {
            return Ok(());
        }
        // With a polling thread there is nothing to tell: it sees the tail
        // move by itself. The one exception is when it has parked, and the
        // ring says so.
        if self.polled {
            // Full StoreLoad barrier matching liburing's `io_uring_smp_mb()`:
            // a Release store followed by an Acquire load still permits
            // StoreLoad reordering, which would let userspace miss
            // SQ_NEED_WAKEUP while the kernel SQPOLL thread parks on the old
            // `sq_tail`.
            std::sync::atomic::fence(std::sync::atomic::Ordering::SeqCst);
            let need_wakeup = self
                .cq(self.sq_flags)
                .load(std::sync::atomic::Ordering::Acquire)
                & SQ_NEED_WAKEUP
                != 0;
            if to_submit > 0 && need_wakeup {
                self.enter(0, 0, ENTER_SQ_WAKEUP)?;
            }
            if want == 0 {
                return Ok(());
            }
            // The answer to what was just submitted usually arrives while this
            // is still looking for it, and looking costs nothing.
            for _ in 0..SPIN {
                if self.ready() {
                    return Ok(());
                }
                std::hint::spin_loop();
            }
            let flags = if self
                .cq(self.sq_flags)
                .load(std::sync::atomic::Ordering::Acquire)
                & SQ_NEED_WAKEUP
                != 0
            {
                ENTER_GETEVENTS | ENTER_SQ_WAKEUP
            } else {
                ENTER_GETEVENTS
            };
            return self.enter(0, want, flags).map(|_| ());
        }
        let (left, res) = submit_non_polled(to_submit, want, |sub, min_c, flags| {
            self.enter(sub, min_c, flags)
        });
        self.pending = left;
        res
    }

    /// Whether a completion is waiting, without asking the kernel.
    #[inline]
    fn ready(&self) -> bool {
        let head = self
            .cq(self.cq_head)
            .load(std::sync::atomic::Ordering::Relaxed);
        let tail = self
            .cq(self.cq_tail)
            .load(std::sync::atomic::Ordering::Acquire);
        head != tail
    }

    /// One trip into the kernel, retried if a signal interrupts it.
    fn enter(&self, to_submit: u32, want: u32, flags: u32) -> io::Result<i64> {
        loop {
            // SAFETY: the ring belongs to this thread and the arguments are
            // counts the kernel checks for itself.
            let n = unsafe {
                libc::syscall(
                    SYS_IO_URING_ENTER,
                    self.fd.as_raw_fd(),
                    to_submit as libc::c_uint,
                    want as libc::c_uint,
                    flags as libc::c_uint,
                    std::ptr::null::<libc::c_void>(),
                    0usize,
                )
            };
            if n >= 0 {
                return Ok(n);
            }
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
    }

    /// Take the next completion, if one is ready.
    pub fn reap(&mut self) -> Option<Cqe> {
        let head = self
            .cq(self.cq_head)
            .load(std::sync::atomic::Ordering::Relaxed);
        // The entry's own bytes are only there once the tail says so.
        let tail = self
            .cq(self.cq_tail)
            .load(std::sync::atomic::Ordering::Acquire);
        if head == tail {
            return None;
        }
        let at = (head & self.cq_ring_mask) as usize * 16;
        // SAFETY: `at` is masked into the completion ring.
        let cqe = unsafe { std::slice::from_raw_parts(self.cqes.add(at), 16) };
        let out = Cqe {
            user_data: u64::from_ne_bytes(cqe[0..8].try_into().expect("eight bytes")),
            res: i32::from_ne_bytes(cqe[8..12].try_into().expect("four bytes")),
        };
        // The slot is only given back once its bytes have been read out.
        self.cq(self.cq_head)
            .store(head.wrapping_add(1), std::sync::atomic::Ordering::Release);
        Some(out)
    }
}

impl Drop for Ring {
    fn drop(&mut self) {
        let _ = (&self.sq, &self.cq, &self.sqes);
    }
}

/// Submit every pending SQE on a non-polled ring and wait for `want`
/// completions, looping across partial `io_uring_enter` returns so no queued
/// SQEs are left stranded. Returns the remaining unsubmitted count alongside
/// the result so the caller can restore `self.pending` on hard failure.
fn submit_non_polled(
    to_submit: u32,
    want: u32,
    mut enter: impl FnMut(u32, u32, u32) -> io::Result<i64>,
) -> (u32, io::Result<()>) {
    let mut left = to_submit;
    let mut waited = want == 0;
    while left > 0 || !waited {
        let req_want = if waited { 0 } else { want };
        let flags = if req_want > 0 { ENTER_GETEVENTS } else { 0 };
        match enter(left, req_want, flags) {
            Ok(n) => {
                let submitted = u32::try_from(n).unwrap_or(u32::MAX).min(left);
                if left > 0 && submitted == 0 {
                    return (left, Err(io::Error::from_raw_os_error(libc::EAGAIN)));
                }
                left -= submitted;
                if left == 0 {
                    waited = true;
                }
            }
            Err(e) => return (left, Err(e)),
        }
    }
    (0, Ok(()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn submit_non_polled_drains_partial_submissions() {
        let mut calls = Vec::new();
        let mut replies = [Ok(1), Ok(2), Ok(1)].into_iter();
        let (left, res) = submit_non_polled(4, 1, |sub, min_c, flags| {
            calls.push((sub, min_c, flags));
            replies.next().unwrap()
        });
        assert!(res.is_ok());
        assert_eq!(left, 0);
        assert_eq!(
            calls,
            vec![
                (4, 1, ENTER_GETEVENTS),
                (3, 1, ENTER_GETEVENTS),
                (1, 1, ENTER_GETEVENTS),
            ]
        );
    }

    #[test]
    fn submit_non_polled_restores_remaining_pending_on_error() {
        let mut replies = [Ok(1), Err(io::Error::from_raw_os_error(libc::ENOMEM))].into_iter();
        let (left, res) = submit_non_polled(4, 1, |_, _, _| replies.next().unwrap());
        assert_eq!(left, 3);
        assert_eq!(res.unwrap_err().raw_os_error(), Some(libc::ENOMEM));
    }

    #[test]
    fn submit_non_polled_errors_instead_of_spinning_on_zero_progress() {
        let (left, res) = submit_non_polled(2, 0, |_, _, _| Ok(0));
        assert_eq!(left, 2);
        assert_eq!(res.unwrap_err().raw_os_error(), Some(libc::EAGAIN));
    }

    #[test]
    fn poll_add_wakes_ring_on_pipe_write() {
        use std::os::fd::FromRawFd;

        // Exercise a non-power-of-two slot count (matching `total + 1`) and
        // confirm `OP_POLL_ADD` wakes `submit_and_wait(1)` on an SQE128 ring.
        let mut ring = match Ring::new(9, false) {
            Ok(r) => r,
            Err(e) if matches!(e.raw_os_error(), Some(libc::ENOSYS | libc::EPERM)) => return,
            Err(e) => panic!("Ring::new failed unexpectedly: {e}"),
        };
        let mut fds = [-1 as libc::c_int; 2];
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) },
            0
        );
        let rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };

        const WAKE_TAG: u64 = u64::MAX;
        ring.slot()
            .prepare_poll_add(rd.as_raw_fd(), libc::POLLIN as u16, WAKE_TAG);
        ring.submit_and_wait(0).expect("submit poll_add");

        let waiter = std::thread::spawn(move || {
            ring.submit_and_wait(1).expect("wait for wake");
            ring.reap()
        });

        std::thread::sleep(std::time::Duration::from_millis(20));
        let b: u8 = 1;
        assert_eq!(
            unsafe { libc::write(wr.as_raw_fd(), (&b as *const u8).cast(), 1) },
            1
        );

        let cqe = waiter
            .join()
            .expect("waiter joined")
            .expect("wake CQE reaped");
        assert_eq!(cqe.user_data, WAKE_TAG);
        assert!(cqe.res >= 0, "unexpected poll_add error: {}", cqe.res);
        assert_ne!(cqe.res & libc::POLLIN as i32, 0);
        drop(rd);
        drop(wr);
    }
}
