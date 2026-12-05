// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! FUSE carried over io_uring rather than over reads and writes.
//!
//! A request served the ordinary way costs two system calls and two crossings
//! of the boundary between the kernel and this process: one to fetch it, one
//! to answer it. Creating a file is six of those, and on the machine this was
//! written on they are most of what creating a file costs — the filesystem's
//! own work is a third of it. The ring replaces both crossings with a slot in
//! shared memory: the answer to one request and the request for the next are
//! the same submission.
//!
//! The shape is the kernel's. Each queue registers a number of entries, each
//! with two buffers: a header block, and a payload. A registration completes
//! when a request has been put in those buffers. The answer goes back in the
//! same buffers with `COMMIT_AND_FETCH`, which both delivers it and asks for
//! the next request, so a served request costs one submission and one
//! completion and no system call at all when the ring is busy.

use std::io;

use crate::abi;
use crate::fs::{self, Handled, Negotiated, OpenFiles, Stats};
use crate::mount::Mount;
use crate::session;
use crate::uring::{Cqe, OP_URING_CMD, Ring};

/// Register this entry's buffers and fetch the request that lands in them.
const CMD_REGISTER: u32 = 1;
/// Answer the request in this entry and fetch the next, in one submission.
const CMD_COMMIT_AND_FETCH: u32 = 2;
/// Sentinel `user_data` for the `IORING_OP_POLL_ADD` shutdown wake watch.
const WAKE_USER_DATA: u64 = u64::MAX;

/// `struct fuse_uring_req_header`: two header blocks and a description of the
/// payload that goes with them.
const HEADER_LEN: usize = 288;
const OP_IN_AT: usize = 128;
const ENT_AT: usize = 256;
const ENT_COMMIT_ID_AT: usize = ENT_AT + 8;
const ENT_PAYLOAD_SZ_AT: usize = ENT_AT + 16;

/// The kernel will not read a request's arguments from anywhere but the
/// payload buffer, so the header a request begins with has to be put in front
/// of them to make one run of bytes. This is how much room is left for it.
const OP_SLACK: usize = 256;

/// One entry: the buffers the kernel fills, and the description it reads them
/// through. All three stay where they are for as long as the queue lives.
struct Entry {
    header: Box<[u8]>,
    /// The payload, with room before it for the per-operation header.
    buffer: Box<[u8]>,
    iov: Box<[u64; 4]>,
    commit_id: u64,
    /// Which of the kernel's queues this entry belongs to.
    qid: u16,
    /// Whether this entry has completed initial registration with the kernel.
    registered: bool,
}

impl Entry {
    fn new(payload: usize, qid: u16) -> Self {
        let mut ent = Self {
            header: vec![0u8; HEADER_LEN].into_boxed_slice(),
            buffer: vec![0u8; OP_SLACK + payload].into_boxed_slice(),
            iov: Box::new([0; 4]),
            commit_id: 0,
            qid,
            registered: false,
        };
        ent.iov[0] = ent.header.as_ptr() as u64;
        ent.iov[1] = HEADER_LEN as u64;
        ent.iov[2] = ent.buffer[OP_SLACK..].as_ptr() as u64;
        ent.iov[3] = payload as u64;
        ent
    }

    fn in_header(&self) -> Option<abi::InHeader> {
        session::header(&self.header)
    }

    fn payload_sz(&self) -> usize {
        u32::from_ne_bytes(
            self.header[ENT_PAYLOAD_SZ_AT..ENT_PAYLOAD_SZ_AT + 4]
                .try_into()
                .expect("four bytes"),
        ) as usize
    }
}

/// How long a request's per-operation header is, or nothing when it has none.
///
/// The kernel splits a request in two: the header the operation begins with
/// goes in the header block, and everything after it in the payload. The two
/// are joined back here into the one run of bytes the request would have been.
///
/// An operation whose only argument is a name — a lookup, an unlink, a
/// symbolic link's two names — has no such header, and the kernel leaves the
/// header block untouched and puts the name in the payload. Reading a length
/// out of that block anyway finds whatever the last request left there, and a
/// name read from the wrong offset is a name that is not there: unlink
/// answered "no such file" for a file that plainly was.
fn header_len(opcode: u32, op_in: &[u8]) -> usize {
    use abi::opcode as op;
    let fixed = match opcode {
        op::MKNOD => size_of::<abi::MknodIn>(),
        op::MKDIR => size_of::<abi::MkdirIn>(),
        op::CREATE => size_of::<abi::CreateIn>(),
        op::RENAME => size_of::<abi::RenameIn>(),
        op::RENAME2 => size_of::<abi::Rename2In>(),
        op::LINK => size_of::<abi::LinkIn>(),
        op::SETXATTR => size_of::<abi::SetxattrIn>(),
        op::GETXATTR | op::LISTXATTR => size_of::<abi::GetxattrIn>(),
        op::WRITE => size_of::<abi::WriteIn>(),
        op::READ | op::READDIR | op::READDIRPLUS => size_of::<abi::ReadIn>(),
        op::SETATTR => size_of::<abi::SetattrIn>(),
        op::INIT => size_of::<abi::InitIn>(),
        op::OPEN | op::OPENDIR => size_of::<abi::OpenIn>(),
        op::FLUSH => 0,
        op::FALLOCATE => size_of::<abi::FallocateIn>(),
        op::LSEEK => size_of::<abi::LseekIn>(),
        op::STATX => size_of::<abi::StatxIn>(),
        op::COPY_FILE_RANGE => size_of::<abi::CopyFileRangeIn>(),
        op::ACCESS => size_of::<abi::AccessIn>(),
        // No header of its own: whatever it carries is all in the payload.
        _ => 0,
    };
    let _ = op_in;
    fixed.min(OP_SLACK)
}

/// How many queues the kernel will accept, which is one per processor it
/// could ever have.
pub fn max_queues() -> usize {
    // SAFETY: a query with no arguments and no side effects.
    let n = unsafe { libc::sysconf(libc::_SC_NPROCESSORS_CONF) };
    if n > 0 { n as usize } else { 1 }
}

/// Wait for the connection to be initialised, then serve a queue on it.
///
/// The kernel refuses a registration until it has seen `FUSE_INIT`, and that
/// arrives the ordinary way — so this waits for the answer to it before
/// asking for anything.
pub fn serve_when_ready(
    mount: &Mount,
    agreed: &Negotiated,
    stats: &Stats,
    worker: usize,
    workers: usize,
    polled: bool,
) -> io::Result<()> {
    // The answer to `FUSE_INIT` settles this, and that is the first request a
    // mount ever gets. If it has not happened shortly after the mount is up,
    // it is not going to: give up rather than hold the process open for a
    // queue that will never start.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while mount.running() && !session::is_terminating() && !agreed.ring_agreed() {
        if std::time::Instant::now() > deadline {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
    if !mount.running() || session::is_terminating() || ent_fd() < 0 {
        return Ok(());
    }
    // The kernel counts a queue per processor and will not use the ring until
    // every one of them is registered. They do not each need a ring of their
    // own, though: one ring per worker carries as many queues as fall to it,
    // and the queue a request came from is in the request.
    let mine: Vec<u16> = (0..max_queues())
        .filter(|q| q % workers == worker)
        .map(|q| q as u16)
        .collect();
    if mine.is_empty() {
        return Ok(());
    }
    match serve(mount, agreed, stats, &mine, DEPTH, polled) {
        Ok(()) => Ok(()),
        // A queue that cannot be set up is not a mount that cannot run: the
        // requests keep coming the ordinary way.
        Err(e) => {
            if worker == 0 {
                eprintln!("apfuse-mount: io_uring unavailable ({e}); serving without it");
            }
            Ok(())
        }
    }
}

/// Entries per queue. Each one holds a buffer large enough for the largest
/// request there can be, and the kernel wants a queue for every processor, so
/// this is multiplied by the number of them: four is enough that a burst on
/// one processor does not empty its queue, and few enough that a mount costs
/// tens of megabytes rather than hundreds.
const DEPTH: u32 = 4;

/// Serve one queue of the ring until the connection closes.
pub fn serve(
    mount: &Mount,
    agreed: &Negotiated,
    stats: &Stats,
    queues: &[u16],
    depth: u32,
    polled: bool,
) -> io::Result<()> {
    let payload = session::buffer_len().max(abi::FUSE_MIN_READ_BUFFER);
    let total = depth as usize * queues.len();
    // `entries` MUST be declared before `ring` so that Rust's reverse drop
    // order tears down `ring` (closing its fd, stopping SQPOLL, cancelling
    // every in-flight kernel `URING_CMD`, and unmapping the rings) strictly
    // before any kernel-referenced `Entry` heap buffer is freed.
    let mut entries: Vec<Entry> = queues
        .iter()
        .flat_map(|&qid| (0..depth).map(move |_| (qid, ())))
        .map(|(qid, ())| Entry::new(payload, qid))
        .collect();
    let wake_fd = session::wake_fd();
    let ring_slots = (total + usize::from(wake_fd >= 0)) as u32;
    let mut ring = Ring::new(ring_slots, polled)?;
    let mut reply = Vec::with_capacity(payload);
    let mut open_files = OpenFiles::new(256);
    let qid = queues[0];

    let mut in_flight: usize = 0;
    for (i, ent) in entries.iter().enumerate() {
        arm(&mut ring, ent, i as u64, CMD_REGISTER, 0);
        in_flight += 1;
    }
    if wake_fd >= 0 {
        // Wake `io_uring_enter` immediately on a termination signal even if
        // `MNT_DETACH` left the FUSE connection alive due to an open file.
        ring.slot()
            .prepare_poll_add(wake_fd, libc::POLLIN as u16, WAKE_USER_DATA);
    }
    // The first submission is the one that can be refused outright — the
    // module switched off, the kernel too old, the buffers the wrong size —
    // and it is worth saying which.
    ring.submit_and_wait(0).inspect_err(|e| {
        if qid == 0 {
            eprintln!("apfuse-mount: ring registration refused: {e}");
        }
    })?;
    if qid == 0 && std::env::var_os("APFUSE_TRACE_RING").is_some() {
        eprintln!("apfuse-mount: ring queue {qid} registered {depth} entries");
    }

    let register_deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    let trace = std::env::var_os("APFUSE_TRACE_RING").is_some();
    loop {
        if !mount.running() || session::is_terminating() {
            return Ok(());
        }
        if in_flight == 0 {
            return Err(io::Error::other("all ring entries failed"));
        }
        if trace {
            eprintln!("q{qid}: waiting");
        }
        ring.submit_and_wait(1)?;
        let mut retry_delay = false;
        while let Some(Cqe { user_data, res }) = ring.reap() {
            if user_data == WAKE_USER_DATA || session::is_terminating() {
                return Ok(());
            }
            in_flight = in_flight.saturating_sub(1);
            if trace {
                eprintln!("q{qid}: cqe entry={user_data} res={res}");
            }
            let i = user_data as usize;
            if res < 0 {
                let err = -res;
                let registered = entries.get(i).is_some_and(|e| e.registered);
                let can_retry = std::time::Instant::now() < register_deadline;
                match classify_cqe_error(err, mount.running(), registered, can_retry) {
                    CqeErrorAction::Stop => return Ok(()),
                    CqeErrorAction::RetryRegister => {
                        if let Some(ent) = entries.get(i) {
                            retry_delay = true;
                            arm(&mut ring, ent, i as u64, CMD_REGISTER, 0);
                            in_flight += 1;
                        }
                        continue;
                    }
                    CqeErrorAction::KeepServing => {
                        if trace {
                            eprintln!("q{qid}: entry {i} error {err}; keeping remaining entries active");
                        }
                        continue;
                    }
                    CqeErrorAction::Fatal => return Err(io::Error::from_raw_os_error(err)),
                }
            }
            let Some(ent) = entries.get_mut(i) else {
                continue;
            };
            ent.registered = true;
            let Some(hdr) = ent.in_header() else { continue };
            ent.commit_id = u64::from_ne_bytes(
                ent.header[ENT_COMMIT_ID_AT..ENT_COMMIT_ID_AT + 8]
                    .try_into()
                    .expect("eight bytes"),
            );

            // The request as it would have arrived in one piece: its own
            // header, then whatever followed it. Where nothing followed —
            // which is every operation but a write and a few that carry a
            // name — the header is copied out on its own and the payload
            // buffer is left free for the answer to be written straight into.
            let payload_sz = ent.payload_sz().min(ent.buffer.len() - OP_SLACK);
            let op_len = header_len(hdr.opcode, &ent.header[OP_IN_AT..ENT_AT]);
            let at = OP_SLACK - op_len;

            reply.clear();
            let started = stats.enabled.then(std::time::Instant::now);
            let outcome = if payload_sz == 0 {
                let mut head = [0u8; OP_SLACK];
                head[..op_len].copy_from_slice(&ent.header[OP_IN_AT..OP_IN_AT + op_len]);
                let (_, back) = ent.buffer.split_at_mut(OP_SLACK);
                fs::dispatch_ring(
                    mount,
                    agreed,
                    &mut open_files,
                    &hdr,
                    &head[..op_len],
                    &mut reply,
                    back,
                )
            } else {
                // The header goes in front of what followed it, so the two are
                // one run of bytes and nothing large is copied.
                ent.buffer[at..OP_SLACK].copy_from_slice(&ent.header[OP_IN_AT..OP_IN_AT + op_len]);
                let body = &ent.buffer[at..OP_SLACK + payload_sz];
                fs::dispatch_ring(
                    mount,
                    agreed,
                    &mut open_files,
                    &hdr,
                    body,
                    &mut reply,
                    &mut [],
                )
            };
            let (error, len) = match outcome {
                // The answer was written straight into the payload buffer.
                Ok(Handled::Data(n)) => (0, n),
                Ok(Handled::Ok) => {
                    let n = reply.len().min(payload);
                    ent.buffer[OP_SLACK..OP_SLACK + n].copy_from_slice(&reply[..n]);
                    (0, n)
                }
                Ok(Handled::None) => (0, 0),
                Err(e) => (-e, 0),
            };
            if let Some(t) = started {
                stats.record(hdr.opcode, t.elapsed(), len);
            }

            // `fuse_out_header`, in the block the request's own header came in.
            let out = abi::OutHeader {
                len: (size_of::<abi::OutHeader>() + len) as u32,
                error,
                unique: hdr.unique,
            };
            ent.header[..size_of::<abi::OutHeader>()].copy_from_slice(&crate::pod::bytes_of(&out));
            ent.header[ENT_PAYLOAD_SZ_AT..ENT_PAYLOAD_SZ_AT + 4]
                .copy_from_slice(&(len as u32).to_ne_bytes());

            if trace {
                let head: Vec<String> = ent.header[OP_IN_AT..OP_IN_AT + 16]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                eprintln!(
                    "q{qid}: op={} unique={} nodeid={} payload_sz={} op_len={} op_in={} -> error={error} len={len}",
                    abi::opcode::name(hdr.opcode),
                    hdr.unique,
                    hdr.nodeid,
                    payload_sz,
                    op_len,
                    head.join(""),
                );
            }
            let commit_id = ent.commit_id;
            let ent = &entries[i];
            arm(&mut ring, ent, i as u64, CMD_COMMIT_AND_FETCH, commit_id);
            in_flight += 1;
        }
        if retry_delay && mount.running() {
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
        if !mount.running() || session::is_terminating() {
            return Ok(());
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CqeErrorAction {
    /// Connection is shutting down; exit cleanly.
    Stop,
    /// `FUSE_INIT` has not finished inside the kernel yet; re-arm `CMD_REGISTER`.
    RetryRegister,
    /// Ring is already active on this queue; drop this entry but keep serving
    /// the remaining entries so CPUs mapped to this worker do not deadlock.
    KeepServing,
    /// Registration failed before the ring activated; fall back to `/dev/fuse`.
    Fatal,
}

fn classify_cqe_error(
    err: i32,
    running: bool,
    registered: bool,
    can_retry_register: bool,
) -> CqeErrorAction {
    if !running || matches!(err, libc::ENOTCONN | libc::ECANCELED | libc::ECONNABORTED) {
        return CqeErrorAction::Stop;
    }
    if !registered {
        if err == libc::EAGAIN && can_retry_register {
            CqeErrorAction::RetryRegister
        } else {
            CqeErrorAction::Fatal
        }
    } else {
        CqeErrorAction::KeepServing
    }
}

/// Put one command for this entry on the ring.
fn arm(ring: &mut Ring, ent: &Entry, index: u64, cmd_op: u32, commit_id: u64) {
    let qid = ent.qid;
    let mut sqe = ring.slot();
    sqe.prepare(OP_URING_CMD, ent_fd(), cmd_op, index);
    sqe.set_addr_len(ent.iov.as_ptr() as u64, 2);
    // `struct fuse_uring_cmd_req`: flags, the identifier to commit, the queue.
    let cmd = sqe.cmd();
    cmd[..8].copy_from_slice(&0u64.to_ne_bytes());
    cmd[8..16].copy_from_slice(&commit_id.to_ne_bytes());
    cmd[16..18].copy_from_slice(&qid.to_ne_bytes());
}

/// The connection's file descriptor, which every command on the ring names.
///
/// Set once before any queue starts.
static FUSE_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

fn ent_fd() -> i32 {
    FUSE_FD.load(std::sync::atomic::Ordering::Relaxed)
}

pub fn set_connection(session: &session::Session) {
    FUSE_FD.store(session.raw_fd(), std::sync::atomic::Ordering::Relaxed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cqe_error_classification_retries_eagain_and_keeps_active_ring_alive() {
        // Teardown errors stop cleanly regardless of registration state.
        for err in [libc::ENOTCONN, libc::ECANCELED, libc::ECONNABORTED] {
            assert_eq!(
                classify_cqe_error(err, true, false, true),
                CqeErrorAction::Stop
            );
            assert_eq!(
                classify_cqe_error(err, true, true, false),
                CqeErrorAction::Stop
            );
        }
        assert_eq!(
            classify_cqe_error(libc::EINVAL, false, false, false),
            CqeErrorAction::Stop
        );

        // Unregistered entry hitting EAGAIN retries while within deadline,
        // and becomes Fatal once the deadline expires.
        assert_eq!(
            classify_cqe_error(libc::EAGAIN, true, false, true),
            CqeErrorAction::RetryRegister
        );
        assert_eq!(
            classify_cqe_error(libc::EAGAIN, true, false, false),
            CqeErrorAction::Fatal
        );
        // Other pre-registration failures fall back to /dev/fuse.
        assert_eq!(
            classify_cqe_error(libc::ENOSYS, true, false, true),
            CqeErrorAction::Fatal
        );

        // Once registered (ring active), per-entry errors like ENOENT must not
        // tear down the worker and deadlock the CPUs mapped to its queues.
        assert_eq!(
            classify_cqe_error(libc::ENOENT, true, true, false),
            CqeErrorAction::KeepServing
        );
        assert_eq!(
            classify_cqe_error(libc::EINVAL, true, true, false),
            CqeErrorAction::KeepServing
        );
    }
}
