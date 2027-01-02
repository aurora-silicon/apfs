// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! `apfuse-mount` — mount an APFS container through FUSE.
//!
//! FUSE is a Linux interface here: the server talks to `/dev/fuse` and calls
//! `mount(2)` itself, so there is nothing to build on other systems.

#[cfg(target_os = "linux")]
mod abi;
#[cfg(target_os = "linux")]
mod fs;
#[cfg(target_os = "linux")]
mod mount;
#[cfg(target_os = "linux")]
mod pod;
#[cfg(target_os = "linux")]
mod ring;
#[cfg(target_os = "linux")]
mod session;
#[cfg(target_os = "linux")]
mod uring;

#[cfg(target_os = "linux")]
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::ExitCode;

#[cfg(target_os = "linux")]
fn usage() -> ExitCode {
    eprintln!(
        "usage: apfuse-mount <device> <mountpoint> [-o options]\n\n\
         options:\n  \
         ro                 mount read-only\n  \
         experiment         allow writing an encrypted volume\n  \
         allow_other        let other users reach the mount\n  \
         partition=N        select GPT entry N in a regular disk image (1-based)\n  \
         tier2=<path>       secondary (tier-2) store of a Fusion container (read-only)\n  \
         tier2_partition=N  select GPT entry N in tier2 (1-based)\n  \
         volume_uuid=UUID   identify the APFS volume (may also pin a slot)\n  \
         volume=N           mount the volume in container slot N\n  \
         seal_sha256=HEX    require this sealed catalog root and mount read-only\n  \
         password=<pass>    unlock an encrypted container\n  \
         password_file=<p>  read it from a file, or from stdin as `-`\n  \
         snapshot=<name>    mount a snapshot of the volume, read-only\n  \
         threads=N          worker threads (default: one per core)\n  \
         stats              report a request histogram at unmount\n  \
         foreground         do not detach\n  \
         uring              carry requests on an io_uring, when the kernel\n                     \
                            allows it\n  \
         sqpoll             with uring, let a kernel thread watch the queue,\n                     \
                            so answering costs no system call\n"
    );
    ExitCode::from(2)
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let (Some(device), Some(mountpoint)) = (args.next(), args.next()) else {
        return usage();
    };
    let mut options = String::new();
    let mut rest = args.peekable();
    while let Some(a) = rest.next() {
        if a == "-o" {
            let Some(value) = rest.next() else {
                return usage();
            };
            if !options.is_empty() {
                options.push(',');
            }
            options.push_str(&value);
        } else {
            return usage();
        }
    }
    // Options can also come from the environment, so that a whole suite of
    // tests can be run again over a different transport without every one of
    // them being told about it.
    if let Some(extra) = std::env::var_os("APFUSE_OPTS")
        && let Some(extra) = extra.to_str()
        && !extra.is_empty()
    {
        if !options.is_empty() {
            options.push(',');
        }
        options.push_str(extra);
    }
    let opt = |k: &str| {
        options
            .split(',')
            .find_map(|o| o.strip_prefix(&format!("{k}=")).map(str::to_string))
    };
    let has = |k: &str| options.split(',').any(|o| o == k);

    let mut volume = None;
    let mut uuid = None;
    let mut partition = None;
    let mut tier2 = None;
    let mut tier2_partition = None;
    let mut snapshot = None;
    for option in options.split(',') {
        let (key, value) = option.split_once('=').unwrap_or((option, ""));
        match key {
            "partition" => {
                let Ok(n) = value.parse::<std::num::NonZeroU32>() else {
                    return usage();
                };
                if partition.replace(n.get()).is_some() {
                    return usage();
                }
            }
            "tier2" => {
                if value.is_empty() || tier2.replace(value.to_string()).is_some() {
                    return usage();
                }
            }
            "tier2_partition" => {
                let Ok(n) = value.parse::<std::num::NonZeroU32>() else {
                    return usage();
                };
                if tier2_partition.replace(n.get()).is_some() {
                    return usage();
                }
            }
            "volume_uuid" => {
                let Some(id) = apfuse_core::volume_select::parse_uuid(value.as_bytes()) else {
                    return usage();
                };
                if uuid.replace(id).is_some() {
                    return usage();
                }
            }
            "vol" | "volume" => {
                let Ok(slot) = value.parse::<usize>() else {
                    return usage();
                };
                if volume.replace(slot).is_some() {
                    return usage();
                }
            }
            "snapshot" => {
                if value.is_empty()
                    || value.len() > 255
                    || snapshot.replace(value.to_string()).is_some()
                {
                    return usage();
                }
            }
            "" | "foreground" | "ro" | "rw" | "experiment" | "allow_other" | "stats" | "uring" | "sqpoll"
                if !option.contains('=') => {}
            "threads" | "password" | "password_file" | "seal_sha256" if option.contains('=') => {}
            _ => return usage(),
        }
    }
    let selector = apfuse_core::volume_select::VolumeSelector { slot: volume, uuid };
    let threads: usize = opt("threads")
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        })
        .max(1);

    // An encrypted container needs its key before anything below a volume
    // superblock will read. A file keeps that password out of the process's
    // own command line, where anyone on the machine can read it.
    if let Some(path) = opt("password_file") {
        match read_password(path.as_ref()) {
            Ok(password) => apfuse_fs::keybag::set_password(&password),
            Err(e) => {
                eprintln!("apfuse: {path}: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else if let Some(password) = opt("password") {
        apfuse_fs::keybag::set_password(password.as_bytes());
    }
    let mut pin = None;
    for option in options.split(',') {
        if option.split('=').next() == Some("seal_sha256") {
            let Some(value) = option
                .strip_prefix("seal_sha256=")
                .and_then(|v| apfuse_core::integrity::parse_sha256_hex(v.as_bytes()))
            else {
                eprintln!("apfuse-mount: seal_sha256 requires 64 hex digits");
                return ExitCode::FAILURE;
            };
            if pin.replace(value).is_some() || has("rw") {
                return usage();
            }
        }
    }
    if (tier2_partition.is_some() && tier2.is_none()) || (tier2.is_some() && has("rw")) {
        return usage();
    }
    let mut read_only = has("ro") || snapshot.is_some() || pin.is_some() || tier2.is_some();
    let open = |read_only: bool| -> Result<mount::Mount, (String, Option<&'static str>)> {
        let dev = apfuse_fs::partition::open_target(Path::new(&device), read_only, partition)
            .map_err(|e| (e.to_string(), None))?;
        let tier2_dev = match tier2.as_deref() {
            Some(p) => Some(
                apfuse_fs::partition::open_target(Path::new(p), true, tier2_partition)
                    .map_err(|e| (e.to_string(), None))?,
            ),
            None => None,
        };
        mount::Mount::open_at_with_tier2(
            dev,
            tier2_dev,
            selector.clone(),
            read_only,
            has("experiment"),
            snapshot.as_deref().map(str::as_bytes),
        )
        .map_err(|e| (e.to_string(), mount::read_only_reason(&e)))
    };
    // A volume this frontend may not write is still worth reading: a mount
    // that was not asked to be read-only falls back to it, and says why,
    // rather than failing. The attempt wrote nothing.
    let mounted = match open(read_only) {
        Err((_, Some(why))) if !read_only => {
            eprintln!("apfuse-mount: {device}: mounting read-only: {why}");
            read_only = true;
            open(true)
        }
        other => other,
    };
    let mounted = match mounted {
        Ok(m) => m,
        Err((e, _)) => {
            eprintln!("apfuse-mount: {device}: {e}");
            return ExitCode::FAILURE;
        }
    };

    let seal_status = mounted.session.read().published().seal_status();
    if let Err(msg) = check_seal_pin(pin, seal_status) {
        eprintln!("apfuse-mount: {msg}");
        return ExitCode::FAILURE;
    }
    if let Some(notice) = seal_mount_notice(&device, seal_status) {
        eprintln!("{notice}");
    }

    // A mount that ended without its open files being closed left them in the
    // private directory; nothing is coming back for them.
    if !read_only {
        match mounted.session.reap_orphans() {
            Ok(0) => {}
            Ok(n) => eprintln!("apfuse-mount: took away {n} file(s) a previous mount left open"),
            Err(e) => {
                eprintln!("apfuse-mount: private directory recovery failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let session =
        match session::Session::mount(Path::new(&mountpoint), read_only, has("allow_other")) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("apfuse-mount: {mountpoint}: {e}");
                return ExitCode::FAILURE;
            }
        };

    // Every worker reads from the same connection; the kernel hands each read
    // one whole request, so no further coordination is needed.
    let agreed = fs::Negotiated::default();
    if has("uring") {
        agreed.want_ring();
    }
    let stats = fs::Stats::new(has("stats"));
    let result = std::thread::scope(|scope| {
        // An operation that is not followed by another should still become
        // durable promptly, so something has to publish an idle transaction.
        let flusher = {
            let mounted = &mounted;
            scope.spawn(move || {
                while mounted.running() {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    let _ = mounted.session.flush_idle();
                }
            })
        };
        // Telling the kernel to forget a name cannot be done from inside the
        // request that removed it, and must not wait either: until the message
        // goes out the kernel answers from a name that is no longer there.
        let forgetter = session.try_clone().ok().map(|dev| {
            let mounted = &mounted;
            scope.spawn(move || fs::send_forgotten(&dev, mounted))
        });

        let mut handles = Vec::with_capacity(threads);
        for _ in 0..threads {
            let dev = match session.try_clone() {
                Ok(d) => d,
                Err(e) => {
                    mounted.stop();
                    // Detach the FUSE mount before exiting the scope so any
                    // already-spawned workers blocked in `read(/dev/fuse)`
                    // observe `ENODEV` instead of deadlocking `thread::scope`.
                    let _ = session.unmount();
                    return Err(e);
                }
            };
            let mounted = &mounted;
            let agreed = &agreed;
            let stats = &stats;
            handles.push(scope.spawn(move || fs::serve(&dev, mounted, agreed, stats)));
        }
        // Requests can also come on an io_uring, which costs no system call
        // per request. The kernel only takes a registration once the
        // connection is initialised, which happens on the first request the
        // ordinary way, so each queue waits for that and then takes over.
        if has("uring") {
            // The descriptor every command on the ring names has to outlive
            // the queues that name it.
            ring::set_connection(&session);
            // The kernel will not use the ring until every queue it counted
            // exists and has an entry waiting — one per processor, not one
            // per worker — and until then it keeps sending requests the
            // ordinary way. Fewer than all of them is the same as none.
            // A polling thread per ring takes a processor's attention even
            // when the mount is idle, so it is asked for rather than assumed.
            let polled = has("sqpoll");
            let workers = threads.min(ring::max_queues()).max(1);
            for worker in 0..workers {
                let mounted = &mounted;
                let agreed = &agreed;
                let stats = &stats;
                handles.push(scope.spawn(move || {
                    ring::serve_when_ready(mounted, agreed, stats, worker, workers, polled)
                }));
            }
        }
        let mut failure = None;
        for h in handles {
            if let Ok(Err(e)) = h.join() {
                failure = Some(e);
            }
        }
        mounted.stop();
        let _ = flusher.join();
        if let Some(forgetter) = forgetter {
            let _ = forgetter.join();
        }
        // Whatever the last requests left open belongs on disk, and block
        // zero then says the container was left in order, as an unmount on
        // macOS leaves it and as a checker expects.
        if !read_only {
            mounted
                .session
                .finish()
                .map_err(std::io::Error::other)?;
        }
        match failure {
            Some(e) => Err(e),
            None => Ok(()),
        }
    });

    let _ = stats.report(&mut std::io::stderr());
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("apfuse-mount: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("apfuse-mount: FUSE mounting is available on Linux only");
    std::process::exit(2);
}

/// Read a password from a file, or from standard input when named `-`.
///
/// A trailing newline is the shell's, not the password's.
#[cfg(target_os = "linux")]
fn read_password(path: &str) -> std::io::Result<Vec<u8>> {
    use std::io::{BufRead as _, Read as _};
    let mut buf = Vec::new();
    if path == "-" {
        std::io::stdin().lock().read_until(b'\n', &mut buf)?;
    } else {
        std::fs::File::open(path)?.read_to_end(&mut buf)?;
    }
    while buf.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        buf.pop();
    }
    Ok(buf)
}

#[cfg(target_os = "linux")]
fn check_seal_pin(
    pin: Option<[u8; 32]>,
    status: Option<apfuse_core::integrity::SealStatus>,
) -> Result<(), &'static str> {
    use apfuse_core::integrity::SealStatus;
    let Some(expected) = pin else {
        return Ok(());
    };
    match status {
        Some(SealStatus::Intact(actual)) if actual == expected => Ok(()),
        Some(SealStatus::Broken { .. }) => {
            Err("volume seal is broken and cannot satisfy required seal_sha256")
        }
        _ => Err("volume does not match the required seal_sha256"),
    }
}

#[cfg(target_os = "linux")]
fn seal_mount_notice(
    device: &str,
    status: Option<apfuse_core::integrity::SealStatus>,
) -> Option<String> {
    use apfuse_core::integrity::SealStatus;
    match status {
        Some(SealStatus::Intact(_)) => Some(format!(
            "apfuse-mount: {device}: volume seal verified (SHA-256 catalog tree and file data hashes checked)"
        )),
        Some(SealStatus::Broken { broken_xid }) if broken_xid != 0 => Some(format!(
            "apfuse-mount: {device}: warning: volume seal broken at xid {broken_xid}; read-only without seal verification: metadata/omap/fext checksums verified, catalog tree and file data hashes NOT verified"
        )),
        Some(SealStatus::Broken { .. }) => Some(format!(
            "apfuse-mount: {device}: warning: volume seal broken; read-only without seal verification: metadata/omap/fext checksums verified, catalog tree and file data hashes NOT verified"
        )),
        None => None,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod seal_tests {
    use super::{check_seal_pin, seal_mount_notice};
    use apfuse_core::integrity::SealStatus;

    #[test]
    fn broken_seal_is_rejected_by_pin_and_logged_as_unverified() {
        let digest = [0x42; 32];
        assert_eq!(check_seal_pin(Some(digest), Some(SealStatus::Intact(digest))), Ok(()));
        assert!(check_seal_pin(Some(digest), Some(SealStatus::Intact([0x11; 32]))).is_err());

        let broken = Some(SealStatus::Broken { broken_xid: 5755 });
        assert_eq!(check_seal_pin(None, broken), Ok(()));
        let err = check_seal_pin(Some(digest), broken).unwrap_err();
        assert!(err.contains("broken"), "{err}");

        let notice = seal_mount_notice("/dev/loop0", broken).unwrap();
        assert!(notice.contains("broken at xid 5755"), "{notice}");
        assert!(notice.contains("metadata/omap/fext checksums verified"), "{notice}");
        assert!(notice.contains("NOT verified"), "{notice}");

        let intact_notice = seal_mount_notice("/dev/loop0", Some(SealStatus::Intact(digest))).unwrap();
        assert!(intact_notice.contains("seal verified"), "{intact_notice}");
        assert!(seal_mount_notice("/dev/loop0", None).is_none());
    }
}
