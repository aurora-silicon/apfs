// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Random access to a restore image, on disk or at an HTTPS URL.
//!
//! An IPSW is a zip of 13 GB or more, and a stub needs about 70 MB of it, so a
//! URL is read with HTTP range requests (through `curl`, which brings TLS and
//! the system's trust store) and never downloaded whole.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

pub trait Source: Send + Sync {
    fn len(&self) -> u64;
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
}

pub fn open(location: &str) -> io::Result<Box<dyn Source>> {
    if location.starts_with("https://") {
        Ok(Box::new(Remote::open(location)?))
    } else if location.contains("://") {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "only https:// URLs are read",
        ))
    } else {
        let file = File::open(location)?;
        let len = file.metadata()?.len();
        Ok(Box::new(Local { file, len }))
    }
}

struct Local {
    file: File,
    len: u64,
}

impl Source for Local {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.file.read_exact_at(buf, offset)
    }
}

/// Reads smaller than this come out of one cached window, so a zip entry's
/// local header and a small member's data cost one request between them.
const WINDOW: u64 = 256 << 10;

/// Largest byte range requested in a single HTTP request. Large reads (such as
/// a BaseSystem image) are split into chunks of this size so a mid-stream reset
/// retries only the affected chunk instead of restarting from byte 0.
const MAX_CHUNK: u64 = 16 << 20;

/// Maximum attempts for a single HTTP request on transient transport failures.
const MAX_ATTEMPTS: usize = 5;

/// Base backoff between retries (doubles per attempt, capped at 4 s).
const RETRY_BASE_MS: u64 = 500;

struct Remote {
    url: String,
    len: u64,
    window: Mutex<(u64, Vec<u8>)>,
    cacert: Option<PathBuf>,
    extra_env: Vec<(String, String)>,
    speed_time: u64,
    max_chunk: u64,
}

impl Remote {
    fn open(url: &str) -> io::Result<Self> {
        Self::open_with(url, None, &[], 30, MAX_CHUNK)
    }

    fn open_with(
        url: &str,
        cacert: Option<PathBuf>,
        extra_env: &[(String, String)],
        speed_time: u64,
        max_chunk: u64,
    ) -> io::Result<Self> {
        let len = probe(url, |args| {
            curl_with(args, url, cacert.as_deref(), extra_env, speed_time, 64 << 10)
        })?;
        Ok(Self {
            url: url.to_string(),
            len,
            window: Mutex::new((0, Vec::new())),
            cacert,
            extra_env: extra_env.to_vec(),
            speed_time,
            max_chunk,
        })
    }

    fn fetch_into(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        fetch_chunks(
            offset,
            buf,
            self.max_chunk,
            MAX_ATTEMPTS,
            sleep_backoff,
            |off, n| {
                let range = format!("{off}-{}", off + n - 1);
                let limit = n.to_string();
                let args = [
                    "--range",
                    &range,
                    "--max-filesize",
                    &limit,
                    "--write-out",
                    "\n%{http_code} %header{content-range}",
                ];
                // Never take the whole file for a piece of it; include room for
                // curl's final-response metadata in the pipe cap.
                match curl_once_with(
                    &args,
                    &self.url,
                    self.cacert.as_deref(),
                    &self.extra_env,
                    self.speed_time,
                    n.saturating_add(512),
                ) {
                    CurlOutcome::Ok(bytes) => validate_range(bytes, &range, n, self.len),
                    CurlOutcome::Fatal(e) if is_filesize_exceeded(&e.to_string()) => {
                        CurlOutcome::Fatal(whole_file_error(&self.url))
                    }
                    other => other,
                }
            },
        )
    }

    fn fetch(&self, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; len as usize];
        self.fetch_into(offset, &mut buf)?;
        Ok(buf)
    }
}

fn whole_file_error(url: &str) -> io::Error {
    io::Error::other(format!(
        "{url}: the server sends only the whole file. A proxy or filter on this network may \
         be the reason; try another network"
    ))
}

fn is_filesize_exceeded(msg: &str) -> bool {
    msg.contains("(63)")
        || msg.contains("Maximum file size exceeded")
        || msg.contains("maximum allowed file size")
}

/// A small file at an HTTPS address, in memory.
pub fn small(url: &str, limit: u64) -> io::Result<Vec<u8>> {
    let data = curl_with(
        &["--max-filesize", &limit.to_string()],
        url,
        None,
        &[],
        30,
        limit,
    )?;
    if data.len() as u64 > limit {
        return Err(io::Error::other(format!("{url}: larger than {limit} bytes")));
    }
    Ok(data)
}

/// Ask for the first byte. The answer says whether the server serves ranges
/// and how long the file is. Some of Apple's servers serve ranges without
/// announcing it in `Accept-Ranges`, so that header doesn't count.
fn probe(url: &str, run: impl FnOnce(&[&str]) -> io::Result<Vec<u8>>) -> io::Result<u64> {
    // A server that ignores the range would send the whole file.
    let args = ["--range", "0-0", "--max-filesize", "1024", "--dump-header", "-", "--output", "/dev/null"];
    let out = run(&args).map_err(|e| {
        if is_filesize_exceeded(&e.to_string()) { whole_file_error(url) } else { e }
    })?;
    let headers = String::from_utf8_lossy(&out);
    let last = last_response_block(&headers);
    let status = last.lines().next().and_then(|l| l.split_whitespace().nth(1));
    let range = last.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("content-range").then(|| v.trim())
    });
    if status != Some("206") {
        return Err(whole_file_error(url));
    }
    range
        .and_then(|v| v.strip_prefix("bytes 0-0/"))
        .and_then(|v| v.parse().ok())
        .filter(|len| *len > 0)
        .ok_or_else(|| io::Error::other(format!("{url}: the server doesn't say how long the file is")))
}

/// Return the final HTTP response header block from `curl --head --location`
/// output, splitting on blank lines rather than substring `"HTTP/"` so header
/// values like `Via: 1.1 proxy (HTTP/1.1)` cannot truncate earlier headers.
fn last_response_block(headers: &str) -> &str {
    let mut current_start: Option<usize> = None;
    let mut last = "";
    let mut offset = 0usize;
    for line in headers.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            if let Some(start) = current_start.take() {
                last = &headers[start..offset];
            }
        } else if current_start.is_none() && trimmed.starts_with("HTTP/") {
            current_start = Some(offset);
        }
        offset += line.len();
    }
    if let Some(start) = current_start {
        last = &headers[start..];
    }
    last
}

impl Source for Remote {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        let want = buf.len() as u64;
        if offset.checked_add(want).is_none_or(|end| end > self.len) {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if want == 0 {
            return Ok(());
        }
        if want >= WINDOW {
            return self.fetch_into(offset, buf);
        }
        let mut window = self.window.lock().unwrap_or_else(|e| e.into_inner());
        let (start, data) = &*window;
        if offset < *start || offset + want > start + data.len() as u64 {
            let len = WINDOW.min(self.len - offset);
            *window = (offset, self.fetch(offset, len)?);
        }
        let at = (offset - window.0) as usize;
        buf.copy_from_slice(&window.1[at..at + buf.len()]);
        Ok(())
    }
}

pub(crate) enum CurlOutcome {
    Ok(Vec<u8>),
    Transient(io::Error),
    Fatal(io::Error),
}

pub(crate) fn is_proxy_auth_error(code: Option<i32>, stderr: &str) -> bool {
    matches!(code, Some(56 | 22))
        && (stderr.contains("HTTP code 407")
            || stderr.contains("response 407")
            || stderr.contains("error: 407"))
}

pub(crate) fn is_transient_curl(code: Option<i32>, stderr: &str) -> bool {
    if is_proxy_auth_error(code, stderr) {
        return false;
    }
    match code {
        // Transient DNS, connect, partial transfer, timeout, TLS handshake
        // reset, empty reply, send/recv reset (56), or HTTP/2 stream error.
        Some(6 | 7 | 18 | 28 | 35 | 52 | 55 | 56 | 92) => true,
        // With --fail, curl exits 22 on HTTP >= 400. Retry only 429 and 5xx,
        // never 403/404 or certificate verification failures (exit 60).
        Some(22) => {
            stderr.contains("error: 429")
                || stderr.contains("error: 500")
                || stderr.contains("error: 502")
                || stderr.contains("error: 503")
                || stderr.contains("error: 504")
        }
        _ => false,
    }
}

pub(crate) fn sleep_backoff(attempt: usize) {
    let shift = attempt.saturating_sub(1).min(3) as u32;
    let ms = (RETRY_BASE_MS << shift).min(4_000);
    thread::sleep(Duration::from_millis(ms));
}

pub(crate) fn retry_transient<F, S>(
    max_attempts: usize,
    mut sleep: S,
    mut call: F,
) -> io::Result<Vec<u8>>
where
    F: FnMut() -> CurlOutcome,
    S: FnMut(usize),
{
    let attempts = max_attempts.max(1);
    for attempt in 1..=attempts {
        match call() {
            CurlOutcome::Ok(data) => return Ok(data),
            CurlOutcome::Fatal(e) => return Err(e),
            CurlOutcome::Transient(e) => {
                if attempt == attempts {
                    return Err(e);
                }
                sleep(attempt);
            }
        }
    }
    unreachable!()
}

fn fetch_chunks<F, S>(
    offset: u64,
    buf: &mut [u8],
    max_chunk: u64,
    max_attempts: usize,
    mut sleep: S,
    mut fetch_one: F,
) -> io::Result<()>
where
    F: FnMut(u64, u64) -> CurlOutcome,
    S: FnMut(usize),
{
    let step = max_chunk.max(1) as usize;
    let mut done = 0usize;
    while done < buf.len() {
        let chunk_len = (buf.len() - done).min(step);
        let chunk_off = offset + done as u64;
        let data = retry_transient(max_attempts, &mut sleep, || {
            match fetch_one(chunk_off, chunk_len as u64) {
                CurlOutcome::Ok(bytes) => {
                    if bytes.len() == chunk_len {
                        CurlOutcome::Ok(bytes)
                    } else {
                        CurlOutcome::Transient(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!(
                                "asked for {chunk_len} bytes at {chunk_off}, got {}",
                                bytes.len()
                            ),
                        ))
                    }
                }
                other => other,
            }
        })?;
        buf[done..done + chunk_len].copy_from_slice(&data);
        done += chunk_len;
    }
    Ok(())
}

// --write-out appends a single line after the binary payload, including
// after redirects. Never search the payload for an HTTP header block.
fn validate_range(mut bytes: Vec<u8>, range: &str, size: u64, total: u64) -> CurlOutcome {
    let Some(split) = bytes.iter().rposition(|b| *b == b'\n') else {
        return CurlOutcome::Fatal(io::Error::other("missing HTTP range metadata"));
    };
    let wanted = format!("206 bytes {range}/{total}");
    if !bytes[split + 1..].eq_ignore_ascii_case(wanted.as_bytes()) {
        return CurlOutcome::Fatal(io::Error::other(
            "could not verify the requested byte range and total size. Check that the server supports HTTP 206 and curl can report Content-Range",
        ));
    }
    if split as u64 > size {
        return CurlOutcome::Fatal(io::Error::other("HTTP response exceeds the requested byte range"));
    }
    // fetch_chunks retries short transfers without publishing a partial window.
    bytes.truncate(split);
    CurlOutcome::Ok(bytes)
}

/// Upper bound on total wall-clock time for a single curl request, scaled to
/// the piece size so slow connections (e.g. ~16 KiB/s on a 16 MiB chunk) can
/// still finish while `--speed-time` aborts genuinely stalled connections and
/// an adversarial 1-byte/s trickle cannot run forever.
fn max_time_secs(cap: u64, speed_time: u64) -> u64 {
    let slow_floor = cap / (16 << 10);
    speed_time.saturating_mul(2).saturating_add(slow_floor).max(120)
}

fn curl_once_with(
    args: &[&str],
    url: &str,
    cacert: Option<&Path>,
    extra_env: &[(String, String)],
    speed_time: u64,
    cap: u64,
) -> CurlOutcome {
    use std::io::Read;
    use std::process::Stdio;
    let speed_time_s = speed_time.to_string();
    let max_time_s = max_time_secs(cap, speed_time).to_string();
    // `-q` must be the very first argument so `curl` ignores any ambient
    // `~/.curlrc` (which could set `insecure` or alter TLS behavior).
    let mut cmd = Command::new("curl");
    cmd.arg("-q")
        .args(["--max-time", &max_time_s, "--globoff"])
        .args(["--silent", "--show-error", "--fail", "--location"])
        .args(["--proto", "=https", "--proto-redir", "=https"])
        .args([
            "--connect-timeout",
            "30",
            "--speed-time",
            &speed_time_s,
            "--speed-limit",
            "1",
        ]);
    if let Some(ca) = cacert {
        cmd.arg("--cacert").arg(ca);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = match cmd
        .args(args)
        .arg("--")
        .arg(url)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(e) => return CurlOutcome::Fatal(e),
    };
    // A server may ignore Range and send the complete image without a
    // Content-Length. Bound the pipe even if curl cannot enforce its cap.
    // Drain stderr concurrently so a full diagnostics pipe cannot stall us.
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let status = thread::scope(|scope| -> io::Result<_> {
        let diagnostics = scope.spawn(|| {
            err.by_ref().take(8192).read_to_end(&mut stderr)?;
            io::copy(&mut err, &mut io::sink())
        });
        let read = out.by_ref().take(cap.saturating_add(1)).read_to_end(&mut stdout);
        if read.is_err() || stdout.len() as u64 > cap {
            let _ = child.kill();
        }
        let status = child.wait()?;
        diagnostics
            .join()
            .map_err(|_| io::Error::other("failed to read curl diagnostics"))??;
        read?;
        Ok(status)
    });
    let status = match status {
        Ok(s) => s,
        Err(e) => return CurlOutcome::Fatal(e),
    };
    if stdout.len() as u64 > cap || status.code() == Some(63) {
        return CurlOutcome::Fatal(io::Error::other(
            "curl: (63) restore response exceeded the requested size",
        ));
    }
    if status.success() {
        return CurlOutcome::Ok(stdout);
    }
    let stderr = String::from_utf8_lossy(&stderr);
    let trimmed = stderr.trim();
    if is_proxy_auth_error(status.code(), trimmed) {
        return CurlOutcome::Fatal(io::Error::other(format!(
            "{url}: proxy authentication required (HTTP 407); configure proxy credentials or \
             try another network"
        )));
    }
    let err = io::Error::other(format!(
        "curl: {}",
        trimmed.strip_prefix("curl: ").unwrap_or(trimmed)
    ));
    if is_transient_curl(status.code(), trimmed) {
        CurlOutcome::Transient(err)
    } else {
        CurlOutcome::Fatal(err)
    }
}

fn curl_with(
    args: &[&str],
    url: &str,
    cacert: Option<&Path>,
    extra_env: &[(String, String)],
    speed_time: u64,
    cap: u64,
) -> io::Result<Vec<u8>> {
    retry_transient(MAX_ATTEMPTS, sleep_backoff, || {
        curl_once_with(args, url, cacert, extra_env, speed_time, cap)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_response_block_ignores_http_substring_in_header_values() {
        let raw = "HTTP/1.1 302 Found\r\n\
Location: https://example.com/final.ipsw\r\n\
\r\n\
HTTP/2 200\r\n\
Accept-Ranges: bytes\r\n\
Content-Length: 123456\r\n\
Via: 1.1 cdn-proxy (HTTP/1.1)\r\n\
\r\n";
        let block = last_response_block(raw);
        assert!(block.contains("Accept-Ranges: bytes"));
        assert!(block.contains("Content-Length: 123456"));
        assert!(!block.contains("302 Found"));
    }

    #[test]
    fn a_partial_answer_decides_whether_ranges_work() {
        let ask = |answer: io::Result<&str>| {
            probe("https://example.invalid/x.ipsw", |args| {
                assert!(args.windows(2).any(|w| w == ["--range", "0-0"]));
                answer.map(|a| a.as_bytes().to_vec())
            })
        };
        let whole = "sends only the whole file";
        // Without Accept-Ranges, as one of Apple's servers answers.
        assert_eq!(ask(Ok("HTTP/2 206\r\ncontent-range: bytes 0-0/13958643712\r\n\r\n")).unwrap(), 13_958_643_712);
        // After a redirect.
        assert_eq!(ask(Ok("HTTP/1.1 302 Found\r\nLocation: https://b/\r\n\r\nHTTP/1.1 206 Partial Content\r\n\
                           Content-Range: bytes 0-0/42\r\n\r\n")).unwrap(), 42);
        // A server that announces ranges and then ignores them.
        let e = ask(Ok("HTTP/2 200\r\naccept-ranges: bytes\r\ncontent-length: 5\r\n\r\n")).unwrap_err();
        assert!(e.to_string().contains(whole), "{e}");
        let e = ask(Err(io::Error::other("curl: (63) Maximum file size exceeded"))).unwrap_err();
        assert!(e.to_string().contains(whole), "{e}");
        for bad in ["bytes 0-0/*", "bytes 0-0/0", "bytes 5-5/42", ""] {
            assert!(ask(Ok(&format!("HTTP/2 206\r\ncontent-range: {bad}\r\n\r\n"))).is_err(), "{bad}");
        }
        let e = ask(Err(io::Error::other("curl: (6) Could not resolve host"))).unwrap_err();
        assert!(e.to_string().contains("resolve host"), "{e}");
    }

    #[test]
    fn classifies_transient_and_fatal_curl_errors() {
        assert!(is_transient_curl(
            Some(56),
            "curl: (56) Recv failure: Connection reset by peer"
        ));
        assert!(is_transient_curl(Some(18), "curl: (18) transfer closed"));
        assert!(is_transient_curl(
            Some(28),
            "curl: (28) Operation timed out"
        ));
        assert!(is_transient_curl(
            Some(22),
            "curl: (22) The requested URL returned error: 503"
        ));
        assert!(is_transient_curl(
            Some(22),
            "curl: (22) The requested URL returned error: 429"
        ));
        assert!(!is_transient_curl(
            Some(22),
            "curl: (22) The requested URL returned error: 404"
        ));
        assert!(!is_transient_curl(
            Some(60),
            "curl: (60) SSL certificate problem"
        ));
        assert!(!is_transient_curl(Some(3), "curl: (3) URL rejected"));
    }

    #[test]
    fn retry_recovers_after_transient_reset_and_stops_on_fatal() {
        let mut calls = 0usize;
        let mut sleeps = Vec::new();
        let got = retry_transient(
            5,
            |n| sleeps.push(n),
            || {
                calls += 1;
                if calls < 3 {
                    CurlOutcome::Transient(io::Error::other("curl: (56) reset"))
                } else {
                    CurlOutcome::Ok(b"ok".to_vec())
                }
            },
        )
        .unwrap();
        assert_eq!(got, b"ok");
        assert_eq!(calls, 3);
        assert_eq!(sleeps, vec![1, 2]);

        let mut fatal_calls = 0usize;
        let err = retry_transient(
            5,
            |_| panic!("fatal error must not sleep/retry"),
            || {
                fatal_calls += 1;
                CurlOutcome::Fatal(io::Error::other("curl: (60) cert"))
            },
        )
        .unwrap_err();
        assert_eq!(fatal_calls, 1);
        assert!(err.to_string().contains("cert"));
    }

    #[test]
    fn fetch_chunks_retries_only_the_failed_chunk_and_short_reads() {
        let payload: Vec<u8> = (0..25u8).collect();
        let mut out = vec![0u8; payload.len()];
        let mut seen = Vec::new();
        let mut failed_chunk2 = 0usize;

        fetch_chunks(
            100,
            &mut out,
            10,
            4,
            |_| {},
            |off, len| {
                seen.push((off, len));
                let start = (off - 100) as usize;
                let end = start + len as usize;
                if off == 110 && failed_chunk2 == 0 {
                    failed_chunk2 += 1;
                    return CurlOutcome::Transient(io::Error::other(
                        "curl: (56) Recv failure: Connection reset by peer",
                    ));
                }
                if off == 110 && failed_chunk2 == 1 {
                    failed_chunk2 += 1;
                    // Short read (UnexpectedEof) must also retry only this chunk.
                    return CurlOutcome::Ok(payload[start..start + 4].to_vec());
                }
                CurlOutcome::Ok(payload[start..end].to_vec())
            },
        )
        .unwrap();

        assert_eq!(out, payload);
        assert_eq!(
            seen,
            vec![(100, 10), (110, 10), (110, 10), (110, 10), (120, 5)]
        );
    }

    #[test]
    fn fetch_chunks_exhausts_retries_and_surfaces_error() {
        let mut out = vec![0u8; 8];
        let mut attempts = 0usize;
        let err = fetch_chunks(
            0,
            &mut out,
            8,
            3,
            |_| {},
            |_, _| {
                attempts += 1;
                CurlOutcome::Transient(io::Error::other("curl: (56) reset"))
            },
        )
        .unwrap_err();
        assert_eq!(attempts, 3);
        assert!(err.to_string().contains("(56)"));
    }

    #[test]
    fn range_requires_the_requested_window_and_original_total() {
        for invalid in [
            "200 bytes 8-11/32",
            "206 bytes 0-3/32",
            "206 bytes 8-12/32",
            "206 bytes 8-11/33",
            "206 bytes 8-11/*",
            "206 ",
        ] {
            let data = format!("abcd\n{invalid}").into_bytes();
            assert!(matches!(
                validate_range(data, "8-11", 4, 32),
                CurlOutcome::Fatal(_)
            ));
        }
        for data in ["abcd", "abcde\n206 bytes 8-11/32"] {
            assert!(matches!(
                validate_range(data.as_bytes().to_vec(), "8-11", 4, 32),
                CurlOutcome::Fatal(_)
            ));
        }
        // Slow-line cap scales generously with chunk size (never 65 s for 16 MiB).
        assert!(max_time_secs(MAX_CHUNK, 30) >= 600);
        assert!(max_time_secs(256 << 10, 30) >= 120);
    }

    #[test]
    fn range_preserves_binary_body_and_retries_only_short_transfers() {
        let mut output = [0x55; 4];
        let mut attempts = 0;
        fetch_chunks(
            8,
            &mut output,
            4,
            2,
            |_| {},
            |_, n| {
                attempts += 1;
                let data = if attempts == 1 {
                    &b"x\n206 bytes 8-11/32"[..]
                } else {
                    &b"\0\n\xff\n\n206 BYTES 8-11/32"[..]
                };
                validate_range(data.to_vec(), "8-11", n, 32)
            },
        )
        .unwrap();
        assert_eq!(attempts, 2);
        assert_eq!(&output, b"\0\n\xff\n");

        let before = output;
        let result = fetch_chunks(
            8,
            &mut output,
            4,
            2,
            |_| panic!("invalid range retried"),
            |_, n| validate_range(b"abcd\n206 bytes 4-7/32".to_vec(), "8-11", n, 32),
        );
        assert!(result.is_err());
        assert_eq!(output, before);
    }

    #[test]
    fn proxy_407_is_not_transient_and_curl8_filesize_is_detected() {
        assert!(!is_transient_curl(
            Some(56),
            "curl: (56) CONNECT tunnel failed, response 407"
        ));
        assert!(!is_transient_curl(
            Some(56),
            "curl: (56) Received HTTP code 407 from proxy after CONNECT"
        ));
        assert!(is_filesize_exceeded(
            "curl: (63) Exceeded the maximum allowed file size (1024) with 1024 bytes"
        ));
        assert!(is_filesize_exceeded("curl: (63) Maximum file size exceeded"));
        let err = probe("https://example.invalid/x.ipsw", |_| {
            Err(io::Error::other(
                "curl: (63) Exceeded the maximum allowed file size (1024) with 1024 bytes",
            ))
        })
        .unwrap_err();
        assert!(err.to_string().contains("sends only the whole file"), "{err}");
    }

    /// Minimal stored-entry ZIP builder so we can exercise `zip::Archive` over
    /// a real local HTTPS server, including CRC-32 mismatch detection.
    fn make_stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
        let crc = crc32(data);
        let name_b = name.as_bytes();
        let mut out = Vec::new();
        // Local file header
        out.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // version needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(name_b);
        out.extend_from_slice(data);
        let cd_offset = out.len() as u32;
        // Central directory header
        out.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes()); // made by
        out.extend_from_slice(&20u16.to_le_bytes()); // needed
        out.extend_from_slice(&0u16.to_le_bytes()); // flags
        out.extend_from_slice(&0u16.to_le_bytes()); // stored
        out.extend_from_slice(&0u16.to_le_bytes()); // mod time
        out.extend_from_slice(&0u16.to_le_bytes()); // mod date
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name_b.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // extra len
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out.extend_from_slice(&0u16.to_le_bytes()); // disk start
        out.extend_from_slice(&0u16.to_le_bytes()); // internal attr
        out.extend_from_slice(&0u32.to_le_bytes()); // external attr
        out.extend_from_slice(&0u32.to_le_bytes()); // local header offset
        out.extend_from_slice(name_b);
        let cd_size = (out.len() as u32) - cd_offset;
        // End of central directory
        out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // disk
        out.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        out.extend_from_slice(&1u16.to_le_bytes()); // entries on disk
        out.extend_from_slice(&1u16.to_le_bytes()); // total entries
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // comment len
        out
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut crc = 0xffff_ffffu32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                crc = if crc & 1 != 0 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
        !crc
    }

    struct LocalHttpsFixture {
        child: std::process::Child,
        dir: PathBuf,
        ca_cert: PathBuf,
        https_port: u16,
        proxy_ok_port: u16,
        proxy_407_port: u16,
    }

    impl LocalHttpsFixture {
        fn start(zip_bytes: &[u8], corrupt_zip_bytes: &[u8]) -> Self {
            use std::io::{BufRead, BufReader};
            use std::process::Stdio;
            use std::sync::atomic::{AtomicU64, Ordering};
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "aurora-stub-source-https-{}-{id}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let cnf = dir.join("openssl.cnf");
            let ca_cert = dir.join("cert.pem");
            let key = dir.join("key.pem");
            let good_file = dir.join("good.ipsw");
            let bad_file = dir.join("corrupt.ipsw");
            std::fs::write(&good_file, zip_bytes).unwrap();
            std::fs::write(&bad_file, corrupt_zip_bytes).unwrap();
            std::fs::write(
                &cnf,
                "[req]\n\
                 distinguished_name = dn\n\
                 x509_extensions = v3_ext\n\
                 prompt = no\n\
                 [dn]\n\
                 CN = 127.0.0.1\n\
                 [v3_ext]\n\
                 basicConstraints = critical,CA:TRUE\n\
                 keyUsage = critical,digitalSignature,keyEncipherment,keyCertSign\n\
                 extendedKeyUsage = serverAuth\n\
                 subjectAltName = IP:127.0.0.1\n",
            )
            .unwrap();
            let status = Command::new("openssl")
                .args([
                    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                    "-nodes", "-days", "1", "-config",
                ])
                .arg(&cnf)
                .arg("-keyout")
                .arg(&key)
                .arg("-out")
                .arg(&ca_cert)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .status()
                .expect("openssl required for HTTPS source tests");
            assert!(status.success(), "openssl cert generation failed");

            let script = r#"
import http.server, select, socket, socketserver, ssl, sys, threading, time

cert, key, good_path, bad_path = sys.argv[1:5]
GOOD = open(good_path, "rb").read()
BAD = open(bad_path, "rb").read()
STATE_LOCK = threading.Lock()
RESET_ONCE = set()
PROXY_407_HITS = 0

class ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def _serve_range(self, data, reset_first=False):
        rng = self.headers.get("Range", "")
        if not rng.startswith("bytes="):
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        spec = rng[len("bytes="):]
        start_s, end_s = spec.split("-", 1)
        start = int(start_s)
        end = int(end_s) if end_s else len(data) - 1
        end = min(end, len(data) - 1)
        chunk = data[start:end + 1]
        # Intentionally omit Accept-Ranges to mirror Apple CDN servers.
        self.send_response(206)
        self.send_header("Content-Range", f"bytes {start}-{end}/{len(data)}")
        self.send_header("Content-Length", str(len(chunk)))
        self.end_headers()
        if reset_first and start > 0:
            key_r = (start, end)
            with STATE_LOCK:
                should_drop = key_r not in RESET_ONCE
                if should_drop:
                    RESET_ONCE.add(key_r)
            if should_drop:
                half = max(1, len(chunk) // 2)
                self.wfile.write(chunk[:half])
                self.wfile.flush()
                self.close_connection = True
                return
        self.wfile.write(chunk)

    def do_GET(self):
        if self.path == "/ipsw":
            self._serve_range(GOOD)
        elif self.path == "/corrupt":
            self._serve_range(BAD)
        elif self.path == "/reset":
            self._serve_range(GOOD, reset_first=True)
        elif self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", f"https://127.0.0.1:{self.server.server_port}/ipsw")
            self.send_header("Content-Length", "0")
            self.end_headers()
        elif self.path == "/whole200":
            body = b"W" * 131072
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            try:
                self.wfile.write(body)
            except OSError:
                pass
        elif self.path == "/chunked200":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            blk = b"C" * 4096
            for _ in range(256):
                try:
                    self.wfile.write(f"{len(blk):x}\r\n".encode() + blk + b"\r\n")
                    self.wfile.flush()
                except OSError:
                    break
            try:
                self.wfile.write(b"0\r\n\r\n")
            except OSError:
                pass
        elif self.path == "/stall":
            self.send_response(206)
            self.send_header("Content-Range", f"bytes 0-0/{len(GOOD)}")
            self.send_header("Content-Length", "1")
            self.end_headers()
            self.wfile.flush()
            time.sleep(5)
        elif self.path in ("/bad200", "/badshift", "/badtotal"):
            rng = self.headers.get("Range", "")
            spec = rng[len("bytes="):]
            start_s, end_s = spec.split("-", 1)
            start, end = int(start_s), int(end_s)
            if start == 0 and end == 0:
                self._serve_range(GOOD)
                return
            chunk = GOOD[start:end + 1]
            if self.path == "/bad200":
                self.send_response(200)
                self.send_header("Content-Length", str(len(chunk)))
            elif self.path == "/badshift":
                self.send_response(206)
                self.send_header("Content-Range", f"bytes 0-{len(chunk) - 1}/{len(GOOD)}")
                self.send_header("Content-Length", str(len(chunk)))
            else:
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {start}-{end}/{len(GOOD) + 1}")
                self.send_header("Content-Length", str(len(chunk)))
            self.end_headers()
            self.wfile.write(chunk)
        else:
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

https_srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(certfile=cert, keyfile=key)
https_srv.socket = ctx.wrap_socket(https_srv.socket, server_side=True)
https_port = https_srv.server_address[1]
threading.Thread(target=https_srv.serve_forever, daemon=True).start()

def run_connect_proxy(require_auth):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    port = srv.getsockname()[1]
    def serve():
        global PROXY_407_HITS
        while True:
            try:
                c, _ = srv.accept()
            except OSError:
                break
            threading.Thread(target=handle_proxy_conn, args=(c, require_auth), daemon=True).start()
    def handle_proxy_conn(c, auth):
        global PROXY_407_HITS
        try:
            req = b""
            while b"\r\n\r\n" not in req and len(req) < 8192:
                d = c.recv(4096)
                if not d:
                    return
                req += d
            if auth:
                with STATE_LOCK:
                    PROXY_407_HITS += 1
                c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"test\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                return
            line = req.split(b"\r\n", 1)[0].decode("ascii", "replace")
            parts = line.split()
            if len(parts) < 2 or parts[0] != "CONNECT":
                c.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                return
            host, p = parts[1].rsplit(":", 1)
            up = socket.create_connection((host, int(p)), timeout=5)
            c.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            socks = [c, up]
            while True:
                r, _, _ = select.select(socks, [], [], 5)
                if not r:
                    break
                for s in r:
                    data = s.recv(16384)
                    if not data:
                        return
                    (up if s is c else c).sendall(data)
        except OSError:
            pass
        finally:
            try: c.close()
            except OSError: pass
    threading.Thread(target=serve, daemon=True).start()
    return port

proxy_ok = run_connect_proxy(False)
proxy_407 = run_connect_proxy(True)
print(f"{https_port} {proxy_ok} {proxy_407}", flush=True)
sys.stdin.read()
"#;
            let mut child = Command::new("python3")
                .arg("-c")
                .arg(script)
                .arg(&ca_cert)
                .arg(&key)
                .arg(&good_file)
                .arg(&bad_file)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("python3 required for local HTTPS source tests");
            let mut line = String::new();
            BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut line)
                .unwrap();
            let ports: Vec<u16> = line
                .split_whitespace()
                .map(|s| s.parse::<u16>().unwrap())
                .collect();
            assert_eq!(ports.len(), 3, "unexpected fixture ports line: {line:?}");
            Self {
                child,
                dir,
                ca_cert,
                https_port: ports[0],
                proxy_ok_port: ports[1],
                proxy_407_port: ports[2],
            }
        }

        fn url(&self, path: &str) -> String {
            format!("https://127.0.0.1:{}{path}", self.https_port)
        }
    }

    impl Drop for LocalHttpsFixture {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    #[test]
    fn local_https_end_to_end_range_redirect_proxy_reset_crc_and_stall() {
        let payload: Vec<u8> = (0..40_000usize).map(|i| ((i * 31 + 7) & 0xff) as u8).collect();
        let good_zip = make_stored_zip("BuildManifest.plist", &payload);
        let mut corrupt_zip = good_zip.clone();
        // Flip one byte inside the stored file payload (right after local header).
        let flip_at = 30 + "BuildManifest.plist".len() + 123;
        corrupt_zip[flip_at] ^= 0x55;

        let fx = LocalHttpsFixture::start(&good_zip, &corrupt_zip);

        // 1. Range 206 WITHOUT Accept-Ranges + full zip read & CRC check.
        let remote = Remote::open_with(&fx.url("/ipsw"), Some(fx.ca_cert.clone()), &[], 10, 16_384)
            .expect("206 without Accept-Ranges must succeed");
        assert_eq!(remote.len(), good_zip.len() as u64);
        let zip = crate::zip::Archive::open(Box::new(remote)).expect("zip open over HTTPS");
        let entry = zip.entry("BuildManifest.plist").expect("zip entry");
        let got = zip.read(entry).expect("zip read + CRC");
        assert_eq!(got, payload);

        // 2. 302 HTTPS redirect -> range server.
        let remote = Remote::open_with(&fx.url("/redir"), Some(fx.ca_cert.clone()), &[], 10, 16_384)
            .expect("302 HTTPS redirect must succeed");
        assert_eq!(remote.len(), good_zip.len() as u64);

        // 3. Server ignoring Range with 200 OK (both fixed Content-Length and chunked).
        for path in ["/whole200", "/chunked200"] {
            let err = Remote::open_with(&fx.url(path), Some(fx.ca_cert.clone()), &[], 10, 16_384)
                .err()
                .expect("200 OK ignoring Range must be refused");
            assert!(
                err.to_string().contains("sends only the whole file"),
                "{path}: unexpected error: {err}"
            );
        }

        // 4. Real HTTPS CONNECT proxy succeeds.
        let proxy_env = vec![
            ("HTTPS_PROXY".to_string(), format!("http://127.0.0.1:{}", fx.proxy_ok_port)),
            ("NO_PROXY".to_string(), String::new()),
            ("no_proxy".to_string(), String::new()),
        ];
        let remote = Remote::open_with(&fx.url("/ipsw"), Some(fx.ca_cert.clone()), &proxy_env, 10, 16_384)
            .expect("HTTPS CONNECT proxy must succeed");
        let mut head = [0u8; 4];
        remote.read_at(0, &mut head).unwrap();
        assert_eq!(&head, b"PK\x03\x04");

        // 5. HTTPS CONNECT proxy returning 407 fails fast with clear error.
        let proxy_407_env = vec![
            ("HTTPS_PROXY".to_string(), format!("http://127.0.0.1:{}", fx.proxy_407_port)),
            ("NO_PROXY".to_string(), String::new()),
            ("no_proxy".to_string(), String::new()),
        ];
        let t0 = std::time::Instant::now();
        let err = Remote::open_with(&fx.url("/ipsw"), Some(fx.ca_cert.clone()), &proxy_407_env, 10, 16_384)
            .err()
            .expect("407 proxy must fail");
        assert!(
            err.to_string().contains("proxy authentication required (HTTP 407)"),
            "unexpected 407 error: {err}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "407 must fail immediately without retry backoff (took {:?})",
            t0.elapsed()
        );

        // 6. Mid-transfer connection drop on first attempt recovers via chunk retry.
        let remote = Remote::open_with(&fx.url("/reset"), Some(fx.ca_cert.clone()), &[], 10, 8_192)
            .expect("probe on /reset");
        let mut full = vec![0u8; good_zip.len()];
        remote
            .fetch_into(0, &mut full)
            .expect("chunk retry must recover from mid-stream drop");
        assert_eq!(full, good_zip);

        // 7. Corrupted bytes on the wire are caught by zip CRC-32 verification.
        let remote = Remote::open_with(&fx.url("/corrupt"), Some(fx.ca_cert.clone()), &[], 10, 16_384)
            .expect("probe on /corrupt");
        let zip = crate::zip::Archive::open(Box::new(remote)).expect("zip open on /corrupt");
        let entry = zip.entry("BuildManifest.plist").expect("zip entry on /corrupt");
        let err = zip.read(entry).unwrap_err();
        assert!(
            err.to_string().to_ascii_lowercase().contains("crc"),
            "expected CRC mismatch error, got: {err}"
        );

        // 8. Stalled server times out cleanly via speed-time instead of hanging.
        let t0 = std::time::Instant::now();
        let err = Remote::open_with(&fx.url("/stall"), Some(fx.ca_cert.clone()), &[], 1, 16_384)
            .err()
            .expect("stalled server must time out");
        assert!(
            err.to_string().contains("(28)") || err.to_string().to_ascii_lowercase().contains("timed out")
                || err.to_string().to_ascii_lowercase().contains("too slow"),
            "expected timeout error on /stall, got: {err}"
        );
        assert!(t0.elapsed() < Duration::from_secs(20));

        // 9. Range reads refuse wrong HTTP status (200), shifted 206 range, and
        //    changed total size even when the body has the exact requested length.
        for path in ["/bad200", "/badshift", "/badtotal"] {
            let remote = Remote::open_with(&fx.url(path), Some(fx.ca_cert.clone()), &[], 10, 16_384)
                .expect("probe 0-0 succeeds before misbehaving range read");
            let mut out = [0xAAu8; 64];
            let err = remote
                .read_at(16, &mut out)
                .expect_err("misbehaving range response must be refused");
            assert!(
                err.to_string().contains("could not verify the requested byte range"),
                "{path}: unexpected error: {err}"
            );
            assert_eq!(out, [0xAAu8; 64], "{path}: output buffer must stay untouched");
        }
    }
}
