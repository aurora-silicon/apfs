// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Random access to a restore image, on disk or at an HTTPS URL.
//!
//! An IPSW is a zip of 13 GB or more, and a stub needs about 70 MB of it, so a
//! URL is read with HTTP range requests (through `curl`, which brings TLS and
//! the system's trust store) and never downloaded whole.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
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
}

impl Remote {
    fn open(url: &str) -> io::Result<Self> {
        let out = curl(&["--head"], url)?;
        let headers = String::from_utf8_lossy(&out);
        let last = last_response_block(&headers);
        let field = |name: &str| {
            last.lines().find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case(name)
                    .then(|| v.trim().to_string())
            })
        };
        if !field("accept-ranges").is_some_and(|v| v.eq_ignore_ascii_case("bytes")) {
            return Err(io::Error::other(format!(
                "{url}: server does not serve byte ranges"
            )));
        }
        let len = field("content-length")
            .and_then(|v| v.parse().ok())
            .ok_or_else(|| io::Error::other(format!("{url}: no content length")))?;
        Ok(Self {
            url: url.to_string(),
            len,
            window: Mutex::new((0, Vec::new())),
        })
    }

    fn fetch_into(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        fetch_chunks(
            offset,
            buf,
            MAX_CHUNK,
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
                // Include room for curl's final-response metadata in the pipe cap.
                match curl_once(&args, &self.url, n + 512) {
                    CurlOutcome::Ok(bytes) => validate_range(bytes, &range, n, self.len),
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

enum CurlOutcome {
    Ok(Vec<u8>),
    Transient(io::Error),
    Fatal(io::Error),
}

fn is_transient_curl(code: Option<i32>, stderr: &str) -> bool {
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

fn sleep_backoff(attempt: usize) {
    let shift = attempt.saturating_sub(1).min(3) as u32;
    let ms = (RETRY_BASE_MS << shift).min(4_000);
    thread::sleep(Duration::from_millis(ms));
}

fn retry_transient<F, S>(max_attempts: usize, mut sleep: S, mut call: F) -> io::Result<Vec<u8>>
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

fn curl_once(args: &[&str], url: &str, cap: u64) -> CurlOutcome {
    use std::io::Read;
    use std::process::Stdio;
    // `-q` must be the very first argument so `curl` ignores any ambient
    // `~/.curlrc` (which could set `insecure` or alter TLS behavior).
    let mut child = match Command::new("curl")
        .arg("-q")
        .args(["--max-time", "65", "--globoff"])
        .args(["--silent", "--show-error", "--fail", "--location"])
        .args(["--proto", "=https", "--proto-redir", "=https"])
        .args([
            "--connect-timeout",
            "30",
            "--speed-time",
            "30",
            "--speed-limit",
            "1",
        ])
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
        let read = out.by_ref().take(cap + 1).read_to_end(&mut stdout);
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
            "restore response exceeded the requested size",
        ));
    }
    if status.success() {
        return CurlOutcome::Ok(stdout);
    }
    let stderr = String::from_utf8_lossy(&stderr);
    let trimmed = stderr.trim();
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

fn curl(args: &[&str], url: &str) -> io::Result<Vec<u8>> {
    retry_transient(MAX_ATTEMPTS, sleep_backoff, || {
        curl_once(args, url, 256 << 10)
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
}
