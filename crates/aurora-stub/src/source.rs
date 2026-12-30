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
        let len = probe(url, |args| curl(args, url))?;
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
                // Never take the whole file for a piece of it.
                curl_once(&["--range", &range, "--max-filesize", &n.to_string()], &self.url)
            },
        )
    }

    fn fetch(&self, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; len as usize];
        self.fetch_into(offset, &mut buf)?;
        Ok(buf)
    }
}

/// A small file at an HTTPS address, in memory.
pub fn small(url: &str, limit: u64) -> io::Result<Vec<u8>> {
    let data = curl(&["--max-filesize", &limit.to_string()], url)?;
    if data.len() as u64 > limit {
        return Err(io::Error::other(format!("{url}: larger than {limit} bytes")));
    }
    Ok(data)
}

/// Ask for the first byte. The answer says whether the server serves ranges
/// and how long the file is. Some of Apple's servers serve ranges without
/// announcing it in `Accept-Ranges`, so that header doesn't count.
fn probe(url: &str, run: impl FnOnce(&[&str]) -> io::Result<Vec<u8>>) -> io::Result<u64> {
    let refused = || {
        io::Error::other(format!(
            "{url}: the server sends only the whole file. A proxy or filter on this network may \
             be the reason; try another network"
        ))
    };
    // A server that ignores the range would send the whole file.
    let args = ["--range", "0-0", "--max-filesize", "1024", "--dump-header", "-", "--output", "/dev/null"];
    let out = run(&args).map_err(|e| {
        if e.to_string().contains("Maximum file size exceeded") { refused() } else { e }
    })?;
    let headers = String::from_utf8_lossy(&out);
    let last = last_response_block(&headers);
    let status = last.lines().next().and_then(|l| l.split_whitespace().nth(1));
    let range = last.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim().eq_ignore_ascii_case("content-range").then(|| v.trim())
    });
    if status != Some("206") {
        return Err(refused());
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

fn curl_once(args: &[&str], url: &str) -> CurlOutcome {
    // `-q` must be the very first argument so `curl` ignores any ambient
    // `~/.curlrc` (which could set `insecure` or alter TLS behavior).
    let out = match Command::new("curl")
        .arg("-q")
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
        .output()
    {
        Ok(out) => out,
        Err(e) => return CurlOutcome::Fatal(e),
    };
    if out.status.success() {
        return CurlOutcome::Ok(out.stdout);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    let trimmed = stderr.trim();
    let err = io::Error::other(format!("curl: {trimmed}"));
    if is_transient_curl(out.status.code(), trimmed) {
        CurlOutcome::Transient(err)
    } else {
        CurlOutcome::Fatal(err)
    }
}

fn curl(args: &[&str], url: &str) -> io::Result<Vec<u8>> {
    retry_transient(MAX_ATTEMPTS, sleep_backoff, || curl_once(args, url))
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
}
