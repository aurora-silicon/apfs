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

    fn fetch(&self, offset: u64, len: u64) -> io::Result<Vec<u8>> {
        let range = format!("{offset}-{}", offset + len - 1);
        let data = curl(&["--range", &range], &self.url)?;
        if data.len() as u64 != len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("asked for {len} bytes at {offset}, got {}", data.len()),
            ));
        }
        Ok(data)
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
            buf.copy_from_slice(&self.fetch(offset, want)?);
            return Ok(());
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

fn curl(args: &[&str], url: &str) -> io::Result<Vec<u8>> {
    // `-q` must be the very first argument so `curl` ignores any ambient
    // `~/.curlrc` (which could set `insecure` or alter TLS behavior).
    let out = Command::new("curl")
        .arg("-q")
        .args(["--silent", "--show-error", "--fail", "--location"])
        .args(["--proto", "=https", "--proto-redir", "=https"])
        .args(args)
        .arg("--")
        .arg(url)
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "curl: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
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
}
