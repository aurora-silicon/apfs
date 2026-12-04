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
        let out = curl(&["--head", url])?;
        let headers = String::from_utf8_lossy(&out);
        // Headers of every redirect hop are printed; the last response counts.
        let last = headers.rsplit("HTTP/").next().unwrap_or_default();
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
        let data = curl(&["--range", &range, &self.url])?;
        if data.len() as u64 != len {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("asked for {len} bytes at {offset}, got {}", data.len()),
            ));
        }
        Ok(data)
    }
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

fn curl(args: &[&str]) -> io::Result<Vec<u8>> {
    let out = Command::new("curl")
        .args(["--silent", "--show-error", "--fail", "--location"])
        .args(["--proto", "=https", "--proto-redir", "=https"])
        .args(args)
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "curl: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(out.stdout)
}
