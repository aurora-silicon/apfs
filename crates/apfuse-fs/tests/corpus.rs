// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Tests against images produced by macOS's own `newfs_apfs`.
//!
//! `harness/oracle/mkimage.sh` builds them; when they are absent the tests
//! report what is missing and pass, so the suite still runs off a Mac.

use std::path::PathBuf;
use std::sync::Arc;

use apfuse_fs::dir::Cookie;
use apfuse_fs::{Container, Device, FileDevice, Volume};

fn corpus(name: &str) -> Option<PathBuf> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../harness/corpus")
        .join(name);
    p.exists().then_some(p)
}

fn open(name: &str) -> Option<Container> {
    let path = corpus(name)?;
    let dev = Arc::new(FileDevice::open(&path, true).expect("open image")) as Arc<dyn Device>;
    Some(Container::open(dev).expect("mount container"))
}

macro_rules! with_volume {
    ($img:expr, |$vol:ident| $body:block) => {{
        let Some(cx) = open($img) else {
            eprintln!("skipping: harness/corpus/{} not built", $img);
            return;
        };
        let (_, oid) = cx.volume_slots()[0];
        let $vol = Volume::open(&cx, oid).expect("mount volume");
        $body
    }};
}

fn read_dir(vol: &Volume<'_>, dir: u64) -> Vec<(Vec<u8>, u64)> {
    let mut out = Vec::new();
    vol.readdir(dir, Cookie::START, |name, val, _| {
        out.push((name.to_vec(), val.file_id));
        true
    })
    .expect("readdir");
    out
}

/// Resuming from a cookie must continue after that entry, never repeat it.
#[test]
fn readdir_resumes_without_repeating_or_skipping() {
    with_volume!("basic.img", |vol| {
        for dir in [2u64, 16] {
            let whole = read_dir(&vol, dir);
            if whole.is_empty() {
                continue;
            }
            for batch in [1usize, 2, 7, 64] {
                let mut seen = Vec::new();
                let mut cookie = Cookie::START;
                loop {
                    let mut n = 0;
                    let mut last = None;
                    vol.readdir(dir, cookie, |name, val, c| {
                        seen.push((name.to_vec(), val.file_id));
                        last = Some(c);
                        n += 1;
                        n < batch
                    })
                    .expect("readdir");
                    match last {
                        Some(c) if n == batch => cookie = c,
                        _ => break,
                    }
                }
                assert_eq!(seen, whole, "dir {dir} in batches of {batch}");
            }
        }
    });
}

/// Every name enumeration reports must resolve back to the same inode.
#[test]
fn lookup_agrees_with_readdir() {
    with_volume!("basic.img", |vol| {
        let mut dirs = vec![apfuse_core::jrec::ino::ROOT_DIR];
        let mut checked = 0usize;
        while let Some(dir) = dirs.pop() {
            for (name, id) in read_dir(&vol, dir) {
                let found = vol.lookup(dir, &name).expect("lookup");
                let found = found.unwrap_or_else(|| {
                    panic!("lookup failed for {:?}", String::from_utf8_lossy(&name))
                });
                assert_eq!(found.file_id(), id);
                checked += 1;
                let inode = vol.inode(id).expect("inode").expect("inode present");
                if inode.val().is_dir() {
                    dirs.push(id);
                }
            }
        }
        assert!(checked > 2000, "expected the whole corpus, saw {checked}");
    });
}

/// Case and normalisation variants must reach the same entry on an
/// insensitive volume, and must not on a sensitive one.
#[test]
fn lookup_honours_volume_sensitivity() {
    with_volume!("basic.img", |vol| {
        assert!(vol.superblock().is_case_insensitive());
        let root = apfuse_core::jrec::ino::ROOT_DIR;
        let upper = vol.lookup(root, b"UPPER").expect("lookup").expect("UPPER");
        let lower = vol.lookup(root, b"upper").expect("lookup").expect("upper");
        assert_eq!(upper.file_id(), lower.file_id());

        // "café" was written composed; the decomposed spelling must find it.
        let composed = vol.lookup(root, "café".as_bytes()).expect("lookup");
        let decomposed = vol.lookup(root, "cafe\u{301}".as_bytes()).expect("lookup");
        assert_eq!(
            composed.map(|e| e.file_id()),
            decomposed.map(|e| e.file_id())
        );
    });

    with_volume!("casesens.img", |vol| {
        assert!(!vol.superblock().is_case_insensitive());
        let root = apfuse_core::jrec::ino::ROOT_DIR;
        let dir = vol.lookup(root, b"u").expect("lookup").expect("u");
        let ascii = vol.lookup(dir.file_id(), b"000-ascii").expect("lookup");
        let shouted = vol.lookup(dir.file_id(), b"000-ASCII").expect("lookup");
        assert!(ascii.is_some());
        assert!(shouted.is_none(), "case-sensitive volume matched a variant");
    });
}

/// Attribute enumeration must find every attribute a direct lookup can.
#[test]
fn xattr_list_is_complete() {
    with_volume!("basic.img", |vol| {
        let root = apfuse_core::jrec::ino::ROOT_DIR;
        let file = vol
            .lookup(root, b"file.txt")
            .expect("lookup")
            .expect("file.txt");
        let mut names: Vec<Vec<u8>> = Vec::new();
        vol.xattr_list(file.file_id(), |n| {
            names.push(n.to_vec());
            true
        })
        .expect("xattr_list");
        names.sort();
        assert!(names.iter().any(|n| n == b"user.small"), "{names:?}");
        assert!(names.iter().any(|n| n == b"user.big"), "{names:?}");
        for n in &names {
            assert!(
                vol.xattr(file.file_id(), n).expect("xattr").is_some(),
                "listed attribute {:?} does not resolve",
                String::from_utf8_lossy(n)
            );
        }
        // The symlink body is on disk but must stay out of the listing.
        let link = vol
            .lookup(root, b"link-short")
            .expect("lookup")
            .expect("link-short");
        let mut listed = Vec::new();
        vol.xattr_list(link.file_id(), |n| {
            listed.push(n.to_vec());
            true
        })
        .expect("xattr_list");
        assert!(!listed.iter().any(|n| n == b"com.apple.fs.symlink"));
        assert_eq!(
            vol.readlink(link.file_id()).expect("readlink").as_deref(),
            Some(&b"file.txt"[..])
        );
    });
}

/// Reads must be independent of how the request is split.
#[test]
fn reads_are_chunk_independent() {
    with_volume!("basic.img", |vol| {
        let root = apfuse_core::jrec::ino::ROOT_DIR;
        for name in [&b"medium.bin"[..], &b"sparse.bin"[..], &b"large.bin"[..]] {
            let entry = vol.lookup(root, name).expect("lookup");
            let Some(entry) = entry else { continue };
            let inode = vol.inode(entry.file_id()).expect("inode").expect("present");
            // A prefix is enough to cross extent and block boundaries, and
            // keeps the byte-at-a-time case tractable in a debug build.
            let size = (inode.size() as usize).min(256 << 10);

            let mut whole = vec![0u8; size];
            let n = vol.read(&inode, 0, &mut whole).expect("read");
            assert_eq!(n, size);

            for chunk in [1usize, 512, 4096, 5000, 65536] {
                let mut piecewise = vec![0u8; size];
                let mut off = 0usize;
                while off < size {
                    let end = (off + chunk).min(size);
                    let got = vol
                        .read(&inode, off as u64, &mut piecewise[off..end])
                        .expect("read");
                    assert!(got > 0);
                    off += got;
                }
                assert!(
                    piecewise == whole,
                    "{} differs when read in {chunk}-byte chunks",
                    String::from_utf8_lossy(name)
                );
            }
            // Reading past the end returns nothing rather than failing.
            let mut tail = [0u8; 16];
            let end = inode.size();
            assert_eq!(vol.read(&inode, end, &mut tail).expect("read"), 0);
            assert_eq!(vol.read(&inode, end + 4096, &mut tail).expect("read"), 0);
        }
    });
}

/// The kernel resumes a directory scan from a cookie, so two entries may never
/// share one, and they must increase in enumeration order.
#[test]
fn readdir_cookies_are_unique_and_increasing() {
    for image in ["basic.img", "uniseq.img", "unisweep.img"] {
        with_volume!(image, |vol| {
            let mut dirs = vec![apfuse_core::jrec::ino::ROOT_DIR];
            while let Some(dir) = dirs.pop() {
                let mut seen: Vec<(u64, Vec<u8>)> = Vec::new();
                vol.readdir(dir, Cookie::START, |name, val, c| {
                    seen.push((c.0, name.to_vec()));
                    if val.file_type() == apfuse_core::jrec::dt::DIR {
                        dirs.push(val.file_id);
                    }
                    true
                })
                .expect("readdir");
                for w in seen.windows(2) {
                    assert!(
                        w[0].0 < w[1].0,
                        "{image} dir {dir}: cookie {:#x} (key {:#x}) for {:?} ({} bytes) \
                         then {:#x} (key {:#x}) for {:?} ({} bytes)",
                        w[0].0,
                        (w[0].0 - 1) >> 12,
                        String::from_utf8_lossy(&w[0].1),
                        w[0].1.len(),
                        w[1].0,
                        (w[1].0 - 1) >> 12,
                        String::from_utf8_lossy(&w[1].1),
                        w[1].1.len(),
                    );
                }
            }
        });
    }
}
