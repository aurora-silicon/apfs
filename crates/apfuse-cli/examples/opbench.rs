// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Per-operation cost of the filesystem layer, measured without a mount.
//!
//! These are the operations a FUSE request turns into. Measuring them directly
//! separates the driver's own cost from the round trip that carries it.

use std::sync::Arc;
use std::time::Instant;

use apfuse_core::jrec::{dt, ino};
use apfuse_fs::dir::Cookie;
use apfuse_fs::{Container, Device, FileDevice, Volume};

fn bench<T>(name: &str, n: usize, mut f: impl FnMut() -> T) {
    // Warm, then take the best of three: the interesting number is the cost
    // with the working set resident, which is the steady state under load.
    for _ in 0..2 {
        f();
    }
    let mut best = f64::MAX;
    for _ in 0..3 {
        let t = Instant::now();
        std::hint::black_box(f());
        best = best.min(t.elapsed().as_secs_f64());
    }
    println!("{name:<24} {:>8.0} ns/op", best / n as f64 * 1e9);
}

fn main() -> apfuse_core::Result<()> {
    let path = std::env::args().nth(1).expect("usage: opbench <image>");
    let dev = Arc::new(FileDevice::open(&path, true).expect("open")) as Arc<dyn Device>;
    let cx = Container::open(dev)?;
    let (_, oid) = cx.volume_slots()[0];
    let vol = Volume::open(&cx, oid)?;

    let mut files = Vec::new();
    let mut names = Vec::new();
    let mut dirs = vec![ino::ROOT_DIR];
    while let Some(d) = dirs.pop() {
        vol.readdir(d, Cookie::START, |name, v, _| {
            match v.file_type() {
                dt::DIR => dirs.push(v.file_id),
                dt::REG => {
                    files.push(v.file_id);
                    names.push((d, name.to_vec()));
                }
                _ => {}
            }
            true
        })?;
    }
    let n = files.len();
    println!("{n} regular files\n");

    bench("inode", n, || {
        let mut acc = 0u64;
        for &f in &files {
            acc += vol.inode(f).unwrap().map_or(0, |i| i.id);
        }
        acc
    });
    bench("open_file", n, || {
        let mut acc = 0usize;
        for &f in &files {
            acc += vol.open_file(f).unwrap().map_or(0, |o| o.extents.len());
        }
        acc
    });
    bench("lookup", n, || {
        let mut acc = 0u64;
        for (d, name) in &names {
            acc += vol.lookup(*d, name).unwrap().map_or(0, |e| e.file_id());
        }
        acc
    });
    bench("xattr_list", n, || {
        let mut acc = 0usize;
        for &f in &files {
            vol.xattr_list(f, |x| {
                acc += x.len();
                true
            })
            .unwrap();
        }
        acc
    });
    bench("read 4k", n, || {
        let mut buf = [0u8; 4096];
        let mut acc = 0usize;
        for &f in &files {
            if let Some(of) = vol.open_file(f).unwrap() {
                acc += vol
                    .read_mapped_stream(
                        of.inode.val().private_id,
                        &of.extents,
                        of.size,
                        0,
                        &mut buf,
                    )
                    .unwrap();
            }
        }
        acc
    });
    Ok(())
}
