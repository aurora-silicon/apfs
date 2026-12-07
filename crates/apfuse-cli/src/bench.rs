// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Workload timings, shaped so the same work can be measured through macOS's
//! own mount and compared directly.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use apfuse_core::Result;
use apfuse_core::jrec::{dt, ino};
use apfuse_fs::dir::Cookie;
use apfuse_fs::{Device, Volume};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Workload {
    /// Recursively enumerate and stat every file.
    Walk,
    /// Resolve a path from the root, repeatedly.
    Lookup,
    /// Enumerate the largest directory found, repeatedly.
    Readdir,
    /// Read every file's bytes.
    ReadAll,
    /// Read one large file sequentially.
    ReadSeq,
    /// Scattered 4 KiB reads across one large file.
    ReadRandom,
}

impl Workload {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "walk" => Self::Walk,
            "lookup" => Self::Lookup,
            "readdir" => Self::Readdir,
            "readall" => Self::ReadAll,
            "readseq" => Self::ReadSeq,
            "readrandom" => Self::ReadRandom,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Walk => "walk",
            Self::Lookup => "lookup",
            Self::Readdir => "readdir",
            Self::ReadAll => "readall",
            Self::ReadSeq => "readseq",
            Self::ReadRandom => "readrandom",
        }
    }
}

/// One directory entry discovered while surveying the volume.
struct Survey {
    /// Deepest path found, as a component list, for the lookup workload.
    deep_path: Vec<Vec<u8>>,
    /// Directory with the most entries.
    widest_dir: u64,
    widest_count: usize,
    /// Largest regular file and its size.
    biggest_file: u64,
    biggest_size: u64,
    files: usize,
    dirs: usize,
}

fn survey(vol: &Volume<'_>) -> Result<Survey> {
    let mut s = Survey {
        deep_path: Vec::new(),
        widest_dir: ino::ROOT_DIR,
        widest_count: 0,
        biggest_file: 0,
        biggest_size: 0,
        files: 0,
        dirs: 0,
    };
    let mut visited = HashSet::new();
    visited.insert(ino::ROOT_DIR);
    let mut stack = vec![(ino::ROOT_DIR, Vec::<Vec<u8>>::new())];
    while let Some((dir, path)) = stack.pop() {
        let mut n = 0usize;
        let mut children = Vec::new();
        vol.readdir(dir, Cookie::START, |name, val, _| {
            n += 1;
            children.push((name.to_vec(), val.file_id, val.file_type()));
            true
        })?;
        if n > s.widest_count {
            s.widest_count = n;
            s.widest_dir = dir;
        }
        for (name, id, ty) in children {
            let mut p = path.clone();
            p.push(name);
            match ty {
                dt::DIR => {
                    if !visited.insert(id) {
                        return Err(apfuse_core::Error::Malformed("directory cycle"));
                    }
                    s.dirs += 1;
                    if p.len() > s.deep_path.len() {
                        s.deep_path = p.clone();
                    }
                    stack.push((id, p));
                }
                dt::REG => {
                    s.files += 1;
                    if let Some(inode) = vol.inode(id)? {
                        let size = inode.size();
                        if size > s.biggest_size {
                            s.biggest_size = size;
                            s.biggest_file = id;
                        }
                        if p.len() > s.deep_path.len() {
                            s.deep_path = p;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    Ok(s)
}

pub fn run(dev: Arc<dyn Device>, workload: Workload, iterations: usize) -> Result<()> {
    let cx = apfuse_fs::keybag::open(dev)?;
    let &(_, oid) = cx
        .volume_slots()
        .first()
        .ok_or(apfuse_core::Error::NotFound)?;
    let vol = Volume::open(&cx, oid)?;
    let plan = survey(&vol)?;

    let start = Instant::now();
    let units = match workload {
        Workload::Walk => {
            let mut n = 0u64;
            for _ in 0..iterations {
                n = 0;
                let mut visited = HashSet::new();
                visited.insert(ino::ROOT_DIR);
                let mut stack = vec![ino::ROOT_DIR];
                while let Some(dir) = stack.pop() {
                    let mut kids = Vec::new();
                    vol.readdir(dir, Cookie::START, |_, val, _| {
                        kids.push((val.file_id, val.file_type()));
                        true
                    })?;
                    for (id, ty) in kids {
                        // Match what lstat costs: fetch the inode record.
                        let _ = vol.inode(id)?;
                        n += 1;
                        if ty == dt::DIR {
                            if !visited.insert(id) {
                                return Err(apfuse_core::Error::Malformed("directory cycle"));
                            }
                            stack.push(id);
                        }
                    }
                }
            }
            n * iterations as u64
        }
        Workload::Lookup => {
            let mut n = 0u64;
            for _ in 0..iterations {
                let mut dir = ino::ROOT_DIR;
                for comp in &plan.deep_path {
                    let Some(e) = vol.lookup(dir, comp)? else {
                        break;
                    };
                    dir = e.file_id();
                    n += 1;
                }
            }
            n
        }
        Workload::Readdir => {
            let mut n = 0u64;
            for _ in 0..iterations {
                vol.readdir(plan.widest_dir, Cookie::START, |_, _, _| {
                    n += 1;
                    true
                })?;
            }
            n
        }
        Workload::ReadAll => {
            let mut bytes = 0u64;
            let mut buf = vec![0u8; 1 << 20];
            for _ in 0..iterations {
                let mut visited = HashSet::new();
                visited.insert(ino::ROOT_DIR);
                let mut stack = vec![ino::ROOT_DIR];
                while let Some(dir) = stack.pop() {
                    let mut kids = Vec::new();
                    vol.readdir(dir, Cookie::START, |_, val, _| {
                        kids.push((val.file_id, val.file_type()));
                        true
                    })?;
                    for (id, ty) in kids {
                        if ty == dt::DIR {
                            if !visited.insert(id) {
                                return Err(apfuse_core::Error::Malformed("directory cycle"));
                            }
                            stack.push(id);
                            continue;
                        }
                        if ty != dt::REG {
                            continue;
                        }
                        let Some(inode) = vol.inode(id)? else {
                            continue;
                        };
                        let size = inode.size();
                        let mut off = 0u64;
                        while off < size {
                            let n = vol.read(&inode, off, &mut buf)?;
                            if n == 0 {
                                break;
                            }
                            off += n as u64;
                            bytes += n as u64;
                        }
                    }
                }
            }
            bytes
        }
        Workload::ReadSeq => {
            if plan.biggest_file == 0 {
                return Err(apfuse_core::Error::NotFound);
            }
            let inode = vol.inode_required(plan.biggest_file)?;
            let mut buf = vec![0u8; 1 << 20];
            let mut bytes = 0u64;
            for _ in 0..iterations {
                let mut off = 0u64;
                while off < plan.biggest_size {
                    let n = vol.read(&inode, off, &mut buf)?;
                    if n == 0 {
                        break;
                    }
                    off += n as u64;
                    bytes += n as u64;
                }
            }
            bytes
        }
        Workload::ReadRandom => {
            if plan.biggest_file == 0 {
                return Err(apfuse_core::Error::NotFound);
            }
            let inode = vol.inode_required(plan.biggest_file)?;
            let mut buf = [0u8; 4096];
            let mut bytes = 0u64;
            // A cheap deterministic sequence keeps the pattern identical to the
            // macOS-side run.
            let mut x = 0x2545_F491_4F6C_DD1Du64;
            let span = plan.biggest_size.saturating_sub(4096).max(1);
            for _ in 0..iterations {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let off = (x % span) & !4095;
                bytes += vol.read(&inode, off, &mut buf)? as u64;
            }
            bytes
        }
    };
    let elapsed = start.elapsed();

    let unit = match workload {
        Workload::ReadAll | Workload::ReadSeq | Workload::ReadRandom => "bytes",
        _ => "ops",
    };
    println!(
        "apfuse\t{}\t{:.6}\t{units}\t{unit}\t{:.0}\t{unit}/s",
        workload.name(),
        elapsed.as_secs_f64(),
        units as f64 / elapsed.as_secs_f64()
    );
    if workload == Workload::Walk {
        eprintln!(
            "  volume: {} files, {} dirs, widest dir {} entries, largest file {} bytes",
            plan.files, plan.dirs, plan.widest_count, plan.biggest_size
        );
    }
    Ok(())
}
