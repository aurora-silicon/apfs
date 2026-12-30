// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Recursive tree dump in a form that can be diffed against macOS.
//!
//! Every field here is one macOS reports through `stat`, `readlink` or
//! `listxattr`, so a byte-identical listing means the two implementations agree
//! on the whole visible filesystem.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::sync::Arc;

use apfuse_core::Result;
use apfuse_core::jrec::{dt, ino};
use apfuse_crypto::Sha256;
use apfuse_fs::dir::Cookie;
use apfuse_fs::{Device, Volume};

const READ_CHUNK: usize = 1 << 20;

/// What a listing should include. Content digests dominate the runtime on a
/// large volume, so they can be left out when only metadata is under test.
#[derive(Clone)]
pub struct Options {
    pub tier2: Option<Arc<dyn Device>>,
    pub selector: apfuse_core::volume_select::VolumeSelector,
    pub xattrs: bool,
    pub content: bool,
    /// Walk only what lies under this path, so that a volume too large to
    /// list whole — a macOS system volume — can still be compared a piece at
    /// a time.
    pub under: Option<String>,
}

pub fn walk(dev: Arc<dyn Device>, opts: Options) -> Result<()> {
    let (cx, slot) = match opts.tier2 {
        Some(tier2) => apfuse_fs::keybag::open_selected_fusion(dev, tier2, opts.selector)?,
        None => apfuse_fs::keybag::open_selected(dev, opts.selector)?,
    };
    let oid = cx.volume_oid(slot)?;
    let vol = Volume::open(&cx, oid)?;

    let mut out = String::with_capacity(1 << 16);
    let mut start = (ino::ROOT_DIR, String::new());
    if let Some(under) = opts.under.as_deref() {
        for name in under.split('/').filter(|c| !c.is_empty()) {
            let Some(entry) = vol.lookup(start.0, name.as_bytes())? else {
                return Err(apfuse_core::Error::NotFound);
            };
            start = (entry.file_id(), format!("{}/{name}", start.1));
        }
        let Some(target) = vol.inode(start.0)? else {
            return Err(apfuse_core::Error::NotFound);
        };
        if !target.val().is_dir() {
            return Err(apfuse_core::Error::NotDir);
        }
    }
    let mut visited = HashSet::new();
    visited.insert(start.0);
    let mut stack = vec![start];
    let mut buf = vec![0u8; READ_CHUNK];

    while let Some((dir_ino, prefix)) = stack.pop() {
        let mut children: Vec<(Vec<u8>, u64, u16)> = Vec::new();
        vol.readdir(dir_ino, Cookie::START, |name, val, _| {
            children.push((name.to_vec(), val.file_id, val.file_type()));
            true
        })?;
        children.sort_unstable();

        for (name, id, ty) in children {
            let mut path = prefix.clone();
            path.push('/');
            path.push_str(&String::from_utf8_lossy(&name));

            let Some(inode) = vol.inode(id)? else {
                let _ = writeln!(out, "{path}\t?\tmissing-inode");
                continue;
            };
            let v = inode.val();
            let kind = type_char(ty, v.mode);
            // What the file reads as, which for a compressed one is not what
            // its data stream says.
            let size = vol.stat_size(&inode)?;
            let digest = match kind {
                'f' if !opts.content => "-".into(),
                'f' => file_digest(&vol, &inode, size, &mut buf)
                    .unwrap_or_else(|_| "unreadable".into()),
                'l' => vol
                    .readlink(id)?
                    .map(|t| hex(&Sha256::digest_of(&t)))
                    .unwrap_or_else(|| "-".into()),
                _ => "-".into(),
            };
            // The same fields the two mounted listings carry, in the same
            // order: what a file was made and last changed, and what it takes
            // up, are all things macOS records and this has to agree about.
            let stat = vol.stat(&inode)?;
            let _ = write!(
                out,
                "{path}\t{kind}\t{:04o}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{digest}",
                v.mode & 0o7777,
                v.owner,
                v.group,
                inode.nlink(),
                size,
                apfuse_core::timestamp::decode(v.mod_time).0,
                apfuse_core::timestamp::decode(v.change_time).0,
                apfuse_core::timestamp::decode(v.create_time).0,
                if kind == 'd' {
                    0
                } else {
                    stat.allocated.div_ceil(512)
                },
            );
            if opts.xattrs {
                // Everything on the volume that a caller could name, which
                // for a compressed file includes the two attributes a mount
                // hides: this is the reader, and it is compared against what
                // macOS shows when asked to show them.
                let mut names: Vec<Vec<u8>> = Vec::new();
                vol.xattr_list_raw(id, |n| {
                    if apfuse_fs::xattr::visibility(n) == apfuse_fs::xattr::Visibility::Public {
                        names.push(n.to_vec());
                    }
                    true
                })?;
                names.sort_unstable();
                let mut parts = Vec::with_capacity(names.len());
                for n in &names {
                    // Linux caps an attribute at 64 KiB and refuses to hand
                    // over a larger one at all, so no listing taken there can
                    // hold it; the macOS side leaves those out for the same
                    // reason, and the two are compared on what both can show.
                    // A compressed file's resource fork can run to hundreds
                    // of megabytes, so the length is asked first.
                    if vol.xattr_len(id, n)?.is_some_and(|len| len > 65536) {
                        continue;
                    }
                    let mut data = Vec::new();
                    vol.xattr_read(id, n, &mut data)?;
                    parts.push(format!(
                        "{}={}:{}",
                        String::from_utf8_lossy(n),
                        data.len(),
                        hex(&Sha256::digest_of(&data))
                    ));
                }
                let _ = write!(out, "\t{}", parts.join(","));
            }
            out.push('\n');

            if kind == 'd' {
                if !visited.insert(id) {
                    return Err(apfuse_core::Error::Malformed("directory cycle"));
                }
                stack.push((id, path));
            }
            if out.len() > (1 << 20) {
                print!("{out}");
                out.clear();
            }
        }
    }
    print!("{out}");
    Ok(())
}

fn file_digest(
    vol: &Volume<'_>,
    inode: &apfuse_fs::inode::Inode,
    size: u64,
    buf: &mut [u8],
) -> Result<String> {
    let mut h = Sha256::new();
    let mut off = 0u64;
    while off < size {
        let n = vol.read(inode, off, buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        off += n as u64;
    }
    Ok(hex(&h.finish()))
}

fn type_char(dt_type: u16, mode: u16) -> char {
    match dt_type {
        dt::DIR => 'd',
        dt::REG => 'f',
        dt::LNK => 'l',
        dt::BLK => 'b',
        dt::CHR => 'c',
        dt::FIFO => 'p',
        dt::SOCK => 's',
        _ => match mode & 0xF000 {
            0x4000 => 'd',
            0x8000 => 'f',
            0xA000 => 'l',
            _ => '?',
        },
    }
}

fn hex(d: &[u8]) -> String {
    let mut s = String::with_capacity(d.len() * 2);
    for b in d {
        let _ = write!(s, "{b:02x}");
    }
    s
}

trait DigestOf {
    fn digest_of(data: &[u8]) -> [u8; 32];
}
impl DigestOf for Sha256 {
    fn digest_of(data: &[u8]) -> [u8; 32] {
        apfuse_crypto::sha256::digest(data)
    }
}
