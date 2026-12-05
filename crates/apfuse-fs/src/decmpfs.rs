// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Files whose contents live in an attribute rather than a data stream.
//!
//! macOS keeps most of its own binaries this way: the inode's stream is empty,
//! `com.apple.decmpfs` holds a header saying how large the file really is and
//! which codec it is in, and the bytes are either in that same attribute or in
//! a resource fork beside it. A reader that ignores this reports every such
//! file as empty, which is what a system volume mostly consists of.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use apfuse_core::{Error, Result};

use crate::inode::Inode;
use crate::volume::{Reader, View};

pub const XATTR: &[u8] = b"com.apple.decmpfs";
pub const RESOURCE_FORK: &[u8] = b"com.apple.ResourceFork";

/// `UF_COMPRESSED`, the flag macOS sets on a file whose contents are in an
/// attribute. macOS decompresses only what carries it, so a file with the
/// attribute and not the flag is an ordinary empty file with something left
/// over on it — and reads as empty, on both systems.
pub const UF_COMPRESSED: u32 = 0x0000_0020;

/// Whether an attribute is where a compressed file keeps what it holds.
pub fn holds_contents(name: &[u8]) -> bool {
    name == XATTR || name == RESOURCE_FORK
}

pub use apfuse_compress::format::{CHUNK, Compressed, parse};
use apfuse_compress::format::{ForkError, ForkTable, HEADER_LEN, Workspace};

/// Cache for reads of a compressed inode. The expanded piece and the table
/// window are invalidated together when a caller changes inode or checkpoint.
#[derive(Clone, Debug, Default)]
pub struct Pieces {
    owner: Option<([u8; 16], u64, u64)>,
    table: ForkTable,
    held: Option<u64>,
    piece: Vec<u8>,
    raw: Vec<u8>,
    have: Option<u64>,
    workspace: Option<Box<Workspace>>,
}

pub(crate) fn fork_error(error: ForkError<Error>) -> Error {
    match error {
        ForkError::Read(e) => e,
        ForkError::Invalid(s) => Error::Malformed(s),
    }
}

impl<V: View> Reader<V> {
    /// The compression an inode's contents are held in, if any.
    pub fn compression(&self, inode: &Inode) -> Result<Option<Compressed>> {
        // Only an ordinary file with an empty stream is worth looking at. A
        // directory never carries the attribute, and `ls -l` stats every one
        // it lists, so looking would be a tree descent per directory; the
        // attribute on a file with a stream is what macOS leaves behind on one
        // it has since decompressed.
        if !inode.val().is_reg() || inode.size() != 0 || inode.val().bsd_flags & UF_COMPRESSED == 0
        {
            return Ok(None);
        }
        let mut attr = [0; HEADER_LEN];
        if self.xattr_read_at(inode.id, XATTR, 0, &mut attr)? != HEADER_LEN {
            return Err(Error::Malformed("compressed inode has no decmpfs header"));
        }
        parse(&attr)
            .map(Some)
            .ok_or(Error::Malformed("invalid decmpfs header"))
    }

    /// Read from a compressed file, with nothing kept between calls.
    pub fn read_compressed(
        &self,
        inode: &Inode,
        c: &Compressed,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        let mut pieces = Pieces::default();
        self.read_compressed_with(inode, c, &mut pieces, offset, buf)
    }

    /// Read from a compressed file, keeping what was worked out last time.
    pub fn read_compressed_with(
        &self,
        inode: &Inode,
        c: &Compressed,
        pieces: &mut Pieces,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        if self.superblock().is_sealed() {
            if c.in_fork() {
                let id = self
                    .xattr(inode.id, RESOURCE_FORK)?
                    .and_then(|x| x.stream())
                    .map(|(id, _)| id)
                    .ok_or(Error::Malformed("sealed compression has no fork stream"))?;
                return self.verified_read(id, c.size, offset, buf, |at, out| {
                    self.expand_with(inode, c, pieces, at, out)
                });
            }
            // A short file can live entirely in one authenticated catalog
            // leaf and have no separate data-hash records.
            let attr = self
                .xattr(inode.id, XATTR)?
                .ok_or(Error::Malformed("missing decmpfs attribute"))?;
            if attr.inline().is_some()
                && self
                    .fs_tree()?
                    .lookup(crate::keys::fs_head(
                        inode.id,
                        apfuse_core::jrec::RecType::FILE_INFO,
                    ))?
                    .is_none()
            {
                return self.expand_with(inode, c, pieces, offset, buf);
            }
        }
        self.verified_read(inode.id, c.size, offset, buf, |at, out| {
            self.expand_with(inode, c, pieces, at, out)
        })
    }

    fn expand_with(
        &self,
        inode: &Inode,
        c: &Compressed,
        pieces: &mut Pieces,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        if offset >= c.size || buf.is_empty() {
            return Ok(0);
        }
        if !c.readable() {
            return Err(Error::Unsupported {
                feature: "this compression format",
                bits: c.kind() as u64,
            });
        }
        let owner = (self.superblock().vol_uuid, self.xid(), inode.id);
        if pieces.owner != Some(owner) {
            pieces.owner = Some(owner);
            pieces.table = ForkTable::default();
            pieces.held = None;
            pieces.have = None;
        }
        let name = if c.in_fork() { RESOURCE_FORK } else { XATTR };
        let held = match pieces.held {
            Some(n) => n,
            None => self
                .xattr_len(inode.id, name)?
                .ok_or(Error::Malformed("missing compressed data"))?,
        };
        pieces.held = Some(held);
        pieces.read(c, held, offset, buf, |off, dst| {
            if self.compression_xattr_at(inode.id, name, off, dst)? != dst.len() {
                return Err(Error::Malformed("short compressed data"));
            }
            Ok(())
        })
    }
}

impl Pieces {
    pub(crate) fn read(
        &mut self,
        c: &Compressed,
        held: u64,
        offset: u64,
        buf: &mut [u8],
        mut read: impl FnMut(u64, &mut [u8]) -> Result<()>,
    ) -> Result<usize> {
        let want = (buf.len() as u64).min(c.size.saturating_sub(offset)) as usize;
        let mut done = 0;
        while done < want {
            let at = offset + done as u64;
            let (index, within) = if c.in_fork() {
                (at / CHUNK as u64, (at % CHUNK as u64) as usize)
            } else {
                (
                    0,
                    usize::try_from(at).map_err(|_| Error::Malformed("inline file too large"))?,
                )
            };
            if self.have != Some(index) {
                self.have = None;
                let (start, stored, produced) = if c.in_fork() {
                    let (start, n) = self
                        .table
                        .piece(c, held, index, &mut read)
                        .map_err(fork_error)?;
                    (
                        start,
                        n,
                        c.piece_size(index)
                            .ok_or(Error::Malformed("invalid chunk index"))?,
                    )
                } else {
                    let n = held
                        .checked_sub(HEADER_LEN as u64)
                        .filter(|&n| n <= apfuse_compress::format::MAX_INLINE_STORED as u64)
                        .ok_or(Error::Malformed("invalid inline attribute size"))?
                        as usize;
                    if !c.plausible(n) {
                        return Err(Error::Malformed("invalid expanded inline size"));
                    }
                    (HEADER_LEN as u64, n, c.size as usize)
                };
                self.raw.resize(stored, 0);
                read(start, &mut self.raw)?;
                self.piece.resize(produced, 0);
                c.expand(
                    &self.raw,
                    &mut self.piece,
                    self.workspace.get_or_insert_with(Box::default),
                )
                .map_err(compress_error)?;
                self.have = Some(index);
            }
            let n = (self.piece.len() - within).min(want - done);
            buf[done..done + n].copy_from_slice(&self.piece[within..within + n]);
            done += n;
        }
        Ok(want)
    }
}

/// Expand a whole compressed file, given its header and what it is stored in.
///
/// Used where the contents have to be turned back into an ordinary data stream
/// — a write to a compressed file — rather than read a piece at a time.
pub fn expand_all(c: &Compressed, attr: &[u8], fork: Option<&[u8]>, out: &mut [u8]) -> Result<()> {
    if !c.readable() {
        return Err(Error::Unsupported {
            feature: "this compression format",
            bits: c.kind() as u64,
        });
    }
    if out.len() as u64 != c.size {
        return Err(Error::Malformed("a buffer that is not the file's length"));
    }
    let mut ws = Box::<Workspace>::default();
    if !c.in_fork() {
        let payload = attr
            .get(HEADER_LEN..)
            .ok_or(Error::Malformed("short decmpfs attribute"))?;
        return c.expand(payload, out, &mut ws).map_err(compress_error);
    }
    let fork = fork.ok_or(Error::Malformed("missing resource fork"))?;
    let mut table = ForkTable::default();
    for (i, dst) in out.chunks_mut(CHUNK).enumerate() {
        let (start, n) = table
            .piece(c, fork.len() as u64, i as u64, |off, buf| {
                let off = usize::try_from(off).map_err(|_| Error::Io)?;
                let bytes = fork
                    .get(off..)
                    .and_then(|s| s.get(..buf.len()))
                    .ok_or(Error::Malformed("short compressed fork index"))?;
                buf.copy_from_slice(bytes);
                Ok(())
            })
            .map_err(fork_error)?;
        let src = &fork[start as usize..start as usize + n];
        c.expand(src, dst, &mut ws).map_err(compress_error)?;
    }
    Ok(())
}

fn compress_error(e: apfuse_compress::Error) -> Error {
    match e {
        apfuse_compress::Error::Truncated => Error::Malformed("compressed piece ends early"),
        apfuse_compress::Error::TooLong => Error::Malformed("compressed piece runs long"),
        apfuse_compress::Error::Malformed(what) => Error::Malformed(what),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oversized_streamed_inline_decmpfs_is_rejected_before_allocation() {
        // Construct a valid inline kind=3 header claiming 1 byte of expanded output,
        // paired with a 64 MiB sparse stream-backed com.apple.decmpfs attribute.
        let mut hdr = [0u8; HEADER_LEN];
        hdr[0..4].copy_from_slice(&0x636d7066u32.to_le_bytes());
        hdr[4..8].copy_from_slice(&3u32.to_le_bytes());
        hdr[8..16].copy_from_slice(&1u64.to_le_bytes());
        let c = parse(&hdr).expect("valid header");

        let mut pieces = Pieces::default();
        let mut out = [0u8; 1];
        for held in [
            HEADER_LEN as u64 + apfuse_compress::format::MAX_INLINE_STORED as u64 + 1,
            64 << 20,
        ] {
            let err = pieces
                .read(&c, held, 0, &mut out, |_, _| {
                    panic!("oversized inline decmpfs must be rejected before reading or allocating")
                })
                .expect_err("oversized inline decmpfs must fail");
            assert!(matches!(err, Error::Malformed(_)));
            assert!(pieces.raw.is_empty());
        }
    }
}
