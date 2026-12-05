// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! File extents and data reads.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use core::cmp::Ordering;

use apfuse_core::jrec::{self, RecType};
use apfuse_core::{Error, Result};

use crate::Container;
use crate::inode::Inode;
use crate::keys;
use crate::tree::{NodeSource, Tree};
use crate::volume::{Reader, View};

/// One run of a file's data stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Extent {
    pub logical: u64,
    pub len: u64,
    /// Zero for a hole.
    pub phys: u64,
    pub crypto_id: u64,
    pub flags: u8,
}

/// What a file's own key is unwrapped from: its crypto state record.
#[cfg(feature = "encryption")]
#[derive(Clone)]
pub struct FileCryptoState {
    pub refcnt: u32,
    pub protection_class: u32,
    pub wrapped_ekwk: Vec<u8>,
    pub wrapped_ek: Vec<u8>,
}

#[cfg(feature = "encryption")]
impl core::fmt::Debug for FileCryptoState {
    /// The class and the sizes: the keys are wrapped, but have no business
    /// in a log either way.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "FileCryptoState(class {}, {}+{} bytes)",
            self.protection_class,
            self.wrapped_ekwk.len(),
            self.wrapped_ek.len()
        )
    }
}

/// The key an encrypted extent's blocks are under, and the tweak of its first
/// block, counted in blocks: each block after it takes the next.
#[cfg(feature = "encryption")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtentCipher {
    /// The volume's key. The tweak is the extent's crypto id, which macOS
    /// sets to the extent's first physical block.
    Volume { tweak: u64 },
    /// The key of the file whose crypto state `crypto_id` names. The tweak is
    /// the block's place in the file.
    File { crypto_id: u64, tweak: u64 },
}

impl Extent {
    pub(crate) fn from_catalog(cx: &Container, key: &[u8], value: &[u8]) -> Result<Self> {
        let extent = apfuse_core::extent::FileExtent::from_catalog(
            key,
            value,
            cx.block_size() as u64,
            cx.block_count(),
        )
        .ok_or(Error::Malformed("invalid file extent"))?;
        Ok(Self {
            logical: extent.logical,
            len: extent.len,
            phys: extent.phys,
            crypto_id: extent.crypto,
            flags: extent.flags,
        })
    }

    #[inline]
    pub fn is_hole(&self) -> bool {
        self.phys == 0
    }
    #[inline]
    pub fn end(&self) -> u64 {
        self.logical.saturating_add(self.len)
    }

    /// The key and tweak this extent's blocks are encrypted with, on an
    /// encrypted volume. `FEXT_CRYPTO_FLAG` is what says the crypto id is a
    /// tweak rather than a key's: block zero is a tweak like any other.
    #[cfg(feature = "encryption")]
    pub fn cipher(&self, block_size: u64) -> Result<ExtentCipher> {
        if self.flags & jrec::FEXT_CRYPTO_FLAG != 0 {
            return Ok(ExtentCipher::Volume {
                tweak: self.crypto_id,
            });
        }
        if !self.logical.is_multiple_of(block_size) {
            return Err(Error::Malformed("unaligned encrypted extent"));
        }
        Ok(ExtentCipher::File {
            crypto_id: self.crypto_id,
            tweak: self.logical / block_size,
        })
    }
}

impl<V: View> Reader<V> {
    /// The crypto state record `id` names, which holds a file's own key.
    #[cfg(feature = "encryption")]
    pub fn crypto_state(&self, id: u64) -> Result<FileCryptoState> {
        let tree = self.fs_tree()?;
        let Some((block, kv)) = tree.lookup(keys::fs_head(id, RecType::CRYPTO_STATE))? else {
            return Err(Error::NoMapping {
                oid: id,
                xid: self.xid(),
            });
        };
        let state = jrec::JCryptoStateVal::parse(crate::tree::slice_of(&block, kv.val))
            .ok_or(Error::Malformed("file crypto state"))?;
        if state.major_version != 6 {
            return Err(Error::Unsupported {
                feature: "file crypto state",
                bits: ((state.major_version as u64) << 32) | state.cpflags as u64,
            });
        }
        Ok(FileCryptoState {
            refcnt: state.refcnt,
            protection_class: state.persistent_class,
            wrapped_ekwk: state.wrapped_ekwk.to_vec(),
            wrapped_ek: state.wrapped_ek.to_vec(),
        })
    }

    /// Walk a data stream's extents from `from` onward, stopping when `f`
    /// returns false.
    ///
    /// Streams are keyed by the owning inode's `private_id`, which stays the
    /// same across hard links and is shared by clones until one is written to.
    pub fn extents(
        &self,
        stream_id: u64,
        from: u64,
        mut f: impl FnMut(Extent) -> bool,
    ) -> Result<()> {
        if let Some(tree) = self.fext_tree()? {
            return self.fext_extents(&tree, stream_id, from, f);
        }
        let tree = self.fs_tree()?;
        // Start at the extent covering `from`, which is the last one whose
        // logical address does not exceed it. That entry can belong to an
        // earlier record type, so the scan walks forward into the range rather
        // than assuming it landed inside it.
        let target = jrec::JKey::new(stream_id, RecType::FILE_EXTENT);
        let Some(mut cur) = tree.seek(keys::file_extent(stream_id, from))? else {
            return Ok(());
        };
        let mut order = crate::data::Ascending::new(self.superblock().has_hashed_drec());
        let mut previous_end: Option<u64> = None;
        loop {
            let Some((k, v)) = cur.entry()? else {
                return Ok(());
            };
            order.check(k)?;
            let hdr = jrec::key_header(k).ok_or(Error::Malformed("short catalog key"))?;
            match jrec::cmp_jkey_head(&hdr, &target) {
                Ordering::Less => {
                    if !cur.next()? {
                        return Ok(());
                    }
                    continue;
                }
                Ordering::Greater => return Ok(()),
                Ordering::Equal => {}
            }
            let ext = Extent::from_catalog(self.container(), k, v)?;
            if let Some(prev) = previous_end
                && ext.logical < prev
            {
                return Err(Error::Malformed("overlapping file extents"));
            }
            previous_end = Some(ext.end());
            if ext.end() > from && !f(ext) {
                return Ok(());
            }
            if !cur.next()? {
                return Ok(());
            }
        }
    }

    /// Extent walk for sealed volumes, whose extents live in a separate tree.
    fn fext_extents(
        &self,
        tree: &Tree<'_, dyn NodeSource + '_>,
        stream_id: u64,
        from: u64,
        mut f: impl FnMut(Extent) -> bool,
    ) -> Result<()> {
        let Some(mut cur) = tree.seek(keys::fext(stream_id, from))? else {
            return Ok(());
        };
        let mut last_key: Option<(u64, u64)> = None;
        let mut previous_end: Option<u64> = None;
        loop {
            let Some((k, v)) = cur.entry()? else {
                return Ok(());
            };
            let extent = apfuse_core::integrity::SealedExtent::parse(
                k,
                v,
                self.container().block_size() as u32,
                self.container().block_count(),
            )
            .ok_or(Error::Malformed("invalid sealed file extent"))?;
            let key = (extent.stream, extent.logical);
            if let Some(prev) = last_key
                && key <= prev
            {
                return Err(Error::Malformed("sealed file extents out of order"));
            }
            last_key = Some(key);
            match extent.stream.cmp(&stream_id) {
                Ordering::Less => {
                    if !cur.next()? {
                        return Ok(());
                    }
                    continue;
                }
                Ordering::Greater => return Ok(()),
                Ordering::Equal => {}
            }
            let ext = Extent {
                logical: extent.logical,
                len: extent.len,
                phys: extent.phys,
                crypto_id: 0,
                flags: 0,
            };
            if let Some(prev) = previous_end
                && ext.logical < prev
            {
                return Err(Error::Malformed("overlapping sealed file extents"));
            }
            previous_end = Some(ext.end());
            if ext.end() > from && !f(ext) {
                return Ok(());
            }
            if !cur.next()? {
                return Ok(());
            }
        }
    }

    /// A seal's leaf records contain a SHA-256 value for each logical range.
    /// Adjacent ranges are walked with one cursor, including across leaves.
    pub(crate) fn verified_read(
        &self,
        id: u64,
        size: u64,
        off: u64,
        out: &mut [u8],
        mut read: impl FnMut(u64, &mut [u8]) -> Result<usize>,
    ) -> Result<usize> {
        if !self.superblock().is_sealed() || off >= size || out.is_empty() {
            return read(off, out);
        }
        use apfuse_core::integrity::{HashRun, SealedSource, read_verified};
        struct Reader<H, R>(H, R);
        impl<H: FnMut(u64) -> Result<HashRun>, R: FnMut(u64, &mut [u8]) -> Result<usize>>
            SealedSource for Reader<H, R>
        {
            type Error = Error;
            fn invalid(&self) -> Error {
                Error::Malformed("sealed file data does not match its hash record")
            }
            fn hash_for(&mut self, pos: u64) -> Result<HashRun> {
                (self.0)(pos)
            }
            fn read_at(&mut self, pos: u64, b: &mut [u8]) -> Result<()> {
                if (self.1)(pos, b)? != b.len() {
                    return Err(Error::Io);
                }
                Ok(())
            }
        }
        if off > jrec::J_FILE_INFO_LBA_MASK {
            return Err(Error::Malformed("sealed file offset exceeds hash key"));
        }
        let tree = self.fs_tree()?;
        let mut cur = tree
            .seek(keys::numbered(id, RecType::FILE_INFO, (1u64 << 56) | off))?
            .ok_or(Error::Malformed("missing sealed file hash"))?;
        let mut first = true;
        let hashes = |_: u64| {
            if !first && !cur.next()? {
                return Err(Error::Malformed("missing next sealed file hash"));
            }
            first = false;
            let (k, v) = cur
                .entry()?
                .ok_or(Error::Malformed("missing sealed file hash record"))?;
            HashRun::parse(id, k, v).ok_or(Error::Malformed("invalid sealed file hash record"))
        };
        let bs = self.container().block_size();
        let mut scratch = vec![0; 65536];
        read_verified(&mut Reader(hashes, read), size, off, out, &mut scratch, bs)
    }

    /// Read from a data stream into `buf`, returning the number of bytes read.
    ///
    /// Reads past the stream's size return short. Holes and the region between
    /// the last extent and the stream size read as zeros.
    ///
    /// Physically adjacent extents are merged into one device read, and only
    /// the bytes no extent covers are zeroed, so a contiguous file costs one
    /// `pread` and no memset regardless of how its extents are recorded.
    pub fn read_stream(
        &self,
        stream_id: u64,
        size: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        self.verified_read(stream_id, size, offset, buf, |at, out| {
            self.read_stream_raw(stream_id, size, at, out)
        })
    }

    pub(crate) fn read_stream_raw(
        &self,
        stream_id: u64,
        size: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        #[cfg(feature = "encryption")]
        if self.superblock().is_encrypted()
            && self.superblock().fs_flags.get() & apfuse_core::volume::fs_flag::ONEKEY == 0
        {
            let extents = self.extent_map(stream_id)?;
            return self.read_mapped_multikey(&extents, size, offset, buf);
        }
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min((size - offset) as usize);
        let buf = &mut buf[..want];

        let cx = self.container();
        let bs = cx.block_size() as u64;
        let limit = cx.block_count().saturating_mul(bs);
        let end = offset + want as u64;

        // Pending run of device bytes to fetch: (device offset, buffer offset,
        // length). Held back so that neighbouring extents coalesce.
        let mut run: Option<(u64, usize, usize)> = None;
        // Buffer offset up to which the output has been filled.
        let mut filled = 0usize;
        let mut failed: Option<Error> = None;

        self.extents(stream_id, offset, |ext| {
            if ext.logical >= end {
                return false;
            }
            let start = ext.logical.max(offset);
            let stop = ext.end().min(end);
            if stop <= start {
                return true;
            }
            let dst = (start - offset) as usize;
            let n = (stop - start) as usize;

            // Anything between the last covered byte and this extent is a hole.
            if dst > filled {
                if let Err(e) = flush_run(&self.0, &mut run, buf) {
                    failed = Some(e);
                    return false;
                }
                buf[filled..dst].fill(0);
            }
            filled = filled.max(dst + n);

            if ext.is_hole() {
                if let Err(e) = flush_run(&self.0, &mut run, buf) {
                    failed = Some(e);
                    return false;
                }
                buf[dst..dst + n].fill(0);
                return true;
            }

            // Every term comes off the disk, so a corrupt extent must not be
            // able to turn into a read outside the container.
            let Some(src) = ext
                .phys
                .checked_mul(bs)
                .and_then(|b| b.checked_add(start - ext.logical))
                .filter(|s| s.saturating_add(n as u64) <= limit)
            else {
                failed = Some(Error::OutOfBounds {
                    paddr: ext.phys.min(i64::MAX as u64) as i64,
                });
                return false;
            };

            #[cfg(feature = "encryption")]
            if self.superblock().is_encrypted()
                && ext.flags & jrec::FEXT_CRYPTO_FLAG != 0
                && ext.crypto_id != ext.phys
            {
                if let Err(e) = flush_run(&self.0, &mut run, buf) {
                    failed = Some(e);
                    return false;
                }
                let Some(crypto_at) = ext
                    .crypto_id
                    .checked_mul(bs)
                    .and_then(|at| at.checked_add(start - ext.logical))
                else {
                    failed = Some(Error::Malformed("volume crypto offset"));
                    return false;
                };
                if let Err(e) = self.0.read_volume_data(src, crypto_at, &mut buf[dst..dst + n]) {
                    failed = Some(e);
                    return false;
                }
                return true;
            }

            match run {
                Some((rsrc, rdst, rlen)) if rsrc + rlen as u64 == src && rdst + rlen == dst => {
                    run = Some((rsrc, rdst, rlen + n));
                }
                _ => {
                    if let Err(e) = flush_run(&self.0, &mut run, buf) {
                        failed = Some(e);
                        return false;
                    }
                    run = Some((src, dst, n));
                }
            }
            true
        })?;

        if let Some(e) = failed {
            return Err(e);
        }
        flush_run(&self.0, &mut run, buf)?;
        // Past the last extent but inside the stream: a sparse tail.
        if filled < want {
            buf[filled..].fill(0);
        }
        Ok(want)
    }

    /// Read from a file, following its inode to the right data stream.
    pub fn read(&self, inode: &Inode, offset: u64, buf: &mut [u8]) -> Result<usize> {
        let Some(ds) = inode.dstream() else {
            // A file with no stream may still have contents: a compressed one
            // keeps them in an attribute.
            return match self.compression(inode)? {
                Some(c) => self.read_compressed(inode, &c, offset, buf),
                None => Ok(0),
            };
        };
        if ds.size.get() == 0
            && let Some(c) = self.compression(inode)?
        {
            return self.read_compressed(inode, &c, offset, buf);
        }
        let stream = inode.val().private_id;
        self.read_stream(stream, ds.size.get(), offset, buf)
    }

    /// Collect a data stream's extents, for a caller that will read it more
    /// than once and would otherwise walk the tree each time.
    pub fn extent_map(&self, stream_id: u64) -> Result<Vec<Extent>> {
        let mut out = Vec::new();
        self.extents(stream_id, 0, |ext| {
            out.push(ext);
            true
        })?;
        Ok(out)
    }

    /// Read using an extent list gathered earlier.
    ///
    /// A small file is one extent and one device read; going through the tree
    /// for it every time costs more than the read itself.
    pub fn read_mapped(
        &self,
        extents: &[Extent],
        size: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        if self.superblock().is_sealed() {
            return Err(Error::Invalid(
                "sealed mapped read requires a stream identifier",
            ));
        }
        self.read_mapped_raw(extents, size, offset, buf)
    }

    pub fn read_mapped_stream(
        &self,
        id: u64,
        extents: &[Extent],
        size: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        self.verified_read(id, size, offset, buf, |at, out| {
            self.read_mapped_raw(extents, size, at, out)
        })
    }
    fn read_mapped_raw(
        &self,
        extents: &[Extent],
        size: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        #[cfg(feature = "encryption")]
        if self.superblock().is_encrypted()
            && self.superblock().fs_flags.get() & apfuse_core::volume::fs_flag::ONEKEY == 0
        {
            return self.read_mapped_multikey(extents, size, offset, buf);
        }
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min((size - offset) as usize);
        let buf = &mut buf[..want];

        let cx = self.container();
        let bs = cx.block_size() as u64;
        let limit = cx.block_count().saturating_mul(bs);
        let end = offset + want as u64;

        let start_at = extents.partition_point(|e| e.end() <= offset);
        let mut filled = 0usize;
        let mut run: Option<(u64, usize, usize)> = None;

        for ext in &extents[start_at..] {
            if ext.logical >= end {
                break;
            }
            let start = ext.logical.max(offset);
            let stop = ext.end().min(end);
            if stop <= start {
                continue;
            }
            let dst = (start - offset) as usize;
            let n = (stop - start) as usize;

            if dst > filled {
                flush_run(&self.0, &mut run, buf)?;
                buf[filled..dst].fill(0);
            }
            filled = filled.max(dst + n);

            if ext.is_hole() {
                flush_run(&self.0, &mut run, buf)?;
                buf[dst..dst + n].fill(0);
                continue;
            }
            let src = ext
                .phys
                .checked_mul(bs)
                .and_then(|b| b.checked_add(start - ext.logical))
                .filter(|s| s.saturating_add(n as u64) <= limit)
                .ok_or(Error::OutOfBounds {
                    paddr: ext.phys.min(i64::MAX as u64) as i64,
                })?;
            #[cfg(feature = "encryption")]
            if self.superblock().is_encrypted()
                && ext.flags & jrec::FEXT_CRYPTO_FLAG != 0
                && ext.crypto_id != ext.phys
            {
                flush_run(&self.0, &mut run, buf)?;
                let crypto_at = ext
                    .crypto_id
                    .checked_mul(bs)
                    .and_then(|at| at.checked_add(start - ext.logical))
                    .ok_or(Error::Malformed("volume crypto offset"))?;
                self.0
                    .read_volume_data(src, crypto_at, &mut buf[dst..dst + n])?;
                continue;
            }
            match run {
                Some((rsrc, rdst, rlen)) if rsrc + rlen as u64 == src && rdst + rlen == dst => {
                    run = Some((rsrc, rdst, rlen + n));
                }
                _ => {
                    flush_run(&self.0, &mut run, buf)?;
                    run = Some((src, dst, n));
                }
            }
        }
        flush_run(&self.0, &mut run, buf)?;
        if filled < want {
            buf[filled..].fill(0);
        }
        Ok(want)
    }

    #[cfg(feature = "encryption")]
    fn read_mapped_multikey(
        &self,
        extents: &[Extent],
        size: u64,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize> {
        if offset >= size || buf.is_empty() {
            return Ok(0);
        }
        let want = buf.len().min((size - offset) as usize);
        let buf = &mut buf[..want];
        let bs = self.container().block_size() as u64;
        let limit = self.container().block_count().saturating_mul(bs);
        let end = offset + want as u64;
        let mut filled = 0usize;

        for ext in &extents[extents.partition_point(|e| e.end() <= offset)..] {
            if ext.logical >= end {
                break;
            }
            let start = ext.logical.max(offset);
            let stop = ext.end().min(end);
            if stop <= start {
                continue;
            }
            let dst = (start - offset) as usize;
            let n = (stop - start) as usize;
            if dst > filled {
                buf[filled..dst].fill(0);
            }
            filled = filled.max(dst + n);
            if ext.is_hole() {
                buf[dst..dst + n].fill(0);
                continue;
            }
            let src = ext
                .phys
                .checked_mul(bs)
                .and_then(|b| b.checked_add(start - ext.logical))
                .filter(|s| s.saturating_add(n as u64) <= limit)
                .ok_or(Error::OutOfBounds {
                    paddr: ext.phys.min(i64::MAX as u64) as i64,
                })?;
            match ext.cipher(bs)? {
                ExtentCipher::Volume { tweak } => {
                    let crypto_at = tweak
                        .checked_mul(bs)
                        .and_then(|at| at.checked_add(start - ext.logical))
                        .ok_or(Error::Malformed("volume crypto offset"))?;
                    self.0
                        .read_volume_data(src, crypto_at, &mut buf[dst..dst + n])?;
                }
                ExtentCipher::File { crypto_id, .. } => {
                    let state = self.crypto_state(crypto_id)?;
                    self.container().read_file_data(
                        src,
                        start,
                        crate::device::FileCrypto {
                            crypto_id,
                            protection_class: state.protection_class,
                            wrapped_ekwk: &state.wrapped_ekwk,
                            wrapped_ek: &state.wrapped_ek,
                        },
                        &mut buf[dst..dst + n],
                    )?;
                }
            }
        }
        if filled < want {
            buf[filled..].fill(0);
        }
        Ok(want)
    }

    /// Total number of blocks a stream occupies, counting only real extents.
    pub fn stream_blocks(&self, stream_id: u64) -> Result<u64> {
        let bs = self.container().block_size() as u64;
        let mut blocks = 0u64;
        self.extents(stream_id, 0, |ext| {
            if !ext.is_hole() {
                blocks = blocks.saturating_add(ext.len.div_ceil(bs));
            }
            true
        })?;
        Ok(blocks)
    }
}

/// Issue a pending run of device bytes into the output buffer.
#[inline]
fn flush_run(
    view: &impl View,
    run: &mut Option<(u64, usize, usize)>,
    buf: &mut [u8],
) -> Result<()> {
    if let Some((src, dst, len)) = run.take() {
        view.read_data(src, &mut buf[dst..dst + len])?;
    }
    Ok(())
}

#[cfg(all(test, feature = "encryption"))]
mod tests {
    use super::*;

    fn extent(logical: u64, phys: u64, crypto_id: u64, flags: u8) -> Extent {
        Extent {
            logical,
            len: 8 * 4096,
            phys,
            crypto_id,
            flags,
        }
    }

    #[test]
    fn a_flagged_extent_is_numbered_by_its_crypto_id() {
        // The crypto id numbers it, not where the extent lies.
        let e = extent(3 * 4096, 900, 700, jrec::FEXT_CRYPTO_FLAG);
        assert_eq!(e.cipher(4096).unwrap(), ExtentCipher::Volume { tweak: 700 });
        // Block zero is a tweak, not an absent key.
        let e = extent(0, 900, 0, jrec::FEXT_CRYPTO_FLAG);
        assert_eq!(e.cipher(4096).unwrap(), ExtentCipher::Volume { tweak: 0 });
    }

    #[test]
    fn a_file_key_numbers_blocks_by_their_place_in_the_file() {
        let e = extent(5 * 16384, 900, 41, 0);
        assert_eq!(
            e.cipher(16384).unwrap(),
            ExtentCipher::File {
                crypto_id: 41,
                tweak: 5
            }
        );
        assert!(extent(4096 + 512, 900, 41, 0).cipher(4096).is_err());
    }
}

#[cfg(all(test, feature = "std", feature = "rw"))]
mod extent_walk_tests {
    use std::sync::{Arc, Mutex};

    use apfuse_core::jrec::ino::ROOT_DIR;
    use apfuse_core::jrec::{JFileExtentKey, JFileExtentVal, JKey, RecType};
    use apfuse_core::le::U64;
    use apfuse_core::pod;
    use apfuse_core::Error;

    use crate::manage::{FormatOptions, VolumeOptions, format_container};
    use crate::ops::NewFile;
    use crate::session::{Edit as SessionEdit, Session};
    use crate::Device;

    struct MemDevice(Mutex<Vec<u8>>);

    impl Device for MemDevice {
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            let g = self.0.lock().unwrap();
            buf.copy_from_slice(&g[offset as usize..offset as usize + buf.len()]);
            Ok(())
        }
        fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
            let mut g = self.0.lock().unwrap();
            g[offset as usize..offset as usize + buf.len()].copy_from_slice(buf);
            Ok(())
        }
        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }
        fn size(&self) -> Option<u64> {
            Some(self.0.lock().unwrap().len() as u64)
        }
    }

    #[test]
    fn reader_extents_rejects_overlapping_extents() {
        let dev = Arc::new(MemDevice(Mutex::new(vec![0u8; 8 * 1024 * 1024])));
        let cx = format_container(
            Arc::clone(&dev) as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("OverlapExt")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let (_, oid) = *cx.volume_slots().first().expect("volume");
        let session = Session::open(cx, oid, None, false).expect("open");
        let bs = session.block_size() as u64;

        let id = session
            .change(SessionEdit::Namespace, |w, txn| {
                w.create(
                    txn,
                    ROOT_DIR,
                    b"f",
                    NewFile {
                        mode: 0o100644,
                        uid: 0,
                        gid: 0,
                        rdev: 0,
                    },
                )
            })
            .expect("create");
        session
            .change(SessionEdit::Write { offset: 0, len: (2 * bs) as usize }, |w, txn| {
                w.write_at(txn, id, 0, &vec![0xABu8; (2 * bs) as usize])
            })
            .expect("write");

        // Inject a second FILE_EXTENT starting at offset `bs` overlapping the
        // `[0, 2*bs)` extent in fs_tree.
        let stream = {
            let held = session.read();
            held.volume().inode(id).unwrap().unwrap().val().private_id
        };
        session
            .change(SessionEdit::Data, |w, txn| {
                let key = pod::as_bytes(&JFileExtentKey {
                    hdr: JKey::new(stream, RecType::FILE_EXTENT),
                    logical_addr: U64::new(bs),
                })
                .to_vec();
                let val = pod::as_bytes(&JFileExtentVal {
                    len_and_flags: U64::new(bs),
                    phys_block_num: U64::new(0),
                    crypto_id: U64::new(0),
                })
                .to_vec();
                w.edit_fs_tree(
                    txn,
                    &key,
                    crate::btree_write::Edit::Put(&val),
                    crate::keys::file_extent(stream, bs),
                )
            })
            .expect("inject overlapping extent");

        let held = session.read();
        let err = held
            .volume()
            .extent_map(stream)
            .expect_err("overlapping extents must be rejected");
        assert!(matches!(err, Error::Malformed(_)), "expected Malformed, got {err:?}");
    }
}
