// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! GPT access for regular disk images. Linux block devices use the kernel's
//! partition devices and their normal block-layer ownership rules.
use std::fs;
use std::io::{self, ErrorKind};
use std::path::Path;
use std::sync::Arc;

use crate::{Device, FileDevice};
use apfuse_core::gpt::{self, Header, Partition};
use apfuse_core::sha256::Sha256;

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message.into())
}

struct Table {
    header: Header,
    digest: [u8; 32],
    partitions: Vec<Partition>,
}

fn read_table(
    image: &FileDevice,
    bs: usize,
    sectors: u64,
    primary: bool,
) -> io::Result<Option<Table>> {
    let lba = if primary { 1 } else { sectors - 1 };
    let offset = lba * bs as u64;
    let mut signature = [0; 8];
    image.read_at(offset, &mut signature)?;
    if &signature != gpt::SIGNATURE {
        return Ok(None);
    }
    let mut block = vec![0; bs];
    image.read_at(offset, &mut block)?;
    let header = Header::parse(&block, sectors, primary).map_err(invalid)?;
    let bytes = header.layout.array_bytes();
    let stride = u64::from(header.layout.entry_size);
    // Entry strides and chunks are powers of two. The fixed prefix of an
    // entry is always wholly inside one chunk, even for strides above 64 KiB.
    let mut buf = vec![0; bytes.min(65536) as usize];
    let mut crc = 0;
    let mut hash = Sha256::new();
    let mut partitions = Vec::new();
    let mut done = 0;
    while done < bytes {
        let len = (bytes - done).min(buf.len() as u64) as usize;
        let chunk = &mut buf[..len];
        image.read_at(header.array_offset + done, chunk)?;
        crc = gpt::crc32(crc, chunk);
        hash.update(chunk);
        let mut consumed = 0;
        while consumed < len {
            let at = done + consumed as u64;
            let within = at % stride;
            let take = (stride - within).min((len - consumed) as u64) as usize;
            let piece = &chunk[consumed..consumed + take];
            if within == 0 {
                let number = (at / stride + 1) as u32;
                if let Some(p) = header
                    .layout
                    .partition(number, piece, bs as u64)
                    .map_err(invalid)?
                {
                    partitions.try_reserve(1).map_err(io::Error::other)?;
                    partitions.push(p);
                }
            }
            let reserved = 128u64.saturating_sub(within).min(take as u64) as usize;
            if piece[reserved..].iter().any(|&b| b != 0) {
                return Err(invalid("nonzero reserved bytes in GPT partition entry"));
            }
            consumed += take;
        }
        done += len as u64;
    }
    if crc != header.layout.array_crc {
        return Err(invalid("GPT partition array checksum mismatch"));
    }
    partitions.sort_unstable_by_key(|p| p.guid);
    if partitions.windows(2).any(|p| p[0].guid == p[1].guid) {
        return Err(invalid("duplicate GPT partition GUID"));
    }
    partitions.sort_unstable_by_key(|p| p.offset);
    if partitions
        .windows(2)
        .any(|p| p[0].offset + p[0].length > p[1].offset)
    {
        return Err(invalid("overlapping GPT partitions"));
    }
    partitions.sort_unstable_by_key(|p| p.number);
    Ok(Some(Table {
        header,
        digest: hash.finish(),
        partitions,
    }))
}

/// A validated map bound to its opened backing device.
#[derive(Debug)]
pub struct Gpt {
    image: Arc<FileDevice>,
    sector_size: usize,
    partitions: Vec<Partition>,
    warning: Option<String>,
}

impl Gpt {
    /// Scan regular images with 512-byte through 64 KiB logical sectors.
    /// A usable mirror permits read-only recovery. Two valid but different
    /// tables cannot identify an unambiguous container.
    pub fn read_image(image: Arc<FileDevice>) -> io::Result<Option<Self>> {
        if !image.metadata()?.is_file() {
            return Err(invalid(
                "GPT image selection needs a regular file; use the kernel partition device",
            ));
        }
        Self::read_sizes(image, (9..=16).map(|shift| 1usize << shift))
    }

    /// Audit the physical map without opening any writable block device.
    #[cfg(target_os = "linux")]
    pub fn read_disk(disk: Arc<FileDevice>, sector_size: usize) -> io::Result<Option<Self>> {
        use std::os::unix::fs::FileTypeExt;
        if !disk.is_read_only() || !disk.metadata()?.file_type().is_block_device() {
            return Err(invalid(
                "physical GPT audit requires a read-only block device",
            ));
        }
        if !sector_size.is_power_of_two() || !(512..=65536).contains(&sector_size) {
            return Err(invalid("unsupported logical sector size"));
        }
        Self::read_sizes(disk, [sector_size])
    }

    fn read_sizes(
        image: Arc<FileDevice>,
        sizes: impl IntoIterator<Item = usize>,
    ) -> io::Result<Option<Self>> {
        let size = image.size().ok_or_else(|| invalid("unknown image size"))?;
        if size < 512 {
            return Ok(None);
        }
        let mut mbr = [0; 512];
        image.read_at(0, &mut mbr)?;
        let mut map = None;
        let mut bad = None;
        for bs in sizes {
            let sectors = size / bs as u64;
            if sectors < 4 || !size.is_multiple_of(bs as u64) {
                continue;
            }
            let primary = read_table(&image, bs, sectors, true);
            let backup = read_table(&image, bs, sectors, false);
            if matches!((&primary, &backup), (Ok(None), Ok(None))) {
                continue;
            }
            let primary =
                primary.and_then(|h| h.ok_or_else(|| invalid("missing primary GPT header")));
            let backup = backup.and_then(|h| h.ok_or_else(|| invalid("missing backup GPT header")));
            let (table, mut warning) = match (primary, backup) {
                (Ok(a), Ok(b)) => {
                    if a.header.layout != b.header.layout || a.digest != b.digest {
                        return Err(invalid("primary and backup GPT maps disagree"));
                    }
                    (a, None)
                }
                (Ok(a), Err(e)) => (a, Some(format!("using primary GPT only: {e}"))),
                (Err(e), Ok(b)) => (b, Some(format!("using backup GPT only: {e}"))),
                (Err(a), Err(b)) => {
                    bad = Some(invalid(format!(
                        "no valid GPT copy for {bs}-byte sectors (primary: {a}; backup: {b})"
                    )));
                    continue;
                }
            };
            if map.is_some() {
                return Err(invalid("ambiguous GPT logical sector size"));
            }
            if !gpt::protective_mbr(&mbr, sectors) {
                warning = Some(format!(
                    "{}protective MBR missing, inconsistent or hybrid",
                    warning.map(|s| s + "; ").unwrap_or_default()
                ));
            }
            map = Some(Self {
                image: Arc::clone(&image),
                sector_size: bs,
                partitions: table.partitions,
                warning,
            });
        }
        if map.is_none() {
            if let Some(err) = bad {
                return Err(err);
            }
            if mbr[510..] == [0x55, 0xaa]
                && mbr[446..510]
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .any(|e| e[4] == 0xee)
            {
                return Err(invalid("protective MBR without a valid GPT"));
            }
        }
        Ok(map)
    }

    pub fn partitions(&self) -> &[Partition] {
        &self.partitions
    }
    pub fn sector_size(&self) -> usize {
        self.sector_size
    }
    pub fn warning(&self) -> Option<&str> {
        self.warning.as_deref()
    }

    pub fn open_partition(&self, number: u32) -> io::Result<Arc<dyn Device>> {
        if !self.image.metadata()?.is_file() {
            return Err(invalid(
                "use the kernel partition device for physical disks",
            ));
        }
        if !self.image.is_read_only()
            && let Some(reason) = &self.warning
        {
            return Err(invalid(format!(
                "GPT image is only safe for read access: {reason}"
            )));
        }
        let i = self
            .partitions
            .binary_search_by_key(&number, |p| p.number)
            .map_err(|_| {
                io::Error::new(ErrorKind::NotFound, format!("no GPT partition {number}"))
            })?;
        Ok(Arc::new(PartitionDevice {
            image: Arc::clone(&self.image),
            part: self.partitions[i],
        }))
    }
}

struct PartitionDevice {
    image: Arc<FileDevice>,
    part: Partition,
}

impl PartitionDevice {
    fn address(&self, offset: u64, len: usize) -> io::Result<u64> {
        if offset > self.part.length || len as u64 > self.part.length - offset {
            return Err(invalid("I/O outside selected partition"));
        }
        Ok(self.part.offset + offset)
    }
}

impl Device for PartitionDevice {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
        self.image.read_at(self.address(offset, buf.len())?, buf)
    }
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.image.write_at(self.address(offset, buf.len())?, buf)
    }
    fn flush(&self) -> io::Result<()> {
        self.image.flush()
    }
    fn size(&self) -> Option<u64> {
        Some(self.part.length)
    }
    fn is_read_only(&self) -> bool {
        self.image.is_read_only()
    }
}

/// Open the normal container target or one explicitly numbered image partition.
pub fn open_target(
    path: &Path,
    read_only: bool,
    partition: Option<u32>,
) -> io::Result<Arc<dyn Device>> {
    if partition.is_some() && !fs::metadata(path)?.is_file() {
        return Err(invalid(
            "select a kernel partition device for physical disks",
        ));
    }
    let image = Arc::new(FileDevice::open(path, read_only)?);
    match partition {
        None => {
            if !read_only
                && image.metadata()?.is_file()
                && Gpt::read_image(image.clone())?.is_some()
            {
                return Err(invalid(
                    "whole GPT image requires an explicit partition number",
                ));
            }
            Ok(image)
        }
        Some(number) => Gpt::read_image(image)?
            .ok_or_else(|| invalid("expected a GPT disk image"))?
            .open_partition(number),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn partition_bounds_apply_to_every_io_and_hold_the_image_lock() {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!("apfs-window-{}-{stamp}", std::process::id()));
        let mut expected = vec![0xa5; 12288];
        fs::write(&path, &expected).unwrap();
        let part = Partition {
            number: 1,
            type_guid: [2; 16],
            guid: [1; 16],
            offset: 4096,
            length: 4096,
        };
        let view = PartitionDevice {
            image: Arc::new(FileDevice::open(&path, false).unwrap()),
            part,
        };
        assert!(FileDevice::open(&path, true).is_err());
        view.write_at(4095, &[0x31]).unwrap();
        expected[8191] = 0x31;
        for (offset, size) in [(4095, 2), (4096, 1), (u64::MAX, 2)] {
            let mut read = vec![0; size];
            assert!(view.read_at(offset, &mut read).is_err());
            assert!(view.write_at(offset, &read).is_err());
        }
        view.write_at(4096, &[]).unwrap();
        view.flush().unwrap();
        drop(view);
        let ro = PartitionDevice {
            image: Arc::new(FileDevice::open(&path, true).unwrap()),
            part,
        };
        assert!(ro.write_at(0, &[1]).is_err());
        drop(ro);
        assert_eq!(fs::read(&path).unwrap(), expected);
        fs::remove_file(path).unwrap();
    }
}
