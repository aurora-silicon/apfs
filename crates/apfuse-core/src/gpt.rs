// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! GPT 1.0 metadata used for bounded access to whole-disk images.
//! LBA ranges in the header and entries have inclusive ends.
pub const SIGNATURE: &[u8; 8] = b"EFI PART";

/// Maximum accepted GPT partition entry array byte size (16 MiB).
/// Standard GPT tables are 16 KiB (128 × 128 bytes); capping the entry array
/// stops sparse disk images from forcing multi-gigabyte reads and hashes.
pub const MAX_ENTRY_ARRAY_BYTES: u64 = 16 * 1024 * 1024;

const fn crc_table() -> [u32; 256] {
    let mut table = [0; 256];
    let mut i = 0;
    while i < 256 {
        let mut x = i as u32;
        let mut n = 0;
        while n < 8 {
            x = (x >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(x & 1));
            n += 1;
        }
        table[i] = x;
        i += 1;
    }
    table
}

const CRC_TABLE: [u32; 256] = crc_table();

/// IEEE CRC-32, accepting the finalized CRC of the previous chunk (zero initially).
pub fn crc32(previous: u32, bytes: &[u8]) -> u32 {
    let mut crc = !previous;
    for &byte in bytes {
        crc = CRC_TABLE[(crc as u8 ^ byte) as usize] ^ (crc >> 8);
    }
    !crc
}

fn u32_at(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

fn u64_at(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layout {
    header_size: u32,
    pub disk_guid: [u8; 16],
    pub first_usable: u64,
    pub last_usable: u64,
    pub entries: u32,
    pub entry_size: u32,
    pub array_crc: u32,
}

impl Layout {
    pub fn array_bytes(&self) -> u64 {
        u64::from(self.entries) * u64::from(self.entry_size)
    }
}

#[derive(Debug)]
pub struct Header {
    pub layout: Layout,
    pub array_offset: u64,
}

impl Header {
    pub fn parse(block: &[u8], sectors: u64, primary: bool) -> Result<Self, &'static str> {
        if block.len() < 512 || !block.len().is_power_of_two() || sectors < 4 {
            return Err("invalid GPT sector geometry");
        }
        let bs = block.len() as u64;
        if &block[..8] != SIGNATURE || u32_at(block, 8) != 0x0001_0000 {
            return Err("missing GPT 1.0 header");
        }
        let len = u32_at(block, 12) as usize;
        if !(92..=block.len()).contains(&len)
            || u32_at(block, 20) != 0
            || block[92..].iter().any(|&b| b != 0)
        {
            return Err("invalid GPT header length or reserved field");
        }
        let partial = crc32(crc32(0, &block[..16]), &[0; 4]);
        if crc32(partial, &block[20..len]) != u32_at(block, 16) {
            return Err("GPT header checksum mismatch");
        }
        let last = sectors - 1;
        let (here, other) = if primary { (1, last) } else { (last, 1) };
        if u64_at(block, 24) != here || u64_at(block, 32) != other {
            return Err("GPT header locations disagree with image size");
        }
        let layout = Layout {
            header_size: len as u32,
            disk_guid: block[56..72].try_into().unwrap(),
            first_usable: u64_at(block, 40),
            last_usable: u64_at(block, 48),
            entries: u32_at(block, 80),
            entry_size: u32_at(block, 84),
            array_crc: u32_at(block, 88),
        };
        if layout.disk_guid == [0; 16]
            || layout.entries == 0
            || layout.entry_size < 128
            || !layout.entry_size.is_power_of_two()
        {
            return Err("invalid GPT identity or entry geometry");
        }
        if layout.array_bytes() > MAX_ENTRY_ARRAY_BYTES {
            return Err("GPT partition entry array too large");
        }
        let blocks = layout.array_bytes().div_ceil(bs);
        let reserved = layout.array_bytes().max(16384).div_ceil(bs);
        if layout.first_usable > layout.last_usable
            || layout.first_usable < 2 + reserved
            || layout.last_usable >= last.saturating_sub(reserved)
        {
            return Err("invalid GPT usable range");
        }
        let start = u64_at(block, 72);
        let end = start
            .checked_add(blocks)
            .ok_or("GPT entry array overflow")?;
        if (primary && (start < 2 || end > layout.first_usable))
            || (!primary && (start <= layout.last_usable || end > last))
        {
            return Err("GPT entry array outside its metadata region");
        }
        Ok(Self {
            layout,
            array_offset: start.checked_mul(bs).ok_or("GPT byte offset overflow")?,
        })
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Partition {
    pub number: u32,
    /// Partition type and unique GUID, both in GPT wire byte order.
    pub type_guid: [u8; 16],
    pub guid: [u8; 16],
    pub offset: u64,
    pub length: u64,
}

impl Partition {
    /// Apple APFS, iBoot System Container and System Recovery partition types.
    pub fn declares_apfs(&self) -> bool {
        // The three types share the GUID suffix 11AA-AA11-00306543ECAC.
        let g = &self.type_guid;
        g[6..] == [0xaa, 0x11, 0xaa, 0x11, 0x00, 0x30, 0x65, 0x43, 0xec, 0xac]
            && matches!(
                (u32_at(g, 0), u16::from_le_bytes([g[4], g[5]])),
                (0x7c34_57ef, 0x0000) | (0x6964_6961, 0x6700) | (0x5263_7672, 0x7900)
            )
    }
}

impl Layout {
    pub fn partition(
        &self,
        number: u32,
        bytes: &[u8],
        bs: u64,
    ) -> Result<Option<Partition>, &'static str> {
        if bytes.len() < 128
            || bs < 512
            || !bs.is_power_of_two()
            || number == 0
            || number > self.entries
        {
            return Err("incomplete GPT partition entry");
        }
        if bytes[..16] == [0; 16] {
            return Ok(None);
        }
        let guid: [u8; 16] = bytes[16..32].try_into().unwrap();
        let first = u64_at(bytes, 32);
        let last = u64_at(bytes, 40);
        if guid == [0; 16] || first > last || first < self.first_usable || last > self.last_usable {
            return Err("invalid GPT partition identity or bounds");
        }
        let offset = first
            .checked_mul(bs)
            .ok_or("GPT partition offset overflow")?;
        let end = last
            .checked_add(1)
            .and_then(|n| n.checked_mul(bs))
            .ok_or("GPT partition end overflow")?;
        Ok(Some(Partition {
            number,
            type_guid: bytes[..16].try_into().unwrap(),
            guid,
            offset,
            length: end - offset,
        }))
    }
}

/// A writable GPT image must have a single protective MBR partition covering
/// the disk. A hybrid map may describe additional, overlapping MBR partitions.
pub fn protective_mbr(sector: &[u8], sectors: u64) -> bool {
    if sector.len() < 512 || sector[510..512] != [0x55, 0xaa] || sectors < 2 {
        return false;
    }
    let mut protective = false;
    for record in sector[446..510].as_chunks::<16>().0 {
        if record.iter().all(|v| *v == 0) {
            continue;
        }
        if protective
            || record[0] != 0
            || record[4] != 0xee
            || u32_at(record, 8) != 1
            || u32_at(record, 12) != (sectors - 1).min(u64::from(u32::MAX)) as u32
        {
            return false;
        }
        protective = true;
    }
    protective
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ieee_crc_is_independent_of_chunk_boundaries() {
        assert_eq!(crc32(crc32(0, b"1234"), b"56789"), 0xcbf4_3926);
    }

    #[test]
    fn oversized_entry_array_is_rejected() {
        let mut block = [0u8; 512];
        block[..8].copy_from_slice(SIGNATURE);
        block[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // revision 1.0
        block[12..16].copy_from_slice(&92u32.to_le_bytes()); // header size
        block[24..32].copy_from_slice(&1u64.to_le_bytes()); // my lba
        let sectors = 1u64 << 28; // 128 GiB apparent sparse image
        block[32..40].copy_from_slice(&(sectors - 1).to_le_bytes()); // alt lba
        let entries: u32 = ((MAX_ENTRY_ARRAY_BYTES / 128) + 1) as u32;
        let arr_blocks = (u64::from(entries) * 128).div_ceil(512);
        block[40..48].copy_from_slice(&(2 + arr_blocks).to_le_bytes()); // first usable
        block[48..56].copy_from_slice(&(sectors - 2 - arr_blocks).to_le_bytes()); // last usable
        block[56..72].copy_from_slice(&[0x42; 16]); // disk guid
        block[72..80].copy_from_slice(&2u64.to_le_bytes()); // array start lba
        block[80..84].copy_from_slice(&entries.to_le_bytes());
        block[84..88].copy_from_slice(&128u32.to_le_bytes());
        let crc = crc32(0, &block[..92]);
        block[16..20].copy_from_slice(&crc.to_le_bytes());

        assert_eq!(
            Header::parse(&block, sectors, true).unwrap_err(),
            "GPT partition entry array too large"
        );
    }
}
