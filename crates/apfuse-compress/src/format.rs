// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! decmpfs headers, chunk indexes, and exact-size expansion.
use super::{Error, Result, inflate, lzbitmap, lzfse, lzvn};

pub const CHUNK: usize = 65536;
pub const HEADER_LEN: usize = 16;
const MAGIC: u32 = 0x636d7066;
const MAX_STORED: usize = CHUNK + 1;
/// Multi-block LZFSE (`bvx1`/`bvx2`) encodings of an incompressible 64 KiB
/// chunk split across 40,000-literal blocks and carry per-block headers plus
/// FSE framing, so Apple's compressor emits kind-12 chunks larger than `CHUNK`
/// (observed past `CHUNK + 850` on macOS 27.2 Recovery images) without falling
/// back to `0xff` raw storage. Cap at `2 * CHUNK` to accept valid multi-block
/// streams while still bounding per-chunk allocation on hostile forks.
const MAX_LZFSE_STORED: usize = 2 * CHUNK;

/// Reusable scratch tables for [`Compressed::expand`].
#[derive(Clone, Debug, Default)]
pub struct Workspace {
    pub inflate: inflate::Workspace,
    pub lzfse: lzfse::Workspace,
}

/// DEFLATE cannot do better than 1032:1, and LZVN's widest opcode is two
/// bytes for thirty-four, so a header claiming more than this from what it
/// holds is corrupt whatever the codec.
const MAX_RATIO: u64 = 1032;

/// The most raw bytes an inline `com.apple.decmpfs` payload may hold.
/// APFS embeds at most 3804 bytes in an inline xattr record (and macOS
/// switches to a resource fork beyond 3802 bytes); refusing larger
/// streamed inline payloads prevents hostile sparse xattrs from pinning
/// up to 64 MiB per open file.
pub const MAX_INLINE_STORED: usize = 3804;

/// Maximum total byte length of an inline `com.apple.decmpfs` attribute
/// (16-byte header plus payload) written by macOS before switching to a
/// resource fork.
pub const MAX_INLINE_WRITE: usize = 3802;

/// Encode a 16-byte `com.apple.decmpfs` header (`"fpmc"`, kind, size).
pub fn encode_header(kind: u32, size: u64) -> [u8; HEADER_LEN] {
    let mut hdr = [0u8; HEADER_LEN];
    hdr[0..4].copy_from_slice(&MAGIC.to_le_bytes());
    hdr[4..8].copy_from_slice(&kind.to_le_bytes());
    hdr[8..16].copy_from_slice(&size.to_le_bytes());
    hdr
}

/// Compress a single `decmpfs` LZVN chunk (types 7 and 8) into `out`, which
/// must be at least `src.len() + 1` bytes long.
///
/// Falls back to a `0x06`-prefixed uncompressed chunk whenever LZVN does not
/// shrink `src` (or would begin with `0x06`, which decmpfs reserves for raw
/// stored chunks). Returns the number of bytes written to `out`.
pub fn compress_lzvn_chunk(
    src: &[u8],
    out: &mut [u8],
    ws: &mut lzvn::CompressWorkspace,
) -> usize {
    assert!(out.len() >= src.len() + 1);
    if !src.is_empty()
        && let Some(n) = lzvn::compress_with(src, &mut out[..src.len()], ws)
        && n > 0
        && n < src.len()
        && out[0] != 0x06
    {
        return n;
    }
    out[0] = 0x06;
    out[1..1 + src.len()].copy_from_slice(src);
    src.len() + 1
}

/// The most an inline payload can expand to. It is the attribute APFS embeds
/// in its record, at most 3804 bytes, and it is expanded whole into one
/// buffer sized from the header.
const MAX_INLINE_SIZE: u64 = MAX_INLINE_STORED as u64 * MAX_RATIO;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Compressed {
    pub size: u64,
    kind: u32,
}

pub fn parse(header: &[u8]) -> Option<Compressed> {
    if u32::from_le_bytes(header.get(..4)?.try_into().ok()?) != MAGIC {
        return None;
    }
    Some(Compressed {
        size: u64::from_le_bytes(header.get(8..16)?.try_into().ok()?),
        kind: u32::from_le_bytes(header.get(4..8)?.try_into().ok()?),
    })
}

impl Compressed {
    pub fn kind(&self) -> u32 {
        self.kind
    }
    pub fn readable(&self) -> bool {
        matches!(self.kind, 1 | 3 | 4 | 7 | 8 | 9 | 11 | 12 | 13 | 14)
    }
    pub fn in_fork(&self) -> bool {
        matches!(self.kind, 4 | 8 | 10 | 12 | 14)
    }
    pub fn plausible(&self, stored: usize) -> bool {
        stored <= MAX_INLINE_STORED
            && self.size <= MAX_INLINE_SIZE
            && self.size <= (stored as u64).saturating_mul(MAX_RATIO)
    }
    pub fn piece_size(&self, index: u64) -> Option<usize> {
        let remaining = self.size.checked_sub(index.checked_mul(CHUNK as u64)?)?;
        (remaining != 0).then_some(remaining.min(CHUNK as u64) as usize)
    }

    pub fn expand(&self, src: &[u8], out: &mut [u8], ws: &mut Workspace) -> Result<()> {
        let stored = match (self.kind, src.first().copied()) {
            (3 | 4, Some(b)) => b & 0x0f == 0x0f,
            (7 | 8, Some(0x06)) => true,
            (7, Some(0xcc)) => src.len() == out.len() + 1,
            (1 | 9, Some(0xcc)) => src.len() != out.len(),
            (11 | 12, Some(0xff)) => true,
            (13 | 14, Some(b)) => b != b'Z' && b & 0x0f == 0x0f,
            _ => false,
        };
        if stored {
            let bytes = &src[1..];
            if bytes.len() != out.len() {
                return Err(Error::Malformed("wrong stored chunk size"));
            }
            out.copy_from_slice(bytes);
            return Ok(());
        }
        let n = match self.kind {
            1 | 9 if src.len() == out.len() => {
                out.copy_from_slice(src);
                out.len()
            }
            3 | 4 => inflate::zlib_with(src, out, &mut ws.inflate)?,
            7 | 8 => lzvn::decompress(src, out)?,
            11 | 12 => lzfse::decompress_with(src, out, &mut ws.lzfse)?,
            13 | 14 => lzbitmap::decompress(src, out)?,
            _ => {
                return Err(Error::Malformed(
                    "unsupported or invalid compressed payload",
                ));
            }
        };
        if n != out.len() {
            return Err(Error::Malformed("wrong expanded chunk size"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default, Debug)]
struct Layout {
    base: u64,
    first: u64,
    end: u64,
    table: u64,
    entries: u64,
    stride: u64,
    dedicated: bool,
}

#[derive(Debug)]
pub enum ForkError<E> {
    Read(E),
    Invalid(&'static str),
}
use ForkError::{Invalid, Read};

fn be(word: &[u8]) -> u64 {
    u64::from(u32::from_be_bytes(word.try_into().unwrap()))
}
fn le(word: &[u8]) -> u64 {
    u64::from(u32::from_le_bytes(word.try_into().unwrap()))
}

impl Layout {
    fn open<E>(
        c: &Compressed,
        held: u64,
        read: &mut impl FnMut(u64, &mut [u8]) -> core::result::Result<(), E>,
    ) -> core::result::Result<Self, ForkError<E>> {
        let entries = c.size.div_ceil(CHUNK as u64);
        match c.kind {
            8 | 12 | 14 => {
                let first = (entries + 1) * 4;
                if first > u32::MAX.into() || first + entries > held {
                    return Err(Invalid("flat chunk table exceeds resource fork"));
                }
                Ok(Self {
                    base: 0,
                    first,
                    end: held,
                    table: 0,
                    entries,
                    stride: 4,
                    dedicated: true,
                })
            }
            4 => {
                let mut h = [0; 16];
                read(0, &mut h).map_err(Read)?;
                // Classic resource file header is big endian. The single
                // cmpf resource starts with its own length, also big endian.
                let (data, map) = (be(&h[..4]), be(&h[4..8]));
                let (data_len, map_len) = (be(&h[8..12]), be(&h[12..]));
                if data < 16
                    || map < 16
                    || data_len < 8
                    || map_len < 28
                    || data + data_len > held
                    || map + map_len > held
                    || (data < map + map_len && map < data + data_len)
                {
                    return Err(Invalid("invalid cmpf resource data area"));
                }
                // Locate type 'cmpf', resource ID 1. An application may
                // also have resources in the same fork. A converter can
                // drop the fork wholesale only when this is its sole entry.
                let mut type_off = [0; 2];
                read(map + 24, &mut type_off).map_err(Read)?;
                let types = map + u64::from(u16::from_be_bytes(type_off));
                let map_end = map + map_len;
                if types < map + 28 || types + 2 > map_end {
                    return Err(Invalid("invalid resource type list"));
                }
                let mut count = [0; 2];
                read(types, &mut count).map_err(Read)?;
                let ntypes = u64::from(u16::from_be_bytes(count)) + 1;
                let types_end = types + 2 + ntypes * 8;
                if types_end > map_end {
                    return Err(Invalid("truncated resource type list"));
                }
                let mut found = None;
                let mut listed = false;
                for t in 0..ntypes {
                    let mut entry = [0; 8];
                    read(types + 2 + t * 8, &mut entry).map_err(Read)?;
                    if &entry[..4] != b"cmpf" {
                        continue;
                    }
                    // A type is listed once. Thousands of entries all naming
                    // `cmpf` and one long reference list would otherwise be
                    // hundreds of millions of reads before giving up.
                    if core::mem::replace(&mut listed, true) {
                        return Err(Invalid("duplicate cmpf resource type"));
                    }
                    let n = u64::from(u16::from_be_bytes([entry[4], entry[5]])) + 1;
                    let refs = types + u64::from(u16::from_be_bytes([entry[6], entry[7]]));
                    if refs < types_end || refs + n * 12 > map_end {
                        return Err(Invalid("invalid cmpf resource references"));
                    }
                    for j in 0..n {
                        let mut reference = [0; 8];
                        read(refs + j * 12, &mut reference).map_err(Read)?;
                        if reference[..2] == [0, 1] {
                            let at = data + (be(&reference[4..8]) & 0xff_ffff);
                            if found.replace((at, ntypes == 1 && n == 1)).is_some() {
                                return Err(Invalid("duplicate cmpf resource"));
                            }
                        }
                    }
                }
                let (resource, dedicated) = found.ok_or(Invalid("missing cmpf resource"))?;
                if resource + 8 > data + data_len {
                    return Err(Invalid("short cmpf resource"));
                }
                let mut prefix = [0; 8];
                read(resource, &mut prefix).map_err(Read)?;
                let base = resource + 4;
                let end = base + be(&prefix[..4]);
                let table = base + 4;
                let first = table + entries * 8;
                if le(&prefix[4..]) != entries || end > data + data_len || first + entries > end {
                    return Err(Invalid("invalid cmpf chunk count or resource length"));
                }
                Ok(Self {
                    base,
                    first,
                    end,
                    table,
                    entries,
                    stride: 8,
                    dedicated,
                })
            }
            _ => Err(Invalid("compression kind has no supported resource index")),
        }
    }
}

/// Can conversion remove the whole resource fork without losing another
/// resource? A flat LZVN or LZFSE fork contains only the file's compressed data.
pub fn dedicated_fork<E>(
    c: &Compressed,
    held: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> core::result::Result<(), E>,
) -> core::result::Result<bool, ForkError<E>> {
    match c.kind {
        4 => Ok(Layout::open(c, held, &mut read)?.dedicated),
        8 | 12 | 14 => Ok(true),
        _ => Ok(false),
    }
}

/// One window of the on-disk table, independent of total file size. A new
/// instance is needed when the inode or mounted generation changes. All-zero
/// storage is a valid empty cache for the kernel adapter.
#[derive(Clone, Debug)]
pub struct ForkTable {
    layout: Layout,
    at: u64,
    used: usize,
    bytes: [u8; 512],
}
impl Default for ForkTable {
    fn default() -> Self {
        Self {
            layout: Layout::default(),
            at: 0,
            used: 0,
            bytes: [0; 512],
        }
    }
}

impl ForkTable {
    pub fn piece<E>(
        &mut self,
        c: &Compressed,
        held: u64,
        i: u64,
        mut read: impl FnMut(u64, &mut [u8]) -> core::result::Result<(), E>,
    ) -> core::result::Result<(u64, usize), ForkError<E>> {
        if self.layout.stride == 0 {
            self.layout = Layout::open(c, held, &mut read)?;
        }
        let l = self.layout;
        if i >= l.entries {
            return Err(Invalid("invalid chunk index"));
        }
        let pos = l.table + i * l.stride;
        if pos < self.at || pos + 8 > self.at + self.used as u64 {
            self.used = 0;
            let len = (l.first - pos).min(self.bytes.len() as u64) as usize;
            read(pos, &mut self.bytes[..len]).map_err(Read)?;
            self.at = pos;
            self.used = len;
        }
        let off = (pos - self.at) as usize;
        let a = le(&self.bytes[off..off + 4]);
        let b = le(&self.bytes[off + 4..off + 8]);
        let start = l.base + a;
        let len = if l.stride == 4 {
            b.checked_sub(a).ok_or(Invalid("unordered chunk offsets"))?
        } else {
            b
        };
        let max_stored = if matches!(c.kind, 12 | 14) {
            MAX_LZFSE_STORED
        } else {
            MAX_STORED
        };
        if start < l.first || len == 0 || len > max_stored as u64 || start + len > l.end {
            return Err(Invalid("chunk outside compressed data"));
        }
        Ok((start, len as usize))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locates_cmpf_beside_an_application_resource() {
        let mut fork = [0; 134];
        for (i, word) in [16u32, 64, 26, 70].into_iter().enumerate() {
            fork[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        // Two resources: application data at 16, then cmpf ID 1 at 24.
        fork[16..20].copy_from_slice(&4u32.to_be_bytes());
        fork[20..24].copy_from_slice(b"user");
        fork[24..28].copy_from_slice(&14u32.to_be_bytes());
        for (i, word) in [1u32, 12, 2].into_iter().enumerate() {
            fork[28 + 4 * i..32 + 4 * i].copy_from_slice(&word.to_le_bytes());
        }
        fork[40..42].copy_from_slice(&[0xff, b'z']);
        fork[88..92].copy_from_slice(&[0, 28, 0, 70]);
        fork[92..94].copy_from_slice(&1u16.to_be_bytes());
        fork[94..102].copy_from_slice(b"TEST\0\0\0\x12");
        fork[102..110].copy_from_slice(b"cmpf\0\0\0\x1e");
        fork[110..118].copy_from_slice(&[0, 1, 255, 255, 0, 0, 0, 0]);
        fork[122..130].copy_from_slice(&[0, 1, 255, 255, 0, 0, 0, 8]);
        let read = |at: u64, dst: &mut [u8]| {
            dst.copy_from_slice(&fork[at as usize..at as usize + dst.len()]);
            Ok::<_, ()>(())
        };
        let c = Compressed { size: 1, kind: 4 };
        assert!(!dedicated_fork(&c, 134, read).unwrap());
        assert_eq!(
            ForkTable::default().piece(&c, 134, 0, read).unwrap(),
            (40, 2)
        );
    }

    /// An inline payload streamed rather than embedded, with a header asking
    /// for what a whole stream could expand to: one buffer of a gibibyte.
    #[test]
    fn an_inline_payload_expands_no_further_than_an_embedded_one_can() {
        let claim = |size| Compressed { kind: 3, size };
        assert!(claim(3804 * 1032).plausible(3804));
        assert!(!claim(1).plausible(MAX_INLINE_STORED + 1));
        assert!(!claim(1).plausible(64 << 20));
        assert!(!claim(3804 * 1032 + 1).plausible(64 << 20));
        assert!(!claim(1 << 30).plausible(64 << 20));
    }

    #[test]
    fn refuses_a_type_list_naming_cmpf_twice() {
        let mut fork = [0; 256];
        // Data at 16 for 8 bytes; the map at 64 for 100.
        for (i, word) in [16u32, 64, 8, 100].into_iter().enumerate() {
            fork[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
        }
        // Two type entries at 94 and 102, both `cmpf`, both naming the one
        // reference at 110, which is not resource ID 1.
        fork[88..90].copy_from_slice(&28u16.to_be_bytes());
        fork[92..94].copy_from_slice(&1u16.to_be_bytes());
        fork[94..102].copy_from_slice(b"cmpf\0\0\0\x12");
        fork[102..110].copy_from_slice(b"cmpf\0\0\0\x12");
        fork[110..112].copy_from_slice(&2u16.to_be_bytes());
        let mut reads = 0;
        let read = |at: u64, dst: &mut [u8]| {
            reads += 1;
            dst.copy_from_slice(&fork[at as usize..at as usize + dst.len()]);
            Ok::<_, ()>(())
        };
        let c = Compressed { size: 1, kind: 4 };
        assert!(matches!(
            ForkTable::default().piece(&c, 256, 0, read),
            Err(Invalid("duplicate cmpf resource type"))
        ));
        assert_eq!(reads, 6);
    }

    #[test]
    fn reads_only_the_requested_index_window() {
        let chunks = 100_000u32;
        let first = 4 * (chunks + 1);
        let c = Compressed {
            kind: 8,
            size: u64::from(chunks) * CHUNK as u64,
        };
        let held = u64::from(first + chunks * 32);
        let mut table = ForkTable::default();
        let mut reads = 0;
        for i in [42000, 42001, 99999] {
            let span = table
                .piece(&c, held, i, |off, dst| {
                    assert!(dst.len() <= 512);
                    reads += 1;
                    for (n, word) in dst.chunks_exact_mut(4).enumerate() {
                        word.copy_from_slice(
                            &(first + (off as u32 / 4 + n as u32) * 32).to_le_bytes(),
                        );
                    }
                    Ok::<_, ()>(())
                })
                .unwrap();
            assert_eq!(span, (u64::from(first) + i * 32, 32));
        }
        assert_eq!(reads, 2);
    }

    #[test]
    fn compressed_stream_one_byte_longer_than_output() {
        // zlib.compress(b"x" * 10): this length also fits a stored chunk.
        let src = [120, 156, 171, 168, 128, 1, 0, 25, 210, 4, 177];
        let c = Compressed { kind: 3, size: 10 };
        let mut out = [0; 10];
        c.expand(&src, &mut out, &mut Workspace::default()).unwrap();
        assert_eq!(&out, b"xxxxxxxxxx");
    }

    #[test]
    fn lzfse_kind_11_and_12_stored_and_fork_table() {
        let mut ws = Workspace::default();
        // Kind 11 stored (0xff prefix).
        let c11 = Compressed { kind: 11, size: 5 };
        assert!(c11.readable() && !c11.in_fork());
        let mut out = [0u8; 5];
        c11.expand(b"\xffhello", &mut out, &mut ws).unwrap();
        assert_eq!(&out, b"hello");

        // Kind 11 raw LZFSE block (bvx- ... bvx$).
        let mut raw = [0u8; 17];
        raw[0..4].copy_from_slice(b"bvx-");
        raw[4..8].copy_from_slice(&5u32.to_le_bytes());
        raw[8..13].copy_from_slice(b"world");
        raw[13..17].copy_from_slice(b"bvx$");
        c11.expand(&raw, &mut out, &mut ws).unwrap();
        assert_eq!(&out, b"world");

        // Kind 12 flat chunk table + dedicated fork + full-chunk bvx- framing (65548 B).
        let c12 = Compressed {
            kind: 12,
            size: CHUNK as u64,
        };
        assert!(c12.readable() && c12.in_fork());
        let chunk_len = (CHUNK + 12) as u32;
        let held = 8 + u64::from(chunk_len);
        let mut tbl = [0u8; 8];
        tbl[0..4].copy_from_slice(&8u32.to_le_bytes());
        tbl[4..8].copy_from_slice(&(8 + chunk_len).to_le_bytes());
        let read = |at: u64, dst: &mut [u8]| {
            dst.copy_from_slice(&tbl[at as usize..at as usize + dst.len()]);
            Ok::<_, ()>(())
        };
        assert!(dedicated_fork(&c12, held, read).unwrap());
        assert_eq!(
            ForkTable::default().piece(&c12, held, 0, read).unwrap(),
            (8, CHUNK + 12)
        );

        // Kind 12 multi-block LZFSE chunk larger than CHUNK + 16 (as emitted by
        // macOS when a 64 KiB incompressible chunk splits across 40,000-literal
        // bvx2 blocks) must be accepted, while anything past MAX_LZFSE_STORED is refused.
        let expanded_len = (CHUNK + 1024) as u32;
        let expanded_held = 8 + u64::from(expanded_len);
        let mut expanded_tbl = [0u8; 8];
        expanded_tbl[0..4].copy_from_slice(&8u32.to_le_bytes());
        expanded_tbl[4..8].copy_from_slice(&(8 + expanded_len).to_le_bytes());
        let read_expanded = |at: u64, dst: &mut [u8]| {
            dst.copy_from_slice(&expanded_tbl[at as usize..at as usize + dst.len()]);
            Ok::<_, ()>(())
        };
        assert_eq!(
            ForkTable::default()
                .piece(&c12, expanded_held, 0, read_expanded)
                .unwrap(),
            (8, CHUNK + 1024)
        );

        let too_big_len = (MAX_LZFSE_STORED + 1) as u32;
        let too_big_held = 8 + u64::from(too_big_len);
        let mut too_big_tbl = [0u8; 8];
        too_big_tbl[0..4].copy_from_slice(&8u32.to_le_bytes());
        too_big_tbl[4..8].copy_from_slice(&(8 + too_big_len).to_le_bytes());
        let read_too_big = |at: u64, dst: &mut [u8]| {
            dst.copy_from_slice(&too_big_tbl[at as usize..at as usize + dst.len()]);
            Ok::<_, ()>(())
        };
        assert!(matches!(
            ForkTable::default().piece(&c12, too_big_held, 0, read_too_big),
            Err(Invalid("chunk outside compressed data"))
        ));
    }

    #[test]
    fn lzbitmap_kind_13_and_14_stored_and_fork_table() {
        let mut ws = Workspace::default();
        // Kind 13 stored (0xff prefix).
        let c13 = Compressed { kind: 13, size: 5 };
        assert!(c13.readable() && !c13.in_fork());
        let mut out = [0u8; 5];
        c13.expand(b"\xffhello", &mut out, &mut ws).unwrap();
        assert_eq!(&out, b"hello");

        // Kind 13 uncompressed ZBM\x09 stream.
        let mut zbm = [0u8; 21];
        zbm[0..4].copy_from_slice(b"ZBM\x09");
        // Chunk header: len=11 (6+5), decmp_len=5.
        zbm[4..7].copy_from_slice(&[11, 0, 0]);
        zbm[7..10].copy_from_slice(&[5, 0, 0]);
        zbm[10..15].copy_from_slice(b"world");
        // Terminator: len=6, decmp_len=0.
        zbm[15..18].copy_from_slice(&[6, 0, 0]);
        zbm[18..21].copy_from_slice(&[0, 0, 0]);
        c13.expand(&zbm, &mut out, &mut ws).unwrap();
        assert_eq!(&out, b"world");

        // Kind 14 flat chunk table + dedicated fork + 64 KiB ZBM stream (65558 B).
        let c14 = Compressed {
            kind: 14,
            size: CHUNK as u64,
        };
        assert!(c14.readable() && c14.in_fork());
        let chunk_len = (CHUNK + 22) as u32;
        let held = 8 + u64::from(chunk_len);
        let mut tbl = [0u8; 8];
        tbl[0..4].copy_from_slice(&8u32.to_le_bytes());
        tbl[4..8].copy_from_slice(&(8 + chunk_len).to_le_bytes());
        let read = |at: u64, dst: &mut [u8]| {
            dst.copy_from_slice(&tbl[at as usize..at as usize + dst.len()]);
            Ok::<_, ()>(())
        };
        assert!(dedicated_fork(&c14, held, read).unwrap());
        assert_eq!(
            ForkTable::default().piece(&c14, held, 0, read).unwrap(),
            (8, CHUNK + 22)
        );
    }

    #[test]
    fn compress_lzvn_chunk_handles_compressible_and_incompressible() {
        let mut cws = lzvn::CompressWorkspace::default();
        let mut dws = Workspace::default();
        let mut comp = [0u8; 4097];
        let mut plain = [0u8; 4096];

        // Compressible data shrinks and does not use 0x06 stored fallback.
        let rep = [b'Z'; 4096];
        let n = compress_lzvn_chunk(&rep, &mut comp, &mut cws);
        assert!(n < 64 && comp[0] != 0x06);
        let c = parse(&encode_header(7, rep.len() as u64)).unwrap();
        c.expand(&comp[..n], &mut plain, &mut dws).unwrap();
        assert_eq!(&plain, &rep);

        // Incompressible data falls back cleanly to 0x06 + raw bytes.
        let mut x = 0x1234_5678_9abc_def0u64;
        let mut rand = [0u8; 4096];
        for b in &mut rand {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = x as u8;
        }
        let n = compress_lzvn_chunk(&rand, &mut comp, &mut cws);
        assert_eq!(n, rand.len() + 1);
        assert_eq!(comp[0], 0x06);
        c.expand(&comp[..n], &mut plain, &mut dws).unwrap();
        assert_eq!(&plain, &rand);
    }
}
