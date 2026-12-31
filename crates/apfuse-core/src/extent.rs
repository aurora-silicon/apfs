// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Allocation-free arithmetic for splitting logical extents and physical
//! reference records. Logical lengths are bytes, physical lengths are blocks.

pub const J_FILE_EXTENT_FLAG_SHIFT: u32 = 56;
pub const J_FILE_EXTENT_LEN_MASK: u64 = (1 << J_FILE_EXTENT_FLAG_SHIFT) - 1;
pub const FEXT_CRYPTO_FLAG: u8 = 0x1;

/// The portion of one record touched by a request, with both untouched pieces.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct ExtentWindow {
    pub before: u64,
    pub within: u64,
    pub after: u64,
}

impl ExtentWindow {
    pub fn new(start: u64, len: u64, at: u64, requested: u64) -> Option<Self> {
        start.checked_add(len)?;
        let before = at.checked_sub(start)?;
        let remaining = len.checked_sub(before)?;
        let within = remaining.min(requested);
        (within != 0).then_some(Self {
            before,
            within,
            after: remaining - within,
        })
    }
}

/// One file extent as stored, with byte counts already unpacked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct FileExtent {
    pub logical: u64,
    pub len: u64,
    /// First physical block, or zero for a hole.
    pub phys: u64,
    pub crypto: u64,
    pub flags: u8,
}

impl FileExtent {
    #[inline]
    pub fn end(&self) -> u64 {
        self.logical.saturating_add(self.len)
    }

    #[inline]
    pub fn is_hole(&self) -> bool {
        self.phys == 0
    }

    /// Decode a fixed-size catalog record and check the entire run before use.
    pub fn from_catalog(
        key: &[u8],
        value: &[u8],
        block_size: u64,
        device_blocks: u64,
    ) -> Option<Self> {
        Self::from_catalog_with_bounds(
            key,
            value,
            crate::fusion::AddressBounds::single(block_size, device_blocks),
        )
    }

    /// Decode a fixed-size catalog record against single-device or Fusion
    /// two-tier [`AddressBounds`](crate::fusion::AddressBounds).
    pub fn from_catalog_with_bounds(
        key: &[u8],
        value: &[u8],
        bounds: crate::fusion::AddressBounds,
    ) -> Option<Self> {
        if key.len() != 16 || value.len() != 24 {
            return None;
        }
        let packed = u64::from_le_bytes(value[..8].try_into().ok()?);
        let extent = Self {
            logical: u64::from_le_bytes(key[8..].try_into().ok()?),
            len: packed & J_FILE_EXTENT_LEN_MASK,
            phys: u64::from_le_bytes(value[8..16].try_into().ok()?),
            crypto: u64::from_le_bytes(value[16..].try_into().ok()?),
            flags: (packed >> J_FILE_EXTENT_FLAG_SHIFT) as u8,
        };
        let last = extent.last_block_offset(bounds.block_size)?;
        if !extent.is_hole() && !bounds.contains_blocks(extent.phys, last.checked_add(1)?) {
            return None;
        }
        Some(extent)
    }

    fn last_block_offset(&self, block_size: u64) -> Option<u64> {
        if !block_size.is_power_of_two()
            || block_size > J_FILE_EXTENT_LEN_MASK
            || self.len == 0
            || (self.logical | self.len) & (block_size - 1) != 0
        {
            return None;
        }
        self.logical.checked_add(self.len)?;
        let last_block = (self.len - 1) >> block_size.trailing_zeros();
        if !self.is_hole() {
            self.phys.checked_add(last_block)?;
        }
        if self.flags & FEXT_CRYPTO_FLAG != 0 {
            self.crypto.checked_add(last_block)?;
        }
        Some(last_block)
    }

    /// Encode a logical run as block-aligned APFS file extent records.
    /// Validate the complete address range before yielding the first record.
    pub fn disk_records(self, block_size: u64) -> Option<impl Iterator<Item = (u64, [u8; 24])>> {
        self.last_block_offset(block_size)?;
        let shift = block_size.trailing_zeros();
        let physical_tweak = self.flags & FEXT_CRYPTO_FLAG != 0;
        let limit = J_FILE_EXTENT_LEN_MASK & !(block_size - 1);
        let mut offset = 0;
        Some(core::iter::from_fn(move || {
            if offset == self.len {
                return None;
            }
            let logical = self.logical + offset;
            let skipped = offset >> shift;
            let len = (self.len - offset).min(limit);
            let packed = len | (u64::from(self.flags) << J_FILE_EXTENT_FLAG_SHIFT);
            let phys = if self.is_hole() {
                0
            } else {
                self.phys + skipped
            };
            let crypto = if physical_tweak {
                self.crypto + skipped
            } else {
                self.crypto
            };
            let mut value = [0; 24];
            value[..8].copy_from_slice(&packed.to_le_bytes());
            value[8..16].copy_from_slice(&phys.to_le_bytes());
            value[16..].copy_from_slice(&crypto.to_le_bytes());
            offset += len;
            Some((logical, value))
        }))
    }

    /// Describe part of this record at a new logical offset. The disk address
    /// and a block-number-based crypto tweak advance together. A file key ID
    /// is constant across the entire record.
    pub fn slice(&self, from: u64, len: u64, destination: u64, bs: u64) -> Option<Self> {
        let window = ExtentWindow::new(self.logical, self.len, from, len)?;
        if window.within != len
            || !bs.is_power_of_two()
            || (self.logical | from | len | destination) & (bs - 1) != 0
        {
            return None;
        }
        destination.checked_add(len)?;
        let skipped = window.before / bs;
        Some(Self {
            logical: destination,
            len,
            phys: if self.is_hole() {
                0
            } else {
                self.phys.checked_add(skipped)?
            },
            crypto: if self.flags & FEXT_CRYPTO_FLAG != 0 {
                self.crypto.checked_add(skipped)?
            } else {
                self.crypto
            },
            flags: self.flags,
        })
    }

    /// Replace backed blocks with a newly allocated run on the same device.
    /// A physical tweak follows the new address. A file key ID stays with the file.
    pub fn relocated(
        &self,
        from: u64,
        blocks: u64,
        fresh: u64,
        bs: u64,
        device_blocks: u64,
    ) -> Option<Self> {
        if !bs.is_power_of_two() || self.len & (bs - 1) != 0 {
            return None;
        }
        let len = blocks.checked_mul(bs)?;
        let mut part = self.slice(from, len, from, bs)?;
        let end = fresh.checked_add(blocks)?;
        let old_end = self.phys.checked_add(self.len.checked_div(bs)?)?;
        if self.is_hole()
            || fresh == 0
            || end > device_blocks
            || old_end > device_blocks
            || (fresh < old_end && self.phys < end)
        {
            return None;
        }
        part.phys = fresh;
        if part.flags & FEXT_CRYPTO_FLAG != 0 {
            part.crypto = fresh;
        }
        Some(part)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RefPiece {
    pub start: u64,
    pub blocks: u64,
    pub users: i32,
}

/// One reference-tree edit. Up to three records replace the original. The
/// owner and kind are unchanged for each piece. Snapshot deltas can reach
/// zero or go negative without freeing physical storage.
#[repr(C)]
#[derive(Debug, Default)]
pub struct RefEdit {
    pub pieces: [RefPiece; 3],
    pub nr: u32,
    pub erase_original: bool,
    pub free_blocks: bool,
    pub taken: u64,
}

impl RefEdit {
    pub fn plan(
        start: u64,
        blocks: u64,
        users: i32,
        snapshot_delta: bool,
        at: u64,
        count: u64,
        delta: i32,
    ) -> Option<Self> {
        if !matches!(delta, -1 | 1) || (!snapshot_delta && users <= 0) {
            return None;
        }
        let span = ExtentWindow::new(start, blocks, at, count)?;
        let updated = users.checked_add(delta)?;
        let free = updated == 0 && !snapshot_delta;
        let drop_piece = updated == 0;
        let mut edit = Self {
            erase_original: span.before == 0 && drop_piece,
            free_blocks: free,
            taken: span.within,
            ..Self::default()
        };
        let mut append = |start, blocks, users| {
            edit.pieces[edit.nr as usize] = RefPiece {
                start,
                blocks,
                users,
            };
            edit.nr += 1;
        };
        if span.before != 0 {
            append(start, span.before, users);
        }
        if !drop_piece {
            append(at, span.within, updated);
        }
        if span.after != 0 {
            append(at + span.within, span.after, users);
        }
        Some(edit)
    }
}

/// Storage adapter for editing APFS file extent records in an open transaction.
/// A lookup returns the covering record or a hole ending at the next record.
/// The boolean distinguishes a recorded hole from a gap in the tree.
pub trait ExtentTree {
    type Error;
    fn malformed(&self) -> Self::Error;
    fn lookup(
        &mut self,
        source: bool,
        at: u64,
        limit: u64,
    ) -> Result<(FileExtent, bool), Self::Error>;
    /// First actual record starting at or beyond the cursor, including preallocation past EOF.
    fn next_source(&mut self, at: u64) -> Result<Option<FileExtent>, Self::Error>;
    fn put_destination(&mut self, record: &FileExtent) -> Result<(), Self::Error>;
    fn retain(&mut self, physical: u64, blocks: u64) -> Result<(), Self::Error>;
    fn release(&mut self, physical: u64, blocks: u64) -> Result<(), Self::Error>;
}

/// Bytes displaced and installed in the destination. APFS dstream allocated
/// size includes recorded holes; Linux i_blocks counts only real storage.
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct CloneUsage {
    pub recorded_before: u64,
    pub data_before: u64,
    pub data_after: u64,
}

/// Replace a subrange, preserving both unaffected edges. The caller already
/// owns the incoming physical reference (fresh allocation or clone retain).
pub fn replace<T: ExtentTree>(
    tree: &mut T,
    old: &FileExtent,
    recorded: bool,
    new: &FileExtent,
    bs: u64,
) -> Result<(), T::Error> {
    let displaced = preserve_edges(tree, old, recorded, new.logical, new.len, bs)?;
    tree.put_destination(new)?;
    if !displaced.is_hole() {
        tree.release(displaced.phys, new.len / bs)?;
    }
    Ok(())
}

fn preserve_edges<T: ExtentTree>(
    tree: &mut T,
    old: &FileExtent,
    recorded: bool,
    at: u64,
    len: u64,
    bs: u64,
) -> Result<FileExtent, T::Error> {
    let window = ExtentWindow::new(old.logical, old.len, at, len)
        .filter(|w| w.within == len)
        .ok_or_else(|| tree.malformed())?;
    let displaced = old.slice(at, len, at, bs).ok_or_else(|| tree.malformed())?;
    if recorded {
        if window.before != 0 {
            let before = old
                .slice(old.logical, window.before, old.logical, bs)
                .ok_or_else(|| tree.malformed())?;
            tree.put_destination(&before)?;
        }
        if window.after != 0 {
            let end = at + len;
            let after = old
                .slice(end, window.after, end, bs)
                .ok_or_else(|| tree.malformed())?;
            tree.put_destination(&after)?;
        }
    }
    Ok(displaced)
}

/// Byte ranges for a KEEP_SIZE punch. Only backed partial edges need I/O.
/// A request covering EOF may release the complete final storage block.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct PunchRange {
    pub head: u64,
    pub full_at: u64,
    pub full_len: u64,
    pub tail: u64,
}

impl PunchRange {
    pub fn new(offset: u64, len: u64, size: u64, bs: u64) -> Option<Self> {
        if !bs.is_power_of_two() || len == 0 {
            return None;
        }
        let end = offset.checked_add(len)?.min(size);
        if offset >= end {
            return Some(Self::default());
        }
        // Distance to alignment without adding a block to a high offset.
        let head = (offset.wrapping_neg() & (bs - 1)).min(end - offset);
        let full_at = offset + head;
        let full_end = if end == size && full_at.is_multiple_of(bs) {
            end.checked_next_multiple_of(bs)?
        } else {
            end & !(bs - 1)
        };
        let full_len = full_end.saturating_sub(full_at);
        Some(Self {
            head,
            full_at,
            full_len,
            tail: end.saturating_sub(full_at + full_len),
        })
    }

    /// Include whole reserved blocks past EOF that are covered by the request.
    /// Partial hidden blocks keep their storage. Only visible edges need zeroing.
    pub fn with_reach(offset: u64, len: u64, size: u64, reach: u64, bs: u64) -> Option<Self> {
        let mut plan = Self::new(offset, len, size, bs)?;
        let end = offset.checked_add(len)?.min(reach) & !(bs - 1);
        if end > size && end > offset {
            let first = offset.max(size).checked_next_multiple_of(bs)?;
            if first < end {
                if plan.full_len == 0 {
                    plan.full_at = first;
                }
                plan.full_len = end - plan.full_at;
            }
        }
        Some(plan)
    }
}

/// Data blocks needed to expand a compressed file and address a byte range.
/// A frontend that can reuse newly decoded blocks pays only for the part of
/// the range beyond them. A COW replacement writer pays for both runs.
pub fn expanded_range_blocks(
    size: u64,
    start: u64,
    end: u64,
    bs: u64,
    reuse_decoded: bool,
) -> Option<u64> {
    if !bs.is_power_of_two() || start >= end || size.max(end) > i64::MAX as u64 {
        return None;
    }
    let decoded = size.div_ceil(bs);
    let first = if reuse_decoded {
        (start / bs).max(decoded)
    } else {
        start / bs
    };
    decoded.checked_add(end.div_ceil(bs).saturating_sub(first))
}

/// Split a zero range around blocks containing visible bytes that must
/// survive. Entirely invisible blocks can be initialized without reading them.
pub fn zero_range(offset: u64, len: u64, size: u64, bs: u64) -> Option<PunchRange> {
    let end = offset.checked_add(len)?;
    if len == 0 || !bs.is_power_of_two() || end > i64::MAX as u64 {
        return None;
    }
    let first = offset & !(bs - 1);
    let full_at = if first < offset && first < size {
        end.min(first.checked_add(bs)?)
    } else {
        first
    };
    let limit = if end >= size {
        end.checked_next_multiple_of(bs)?
    } else {
        end & !(bs - 1)
    };
    let full_len = if full_at.is_multiple_of(bs) {
        limit.saturating_sub(full_at)
    } else {
        0
    };
    Some(PunchRange {
        head: full_at.saturating_sub(offset),
        full_at,
        full_len,
        tail: end.saturating_sub(full_at + full_len),
    })
}

/// One complete record boundary suitable for a checkpoint after the caller
/// accounts the released bytes. Existing hole records need no rewrite.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct PunchStep {
    pub len: u64,
    pub released: u64,
    pub newly_recorded: u64,
}

pub trait PunchTree: ExtentTree {
    /// Blocks covered by the first physical reference record at this address.
    fn release_prefix(&mut self, phys: u64, blocks: u64) -> Result<u64, Self::Error>;
    fn remove_destination(&mut self, record: &FileExtent) -> Result<(), Self::Error>;
}

pub fn punch_step<T: PunchTree>(
    tree: &mut T,
    at: u64,
    len: u64,
    bs: u64,
) -> Result<PunchStep, T::Error> {
    if !bs.is_power_of_two()
        || len == 0
        || (at | len) & (bs - 1) != 0
        || at.checked_add(len).is_none()
    {
        return Err(tree.malformed());
    }
    let (old, recorded) = tree.lookup(false, at, len)?;
    let mut take = ExtentWindow::new(old.logical, old.len, at, len)
        .ok_or_else(|| tree.malformed())?
        .within;
    if (old.logical | old.len) & (bs - 1) != 0 || (!recorded && !old.is_hole()) {
        return Err(tree.malformed());
    }
    if !old.is_hole() {
        let part = old
            .slice(at, take, at, bs)
            .ok_or_else(|| tree.malformed())?;
        let blocks = tree.release_prefix(part.phys, take / bs)?;
        if blocks == 0 || blocks > take / bs {
            return Err(tree.malformed());
        }
        take = blocks * bs;
    }
    if recorded && old.is_hole() {
        return Ok(PunchStep {
            len: take,
            ..PunchStep::default()
        });
    }
    let mut hole = FileExtent {
        logical: at,
        len: take,
        phys: 0,
        crypto: 0,
        flags: 0,
    };
    // Coalesce only complete, ordinary hole records. The upper bits of length
    // are flags, and a run split at the encoding limit must stay representable.
    let limit = J_FILE_EXTENT_LEN_MASK & !(bs - 1);
    let joinable = |e: FileExtent, used: u64| {
        e.is_hole()
            && e.flags == 0
            && e.crypto == 0
            && e.len > 0
            && e.len.is_multiple_of(bs)
            && e.len <= limit.saturating_sub(used)
    };
    if at >= bs && at == old.logical {
        let (prev, exists) = tree.lookup(false, at - bs, bs)?;
        if exists && prev.logical.checked_add(prev.len) == Some(at) && joinable(prev, hole.len) {
            hole.logical = prev.logical;
            hole.len += prev.len;
        }
    }
    let end = at + take;
    let mut next_hole = None;
    if end == old.end() && end.checked_add(bs).is_some() {
        let (next, exists) = tree.lookup(false, end, bs)?;
        if exists
            && next.logical == end
            && next.logical.checked_add(next.len).is_some()
            && joinable(next, hole.len)
        {
            hole.len += next.len;
            next_hole = Some(next);
        }
    }
    let part = preserve_edges(tree, &old, recorded, at, take, bs)?;
    if recorded && hole.logical != at {
        tree.remove_destination(&old)?;
    }
    if let Some(next) = next_hole {
        tree.remove_destination(&next)?;
    }
    tree.put_destination(&hole)?;
    if !part.is_hole() {
        tree.release(part.phys, take / bs)?;
    }
    Ok(PunchStep {
        len: len.min(hole.end() - at),
        released: if part.is_hole() { 0 } else { take },
        newly_recorded: if recorded { 0 } else { take },
    })
}

/// Detach a shared data stream by copying its records to an empty stream.
pub fn copy_stream<T: ExtentTree>(tree: &mut T, bs: u64) -> Result<(), T::Error> {
    if !bs.is_power_of_two() {
        return Err(tree.malformed());
    }
    let mut at = 0;
    while let Some(extent) = tree.next_source(at)? {
        if extent.logical < at || extent.len == 0 || (extent.logical | extent.len) & (bs - 1) != 0 {
            return Err(tree.malformed());
        }
        at = extent
            .logical
            .checked_add(extent.len)
            .ok_or_else(|| tree.malformed())?;
        if !extent.is_hole() {
            tree.retain(extent.phys, extent.len / bs)?;
        }
        tree.put_destination(&extent)?;
    }
    Ok(())
}

/// Outcome of one bounded [`share_bounded`] step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShareProgress {
    pub bytes: u64,
    pub usage: CloneUsage,
}

/// Share a range without reading its data. Each step ends at either a source
/// or a destination record boundary. Retain first: replacing a range already
/// backed by those blocks must never transiently free it.
pub fn share<T: ExtentTree>(
    tree: &mut T,
    mut from: u64,
    mut to: u64,
    mut bytes: u64,
    bs: u64,
) -> Result<CloneUsage, T::Error> {
    if !bs.is_power_of_two()
        || (from | to | bytes) & (bs - 1) != 0
        || from.checked_add(bytes).is_none()
        || to.checked_add(bytes).is_none()
    {
        return Err(tree.malformed());
    }
    let mut usage = CloneUsage::default();
    while bytes != 0 {
        let (source, _) = tree.lookup(true, from, bytes)?;
        let (old, recorded) = tree.lookup(false, to, bytes)?;
        let src = ExtentWindow::new(source.logical, source.len, from, bytes)
            .ok_or_else(|| tree.malformed())?;
        let dst =
            ExtentWindow::new(old.logical, old.len, to, bytes).ok_or_else(|| tree.malformed())?;
        let take = src.within.min(dst.within);
        let new = source
            .slice(from, take, to, bs)
            .ok_or_else(|| tree.malformed())?;
        if !new.is_hole() {
            tree.retain(new.phys, take / bs)?;
            usage.data_after += take;
        }
        replace(tree, &old, recorded, &new, bs)?;
        if recorded {
            usage.recorded_before += take;
        }
        if !old.is_hole() {
            usage.data_before += take;
        }
        bytes -= take;
        from += take;
        to += take;
    }
    Ok(usage)
}

/// Like [`share`], but stops on a whole-block extent boundary once `max_steps`
/// records have been processed or `stop(tree)` signals pressure, so large or
/// fragmented clones can checkpoint, drain the free queue, and respond to
/// signals.
pub fn share_bounded<T: PunchTree>(
    tree: &mut T,
    mut from: u64,
    mut to: u64,
    mut bytes: u64,
    bs: u64,
    max_steps: usize,
    mut stop: impl FnMut(&T) -> bool,
) -> Result<ShareProgress, T::Error> {
    if !bs.is_power_of_two()
        || (from | to | bytes) & (bs - 1) != 0
        || from.checked_add(bytes).is_none()
        || to.checked_add(bytes).is_none()
    {
        return Err(tree.malformed());
    }
    let mut progress = ShareProgress::default();
    let mut steps = 0usize;
    while bytes != 0 {
        let (source, _) = tree.lookup(true, from, bytes)?;
        let (old, recorded) = tree.lookup(false, to, bytes)?;
        let src = ExtentWindow::new(source.logical, source.len, from, bytes)
            .ok_or_else(|| tree.malformed())?;
        let dst =
            ExtentWindow::new(old.logical, old.len, to, bytes).ok_or_else(|| tree.malformed())?;
        let mut take = src.within.min(dst.within);
        if !source.is_hole() {
            let part = source
                .slice(from, take, from, bs)
                .ok_or_else(|| tree.malformed())?;
            let blocks = tree.release_prefix(part.phys, take / bs)?;
            if blocks == 0 || blocks > take / bs {
                return Err(tree.malformed());
            }
            take = blocks * bs;
        }
        if !old.is_hole() {
            let part = old
                .slice(to, take, to, bs)
                .ok_or_else(|| tree.malformed())?;
            let blocks = tree.release_prefix(part.phys, take / bs)?;
            if blocks == 0 || blocks > take / bs {
                return Err(tree.malformed());
            }
            take = blocks * bs;
        }
        let new = source
            .slice(from, take, to, bs)
            .ok_or_else(|| tree.malformed())?;
        if !new.is_hole() {
            tree.retain(new.phys, take / bs)?;
            progress.usage.data_after += take;
        }
        replace(tree, &old, recorded, &new, bs)?;
        if recorded {
            progress.usage.recorded_before += take;
        }
        if !old.is_hole() {
            progress.usage.data_before += take;
        }
        progress.bytes += take;
        bytes -= take;
        from += take;
        to += take;
        steps += 1;
        if bytes != 0 && (steps >= max_steps || stop(tree)) {
            break;
        }
    }
    Ok(progress)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn catalog_extents_validate_the_complete_run() {
        for bs in [4096, 16384, 65536] {
            for phys in [0, 15] {
                let extent = FileExtent { logical: bs, len: 2 * bs, phys, crypto: 42, flags: 1 };
                let (addr, value) = extent.disk_records(bs).unwrap().next().unwrap();
                let mut key = [0u8; 16];
                key[8..].copy_from_slice(&addr.to_le_bytes());
                let parse = |k: &[u8], v: &[u8], blocks| FileExtent::from_catalog(k, v, bs, blocks);
                assert_eq!(parse(&key, &value, 17), Some(extent));
                assert_eq!(parse(&key, &value, 16).is_some(), phys == 0);
                assert!(parse(&key[..15], &value, 17).is_none());
                assert!(parse(&key, &value[..23], 17).is_none());
                let mut wrong_length = value;
                for len in [0, bs + 1] {
                    wrong_length[..8].copy_from_slice(&len.to_le_bytes());
                    assert!(parse(&key, &wrong_length, 17).is_none());
                }
                key[8..].copy_from_slice(&(u64::MAX - bs + 1).to_le_bytes());
                assert!(parse(&key, &value, 17).is_none());
            }
        }
    }

    #[test]
    fn zero_plan_preserves_visible_edges_and_covers_requested_storage() {
        for bs in [4u64, 8] {
            for size in 0..4 * bs {
                for start in 0..5 * bs {
                    for len in 1..3 * bs {
                        let requested = start..start + len;
                        let p = zero_range(start, len, size, bs).unwrap();
                        let full = p.full_at..p.full_at + p.full_len;
                        assert!(p.full_len.is_multiple_of(bs));
                        assert!(p.full_len == 0 || full.start.is_multiple_of(bs));
                        for i in 0..requested.end.next_multiple_of(bs) {
                            let block = i / bs * bs;
                            let touched = start < block + bs && block < requested.end;
                            let preserve =
                                (block..(block + bs).min(size)).any(|n| !requested.contains(&n));
                            assert_eq!(full.contains(&i), touched && !preserve);
                            let hits = u8::from((start..start + p.head).contains(&i))
                                + u8::from(full.contains(&i))
                                + u8::from((full.end..full.end + p.tail).contains(&i));
                            if i < size || requested.contains(&i) {
                                assert_eq!(hits, u8::from(requested.contains(&i)));
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn punch_plan_covers_each_visible_byte_once_and_releases_whole_blocks() {
        for bs in [4u64, 8] {
            for size in 0..5 * bs {
                for start in 0..size + 2 {
                    for len in 1..size + 3 {
                        let p = PunchRange::new(start, len, size, bs).unwrap();
                        let full = p.full_at..p.full_at + p.full_len;
                        assert!(p.full_len.is_multiple_of(bs));
                        for i in 0..size {
                            let hit = (start..start + p.head).contains(&i) as u8
                                + full.contains(&i) as u8
                                + (full.end..full.end + p.tail).contains(&i) as u8;
                            assert_eq!(hit, (start..start + len).contains(&i) as u8);
                            let block = i / bs * bs;
                            assert_eq!(
                                full.contains(&i),
                                start <= block && (block + bs).min(size) <= start + len
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn expansion_accounts_for_overlap_and_skips_sparse_gaps() {
        for size in 0..=16 {
            for start in 0..=16 {
                for end in start + 1..=20 {
                    let decoded = (0..5).filter(|b| 4 * b < size);
                    let requested = (0..5).filter(|b| 4 * b < end && 4 * (b + 1) > start);
                    for reuse in [true, false] {
                        let extra = requested.clone().filter(|b| !reuse || 4 * b >= size);
                        let expected = decoded.clone().count() + extra.count();
                        assert_eq!(
                            expanded_range_blocks(size, start, end, 4, reuse),
                            Some(expected as u64)
                        );
                    }
                }
            }
        }
        assert!(expanded_range_blocks(0, 0, u64::MAX, 4, false).is_none());
    }

    #[test]
    fn punch_plan_respects_partial_hidden_reservations() {
        let bs = 4;
        for size in 0..=4 * bs {
            for reach in [0, 2 * bs, 6 * bs] {
                for start in 0..=6 * bs {
                    for end in start + 1..=7 * bs {
                        let plan =
                            PunchRange::with_reach(start, end - start, size, reach, bs).unwrap();
                        let full = plan.full_at..plan.full_at + plan.full_len;
                        for block in (0..size.max(reach)).step_by(bs as usize) {
                            let limit = if block < size {
                                (block + bs).min(size)
                            } else {
                                block + bs
                            };
                            assert_eq!(full.contains(&block), start <= block && limit <= end);
                        }
                        for at in 0..size {
                            let cleared = (start..start + plan.head).contains(&at)
                                || full.contains(&at)
                                || (full.end..full.end + plan.tail).contains(&at);
                            assert_eq!(cleared, (start..end).contains(&at));
                        }
                    }
                }
            }
        }
        assert!(PunchRange::with_reach(u64::MAX, 2, 0, 0, bs).is_none());
    }

    #[test]
    fn wide_runs_preserve_flags_addresses_and_tweak_semantics() {
        for bs in [4096u64, 16384, 65536] {
            let limit = J_FILE_EXTENT_LEN_MASK & !(bs - 1);
            for (phys, flags) in [(0, 0), (17, 0), (17, 0xa1)] {
                let record = FileExtent {
                    logical: bs,
                    len: limit + 2 * bs,
                    phys,
                    crypto: 9,
                    flags,
                };
                let mut records = record.disk_records(bs).unwrap();
                for (offset, len) in [(0, limit), (limit, 2 * bs)] {
                    let (key, value) = records.next().unwrap();
                    let word =
                        |start| u64::from_le_bytes(value[start..start + 8].try_into().unwrap());
                    assert_eq!(key, bs + offset);
                    assert_eq!(word(0) & J_FILE_EXTENT_LEN_MASK, len);
                    assert_eq!(word(0) >> J_FILE_EXTENT_FLAG_SHIFT, u64::from(flags));
                    assert_eq!(word(8), if phys == 0 { 0 } else { phys + offset / bs });
                    assert_eq!(
                        word(16),
                        if flags & FEXT_CRYPTO_FLAG != 0 {
                            9 + offset / bs
                        } else {
                            9
                        }
                    );
                }
                assert!(records.next().is_none());
            }
        }
    }

    #[test]
    fn unencodable_runs_are_refused_before_the_first_record() {
        let base = FileExtent {
            logical: 0,
            len: 8192,
            phys: 10,
            crypto: 0,
            flags: 0,
        };
        for invalid in [
            FileExtent {
                logical: u64::MAX - 4095,
                ..base
            },
            FileExtent { len: 4097, ..base },
            FileExtent { len: 0, ..base },
            FileExtent {
                phys: u64::MAX,
                ..base
            },
            FileExtent {
                crypto: u64::MAX,
                flags: FEXT_CRYPTO_FLAG,
                ..base
            },
        ] {
            assert!(invalid.disk_records(4096).is_none());
        }
    }

    #[test]
    fn split_counts_only_the_overlapping_blocks() {
        assert_eq!(
            ExtentWindow::new(10, 8, 12, 3),
            Some(ExtentWindow {
                before: 2,
                within: 3,
                after: 3
            })
        );
        assert!(ExtentWindow::new(u64::MAX, 1, u64::MAX, 1).is_none());
        assert!(ExtentWindow::new(10, 8, 18, 1).is_none());
    }
    #[test]
    fn partial_release_preserves_adjacent_claims() {
        let edit = RefEdit::plan(10, 9, 2, false, 12, 3, -1).unwrap();
        assert_eq!(
            edit.pieces.map(|p| (p.start, p.blocks, p.users)),
            [(10, 2, 2), (12, 3, 1), (15, 4, 2)]
        );
        assert!(!edit.free_blocks && !edit.erase_original);
        let last = RefEdit::plan(10, 9, 1, false, 10, 3, -1).unwrap();
        assert!(last.free_blocks && last.erase_original);
        assert_eq!(last.nr, 1);
        let snapshot = RefEdit::plan(10, 9, 0, true, 10, 9, -1).unwrap();
        assert!(!snapshot.free_blocks && snapshot.pieces[0].users == -1);
        let cancel_full = RefEdit::plan(10, 9, 1, true, 10, 9, -1).unwrap();
        assert!(cancel_full.erase_original && !cancel_full.free_blocks && cancel_full.nr == 0);
        let cancel_mid = RefEdit::plan(10, 9, 1, true, 12, 3, -1).unwrap();
        assert!(!cancel_mid.erase_original && !cancel_mid.free_blocks && cancel_mid.nr == 2);
        assert_eq!(
            cancel_mid.pieces[..2]
                .iter()
                .map(|p| (p.start, p.blocks, p.users))
                .collect::<Vec<_>>(),
            vec![(10, 2, 1), (15, 4, 1)]
        );
        assert!(RefEdit::plan(10, 9, i32::MAX, false, 10, 1, 1).is_none());
    }

    #[test]
    fn relocation_preserves_key_ids_and_rejects_aliases() {
        let mut e = FileExtent {
            logical: 0,
            len: 16384,
            phys: 10,
            crypto: 99,
            flags: 0,
        };
        let moved = e.relocated(4096, 2, 30, 4096, 32).unwrap();
        assert_eq!(
            (moved.logical, moved.len, moved.phys, moved.crypto),
            (4096, 8192, 30, 99)
        );
        e.flags = FEXT_CRYPTO_FLAG;
        assert_eq!(e.relocated(4096, 2, 30, 4096, 32).unwrap().crypto, 30);
        for fresh in [0, 9, 10, 12, 13, 31, u64::MAX] {
            assert!(e.relocated(4096, 2, fresh, 4096, 32).is_none());
        }
        assert!(e.relocated(12288, 2, 30, 4096, 32).is_none());
        assert!(e.relocated(4096, 0, 30, 4096, 32).is_none());
    }

    #[test]
    fn slicing_preserves_holes_and_key_ids() {
        let mut e = FileExtent {
            logical: 4096,
            len: 16384,
            phys: 90,
            crypto: 33,
            flags: 0,
        };
        let part = e.slice(12288, 4096, 0, 4096).unwrap();
        assert_eq!((part.phys, part.crypto), (92, 33));
        e.flags = FEXT_CRYPTO_FLAG;
        assert_eq!(e.slice(12288, 4096, 0, 4096).unwrap().crypto, 35);
        e.phys = 0;
        assert!(e.slice(12288, 4096, 0, 4096).unwrap().is_hole());
        assert!(e.slice(12289, 4096, 0, 4096).is_none());
    }
}
