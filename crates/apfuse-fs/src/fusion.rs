// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Fusion two-tier container I/O routing and overlay resolution.
//!
//! A Fusion container pairs a main tier-1 store (SSD) with a secondary tier-2
//! store (HDD). Block addresses with the tier-2 bit set resolve through three
//! layers in descending precedence:
//!
//! 1. The write-back cache (`NX_FUSION_WBC` / `NX_FUSION_WBC_LIST`), holding
//!    unflushed writes staged on tier 1.
//! 2. The Fusion middle tree (`FUSION_MIDDLE_TREE`), mapping tier-2 extents
//!    that have dirty or resident copies cached on tier 1.
//! 3. The underlying tier-2 device itself.

#[allow(unused_imports)]
use alloc::{vec, vec::Vec};

use apfuse_core::fusion::{
    FUSION_WBC_VERSION, FusionWbcPhys, parse_mt_record, parse_wbc_entry, wbc_list_slices,
};
use apfuse_core::object::{ObjType, Paddr};
use apfuse_core::pod;
use apfuse_core::{Error, Result};

use crate::container::{Container, TreeCtx};
use crate::device::Device;
use crate::sync::Arc;
use crate::tree::{ChildKind, Tree};

/// Upper bound on WBC list blocks traversed at mount to prevent hostile loops.
const MAX_WBC_LIST_BLOCKS: u32 = 1024;
/// Upper bound on total redirect intervals held in memory.
const MAX_FUSION_REDIRECTS: usize = 262_144;

/// One contiguous run of tier-2 local blocks redirected to tier 1 (main SSD).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Redirect {
    /// Starting local block number on tier 2 (without the tier-2 address bit).
    pub tier2_start: u64,
    /// Number of contiguous blocks (always > 0).
    pub blocks: u64,
    /// Starting physical block number on tier 1 (main store).
    pub tier0_start: u64,
}

impl Redirect {
    #[inline]
    fn tier2_end(self) -> u64 {
        self.tier2_start + self.blocks
    }

    #[inline]
    fn tier0_end(self) -> u64 {
        self.tier0_start + self.blocks
    }
}

/// Secondary-tier device and tier-2 -> tier-1 redirect table for a mounted
/// Fusion container.
pub(crate) struct FusionState {
    tier2: Arc<dyn Device>,
    tier2_blocks: u64,
    block_size: u64,
    /// Sorted by `tier2_start`, strictly non-overlapping.
    redirects: Vec<Redirect>,
}

impl FusionState {
    pub(crate) fn new(tier2: Arc<dyn Device>, tier2_blocks: u64, block_size: u64) -> Self {
        Self {
            tier2,
            tier2_blocks,
            block_size,
            redirects: Vec::new(),
        }
    }

    pub(crate) fn with_redirects(
        tier2: Arc<dyn Device>,
        tier2_blocks: u64,
        block_size: u64,
        redirects: Vec<Redirect>,
    ) -> Self {
        Self {
            tier2,
            tier2_blocks,
            block_size,
            redirects,
        }
    }

    #[inline]
    pub(crate) fn tier2_blocks(&self) -> u64 {
        self.tier2_blocks
    }

    #[inline]
    pub(crate) fn redirect_count(&self) -> usize {
        self.redirects.len()
    }

    /// Read `buf.len()` bytes starting at tier-2 local byte offset `local_off`,
    /// splicing in any tier-1 redirected runs from `tier0`.
    pub(crate) fn read_tier2_bytes(
        &self,
        tier0: &dyn Device,
        local_off: u64,
        buf: &mut [u8],
    ) -> Result<()> {
        let bs = self.block_size;
        let limit = self
            .tier2_blocks
            .checked_mul(bs)
            .ok_or(Error::OutOfBounds { paddr: i64::MAX })?;
        if limit
            .checked_sub(local_off)
            .is_none_or(|room| (buf.len() as u64) > room)
        {
            return Err(Error::OutOfBounds {
                paddr: (local_off / bs).min(i64::MAX as u64) as Paddr,
            });
        }

        let mut done = 0usize;
        while done < buf.len() {
            let off = local_off + done as u64;
            let blk = off / bs;
            let within = (off % bs) as usize;
            let idx = self.redirects.partition_point(|r| r.tier2_end() <= blk);
            if let Some(&r) = self.redirects.get(idx)
                && r.tier2_start <= blk
            {
                let avail_blocks = r.tier2_end() - blk;
                let max_bytes = avail_blocks
                    .saturating_mul(bs)
                    .saturating_sub(within as u64);
                let n = (buf.len() - done).min(max_bytes.min(usize::MAX as u64) as usize);
                let t0_off = (r.tier0_start + (blk - r.tier2_start)) * bs + within as u64;
                tier0
                    .read_at(t0_off, &mut buf[done..done + n])
                    .map_err(|_| Error::Io)?;
                done += n;
            } else {
                let next_blk = self
                    .redirects
                    .get(idx)
                    .map_or(self.tier2_blocks, |r| r.tier2_start);
                let avail_blocks = next_blk - blk;
                let max_bytes = avail_blocks
                    .saturating_mul(bs)
                    .saturating_sub(within as u64);
                let n = (buf.len() - done).min(max_bytes.min(usize::MAX as u64) as usize);
                self.tier2
                    .read_at(off, &mut buf[done..done + n])
                    .map_err(|_| Error::Io)?;
                done += n;
            }
        }
        Ok(())
    }
}

/// Overlay `new` on top of a sorted, non-overlapping slice of [`Redirect`]s,
/// splitting or trimming any existing entries that overlap it.
pub(crate) fn overlay_redirect(redirects: &mut Vec<Redirect>, new: Redirect) -> Result<()> {
    if new.blocks == 0 {
        return Ok(());
    }
    let start = new.tier2_start;
    let end = new.tier2_end();

    // First entry whose end exceeds `start` (could overlap `new`).
    let lo = redirects.partition_point(|r| r.tier2_end() <= start);
    // First entry whose start is at or beyond `end` (cannot overlap `new`).
    let hi = redirects.partition_point(|r| r.tier2_start < end);

    let mut replacement: Vec<Redirect> = Vec::with_capacity(3);
    if lo < hi {
        let first = redirects[lo];
        if first.tier2_start < start {
            replacement.push(Redirect {
                tier2_start: first.tier2_start,
                blocks: start - first.tier2_start,
                tier0_start: first.tier0_start,
            });
        }
    }
    replacement.push(new);
    if lo < hi {
        let last = redirects[hi - 1];
        if last.tier2_end() > end {
            let skip = end - last.tier2_start;
            replacement.push(Redirect {
                tier2_start: end,
                blocks: last.tier2_end() - end,
                tier0_start: last.tier0_start + skip,
            });
        }
    }

    let new_len = redirects.len() - (hi - lo) + replacement.len();
    if new_len > MAX_FUSION_REDIRECTS {
        return Err(Error::Malformed("too many Fusion redirect entries"));
    }
    redirects.splice(lo..hi, replacement);

    // Coalesce adjacent contiguous runs around the splice point.
    let mut i = lo.saturating_sub(1);
    while i + 1 < redirects.len() && i <= lo + 3 {
        if redirects[i].tier2_end() == redirects[i + 1].tier2_start
            && redirects[i].tier0_end() == redirects[i + 1].tier0_start
        {
            redirects[i].blocks += redirects[i + 1].blocks;
            redirects.remove(i + 1);
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Load the Fusion middle tree and write-back cache overlays from `cx`.
///
/// Called during `Container::open_fusion` after ephemeral checkpoint objects
/// have been loaded and before virtual object maps are resolved.
pub(crate) fn load_redirects(cx: &Container) -> Result<Vec<Redirect>> {
    let bounds = cx.address_bounds();
    let sb = cx.superblock();
    let mut redirects: Vec<Redirect> = Vec::new();

    // 1. Fusion middle tree (lower precedence than WBC).
    let mt_oid = sb.fusion_mt_oid.get();
    if mt_oid != 0 {
        let root = cx.read_checked(mt_oid as Paddr, ObjType::BTREE)?;
        let pctx = TreeCtx::physical(cx);
        let tree = Tree::new(&pctx, root, ChildKind::Physical)?
            .with_physical_layout(ObjType::FUSION_MIDDLE_TREE);
        let mut prev_end: Option<u64> = None;
        if let Some(mut cur) = tree.first()? {
            loop {
                let Some((k, v)) = cur.entry()? else {
                    break;
                };
                let (tier2_start, blocks, tier0_start, _flags) =
                    parse_mt_record(k, v, bounds).ok_or(Error::Malformed("invalid fusion middle-tree record"))?;
                if let Some(prev) = prev_end
                    && tier2_start < prev
                {
                    return Err(Error::Malformed(
                        "fusion middle-tree records out of order or overlapping",
                    ));
                }
                prev_end = Some(tier2_start + blocks);
                if redirects.len() >= MAX_FUSION_REDIRECTS {
                    return Err(Error::Malformed("too many Fusion redirect entries"));
                }
                if let Some(last) = redirects.last_mut()
                    && last.tier2_end() == tier2_start
                    && last.tier0_end() == tier0_start
                {
                    last.blocks += blocks;
                } else {
                    redirects.push(Redirect {
                        tier2_start,
                        blocks,
                        tier0_start,
                    });
                }
                if !cur.next()? {
                    break;
                }
            }
        }
    }

    // 2. Write-back cache list (highest precedence; overrides middle tree).
    let wbc_oid = sb.fusion_wbc_oid.get();
    if wbc_oid != 0 {
        let wbc_block = cx
            .ephemeral(wbc_oid)
            .ok_or(Error::NoMapping {
                oid: wbc_oid,
                xid: cx.xid(),
            })?;
        let wbc = pod::read::<FusionWbcPhys>(&wbc_block)
            .ok_or(Error::Malformed("short fusion wbc object"))?;
        if wbc.o.kind() != ObjType::NX_FUSION_WBC || wbc.o.oid.get() != wbc_oid {
            return Err(Error::Malformed("invalid fusion wbc header"));
        }
        if wbc.version.get() != FUSION_WBC_VERSION {
            return Err(Error::Unsupported {
                feature: "fusion write-back cache version",
                bits: wbc.version.get(),
            });
        }
        let head_oid = wbc.list_head_oid.get();
        let tail_oid = wbc.list_tail_oid.get();
        let count = wbc.list_blocks_count.get();
        if count > MAX_WBC_LIST_BLOCKS {
            return Err(Error::Malformed("fusion wbc list exceeds block limit"));
        }
        if head_oid != 0 && count > 0 {
            let end_oid = if tail_oid >= head_oid {
                let span = tail_oid - head_oid + 1;
                if span > u64::from(count) {
                    return Err(Error::Malformed("fusion wbc list range exceeds block count"));
                }
                tail_oid
            } else if tail_oid == 0 {
                head_oid
            } else {
                return Err(Error::Malformed("invalid fusion wbc list oid range"));
            };
            for oid in head_oid..=end_oid {
                let list_block = match cx.ephemeral(oid) {
                    Some(b) => b,
                    None => cx.read_checked(oid as Paddr, ObjType::NX_FUSION_WBC_LIST)?,
                };
                let (first, second) =
                    wbc_list_slices(&list_block).map_err(Error::Malformed)?;
                for entry in first.iter().chain(second.iter()) {
                    let (tier2_start, blocks, tier0_start) = parse_wbc_entry(entry, bounds)
                        .ok_or(Error::Malformed("invalid fusion wbc list entry"))?;
                    overlay_redirect(
                        &mut redirects,
                        Redirect {
                            tier2_start,
                            blocks,
                            tier0_start,
                        },
                    )?;
                }
            }
        }
    }

    Ok(redirects)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_splits_trims_and_coalesces_redirects() {
        let mut r = vec![Redirect {
            tier2_start: 10,
            blocks: 10,
            tier0_start: 100,
        }];
        // Split middle [13..16) -> tier0 200..203
        overlay_redirect(
            &mut r,
            Redirect {
                tier2_start: 13,
                blocks: 3,
                tier0_start: 200,
            },
        )
        .unwrap();
        assert_eq!(
            r,
            vec![
                Redirect {
                    tier2_start: 10,
                    blocks: 3,
                    tier0_start: 100,
                },
                Redirect {
                    tier2_start: 13,
                    blocks: 3,
                    tier0_start: 200,
                },
                Redirect {
                    tier2_start: 16,
                    blocks: 4,
                    tier0_start: 106,
                },
            ]
        );
        // Overwrite across all three: [11..18) -> tier0 300..307
        overlay_redirect(
            &mut r,
            Redirect {
                tier2_start: 11,
                blocks: 7,
                tier0_start: 300,
            },
        )
        .unwrap();
        assert_eq!(
            r,
            vec![
                Redirect {
                    tier2_start: 10,
                    blocks: 1,
                    tier0_start: 100,
                },
                Redirect {
                    tier2_start: 11,
                    blocks: 7,
                    tier0_start: 300,
                },
                Redirect {
                    tier2_start: 18,
                    blocks: 2,
                    tier0_start: 108,
                },
            ]
        );
    }
}
