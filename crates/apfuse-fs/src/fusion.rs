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
use alloc::{collections::BTreeMap, vec, vec::Vec};

use apfuse_core::fusion::{
    AddressBounds, FUSION_WBC_VERSION, FusionWbcPhys, parse_mt_record, parse_wbc_entry,
    wbc_list_slices,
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
/// Upper bound on total middle-tree records visited at mount (even when
/// contiguous records coalesce into fewer intervals).
const MAX_FUSION_MT_RECORDS: usize = MAX_FUSION_REDIRECTS;
/// Upper bound on total WBC list entries processed at mount.
const MAX_FUSION_WBC_ENTRIES: usize = MAX_FUSION_REDIRECTS;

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

/// Overlay `new` on top of a `BTreeMap` of non-overlapping [`Redirect`]s
/// keyed by `tier2_start`, splitting, trimming, and coalescing in O(log N)
/// amortized time.
pub(crate) fn overlay_redirect(
    redirects: &mut BTreeMap<u64, Redirect>,
    new: Redirect,
) -> Result<()> {
    if new.blocks == 0 {
        return Ok(());
    }
    let start = new.tier2_start;
    let end = new.tier2_end();

    let mut left_piece: Option<Redirect> = None;
    let mut right_piece: Option<Redirect> = None;
    let mut to_remove: Vec<u64> = Vec::new();

    if let Some((&k, &r)) = redirects.range(..start).next_back()
        && r.tier2_end() > start
    {
        to_remove.push(k);
        left_piece = Some(Redirect {
            tier2_start: r.tier2_start,
            blocks: start - r.tier2_start,
            tier0_start: r.tier0_start,
        });
        if r.tier2_end() > end {
            let skip = end - r.tier2_start;
            right_piece = Some(Redirect {
                tier2_start: end,
                blocks: r.tier2_end() - end,
                tier0_start: r.tier0_start + skip,
            });
        }
    }
    for (&k, &r) in redirects.range(start..end) {
        to_remove.push(k);
        if r.tier2_end() > end {
            let skip = end - r.tier2_start;
            right_piece = Some(Redirect {
                tier2_start: end,
                blocks: r.tier2_end() - end,
                tier0_start: r.tier0_start + skip,
            });
        }
    }

    let added = 1 + usize::from(left_piece.is_some()) + usize::from(right_piece.is_some());
    if redirects.len() - to_remove.len() + added > MAX_FUSION_REDIRECTS {
        return Err(Error::Malformed("too many Fusion redirect entries"));
    }
    for k in to_remove {
        redirects.remove(&k);
    }

    let mut merged = new;
    if let Some(lp) = left_piece {
        if lp.tier2_end() == merged.tier2_start && lp.tier0_end() == merged.tier0_start {
            merged = Redirect {
                tier2_start: lp.tier2_start,
                blocks: lp.blocks + merged.blocks,
                tier0_start: lp.tier0_start,
            };
        } else {
            redirects.insert(lp.tier2_start, lp);
        }
    } else if let Some((&pk, &prev)) = redirects.range(..merged.tier2_start).next_back()
        && prev.tier2_end() == merged.tier2_start
        && prev.tier0_end() == merged.tier0_start
    {
        redirects.remove(&pk);
        merged = Redirect {
            tier2_start: prev.tier2_start,
            blocks: prev.blocks + merged.blocks,
            tier0_start: prev.tier0_start,
        };
    }

    if let Some(rp) = right_piece {
        if merged.tier2_end() == rp.tier2_start && merged.tier0_end() == rp.tier0_start {
            merged.blocks += rp.blocks;
        } else {
            redirects.insert(rp.tier2_start, rp);
        }
    } else if let Some(&next) = redirects.get(&merged.tier2_end())
        && merged.tier0_end() == next.tier0_start
    {
        let nk = next.tier2_start;
        redirects.remove(&nk);
        merged.blocks += next.blocks;
    }

    redirects.insert(merged.tier2_start, merged);
    Ok(())
}

/// Load the Fusion middle tree and write-back cache overlays from `cx`.
///
/// Called during `Container::open_fusion` while `cx.fusion` is still `None`
/// (so every metadata block fetched by this function is strictly constrained to
/// tier 1 and cannot poison `cx.cache` with pre-redirect tier-2 data).
pub(crate) fn load_redirects(cx: &Container, tier2_blocks: u64) -> Result<Vec<Redirect>> {
    let bounds = AddressBounds::fusion(cx.block_size() as u64, cx.block_count(), tier2_blocks);
    let sb = cx.superblock();
    let mut redirects: BTreeMap<u64, Redirect> = BTreeMap::new();

    // 1. Fusion middle tree (lower precedence than WBC).
    let mt_oid = sb.fusion_mt_oid.get();
    if mt_oid != 0 {
        let root = cx.read_checked(mt_oid as Paddr, ObjType::BTREE)?;
        let pctx = TreeCtx::physical(cx);
        let tree = Tree::new(&pctx, root, ChildKind::Physical)?
            .with_physical_layout(ObjType::FUSION_MIDDLE_TREE);
        let mut prev_end: Option<u64> = None;
        let mut mt_records = 0usize;
        if let Some(mut cur) = tree.first()? {
            loop {
                let Some((k, v)) = cur.entry()? else {
                    break;
                };
                mt_records += 1;
                if mt_records > MAX_FUSION_MT_RECORDS {
                    return Err(Error::Malformed("too many Fusion middle-tree records"));
                }
                let (tier2_start, blocks, tier0_start, _flags) = parse_mt_record(k, v, bounds)
                    .ok_or(Error::Malformed("invalid fusion middle-tree record"))?;
                if let Some(prev) = prev_end
                    && tier2_start < prev
                {
                    return Err(Error::Malformed(
                        "fusion middle-tree records out of order or overlapping",
                    ));
                }
                prev_end = Some(tier2_start + blocks);
                let coalesced = if let Some((_, last)) = redirects.iter_mut().next_back()
                    && last.tier2_end() == tier2_start
                    && last.tier0_end() == tier0_start
                {
                    last.blocks += blocks;
                    true
                } else {
                    false
                };
                if !coalesced {
                    if redirects.len() >= MAX_FUSION_REDIRECTS {
                        return Err(Error::Malformed("too many Fusion redirect entries"));
                    }
                    redirects.insert(
                        tier2_start,
                        Redirect {
                            tier2_start,
                            blocks,
                            tier0_start,
                        },
                    );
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
            let mut wbc_entries = 0usize;
            for oid in head_oid..=end_oid {
                let list_block = match cx.ephemeral(oid) {
                    Some(b) => b,
                    None => cx.read_checked(oid as Paddr, ObjType::NX_FUSION_WBC_LIST)?,
                };
                let (first, second) =
                    wbc_list_slices(&list_block).map_err(Error::Malformed)?;
                for entry in first.iter().chain(second.iter()) {
                    wbc_entries += 1;
                    if wbc_entries > MAX_FUSION_WBC_ENTRIES {
                        return Err(Error::Malformed("too many Fusion WBC entries"));
                    }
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

    Ok(redirects.into_values().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_splits_trims_and_coalesces_redirects() {
        let mut r = BTreeMap::new();
        r.insert(
            10,
            Redirect {
                tier2_start: 10,
                blocks: 10,
                tier0_start: 100,
            },
        );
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
            r.values().copied().collect::<Vec<_>>(),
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
            r.values().copied().collect::<Vec<_>>(),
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
        // Overwrite [11..18) back to its original contiguous tier0 mapping 101..108
        // and verify full predecessor + successor coalescing back to [10..20) -> 100.
        overlay_redirect(
            &mut r,
            Redirect {
                tier2_start: 11,
                blocks: 7,
                tier0_start: 101,
            },
        )
        .unwrap();
        assert_eq!(
            r.values().copied().collect::<Vec<_>>(),
            vec![Redirect {
                tier2_start: 10,
                blocks: 10,
                tier0_start: 100,
            }]
        );
    }

    #[test]
    fn overlay_stays_logarithmic_at_front_of_large_map() {
        let mut r = BTreeMap::new();
        for i in 0..20_000u64 {
            let start = 1000 + i * 4;
            r.insert(
                start,
                Redirect {
                    tier2_start: start,
                    blocks: 2,
                    tier0_start: 500_000 + i * 2,
                },
            );
        }
        for i in 0..20_000u64 {
            overlay_redirect(
                &mut r,
                Redirect {
                    tier2_start: 0,
                    blocks: 4,
                    tier0_start: 100,
                },
            )
            .unwrap();
            overlay_redirect(
                &mut r,
                Redirect {
                    tier2_start: 1,
                    blocks: 2,
                    tier0_start: 200 + (i % 16),
                },
            )
            .unwrap();
        }
        assert_eq!(r.len(), 20_003);
    }
}
