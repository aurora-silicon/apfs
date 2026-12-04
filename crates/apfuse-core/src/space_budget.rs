// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Main-device headroom for publishing COW metadata and retiring data.
//! This is an admission policy in memory; the on-disk free count stays exact.

/// Per-volume APFS space policy. All counts are filesystem blocks.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VolumeSpace {
    pub used: u64,
    pub reserve: u64,
    pub quota: u64,
}

/// The spaceman records the sum of all live volume reserves, and the part
/// already used by their respective owners. Snapshots are not extra volumes.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct VolumeReserves {
    pub reserved: u64,
    pub charged: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChargeError {
    InvalidAccounting,
    QuotaExceeded,
}

impl VolumeReserves {
    pub fn include(&mut self, volume: VolumeSpace, total: u64) -> Result<(), &'static str> {
        if volume.used > total {
            return Err("volume allocation exceeds container size");
        }
        if volume.quota != 0 {
            if volume.used > volume.quota {
                return Err("volume allocation exceeds quota");
            }
            if volume.reserve > volume.quota {
                return Err("volume reserve exceeds quota");
            }
        }
        let reserved = self
            .reserved
            .checked_add(volume.reserve)
            .filter(|count| *count <= total)
            .ok_or("volume reserves exceed container size")?;
        let charged = self
            .charged
            .checked_add(volume.reserve.min(volume.used))
            .ok_or("volume reserve charge overflow")?;
        *self = Self { reserved, charged };
        Ok(())
    }

    /// Change one owner's exact net physical charge, preserving the
    /// reservation charges of all other volumes.
    pub fn apply_delta(self, volume: VolumeSpace, delta: i64) -> Result<(u64, Self), ChargeError> {
        let used = volume
            .used
            .checked_add_signed(delta)
            .ok_or(ChargeError::InvalidAccounting)?;
        if volume.quota != 0 && used > volume.quota {
            return Err(ChargeError::QuotaExceeded);
        }
        if volume.reserve > self.reserved || self.charged > self.reserved {
            return Err(ChargeError::InvalidAccounting);
        }
        let charged = self
            .charged
            .checked_sub(volume.used.min(volume.reserve))
            .and_then(|others| others.checked_add(used.min(volume.reserve)))
            .filter(|count| *count <= self.reserved)
            .ok_or(ChargeError::InvalidAccounting)?;
        Ok((used, Self { charged, ..self }))
    }

    /// Unused reservations belonging to the other volumes in the container.
    pub fn reserved_for_others(self, volume: VolumeSpace) -> Option<u64> {
        if volume.reserve > self.reserved || volume.used.min(volume.reserve) > self.charged {
            return None;
        }
        self.reserved
            .checked_sub(self.charged)?
            .checked_sub(volume.reserve.saturating_sub(volume.used))
    }
}

impl VolumeSpace {
    pub fn quota_room(self, delta: i64) -> Option<u64> {
        let used = self.used.checked_add_signed(delta)?;
        Some(if self.quota == 0 {
            u64::MAX
        } else {
            self.quota.saturating_sub(used)
        })
    }

    /// Data headroom after protecting other owners and the checkpoint margin.
    pub fn available(self, reserves: VolumeReserves, total: u64, free: u64) -> Option<u64> {
        self.available_with_margin(reserves, free.min(total), checkpoint_headroom(total))
    }

    pub fn available_with_margin(
        self,
        reserves: VolumeReserves,
        free: u64,
        margin: u64,
    ) -> Option<u64> {
        let other = reserves.reserved_for_others(self)?;
        let available = free.saturating_sub(other).saturating_sub(margin);
        Some(if self.quota == 0 {
            available
        } else {
            available.min(self.quota.saturating_sub(self.used))
        })
    }
}

/// Keep up to the 256 blocks historically held by the userspace writer.
/// Small containers scale the margin while retaining room for a tree path
/// and the volume/container maps during a space-releasing checkpoint.
pub fn checkpoint_headroom(total: u64) -> u64 {
    total.div_ceil(16).clamp(32, 256).min(total)
}

pub fn available_data(total: u64, free: u64) -> u64 {
    free.min(total).saturating_sub(checkpoint_headroom(total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotas_and_sibling_reservations_are_distinct_limits() {
        let owner = VolumeSpace {
            used: 200,
            reserve: 600,
            quota: 1000,
        };
        let sibling = VolumeSpace {
            used: 300,
            reserve: 1500,
            quota: 0,
        };
        let mut sums = VolumeReserves::default();
        sums.include(owner, 8192).unwrap();
        sums.include(sibling, 8192).unwrap();
        assert_eq!(
            sums,
            VolumeReserves {
                reserved: 2100,
                charged: 500
            }
        );
        assert_eq!(owner.available(sums, 8192, 1800), Some(344));
        assert_eq!(owner.available(sums, 8192, 6000), Some(800));
        assert_eq!(sibling.available(sums, 8192, 1800), Some(1144));
        let (used, next) = sums.apply_delta(owner, 500).unwrap();
        assert_eq!((used, next.charged), (700, 900));
        assert_eq!(
            sums.apply_delta(owner, 801),
            Err(ChargeError::QuotaExceeded)
        );
        assert_eq!(
            sums.apply_delta(owner, -201),
            Err(ChargeError::InvalidAccounting)
        );
        let (_, restored) = next
            .apply_delta(VolumeSpace { used, ..owner }, -500)
            .unwrap();
        assert_eq!(restored, sums);
        let invalid = VolumeSpace {
            used: 201,
            reserve: 0,
            quota: 200,
        };
        assert!(sums.include(invalid, 8192).is_err());
        assert!(
            sums.include(
                VolumeSpace {
                    reserve: 8000,
                    ..sibling
                },
                8192
            )
            .is_err()
        );
        assert_eq!(sums.reserved, 2100);
    }

    #[test]
    fn data_cannot_consume_the_last_checkpoint_blocks() {
        for (total, margin) in [
            (0, 0),
            (16, 16),
            (128, 32),
            (1024, 64),
            (4096, 256),
            (u64::MAX, 256),
        ] {
            assert_eq!(checkpoint_headroom(total), margin);
            assert_eq!(available_data(total, margin.saturating_sub(1)), 0);
            assert_eq!(available_data(total, margin + 7), (total - margin).min(7));
        }
    }
}

/// Low bits hold reservations. Each high bit records whether the most recent
/// admission touching that block added its reservation. Callers serialize
/// admissions to the same block until the copy succeeds or its tail is
/// cancelled. An unrelated block in this group may have a copy in progress.
pub fn edit_credits(entry: u16, mask: u8, action: u8) -> Option<(u16, i32)> {
    let held = entry as u8;
    let added = (entry >> 8) as u8;
    if added & !held != 0 {
        return None;
    }
    let (next, marked) = match action {
        0 => (held | mask, (added & !mask) | (mask & !held)), // reserve
        1 => (held & !(added & mask), added & !mask),         // cancel
        2 => (held & !mask, added & !mask),                   // spend
        _ => return None,
    };
    Some((
        u16::from(next) | (u16::from(marked) << 8),
        next.count_ones() as i32 - held.count_ones() as i32,
    ))
}

#[cfg(test)]
mod credit_tests {
    use super::edit_credits;

    #[test]
    fn cancelled_copies_preserve_old_credits_and_neighbouring_admissions() {
        for held in 0..=u8::MAX {
            // Some outstanding reservations still carry their previous marker.
            let state = u16::from(held) | (u16::from(held & 0x55) << 8);
            for mask in 0..=u8::MAX {
                let (reserved, change) = edit_credits(state, mask, 0).unwrap();
                assert_eq!(change, (mask & !held).count_ones() as i32);
                for copied in [0, mask & 0x0f, mask] {
                    let (done, change) = edit_credits(reserved, mask & !copied, 1).unwrap();
                    assert_eq!(done as u8, held | copied);
                    assert_eq!(change, -((mask & !copied & !held).count_ones() as i32));
                    assert_eq!((done >> 8) as u8 & !mask, (state >> 8) as u8 & !mask);
                    let (spent, _) = edit_credits(done, copied, 2).unwrap();
                    assert_eq!(spent as u8, held & !copied);
                }
            }
        }
    }
}
