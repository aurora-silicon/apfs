// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! APFS inode times are stored in 64-bit words. macOS interprets those words
//! as signed Unix nanoseconds and saturates timestamps at both endpoints.

pub const NANOS_PER_SECOND: u32 = 1_000_000_000;

#[inline]
pub fn from_nanos(ns: i128) -> u64 {
    ns.clamp(i64::MIN as i128, i64::MAX as i128) as i64 as u64
}

/// Encode a normalized timespec. The wider intermediate preserves the
/// representable fraction of the first and last seconds.
#[inline]
pub fn encode(seconds: i64, nanos: u32) -> u64 {
    from_nanos(i128::from(seconds) * i128::from(NANOS_PER_SECOND) + i128::from(nanos))
}

/// Return floor seconds and a nonnegative nanosecond component.
#[inline]
pub fn decode(word: u64) -> (i64, u32) {
    let ns = word as i64;
    let unit = i64::from(NANOS_PER_SECOND);
    (ns.div_euclid(unit), ns.rem_euclid(unit) as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_instants_round_trip_including_the_partial_endpoint_seconds() {
        for ns in [
            i64::MIN,
            i64::MIN + 1,
            -2_208_988_799_876_543_211,
            -1_000_000_001,
            -1_000_000_000,
            -1,
            0,
            1,
            i64::MAX - 1,
            i64::MAX,
        ] {
            let (sec, nano) = decode(ns as u64);
            assert!(nano < NANOS_PER_SECOND);
            assert_eq!(encode(sec, nano), ns as u64);
        }
        assert_eq!(decode(u64::MAX), (-1, 999_999_999));
        assert_eq!(decode(i64::MIN as u64), (-9_223_372_037, 145_224_192));
        assert_eq!(decode(i64::MAX as u64), (9_223_372_036, 854_775_807));
    }

    #[test]
    fn out_of_range_times_saturate_at_nanosecond_precision() {
        assert_eq!(encode(-9_223_372_037, 145_224_191), i64::MIN as u64);
        assert_eq!(encode(9_223_372_036, 854_775_808), i64::MAX as u64);
        assert_eq!(encode(i64::MIN, 999_999_999), i64::MIN as u64);
        assert_eq!(encode(i64::MAX, 0), i64::MAX as u64);
    }
}
