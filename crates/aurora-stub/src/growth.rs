// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Read-only GPT geometry used at preview and again just before growth.
//! In-place growth cannot consume space freed at the far end of a neighbor.

use crate::error::{Error, Result, refuse};
use crate::json::{self, Value};
use std::path::Path;
use std::process::Command;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Growth {
    pub number: usize,
    offset: u64,
    sector: u64,
    pub extra: u64,
    pub bytes: u64,
}

// A successful sfdisk listing can silently select one of two disagreeing
// maps. Growth needs both copies even if read-only recovery can use one.
pub(crate) fn growth_map(disk: &Path) -> Result<apfuse_fs::partition::Gpt> {
    let map = crate::sysfw::read_gpt(disk).map_err(|e| {
        Error::Refused(format!(
            "cannot verify both GPT copies on {} before growth: {e}",
            disk.display()
        ))
    })?;
    if let Some(warning) = map.warning() {
        refuse!("cannot grow a stub on {}: {warning}", disk.display());
    }
    Ok(map)
}

pub(crate) fn plan(
    disk: &Path,
    partition: &Path,
    current_bytes: u64,
    target_bytes: u64,
) -> Result<Growth> {
    let out = Command::new("sfdisk").arg("--json").arg(disk).output()?;
    if !out.status.success() {
        refuse!("sfdisk --json {} failed", disk.display());
    }
    let text = std::str::from_utf8(&out.stdout)
        .map_err(|_| Error::Refused("invalid partition listing".into()))?;
    let doc = json::parse(text)?;
    let growth = geometry(&doc, disk, partition, current_bytes, target_bytes)?;
    let map = growth_map(disk)?;
    let selected = map
        .partitions()
        .iter()
        .find(|p| p.number as usize == growth.number);
    let Some(stub) = selected else {
        refuse!("stub partition missing from the verified GPT");
    };
    let end = stub.offset.checked_add(growth.bytes);
    if stub.offset != growth.offset
        || stub.length != current_bytes
        || stub.type_guid != crate::stub::GPT_TYPE_APFS
        || map.sector_size() as u64 != growth.sector
        || end.is_none_or(|end| {
            map.partitions()
                .iter()
                .any(|p| p.offset > stub.offset && p.offset < end)
        })
    {
        refuse!("the verified GPT disagrees with the proposed stub growth");
    }
    Ok(growth)
}

fn geometry(
    doc: &Value,
    disk: &Path,
    partition: &Path,
    current: u64,
    target: u64,
) -> Result<Growth> {
    let bad =
        || Error::Refused("incomplete or inconsistent GPT geometry, cannot grow the stub".into());
    let table = doc.get("partitiontable").ok_or_else(bad)?;
    let device = disk.to_str().ok_or_else(bad)?;
    if table.str_field("label") != Some("gpt")
        || table.str_field("unit") != Some("sectors")
        || table.str_field("device") != Some(device)
    {
        return Err(bad());
    }
    let field = |v: &Value, key: &str| v.get(key).and_then(Value::as_u64).ok_or_else(bad);
    let sector = field(table, "sectorsize")?;
    let first = field(table, "firstlba")?;
    let end = field(table, "lastlba")?.checked_add(1).ok_or_else(bad)?;
    if !matches!(sector, 512 | 4096)
        || first == 0
        || first >= end
        || end.checked_mul(sector).is_none()
    {
        return Err(bad());
    }
    let rows = table
        .get("partitions")
        .and_then(Value::as_array)
        .ok_or_else(bad)?;
    let mut ranges = Vec::new();
    let mut selected = None;
    for row in rows {
        let start = field(row, "start")?;
        let len = field(row, "size")?;
        let limit = start.checked_add(len).ok_or_else(bad)?;
        if start < first || len == 0 || limit > end {
            return Err(bad());
        }
        ranges.push((start, limit));
        let node = row.str_field("node").ok_or_else(bad)?;
        if Path::new(node) == partition {
            if selected.is_some()
                || len * sector != current
                || !row
                    .str_field("type")
                    .is_some_and(|v| v.eq_ignore_ascii_case(crate::upgrade_host::APFS))
            {
                return Err(bad());
            }
            let suffix = node.strip_prefix(device).ok_or_else(bad)?;
            let suffix = if device.ends_with(|c: char| c.is_ascii_digit()) {
                suffix.strip_prefix('p').ok_or_else(bad)?
            } else {
                suffix
            };
            let number = suffix.parse::<usize>().map_err(|_| bad())?;
            if number == 0 || number.to_string() != suffix {
                return Err(bad());
            }
            selected = Some((number, start, limit));
        }
    }
    ranges.sort_unstable();
    if ranges.windows(2).any(|w| w[0].1 > w[1].0) {
        return Err(bad());
    }
    let (number, start, limit) = selected.ok_or_else(bad)?;
    let next = ranges.iter().find(|r| r.0 >= limit).map_or(end, |r| r.0);
    let available = next - limit;
    let extra = target.saturating_sub(current).div_ceil(sector);
    if extra > available {
        let boundary = if next == end {
            format!("The usable disk area ends at sector {}.", end - 1)
        } else {
            format!(
                "The next partition starts at sector {next}. \
                 Shrinking the tail of a Linux partition, including a LUKS root, \
                 leaves its start unchanged and cannot open this gap. \
                 This upgrade cannot relocate partitions."
            )
        };
        refuse!(
            "{} needs {} more sectors of {} bytes but only {} are free immediately after it. \
             {} No partition was resized.",
            partition.display(),
            extra,
            sector,
            available,
            boundary
        );
    }
    Ok(Growth {
        number,
        offset: start * sector,
        sector,
        extra,
        bytes: current + extra * sector,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLE: &str = r#"{"partitiontable":{"device":"/dev/nvme0n1","label":"gpt","unit":"sectors","sectorsize":4096,"firstlba":6,"lastlba":299,"partitions":[
        {"node":"/dev/nvme0n1p4","start":150,"size":150,"type":"linux"},
        {"node":"/dev/nvme0n1p3","start":10,"size":100,"type":"7C3457EF-0000-11AA-AA11-00306543ECAC"}
    ]}}"#;

    fn read(text: &str, sector: u64, sectors: u64) -> Result<Growth> {
        geometry(
            &json::parse(text)?,
            Path::new("/dev/nvme0n1"),
            Path::new("/dev/nvme0n1p3"),
            100 * sector,
            sectors * sector,
        )
    }

    #[test]
    fn only_adjacent_sectors_count_regardless_of_root_format() {
        for kind in ["LUKS2", "LUKS1", "LVM", "ext4", "btrfs", "ESP", "unknown"] {
            let table = TABLE.replace("linux", kind);
            let err = read(&table, 4096, 141).unwrap_err().to_string();
            assert!(err.contains("only 40") && err.contains("LUKS"));
            assert_eq!(
                read(&table, 4096, 140).unwrap(),
                Growth {
                    number: 3,
                    offset: 10 * 4096,
                    sector: 4096,
                    extra: 40,
                    bytes: 140 * 4096
                }
            );
            let shortened = table.replace("\"size\":150", "\"size\":90");
            assert!(read(&shortened, 4096, 141).is_err());
        }
        assert_eq!(
            read(&TABLE.replace("4096", "512"), 512, 101).unwrap().extra,
            1
        );
    }

    #[test]
    fn shrinking_root_behind_esp_and_boot_does_not_make_the_stub_growable() {
        // A 4 KiB-sector Mac with an ESP, /boot, LUKS root and system Recovery.
        let table = r#"{"partitiontable":{"label":"gpt","device":"/dev/nvme0n1",
            "unit":"sectors","sectorsize":4096,"firstlba":6,"lastlba":122138127,"partitions":[
            {"node":"/dev/nvme0n1p10","start":67891712,"size":1464832,"type":"7C3457EF-0000-11AA-AA11-00306543ECAC"},
            {"node":"/dev/nvme0n1p11","start":69356544,"size":131072,"type":"esp"},
            {"node":"/dev/nvme0n1p12","start":69487616,"size":262144,"type":"linux"},
            {"node":"/dev/nvme0n1p13","start":69749760,"size":51077632,"type":"linux"},
            {"node":"/dev/nvme0n1p14","start":120827419,"size":1310709,"type":"recovery"}
        ]}}"#;
        let check = |text: &str| {
            geometry(
                &json::parse(text).unwrap(),
                Path::new("/dev/nvme0n1"),
                Path::new("/dev/nvme0n1p10"),
                5_999_951_872,
                10240 << 20,
            )
        };
        let shorter = table.replace("51077632", "49921024");
        for layout in [table, &shorter] {
            let message = check(layout).unwrap_err().to_string();
            assert!(message.contains("1156608 more sectors of 4096 bytes but only 0"));
            assert!(message.contains("next partition starts at sector 69356544"));
            assert!(message.contains("cannot relocate"));
        }
        // The same amount of space immediately following the stub is usable.
        let adjacent = shorter
            .replace("69356544", "70513152")
            .replace("69487616", "70644224")
            .replace("69749760", "70906368");
        assert_eq!(check(&adjacent).unwrap().extra, 1_156_608);
    }

    #[test]
    fn disk_end_is_distinct_from_a_blocking_partition() {
        let table = r#"{"partitiontable":{"label":"gpt","device":"/dev/nvme0n1",
            "unit":"sectors","sectorsize":4096,"firstlba":6,"lastlba":119,"partitions":[
            {"node":"/dev/nvme0n1p3","start":10,"size":100,"type":"7C3457EF-0000-11AA-AA11-00306543ECAC"}
        ]}}"#;
        let message = read(table, 4096, 111).unwrap_err().to_string();
        assert!(message.contains("only 10"));
        assert!(message.contains("disk area ends at sector 119"));
        assert!(!message.contains("next partition"));
        assert_eq!(read(table, 4096, 110).unwrap().extra, 10);
    }

    #[test]
    fn malformed_or_overlapping_partitions_never_look_like_free_space() {
        for (a, b) in [
            ("4096", "0"),
            ("4096", "2048"),
            ("gpt", "dos"),
            ("sectorsize", "missing"),
            ("firstlba", "missing"),
            ("lastlba", "missing"),
            ("150", "105"),
            ("p3", "p1"),
            ("7C3457EF", "00000000"),
            ("100", "99"),
            ("299", "9223372036854775807"),
        ] {
            assert!(read(&TABLE.replace(a, b), 4096, 120).is_err(), "{a} -> {b}");
        }
    }
}
