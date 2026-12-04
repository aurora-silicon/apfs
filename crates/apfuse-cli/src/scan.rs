// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Physical disks use Linux partition devices. Disk images are scanned
//! through the same locked, bounded Rust partition views as image mounts.
use std::{error::Error, fs, path::Path, sync::Arc};

use apfuse_fs::{Container, Device, FileDevice, Volume, partition::Gpt};

pub fn scan(disk: &Path, check_allocation: bool) -> Result<(), Box<dyn Error>> {
    let mut found = false;
    let mut errors = Vec::new();
    let mut visit = |label: String, device: Arc<dyn Device>, declared_apfs: bool| match inspect(
        &label,
        device,
        check_allocation,
    ) {
        Ok(false) if declared_apfs => errors.push(format!(
            "{label}: GPT declares APFS but the container signature is missing"
        )),
        Ok(is_apfs) => found |= is_apfs,
        Err(e) => errors.push(format!("{label}: {e}")),
    };
    if fs::metadata(disk)?.is_file() {
        let file = Arc::new(FileDevice::open(disk, true)?);
        if let Some(map) = Gpt::read_image(file.clone())? {
            println!("{}  GPT  sector size {}", disk.display(), map.sector_size());
            if let Some(reason) = map.warning() {
                eprintln!("apfuse: {}: {reason}", disk.display());
            }
            for p in map.partitions() {
                let label = format!(
                    "{} partition={} offset={} bytes={}",
                    disk.display(),
                    p.number,
                    p.offset,
                    p.length
                );
                visit(label, map.open_partition(p.number)?, p.declares_apfs());
            }
        } else {
            visit(disk.display().to_string(), file, false);
        }
    } else {
        #[cfg(target_os = "linux")]
        scan_linux_disk(disk, &mut visit)?;
        #[cfg(not(target_os = "linux"))]
        return Err("block-device inventory requires Linux; provide a regular image".into());
    }
    if !errors.is_empty() {
        return Err(errors.join("\n").into());
    }
    if !found {
        return Err("no APFS containers found".into());
    }
    Ok(())
}

fn inspect(
    label: &str,
    device: Arc<dyn Device>,
    check_allocation: bool,
) -> Result<bool, Box<dyn Error>> {
    let mut magic = [0; 4];
    if device.size().is_some_and(|s| s < 36) {
        return Ok(false);
    }
    device.read_at(32, &mut magic)?;
    if &magic != b"NXSB" {
        return Ok(false);
    }
    let cx = Container::open(device)?;
    println!(
        "{label}  container {}  xid {}",
        super::fmt_uuid(&cx.superblock().uuid),
        cx.xid()
    );
    let allocation =
        check_allocation.then(|| apfuse_fs::allocator::Allocator::check_allocation(&cx));
    if let Some(Ok(chunks)) = allocation {
        println!("  allocation maps verified: {chunks} chunks");
    }
    for (slot, _) in cx.volume_slots() {
        let sb =
            Volume::superblock_in_slot(&cx, slot).map_err(|e| format!("volume {slot}: {e}"))?;
        println!(
            "  volume={slot}  uuid={}  {:?}  {}  {}",
            super::fmt_uuid(&sb.vol_uuid),
            String::from_utf8_lossy(sb.name()),
            sb.role().label(),
            if sb.is_case_insensitive() {
                "case-insensitive"
            } else {
                "case-sensitive"
            }
        );
    }
    allocation.transpose()?;
    Ok(true)
}

#[cfg(target_os = "linux")]
fn scan_linux_disk(
    disk: &Path,
    visit: &mut impl FnMut(String, Arc<dyn Device>, bool),
) -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::{io, path::PathBuf};
    if !fs::metadata(disk)?.file_type().is_block_device() {
        return Err("expected a disk or regular image".into());
    }
    let file = Arc::new(FileDevice::open(disk, true)?);
    let meta = file.metadata()?;
    if !meta.file_type().is_block_device() {
        return Err("disk node changed".into());
    }
    let sys = PathBuf::from(format!(
        "/sys/dev/block/{}:{}",
        libc::major(meta.rdev()),
        libc::minor(meta.rdev())
    ));
    if sys.join("partition").try_exists()? {
        visit(disk.display().to_string(), file, false);
        return Ok(());
    }
    let bs = fs::read_to_string(sys.join("queue/logical_block_size"))?
        .trim()
        .parse()?;
    let map = Gpt::read_disk(file.clone(), bs)?;
    let mut parts = Vec::new();
    for entry in fs::read_dir(&sys)? {
        let entry = entry?;
        let path = entry.path();
        let number = match fs::read_to_string(path.join("partition")) {
            Ok(n) => n.trim().parse::<u32>()?,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let bytes = |field| -> Result<u64, Box<dyn Error>> {
            fs::read_to_string(path.join(field))?
                .trim()
                .parse::<u64>()?
                .checked_mul(512)
                .ok_or_else(|| "kernel partition size overflow".into())
        };
        parts.push((
            number,
            bytes("start")?,
            bytes("size")?,
            path,
            Path::new("/dev").join(entry.file_name()),
        ));
    }
    parts.sort_by_key(|p| p.0);
    if let Some(map) = &map {
        if let Some(reason) = map.warning() {
            eprintln!("apfuse: {}: {reason}", disk.display());
        }
        if !map
            .partitions()
            .iter()
            .map(|p| (p.number, p.offset, p.length))
            .eq(parts.iter().map(|p| (p.0, p.1, p.2)))
        {
            return Err("on-disk GPT and kernel partition extents disagree".into());
        }
        println!(
            "{}  GPT  sector size {bs}  verified {} kernel partition extents",
            disk.display(),
            parts.len()
        );
    }
    if parts.is_empty() {
        visit(disk.display().to_string(), file, false);
    }
    for (index, (_, _, size, sys_part, path)) in parts.into_iter().enumerate() {
        let device = Arc::new(FileDevice::open(&path, true)?);
        let meta = device.metadata()?;
        let expected = fs::read_to_string(sys_part.join("dev"))?;
        let actual = format!("{}:{}", libc::major(meta.rdev()), libc::minor(meta.rdev()));
        if !meta.file_type().is_block_device()
            || actual != expected.trim()
            || device.size() != Some(size)
        {
            return Err(format!("{} changed during inventory", path.display()).into());
        }
        let declared_apfs = map
            .as_ref()
            .is_some_and(|m| m.partitions()[index].declares_apfs());
        visit(path.display().to_string(), device, declared_apfs);
    }
    Ok(())
}
