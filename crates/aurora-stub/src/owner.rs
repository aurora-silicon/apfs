// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The Mac owner, as `aurora-stub policy` needs them: which user of the
//! macOS install proves ownership, and that user's two keybag records.
//!
//! The records are read by the apfs kernel module (`APFS_IOC_OWNER_RECORDS`)
//! on a read-only mount of the macOS container's Preboot volume: only the
//! Secure Enclave and the storage controller can read the keybags they sit
//! in. They come back still wrapped; neither is any use without the enclave
//! and the owner's password.

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::Path;
use std::sync::Arc;

use apfuse_core::volume::VolumeRole;
use apfuse_fs::{Container, FileDevice, Volume};

use crate::error::{Error, Result, refuse};
use crate::stub::{parse_uuid, uuid_text};

/// `_IOWR('A', 4, struct apfs_ioctl_owner_records)`.
const APFS_IOC_OWNER_RECORDS: u32 = 0xC050_4104;
const RECORD_MAX: usize = 4096;

/// The macOS Data volume of the container at `path` and its volume group,
/// read without writing anything (the container may be mounted).
pub fn macos_data_volume(path: &Path) -> Result<([u8; 16], [u8; 16])> {
    let dev = Arc::new(FileDevice::open(path, true)?);
    let cx = Container::open(dev)?;
    let mut found = Vec::new();
    for (_, oid) in cx.volume_slots() {
        let sb = Volume::superblock_of(&cx, oid, cx.xid())?;
        if sb.role() == VolumeRole::DATA
            && let Some(group) = sb.group_id()
        {
            found.push((sb.vol_uuid, *group));
        }
    }
    match found.as_slice() {
        [one] => Ok(*one),
        [] => refuse!(
            "{} holds no grouped Data volume: not a macOS container",
            path.display()
        ),
        _ => refuse!(
            "{} holds more than one macOS install; not supported",
            path.display()
        ),
    }
}

/// The users the macOS install lists as able to unlock it, from
/// `<group>/var/db/CryptoUserInfo.plist` on its Preboot volume mounted at
/// `preboot`: the plist's keys are user UUIDs.
pub fn owner_candidates(preboot: &Path, group: &[u8; 16]) -> Result<Vec<[u8; 16]>> {
    let file = preboot
        .join(uuid_text(group))
        .join("var/db/CryptoUserInfo.plist");
    let bytes = std::fs::read(&file).map_err(|e| {
        Error::Refused(format!(
            "{}: {e}; name the owner with --owner",
            file.display()
        ))
    })?;
    Ok(uuids_in(&bytes))
}

/// Every UUID written out as text in `bytes`, once each, in order: the keys of
/// an XML or a binary property list alike.
fn uuids_in(bytes: &[u8]) -> Vec<[u8; 16]> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for w in bytes.windows(36) {
        let shape = w.iter().enumerate().all(|(i, &b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        });
        if let Some(u) = shape
            .then(|| core::str::from_utf8(w).ok().and_then(parse_uuid))
            .flatten()
            && seen.insert(u)
        {
            out.push(u);
        }
    }
    out
}

/// The owner's unlock record and their volume's wrapped key, from the apfs
/// module through the Preboot volume mounted (read only) at `preboot`.
pub fn records(
    preboot: &Path,
    volume: &[u8; 16],
    group: &[u8; 16],
    user: &[u8; 16],
) -> Result<(Vec<u8>, Vec<u8>)> {
    let dir = File::open(preboot)?;
    let mut unlock = vec![0u8; RECORD_MAX];
    let mut key = vec![0u8; RECORD_MAX];
    let mut arg = [0u8; 80];
    arg[0..16].copy_from_slice(volume);
    arg[16..32].copy_from_slice(group);
    arg[32..48].copy_from_slice(user);
    arg[56..60].copy_from_slice(&(RECORD_MAX as u32).to_le_bytes());
    arg[60..64].copy_from_slice(&(RECORD_MAX as u32).to_le_bytes());
    arg[64..72].copy_from_slice(&(unlock.as_mut_ptr() as u64).to_le_bytes());
    arg[72..80].copy_from_slice(&(key.as_mut_ptr() as u64).to_le_bytes());
    // SAFETY: `arg` is the 80-byte argument the request number encodes; its
    // two pointers are to buffers of the lengths beside them, live for the
    // call.
    let rc = unsafe {
        libc::ioctl(
            dir.as_raw_fd(),
            APFS_IOC_OWNER_RECORDS as _,
            arg.as_mut_ptr(),
        )
    };
    if rc < 0 {
        let e = std::io::Error::last_os_error();
        return Err(match e.raw_os_error() {
            Some(libc::ENOKEY) => {
                Error::Refused("that user has no record on the macOS volume".into())
            }
            Some(libc::ENOTTY) => Error::Refused(format!(
                "{} is not an apfs mount from a module with owner records",
                preboot.display()
            )),
            _ => Error::Io(e),
        });
    }
    let len = |at: usize| u32::from_le_bytes(arg[at..at + 4].try_into().unwrap()) as usize;
    unlock.truncate(len(56).min(RECORD_MAX));
    key.truncate(len(60).min(RECORD_MAX));
    Ok((unlock, key))
}

/// The password from file descriptor `fd` (never from the command line): its
/// bytes up to the first newline.
pub fn password_from_fd(fd: i32) -> Result<Vec<u8>> {
    if fd < 0 {
        refuse!("--password-fd needs a descriptor");
    }
    // SAFETY: the caller hands over `fd` for this read; it is closed when the
    // file drops.
    let mut f = unsafe { File::from_raw_fd(fd) };
    let mut raw = Vec::new();
    f.read_to_end(&mut raw)?;
    let end = raw.iter().position(|&b| b == b'\n').unwrap_or(raw.len());
    let password = raw[..end].to_vec();
    wipe(&mut raw);
    if password.is_empty() {
        refuse!("the password read from --password-fd is empty");
    }
    Ok(password)
}

/// Overwrite `bytes` in place, in a way the compiler keeps.
pub fn wipe(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: `b` is a valid, uniquely borrowed byte.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuids_are_found_in_either_plist_form() {
        let a = "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9";
        let b = "11111111-2222-3333-4444-555555555555";
        let xml = format!("<dict><key>{a}</key><dict/><key>{b}</key><dict/><key>{a}</key></dict>");
        let got = uuids_in(xml.as_bytes());
        assert_eq!(got, [parse_uuid(a).unwrap(), parse_uuid(b).unwrap()]);
        // A binary plist keeps the key as ASCII between other bytes.
        let mut bin = b"bplist00\xd1\x01\x02\x5f\x10\x24".to_vec();
        bin.extend_from_slice(b.as_bytes());
        bin.extend_from_slice(&[0x08, 0x0b]);
        assert_eq!(uuids_in(&bin), [parse_uuid(b).unwrap()]);
        assert!(uuids_in(b"0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F").is_empty());
    }

    #[test]
    fn the_password_is_read_to_the_first_newline() {
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe() returns.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: the write end is ours to write and close.
        unsafe {
            libc::write(fds[1], b"secret\nrest".as_ptr().cast(), 11);
            libc::close(fds[1]);
        }
        assert_eq!(password_from_fd(fds[0]).unwrap(), b"secret");
        assert!(password_from_fd(-1).is_err());
    }
}
