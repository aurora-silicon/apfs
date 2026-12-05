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
    let (ulen, klen) = validate_record_lengths(len(56), len(60))?;
    unlock.truncate(ulen);
    key.truncate(klen);
    Ok((unlock, key))
}

fn validate_record_lengths(ulen: usize, klen: usize) -> Result<(usize, usize)> {
    if ulen == 0 || ulen > RECORD_MAX {
        return Err(Error::Verify(format!(
            "invalid unlock record length {ulen} (expected 1..={RECORD_MAX})"
        )));
    }
    if klen == 0 || klen > RECORD_MAX {
        return Err(Error::Verify(format!(
            "invalid volume key record length {klen} (expected 1..={RECORD_MAX})"
        )));
    }
    Ok((ulen, klen))
}

/// Sensitive bytes zeroized across their full allocation capacity on drop.
pub struct SecretBytes(Vec<u8>);

impl SecretBytes {
    pub fn empty() -> Self {
        Self(Vec::new())
    }
}

impl core::ops::Deref for SecretBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for SecretBytes {
    fn drop(&mut self) {
        let cap = self.0.capacity();
        let ptr = self.0.as_mut_ptr();
        for i in 0..cap {
            // SAFETY: `ptr` is valid for `cap` bytes owned exclusively by `self.0`.
            unsafe { core::ptr::write_volatile(ptr.add(i), 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.0.clear();
    }
}

/// Maximum password length accepted by the SEP enclave (`sepdev::PASSWORD_MAX`).
const PASSWORD_MAX: usize = 256;

fn extract_password_line(mut raw: SecretBytes) -> Result<SecretBytes> {
    let end = raw.0.iter().position(|&b| b == b'\n').unwrap_or(raw.0.len());
    if end == 0 {
        refuse!("the password read from --password-fd is empty");
    }
    if end > PASSWORD_MAX {
        refuse!("the password read from --password-fd exceeds {PASSWORD_MAX} bytes");
    }
    raw.0.truncate(end);
    Ok(raw)
}

/// The password from file descriptor `fd` (never from the command line): its
/// bytes up to the first newline.
pub fn password_from_fd(fd: i32) -> Result<SecretBytes> {
    if fd < 0 {
        refuse!("--password-fd needs a descriptor");
    }
    // SAFETY: the caller hands over `fd` for this read; it is closed when the
    // file drops.
    let f = unsafe { File::from_raw_fd(fd) };
    // Pre-allocate to avoid reallocating secret bytes onto abandoned heap buffers;
    // read at most PASSWORD_MAX + 2 bytes so we can detect overlong passwords
    // without unbounded allocation.
    let mut raw = SecretBytes(Vec::with_capacity(PASSWORD_MAX + 2));
    f.take((PASSWORD_MAX + 2) as u64).read_to_end(&mut raw.0)?;
    extract_password_line(raw)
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
        assert_eq!(&*password_from_fd(fds[0]).unwrap(), b"secret");
        assert!(password_from_fd(-1).is_err());
    }

    #[test]
    fn rejects_invalid_record_lengths_and_oversized_passwords() {
        assert_eq!(validate_record_lengths(1, RECORD_MAX).unwrap(), (1, RECORD_MAX));
        assert!(validate_record_lengths(0, 16).is_err());
        assert!(validate_record_lengths(16, 0).is_err());
        assert!(validate_record_lengths(RECORD_MAX + 1, 16).is_err());
        assert!(validate_record_lengths(16, RECORD_MAX + 1).is_err());

        assert!(extract_password_line(SecretBytes(vec![b'a'; PASSWORD_MAX])).is_ok());
        assert!(extract_password_line(SecretBytes(vec![b'a'; PASSWORD_MAX + 1])).is_err());
        assert!(extract_password_line(SecretBytes(b"\nsecret".to_vec())).is_err());
    }
}
