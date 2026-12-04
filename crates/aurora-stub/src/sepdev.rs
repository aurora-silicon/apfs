// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The kernel's `/dev/sep-pnon`: the [`Transport`] the boot-policy requests
//! go through, and the owner proof they need.
//!
//! The device (apple-sep, root only, one open file at a time) takes one
//! request per ioctl and returns the enclave's whole reply. It refuses any
//! operation the client does not build, and the commit unless this file
//! opened the transaction and signed a policy in it. Closing the file resets
//! a transaction left open and deletes the owner context.
//!
//! The owner proof hands the owner's password and their two keybag records
//! to the kernel, which has the enclave check the password. The context the
//! enclave then gives is kept in the kernel; requests carry
//! [`OWNER_MARKER`](crate::bootpolicy::OWNER_MARKER) where it goes.

use std::fs::{File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use crate::Error;
use crate::bootpolicy::{REPLY_MAX, Transport};

pub const DEVICE: &str = "/dev/sep-pnon";

/// `_IOWR('P', 1, 32)`: one request and its reply.
const XFER: u32 = 0xC020_5001;
/// `_IOWR('P', 2, 48)`: the owner proof.
const OWNER: u32 = 0xC030_5002;

const PASSWORD_MAX: usize = 256;
const RECORD_MAX: usize = 0x1000;

/// The device's argument for [`XFER`]: request and reply buffers, their
/// lengths; the kernel writes the outcome's kind and a length or status
/// after them.
fn xfer_arg(request: &[u8], reply: &mut [u8]) -> [u8; 32] {
    let mut a = [0u8; 32];
    a[0..8].copy_from_slice(&(request.as_ptr() as u64).to_le_bytes());
    a[8..16].copy_from_slice(&(reply.as_mut_ptr() as u64).to_le_bytes());
    a[16..20].copy_from_slice(&(request.len() as u32).to_le_bytes());
    a[20..24].copy_from_slice(&(reply.len() as u32).to_le_bytes());
    a
}

/// What the kernel reported for one request: the reply's length, or why
/// there is none.
fn xfer_outcome(arg: &[u8; 32]) -> Result<usize, Error> {
    let word = |at: usize| u32::from_le_bytes(arg[at..at + 4].try_into().unwrap());
    match (word(24), word(28)) {
        (0, len) => Ok(len as usize),
        (1, status) => Err(Error::Refused(format!(
            "the enclave refused the request (status {status})"
        ))),
        (2, _) => Err(Error::Verify(
            "the enclave did not answer; read the nonces back before anything else".into(),
        )),
        _ => Err(Error::Verify(
            "the enclave's answer did not check out".into(),
        )),
    }
}

/// The device's argument for [`OWNER`]: three buffers, their lengths and
/// the owner's uid; the enclave's status comes back at +40.
fn owner_arg(password: &[u8], unlock: &[u8], volume: &[u8], uid: u32) -> [u8; 48] {
    let mut a = [0u8; 48];
    a[0..8].copy_from_slice(&(password.as_ptr() as u64).to_le_bytes());
    a[8..16].copy_from_slice(&(unlock.as_ptr() as u64).to_le_bytes());
    a[16..24].copy_from_slice(&(volume.as_ptr() as u64).to_le_bytes());
    a[24..28].copy_from_slice(&(password.len() as u32).to_le_bytes());
    a[28..32].copy_from_slice(&(unlock.len() as u32).to_le_bytes());
    a[32..36].copy_from_slice(&(volume.len() as u32).to_le_bytes());
    a[36..40].copy_from_slice(&uid.to_le_bytes());
    a
}

/// An open `/dev/sep-pnon`.
pub struct SepPnon {
    file: File,
}

impl SepPnon {
    pub fn open() -> Result<SepPnon, Error> {
        Self::open_path(Path::new(DEVICE))
    }

    pub fn open_path(path: &Path) -> Result<SepPnon, Error> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(path)?;
        Ok(SepPnon { file })
    }

    fn ioctl(&self, cmd: u32, arg: *mut u8) -> Result<(), Error> {
        // SAFETY: `arg` points at a live buffer of the size `cmd` encodes,
        // and every pointer inside it at a live buffer of the length beside
        // it, for the duration of the call; the kernel writes only within
        // them.
        let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), cmd as _, arg) };
        if rc < 0 {
            return Err(Error::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    /// Proves to the enclave that the caller knows the password of the
    /// owner whose keybag records (`unlock`, the user's unlock record, and
    /// `volume`, the volume key record) are given. `Ok(0)` when it accepted
    /// it; a refusal is the enclave's status. Each refusal counts against
    /// that user in the enclave.
    pub fn owner_proof(
        &self,
        password: &[u8],
        unlock: &[u8],
        volume: &[u8],
        uid: u32,
    ) -> Result<i32, Error> {
        if password.is_empty() || password.len() > PASSWORD_MAX {
            return Err(Error::Usage("password length out of range".into()));
        }
        if unlock.is_empty()
            || unlock.len() > RECORD_MAX
            || volume.is_empty()
            || volume.len() > RECORD_MAX
        {
            return Err(Error::Usage("keybag record length out of range".into()));
        }
        let mut arg = owner_arg(password, unlock, volume, uid);
        self.ioctl(OWNER, arg.as_mut_ptr())?;
        Ok(i32::from_le_bytes(arg[40..44].try_into().unwrap()))
    }
}

impl Transport for SepPnon {
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, Error> {
        let mut reply = vec![0u8; REPLY_MAX];
        let mut arg = xfer_arg(request, &mut reply);
        self.ioctl(XFER, arg.as_mut_ptr())?;
        let len = xfer_outcome(&arg)?;
        if len > reply.len() {
            return Err(Error::Verify("reply longer than its buffer".into()));
        }
        reply.truncate(len);
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xfer_argument_layout() {
        let req = [1u8; 40];
        let mut rep = vec![0u8; REPLY_MAX];
        let a = xfer_arg(&req, &mut rep);
        assert_eq!(
            u64::from_le_bytes(a[0..8].try_into().unwrap()),
            req.as_ptr() as u64
        );
        assert_eq!(
            u64::from_le_bytes(a[8..16].try_into().unwrap()),
            rep.as_ptr() as u64
        );
        assert_eq!(&a[16..24], &[40, 0, 0, 0, 0x00, 0x40, 0x01, 0x00]);
        assert_eq!(&a[24..], &[0; 8]);
    }

    fn outcome(kind: u32, word: u32) -> Result<usize, Error> {
        let mut a = [0u8; 32];
        a[24..28].copy_from_slice(&kind.to_le_bytes());
        a[28..32].copy_from_slice(&word.to_le_bytes());
        xfer_outcome(&a)
    }

    #[test]
    fn outcomes() {
        assert_eq!(outcome(0, 80).unwrap(), 80);
        assert!(matches!(outcome(1, 5), Err(Error::Refused(_))));
        assert!(
            matches!(outcome(2, 0), Err(Error::Verify(m)) if m.contains("read the nonces back"))
        );
        assert!(matches!(outcome(3, 0), Err(Error::Verify(_))));
    }

    #[test]
    fn owner_argument_layout() {
        let (p, u, v) = (b"pw".to_vec(), vec![7u8; 161], vec![8u8; 430]);
        let a = owner_arg(&p, &u, &v, 501);
        assert_eq!(
            u64::from_le_bytes(a[16..24].try_into().unwrap()),
            v.as_ptr() as u64
        );
        assert_eq!(
            &a[24..44],
            &[
                2, 0, 0, 0, 161, 0, 0, 0, 0xae, 1, 0, 0, 0xf5, 1, 0, 0, 0, 0, 0, 0
            ]
        );
    }

    #[test]
    fn owner_proof_lengths_are_checked_before_the_kernel() {
        // /dev/null takes no ioctl; these must be refused before one is made.
        let dev = SepPnon::open_path(Path::new("/dev/null")).unwrap();
        let rec = [1u8; 16];
        assert!(matches!(
            dev.owner_proof(b"", &rec, &rec, 501),
            Err(Error::Usage(_))
        ));
        assert!(matches!(
            dev.owner_proof(&[1; 257], &rec, &rec, 501),
            Err(Error::Usage(_))
        ));
        assert!(matches!(
            dev.owner_proof(b"pw", &[], &rec, 501),
            Err(Error::Usage(_))
        ));
        assert!(matches!(
            dev.owner_proof(b"pw", &rec, &[1; 0x1001], 501),
            Err(Error::Usage(_))
        ));
        // Lengths in range reach the ioctl, which /dev/null refuses.
        assert!(matches!(
            dev.owner_proof(b"pw", &rec, &rec, 501),
            Err(Error::Io(_))
        ));
    }

    #[test]
    fn the_device_is_sep_pnon() {
        assert_eq!(DEVICE, "/dev/sep-pnon");
        // Absent on a build host; present only on a Mac with the driver.
        if !Path::new(DEVICE).exists() {
            assert!(SepPnon::open().is_err());
        }
    }

    #[test]
    fn a_missing_device_is_an_io_error() {
        assert!(matches!(
            SepPnon::open_path(Path::new("/nonexistent/sep-pnon")),
            Err(Error::Io(_))
        ));
    }
}
