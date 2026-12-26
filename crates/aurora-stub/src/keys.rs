//! The Secure Enclave steps of an encrypted Data volume, through the APFS
//! module's `/dev/apfs-keys` (`kmod/apfs_uapi.h`).
//!
//! A Data volume on Apple-silicon storage is encrypted even without
//! FileVault, under keys only the enclave and the storage controller hold.
//! The module makes those keys and ciphers whole blocks through them; every
//! APFS structure is built here, by the engine.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::Arc;

use crate::Error;

pub const DEVICE: &str = "/dev/apfs-keys";

pub const KIND_VOLUME: u32 = 1;
pub const KIND_MEDIA: u32 = 2;
/// Room for a key in the requests: a volume key record or a media key.
pub const KEY_MAX: usize = 528;
/// The wrapped media key, as a media keybag keeps it.
pub const MEDIA_KEY_LEN: usize = 40;
/// The most one read or write moves.
const IO_MAX: usize = 1 << 20;
/// The unit the controller ciphers, numbered by its block.
const BLOCK: usize = 4096;

const NEW_LEN: usize = 8 + 16 + KEY_MAX;
const IO_LEN: usize = 64;

const fn ioc(dir: u32, nr: u32, size: usize) -> u32 {
    (dir << 30) | ((size as u32) << 16) | ((b'A' as u32) << 8) | nr
}
const NEW: u32 = ioc(3, 0x20, NEW_LEN);
const RETIRE: u32 = ioc(1, 0x21, NEW_LEN);
const READ: u32 = ioc(1, 0x22, IO_LEN);
const WRITE: u32 = ioc(1, 0x23, IO_LEN);

/// `struct apfs_ioctl_keys_new`.
fn new_arg(kind: u32, len: u32, uuid: &[u8; 16], key: &[u8]) -> Vec<u8> {
    let mut a = vec![0u8; NEW_LEN];
    a[0..4].copy_from_slice(&kind.to_le_bytes());
    a[4..8].copy_from_slice(&len.to_le_bytes());
    a[8..24].copy_from_slice(uuid);
    a[24..24 + key.len()].copy_from_slice(key);
    a
}

/// `struct apfs_ioctl_keys_io`.
fn io_arg(fd: RawFd, kind: u32, key: &[u8], uuid: &[u8; 16], offset: u64, buf: &[u8]) -> [u8; IO_LEN] {
    let mut a = [0u8; IO_LEN];
    a[0..4].copy_from_slice(&fd.to_le_bytes());
    a[4..8].copy_from_slice(&kind.to_le_bytes());
    a[8..12].copy_from_slice(&(key.len() as u32).to_le_bytes());
    a[16..32].copy_from_slice(uuid);
    a[32..40].copy_from_slice(&(key.as_ptr() as u64).to_le_bytes());
    a[40..48].copy_from_slice(&offset.to_le_bytes());
    a[48..56].copy_from_slice(&(buf.len() as u64).to_le_bytes());
    a[56..64].copy_from_slice(&(buf.as_ptr() as u64).to_le_bytes());
    a
}

#[derive(Clone)]
pub struct Keys {
    file: Arc<File>,
}

impl Keys {
    /// The module's key device, or `None` when this kernel has none.
    pub fn open() -> Result<Option<Keys>, Error> {
        Self::open_path(Path::new(DEVICE))
    }

    pub fn open_path(path: &Path) -> Result<Option<Keys>, Error> {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC)
            .open(path)
        {
            Ok(file) => Ok(Some(Keys { file: Arc::new(file) })),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn ioctl(&self, cmd: u32, arg: *mut u8) -> io::Result<()> {
        // SAFETY: `arg` points to the argument structure `cmd` names, laid out
        // as kmod/apfs_uapi.h has it, and the pointers inside it name buffers
        // that outlive the call.
        let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), cmd as _, arg) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// A key for the new volume `uuid`, with no FileVault user: the record its
    /// container keybag keeps. Retire it if the volume is not made after all.
    pub fn new_volume_key(&self, uuid: &[u8; 16]) -> Result<Vec<u8>, Error> {
        let mut arg = new_arg(KIND_VOLUME, 0, uuid, &[]);
        self.ioctl(NEW, arg.as_mut_ptr())?;
        let len = u32::from_le_bytes(arg[4..8].try_into().unwrap()) as usize;
        if len == 0 || len > KEY_MAX {
            return Err(Error::Verify("the enclave's volume key record did not check out".into()));
        }
        Ok(arg[24..24 + len].to_vec())
    }

    /// The media key of the new container `uuid`, wrapped.
    pub fn new_media_key(&self, uuid: &[u8; 16]) -> Result<[u8; MEDIA_KEY_LEN], Error> {
        let mut arg = new_arg(KIND_MEDIA, 0, uuid, &[]);
        self.ioctl(NEW, arg.as_mut_ptr())?;
        if u32::from_le_bytes(arg[4..8].try_into().unwrap()) as usize != MEDIA_KEY_LEN {
            return Err(Error::Verify("the enclave's media key did not check out".into()));
        }
        Ok(arg[24..24 + MEDIA_KEY_LEN].try_into().unwrap())
    }

    /// Retire the key `record` of volume `uuid` (kept under `uuid` in its
    /// container keybag). The kernel refuses a mounted volume's key, and one
    /// the enclave no longer knows.
    pub fn retire_volume_key(&self, uuid: &[u8; 16], record: &[u8]) -> Result<(), Error> {
        if record.is_empty() || record.len() > KEY_MAX {
            return Err(Error::Usage("volume key record length out of range".into()));
        }
        let mut arg = new_arg(KIND_VOLUME, record.len() as u32, uuid, record);
        self.ioctl(RETIRE, arg.as_mut_ptr())?;
        Ok(())
    }
}

/// Whole blocks of the device held by `fd` (opened with `O_EXCL`), through
/// one key: a container's media key, or a volume's key.
pub struct KeyedBlocks {
    keys: Keys,
    fd: RawFd,
    kind: u32,
    key: Vec<u8>,
    uuid: [u8; 16],
}

impl KeyedBlocks {
    pub fn media(keys: &Keys, fd: RawFd, wrapped: &[u8]) -> Self {
        KeyedBlocks {
            keys: keys.clone(),
            fd,
            kind: KIND_MEDIA,
            key: wrapped.to_vec(),
            uuid: [0; 16],
        }
    }

    pub fn volume(keys: &Keys, fd: RawFd, uuid: [u8; 16], record: &[u8]) -> Self {
        KeyedBlocks {
            keys: keys.clone(),
            fd,
            kind: KIND_VOLUME,
            key: record.to_vec(),
            uuid,
        }
    }

    fn io(&self, write: bool, first: u64, buf: &[u8]) -> io::Result<()> {
        if !buf.len().is_multiple_of(BLOCK) {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        }
        for (i, chunk) in buf.chunks(IO_MAX).enumerate() {
            let offset = (first * BLOCK as u64)
                .checked_add((i * IO_MAX) as u64)
                .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
            let mut arg = io_arg(self.fd, self.kind, &self.key, &self.uuid, offset, chunk);
            self.keys.ioctl(if write { WRITE } else { READ }, arg.as_mut_ptr())?;
        }
        Ok(())
    }
}

impl apfuse_fs::device::KeyedIo for KeyedBlocks {
    fn read_block(&self, paddr: u64, block_size: usize, buf: &mut [u8]) -> io::Result<()> {
        if block_size != BLOCK {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "keys cipher 4 KiB blocks"));
        }
        // The kernel writes the plain bytes into `buf` through the pointer.
        self.io(false, paddr, buf)
    }

    fn writes(&self) -> bool {
        true
    }

    fn write_volume_blocks(&self, paddr: u64, tweak: u64, buf: &[u8]) -> io::Result<()> {
        if paddr != tweak {
            return Err(io::Error::new(io::ErrorKind::Unsupported, "a tweak other than the block"));
        }
        self.io(true, paddr, buf)
    }
}

/// Where `create` gets the keys of an encrypted Data volume and ciphers
/// blocks through them: the key device on one held block device
/// ([`KeysOn`]), or a stand-in in tests.
pub trait KeySource {
    fn new_volume_key(&self, uuid: &[u8; 16]) -> Result<Vec<u8>, Error>;
    fn new_media_key(&self, uuid: &[u8; 16]) -> Result<[u8; MEDIA_KEY_LEN], Error>;
    fn retire_volume_key(&self, uuid: &[u8; 16], record: &[u8]) -> Result<(), Error>;
    /// Blocks through the container media key `wrapped`.
    fn media_io<'a>(&'a self, wrapped: &[u8]) -> Box<dyn apfuse_fs::device::KeyedIo + 'a>;
    /// Blocks through the key `record` of volume `uuid`.
    fn volume_io(
        &self,
        uuid: [u8; 16],
        record: &[u8],
    ) -> Arc<dyn apfuse_fs::device::KeyedIo>;
}

/// The key device, ciphering blocks of the device held by `fd`.
pub struct KeysOn<'a> {
    pub keys: &'a Keys,
    pub fd: RawFd,
}

impl KeySource for KeysOn<'_> {
    fn new_volume_key(&self, uuid: &[u8; 16]) -> Result<Vec<u8>, Error> {
        self.keys.new_volume_key(uuid)
    }
    fn new_media_key(&self, uuid: &[u8; 16]) -> Result<[u8; MEDIA_KEY_LEN], Error> {
        self.keys.new_media_key(uuid)
    }
    fn retire_volume_key(&self, uuid: &[u8; 16], record: &[u8]) -> Result<(), Error> {
        self.keys.retire_volume_key(uuid, record)
    }
    fn media_io<'a>(&'a self, wrapped: &[u8]) -> Box<dyn apfuse_fs::device::KeyedIo + 'a> {
        Box::new(KeyedBlocks::media(self.keys, self.fd, wrapped))
    }
    fn volume_io(
        &self,
        uuid: [u8; 16],
        record: &[u8],
    ) -> Arc<dyn apfuse_fs::device::KeyedIo> {
        Arc::new(KeyedBlocks::volume(self.keys, self.fd, uuid, record))
    }
}

/// `key_os_version` of a build such as `26B123`: major, letter, number.
pub fn key_os_version(build: &str) -> Option<u32> {
    let letter = build.find(|c: char| c.is_ascii_uppercase())?;
    let major: u32 = build[..letter].parse().ok()?;
    let rest = &build[letter + 1..];
    let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    let number: u32 = rest[..digits].parse().ok()?;
    if major > 0xff || number > 0xffff {
        return None;
    }
    Some(major << 24 | (build.as_bytes()[letter] as u32) << 16 | number)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ioctl_numbers_match_the_uapi() {
        assert_eq!(NEW_LEN, 552);
        assert_eq!(NEW, 0xC228_4120);
        assert_eq!(RETIRE, 0x4228_4121);
        assert_eq!(READ, 0x4040_4122);
        assert_eq!(WRITE, 0x4040_4123);
    }

    #[test]
    fn io_argument_layout() {
        let key = [7u8; 40];
        let buf = vec![0u8; 8192];
        let a = io_arg(5, KIND_MEDIA, &key, &[9; 16], 0x3000, &buf);
        assert_eq!(&a[0..4], &5i32.to_le_bytes());
        assert_eq!(&a[4..8], &2u32.to_le_bytes());
        assert_eq!(&a[8..12], &40u32.to_le_bytes());
        assert_eq!(&a[12..16], &[0; 4]);
        assert_eq!(&a[16..32], &[9; 16]);
        assert_eq!(&a[40..48], &0x3000u64.to_le_bytes());
        assert_eq!(&a[48..56], &8192u64.to_le_bytes());
    }

    #[test]
    fn key_os_version_of_builds() {
        // The value macOS wrote for a volume it made under 26A428.
        assert_eq!(key_os_version("26A428"), Some(0x1a41_01ac));
        assert_eq!(key_os_version("26B123"), Some(0x1a42_007b));
        assert_eq!(key_os_version("25F80a"), Some(0x1946_0050));
        assert_eq!(key_os_version("garbage"), None);
    }

    #[test]
    fn no_device_is_none() {
        assert!(Keys::open_path(Path::new("/nonexistent/apfs-keys")).unwrap().is_none());
    }
}
