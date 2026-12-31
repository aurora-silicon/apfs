// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Backing store abstraction.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use crate::io;

#[derive(Clone, Copy, Debug)]
pub struct HardwareLocation {
    pub namespace: u32,
    pub byte_offset: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct FileCrypto<'a> {
    pub crypto_id: u64,
    pub protection_class: u32,
    pub wrapped_ekwk: &'a [u8],
    pub wrapped_ek: &'a [u8],
}

/// Reads and writes through keys the engine never sees: an encrypted
/// volume's, when what holds them is the Secure Enclave and the storage
/// controller, or a kernel's crypto layer. The engine says which blocks go
/// through a key and under which tweak; the holder does the ciphering.
///
/// A tweak is a block number, as APFS numbers what it encrypts. Buffers are
/// whole blocks, and a run of them is ciphered as consecutive blocks, the
/// first under the tweak given.
pub trait KeyedIo: Send + Sync {
    fn read_block(&self, paddr: u64, block_size: usize, buf: &mut [u8]) -> io::Result<()>;

    /// Whether this holder can also write through the volume's key, which
    /// is what writing the volume needs.
    fn writes(&self) -> bool {
        false
    }

    /// Write whole blocks from `paddr` through the volume's key, the first
    /// under the tweak of block `tweak`, and return once they have landed.
    fn write_volume_blocks(&self, _paddr: u64, _tweak: u64, _buf: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "writing through the volume key",
        ))
    }

    fn read_volume_block(
        &self,
        paddr: u64,
        dun: u64,
        block_size: usize,
        buf: &mut [u8],
    ) -> io::Result<()> {
        if paddr != dun {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "independent volume-key DUN",
            ));
        }
        self.read_block(paddr, block_size, buf)
    }

    fn read_file_block(
        &self,
        _crypto: FileCrypto<'_>,
        _paddr: u64,
        _dun: u64,
        _block_size: usize,
        _buf: &mut [u8],
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "per-file encryption",
        ))
    }

    /// Whether this holder can give a new file a key of its own, which
    /// writing a volume with a key for each file needs.
    fn makes_file_keys(&self) -> bool {
        false
    }

    /// A key for a new file of protection class `protection_class`, to be
    /// named `crypto_id`: the holder asks for it where the keys live (the
    /// Secure Enclave) and hands back what the crypto state record stores.
    /// Creation can still abort and reuse this ID, so a provider must not
    /// publish the generated key in an ID-indexed cache here.
    fn new_file_key(&self, _protection_class: u32, _crypto_id: u64) -> io::Result<NewFileKey> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "making file keys",
        ))
    }

    /// Write whole blocks from `paddr` through a file's own key, the first
    /// under DUN `dun`, and return once they have landed.
    fn write_file_blocks(
        &self,
        _crypto: FileCrypto<'_>,
        _paddr: u64,
        _dun: u64,
        _buf: &[u8],
    ) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "writing through a file key",
        ))
    }
}

/// What a new file key's crypto state record holds: the key twice wrapped,
/// as the Secure Enclave hands it back.
#[derive(Clone, Debug, Default)]
pub struct NewFileKey {
    pub wrapped_ekwk: Vec<u8>,
    pub wrapped_ek: Vec<u8>,
}

/// A byte-addressable device or image holding an APFS container.
pub trait Device: Send + Sync {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()>;
    fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()>;
    fn flush(&self) -> io::Result<()>;
    /// Total size in bytes, or `None` when the backing store cannot report it.
    fn size(&self) -> Option<u64>;
    fn is_read_only(&self) -> bool {
        false
    }
    fn hardware_location(&self) -> Option<HardwareLocation> {
        None
    }
    /// Write a block that has to reach stable storage after everything
    /// written before it, and before this returns: the superblock that
    /// publishes a checkpoint. A device that can order a single write that
    /// way does it in one request instead of two flushes.
    fn write_durable(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
        self.flush()?;
        self.write_at(offset, buf)?;
        self.flush()
    }
    /// Write runs of consecutive bytes, each given as its pieces in order,
    /// and return once every one has landed, in whatever order the device
    /// likes: a checkpoint's blocks, which need no order among themselves
    /// until its superblock. A device that can keep many writes in flight
    /// issues them all before waiting; this one writes a run at a time.
    fn write_gathered(&self, runs: &[(u64, &[&[u8]])]) -> io::Result<()> {
        let mut joined = Vec::new();
        for &(offset, parts) in runs {
            match parts {
                [one] => self.write_at(offset, one)?,
                _ => {
                    joined.clear();
                    for part in parts {
                        joined.extend_from_slice(part);
                    }
                    self.write_at(offset, &joined)?;
                }
            }
        }
        Ok(())
    }
    /// Whether file data is read from the device behind the engine's back,
    /// as a kernel's page cache reads it. Data the engine writes itself then
    /// has to be on the device when the operation that wrote it returns,
    /// rather than held back to go out with the checkpoint.
    fn reads_file_data_directly(&self) -> bool {
        false
    }
}

// `FileDevice` is the std backing store. A no_std build brings its own — for
// m1n1 that is a reader over the NVMe controller — and only needs the trait.
#[cfg(feature = "std")]
mod file_device {
    use super::{Device, HardwareLocation};
    use crate::io;
    use std::fs::{File, OpenOptions};
    use std::path::Path;

    /// A file or block special, read through positional I/O so that concurrent
    /// readers need no shared cursor.
    #[derive(Debug)]
    pub struct FileDevice {
        file: File,
        size: Option<u64>,
        read_only: bool,
        location: Option<HardwareLocation>,
    }

    impl FileDevice {
        pub fn open(path: impl AsRef<Path>, read_only: bool) -> io::Result<Self> {
            let mut options = OpenOptions::new();
            options.read(true).write(!read_only);
            #[cfg(target_os = "linux")]
            if !read_only {
                // For a block special this acquires a block-layer holder for
                // the lifetime of the fd, including against a kernel mount.
                use std::os::unix::fs::OpenOptionsExt;
                options.custom_flags(libc::O_EXCL);
            }
            let file = options.open(path)?;
            let metadata = file.metadata()?;
            if metadata.is_file() {
                // All volume slots share the same container allocator. Lock
                // the opened inode, so symlinks and hard links share ownership.
                if read_only {
                    file.try_lock_shared()?;
                } else {
                    file.try_lock()?;
                }
            }
            let size = if metadata.is_file() {
                Some(metadata.len())
            } else {
                block_device_size(&file)
            };
            Ok(Self {
                location: hardware_location(&file),
                file,
                size,
                read_only,
            })
        }

        /// Metadata of the opened file descriptor, including its device identity.
        pub fn metadata(&self) -> io::Result<std::fs::Metadata> {
            self.file.metadata()
        }

        #[inline]
        pub fn is_read_only(&self) -> bool {
            self.read_only
        }
    }

    #[cfg(all(test, unix))]
    mod tests {
        use super::FileDevice;
        use std::fs::{self, File};
        use std::io::ErrorKind;
        use std::time::{SystemTime, UNIX_EPOCH};

        #[test]
        fn concurrent_image_owners_share_only_read_access() {
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path =
                std::env::temp_dir().join(format!("apfs-ownership-{}-{stamp}", std::process::id()));
            File::create_new(&path).unwrap();
            let alias = path.with_extension("alias");
            fs::hard_link(&path, &alias).unwrap();

            let reader = FileDevice::open(&path, true).unwrap();
            let second = FileDevice::open(&alias, true).unwrap();
            assert_eq!(
                FileDevice::open(&alias, false).unwrap_err().kind(),
                ErrorKind::WouldBlock
            );
            drop((reader, second));

            let writer = FileDevice::open(&alias, false).unwrap();
            for read_only in [true, false] {
                assert_eq!(
                    FileDevice::open(&path, read_only).unwrap_err().kind(),
                    ErrorKind::WouldBlock
                );
            }
            drop(writer);
            FileDevice::open(&path, false).unwrap();
            fs::remove_file(alias).unwrap();
            fs::remove_file(path).unwrap();
        }
    }

    /// The descriptor, for calls on the device itself (such as the APFS
    /// module's key device, which needs the exclusive hold a writer has).
    impl std::os::fd::AsRawFd for FileDevice {
        fn as_raw_fd(&self) -> std::os::fd::RawFd {
            std::os::fd::AsRawFd::as_raw_fd(&self.file)
        }
    }

    impl Device for FileDevice {
        #[inline]
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileExt;
                self.file.read_exact_at(buf, offset)
            }
            #[cfg(not(unix))]
            {
                let _ = (offset, buf);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "positional read",
                ))
            }
        }

        #[inline]
        fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
            if self.read_only {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "read-only"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::FileExt;
                self.file.write_all_at(buf, offset)
            }
            #[cfg(not(unix))]
            {
                let _ = (offset, buf);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "positional write",
                ))
            }
        }

        fn flush(&self) -> io::Result<()> {
            if self.read_only {
                return Ok(());
            }
            self.file.sync_data()
        }

        fn size(&self) -> Option<u64> {
            self.size
        }

        fn is_read_only(&self) -> bool {
            self.read_only
        }

        fn hardware_location(&self) -> Option<HardwareLocation> {
            self.location
        }
    }

    /// Size of a block special, which reports zero length through `stat`.
    ///
    /// Knowing it lets the container reject a superblock that claims more blocks
    /// than the device holds, instead of discovering that one read at a time.
    #[cfg(target_os = "linux")]
    fn block_device_size(file: &File) -> Option<u64> {
        use std::os::fd::AsRawFd;
        // BLKGETSIZE64. The request's type is the C library's: an unsigned
        // long for glibc, an int for musl, so the number is cast to it.
        const REQ: u32 = 0x8008_1272;
        let mut bytes: u64 = 0;
        // SAFETY: the request writes exactly one u64 through the pointer.
        let rc = unsafe { libc::ioctl(file.as_raw_fd(), REQ as libc::Ioctl, &mut bytes) };
        (rc == 0 && bytes > 0).then_some(bytes)
    }

    #[cfg(target_os = "linux")]
    fn hardware_location(file: &File) -> Option<HardwareLocation> {
        use std::os::unix::fs::MetadataExt;

        let dev = file.metadata().ok()?.rdev();
        let path = std::fs::canonicalize(format!(
            "/sys/dev/block/{}:{}",
            libc::major(dev),
            libc::minor(dev)
        ))
        .ok()?;
        let sectors = std::fs::read_to_string(path.join("start"))
            .ok()?
            .trim()
            .parse::<u64>()
            .ok()?;
        let namespace = std::fs::read_to_string(path.parent()?.join("nsid"))
            .ok()?
            .trim()
            .parse::<u32>()
            .ok()?;
        Some(HardwareLocation {
            namespace,
            byte_offset: sectors.checked_mul(512)?,
        })
    }

    #[cfg(not(target_os = "linux"))]
    fn hardware_location(_file: &File) -> Option<HardwareLocation> {
        None
    }

    #[cfg(target_os = "macos")]
    fn block_device_size(file: &File) -> Option<u64> {
        use std::os::fd::AsRawFd;
        // DKIOCGETBLOCKSIZE and DKIOCGETBLOCKCOUNT
        const GET_BLOCK_SIZE: libc::c_ulong = 0x4004_6418;
        const GET_BLOCK_COUNT: libc::c_ulong = 0x4008_6419;
        let mut bs: u32 = 0;
        let mut count: u64 = 0;
        // SAFETY: each request writes exactly the pointed-to type.
        let ok = unsafe {
            libc::ioctl(file.as_raw_fd(), GET_BLOCK_SIZE, &mut bs) == 0
                && libc::ioctl(file.as_raw_fd(), GET_BLOCK_COUNT, &mut count) == 0
        };
        (ok && bs > 0 && count > 0)
            .then(|| count.checked_mul(bs as u64))
            .flatten()
    }

    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    fn block_device_size(_file: &File) -> Option<u64> {
        None
    }
}

#[cfg(feature = "std")]
pub use file_device::FileDevice;
