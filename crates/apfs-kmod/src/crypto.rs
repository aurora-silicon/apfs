// SPDX-License-Identifier: GPL-2.0-only
//! Encrypted volumes: which key reads what.
//!
//! Every APFS rule about keys is here or in the engine: which keybag records
//! unlock a volume, which key each extent and each metadata block is read
//! with, and how the cipher numbers its data units. The C side
//! (`kmod/crypto.c`) holds the keys the way Linux does, and makes the calls
//! to the Secure Enclave.
//!
//! A key comes from one of two places. A container with a media keybag is an
//! Apple-silicon disk: the Secure Enclave unwraps its keys into ones only the
//! NVMe controller can use, and the controller decrypts each 4 KiB block
//! inline, numbering the blocks as APFS does. Every other encrypted volume
//! has its key wrapped by a passphrase alone; the engine unwraps it, and the
//! module decrypts with it on the CPU, in the 512-byte units APFS encrypts
//! with on disk. Either way a key reads whole blocks, and the DUN of a block
//! is its tweak counted in the key's units.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::{self, NonNull};

use apfuse_core::Error;
use apfuse_core::nx::PRange;
use apfuse_core::volume::fs_flag;
use apfuse_crypto::{Zeroize, xts};
use apfuse_fs::block::Block;
use apfuse_fs::device::{FileCrypto, KeyedIo};
use apfuse_fs::file::{Extent, ExtentCipher};
use apfuse_fs::io;
use apfuse_fs::keybag::{self, Credential, Keybag, SecureEnclave, VolumeKey};
use apfuse_fs::sync::Mutex;
use apfuse_fs::volume::{Reader, View};
use apfuse_fs::{Container, Volume};

use crate::errno::{Errno, KResult, check, status};
use crate::mount::Engine;

unsafe extern "C" {
    fn apfs_dev_read_crypt(
        dev: *mut c_void,
        key: *const c_void,
        offset: u64,
        buf: *mut u8,
        len: usize,
        dun: u64,
    ) -> i32;
    fn apfs_dev_write_crypt(
        dev: *mut c_void,
        key: *const c_void,
        offset: u64,
        buf: *const u8,
        len: usize,
        dun: u64,
    ) -> i32;
    fn apfs_key_raw(
        dev: *mut c_void,
        bytes: *const u8,
        len: usize,
        unit: u32,
        out: *mut *mut c_void,
    ) -> i32;
    fn apfs_sep_media_key(
        dev: *mut c_void,
        wrapped: *const u8,
        len: usize,
        class: u32,
        unit: u32,
        out: *mut *mut c_void,
    ) -> i32;
    fn apfs_sep_volume_key(
        dev: *mut c_void,
        secret: *const u8,
        secret_len: usize,
        record: *const u8,
        record_len: usize,
        wrapped: *const u8,
        wrapped_len: usize,
        unit: u32,
        out: *mut *mut c_void,
    ) -> i32;
    fn apfs_sep_file_key(
        dev: *mut c_void,
        volume_uuid: *const u8,
        class: u32,
        ekwk: *const u8,
        ekwk_len: usize,
        ek: *const u8,
        ek_len: usize,
        unit: u32,
        out: *mut *mut c_void,
    ) -> i32;
    fn apfs_sep_new_file_key(
        dev: *mut c_void,
        volume_uuid: *const u8,
        class: u32,
        crypto_id: u64,
        key_revision: u16,
        unit: u32,
        ekwk: *mut u8,
        ekwk_len: *mut usize,
        ek: *mut u8,
        ek_len: *mut usize,
        out: *mut *mut c_void,
    ) -> i32;
    fn apfs_sep_load_class_keys(
        volume_uuid: *const u8,
        secret: *const u8,
        secret_len: usize,
        record: *const u8,
        record_len: usize,
        wrapped: *const u8,
        wrapped_len: usize,
    ) -> i32;
    fn apfs_sep_unload_class_keys(
        volume_uuid: *const u8,
        wrapped: *const u8,
        wrapped_len: usize,
    ) -> i32;
    fn apfs_key_free(key: *mut c_void);
}

/// The NVMe controller encrypts 4 KiB logical blocks, each one data unit.
const ENCLAVE_UNIT: usize = 4096;

/// A key the C side holds, which it wipes and frees when this is dropped.
struct Key(NonNull<c_void>);

// SAFETY: a key does not change once made, and any task may read with it.
unsafe impl Send for Key {}
unsafe impl Sync for Key {}

impl Key {
    /// The key a C constructor makes through `out`.
    fn make(make: impl FnOnce(*mut *mut c_void) -> i32) -> KResult<Self> {
        let mut out = ptr::null_mut();
        check(make(&mut out))?;
        NonNull::new(out).map(Self).ok_or(Errno::IO)
    }

    fn as_ptr(&self) -> *const c_void {
        self.0.as_ptr()
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: a generated key has never been published. A cached key
        // stays live until the mount is gone and no I/O can reference it.
        unsafe { apfs_key_free(self.0.as_ptr()) }
    }
}

/// A pointer and length for C, null for an absent or empty buffer.
fn raw(bytes: Option<&[u8]>) -> (*const u8, usize) {
    match bytes {
        Some(b) if !b.is_empty() => (b.as_ptr(), b.len()),
        _ => (ptr::null(), 0),
    }
}

/// The container's block device, as the keys read it.
#[derive(Clone, Copy)]
struct Device {
    /// The C side's `struct apfs_dev`.
    dev: *mut c_void,
    block_size: usize,
    /// How many of a key's data units make a block.
    units: u64,
}

impl Device {
    fn unit(&self) -> u32 {
        (self.block_size as u64 / self.units) as u32
    }

    /// Whole blocks from `paddr` through `key`, the first of them encrypted
    /// under the tweak of block `tweak`.
    fn read(&self, key: *const c_void, paddr: u64, tweak: u64, buf: &mut [u8]) -> KResult<()> {
        let offset = paddr
            .checked_mul(self.block_size as u64)
            .ok_or(Errno::FSCORRUPTED)?;
        let dun = tweak.checked_mul(self.units).ok_or(Errno::FSCORRUPTED)?;
        // SAFETY: `dev` outlives the mount, `key` is a live key, and `buf`
        // is valid for writes of its length for the call.
        check(unsafe {
            apfs_dev_read_crypt(self.dev, key, offset, buf.as_mut_ptr(), buf.len(), dun)
        })
    }

    /// Whole blocks to `paddr` through `key`, the first of them encrypted
    /// under the tweak of block `tweak`. The buffer is left as it was.
    fn write(&self, key: *const c_void, paddr: u64, tweak: u64, buf: &[u8]) -> KResult<()> {
        let offset = paddr
            .checked_mul(self.block_size as u64)
            .ok_or(Errno::FSCORRUPTED)?;
        let dun = tweak.checked_mul(self.units).ok_or(Errno::FSCORRUPTED)?;
        // SAFETY: `dev` outlives the mount, `key` is a live key, and `buf`
        // is valid for reads of its length; the C side ciphers a copy.
        check(unsafe { apfs_dev_write_crypt(self.dev, key, offset, buf.as_ptr(), buf.len(), dun) })
    }
}

/// What an encrypted volume is read with, for as long as it is mounted.
pub(crate) struct Cipher {
    device: Device,
    volume: Key,
    uuid: [u8; 16],
    /// On a volume with a key for every file, those unwrapped so far, by
    /// crypto id. Each stays until unmount, so a mapping may name one.
    files: Option<Mutex<BTreeMap<u64, Key>>>,
    /// The volume's key as the container's keybag wraps it, which the Secure
    /// Enclave holds the volume's class keys under while it is mounted.
    class_keys: Option<Vec<u8>>,
}

// SAFETY: the device pointer outlives the mount, as `KernelDevice`'s does,
// and the C side serialises what needs it; the rest locks itself.
unsafe impl Send for Cipher {}
unsafe impl Sync for Cipher {}

impl Cipher {
    /// The key of the file whose crypto state `crypto_id` names, unwrapped
    /// the first time it is asked for.
    fn file_key(
        &self,
        crypto_id: u64,
        unwrap: impl FnOnce() -> KResult<(u32, Vec<u8>, Vec<u8>)>,
    ) -> KResult<*const c_void> {
        let Some(files) = &self.files else {
            crate::kerr!("apfs: an extent names a file key on a volume with one key");
            return Err(Errno::FSCORRUPTED);
        };
        let mut files = files.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(key) = files.get(&crypto_id) {
            return Ok(key.as_ptr());
        }
        let (class, ekwk, ek) = unwrap()?;
        let key = Key::make(|out| {
            // SAFETY: every buffer is valid for the call; `out` is writable.
            unsafe {
                apfs_sep_file_key(
                    self.device.dev,
                    self.uuid.as_ptr(),
                    class,
                    ekwk.as_ptr(),
                    ekwk.len(),
                    ek.as_ptr(),
                    ek.len(),
                    self.device.unit(),
                    out,
                )
            }
        })?;
        let at = key.as_ptr();
        files.insert(crypto_id, key);
        Ok(at)
    }

    /// The key a mapped extent of `vol` is read with, and the DUN of its
    /// first byte.
    fn extent<V: View>(&self, vol: &Reader<V>, e: &Extent) -> KResult<(*const c_void, u64)> {
        let (key, tweak) = if self.files.is_none() {
            let tweak = if e.flags & apfuse_core::jrec::FEXT_CRYPTO_FLAG != 0 {
                e.crypto_id
            } else {
                e.phys
            };
            (self.volume.as_ptr(), tweak)
        } else {
            match e.cipher(self.device.block_size as u64)? {
                ExtentCipher::Volume { tweak } => (self.volume.as_ptr(), tweak),
                ExtentCipher::File { crypto_id, tweak } => {
                    let key = self.file_key(crypto_id, || {
                        let state = vol.crypto_state(crypto_id)?;
                        Ok((state.protection_class, state.wrapped_ekwk, state.wrapped_ek))
                    })?;
                    (key, tweak)
                }
            }
        };
        Ok((
            key,
            tweak
                .checked_mul(self.device.units)
                .ok_or(Errno::FSCORRUPTED)?,
        ))
    }
}

impl Drop for Cipher {
    /// The class keys go first, and the keys themselves after, with the
    /// fields.
    fn drop(&mut self) {
        let Some(wrapped) = &mut self.class_keys else {
            return;
        };
        // SAFETY: both buffers are valid for the call.
        let rc = unsafe {
            apfs_sep_unload_class_keys(self.uuid.as_ptr(), wrapped.as_ptr(), wrapped.len())
        };
        if rc != 0 {
            crate::kwarn!("apfs: the Secure Enclave did not unload the volume's class keys: {rc}");
        }
        wrapped.zeroize();
    }
}

fn io_error(_: Errno) -> io::Error {
    io::Error::new(io::ErrorKind::Other, "encrypted block I/O")
}

impl Cipher {
    /// Whether the module writes the volume: one with one key for
    /// everything, through that key, and one with a key for each file,
    /// whose new files are given theirs by the Secure Enclave.
    pub(crate) fn writes(&self) -> bool {
        true
    }

    /// Whether the volume keeps a key for each file.
    pub(crate) fn file_keys(&self) -> bool {
        self.files.is_some()
    }

    /// The key file data the page cache writes for `target` is encrypted
    /// with, and the DUN of its first byte.
    pub(crate) fn data_key<V: View>(
        &self,
        vol: &Reader<V>,
        target: &apfuse_fs::data::Target,
    ) -> KResult<(*const c_void, u64)> {
        let dun = target
            .tweak
            .checked_mul(self.device.units)
            .ok_or(Errno::FSCORRUPTED)?;
        if target.crypto != 0 && self.files.is_some() {
            let key = self.file_key(target.crypto, || {
                let state = vol.crypto_state(target.crypto)?;
                Ok((state.protection_class, state.wrapped_ekwk, state.wrapped_ek))
            })?;
            return Ok((key, dun));
        }
        Ok((self.volume.as_ptr(), dun))
    }

    /// Ask SEP for a new file key. Only its wrapped record survives this call.
    fn make_file_key(&self, class: u32, crypto_id: u64) -> KResult<apfuse_fs::device::NewFileKey> {
        let Some(files) = &self.files else {
            return Err(Errno::INVAL);
        };
        if files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains_key(&crypto_id)
        {
            crate::kerr!("apfs: file crypto id {crypto_id} is already live");
            return Err(Errno::FSCORRUPTED);
        }
        let mut ekwk = [0u8; 168];
        let mut ek = [0u8; 168];
        let (mut ekwk_len, mut ek_len) = (ekwk.len(), ek.len());
        let key = Key::make(|out| {
            // SAFETY: every buffer is valid for the call and the lengths
            // say how much each holds; `out` is writable.
            unsafe {
                apfs_sep_new_file_key(
                    self.device.dev,
                    self.uuid.as_ptr(),
                    class,
                    crypto_id,
                    NEW_KEY_REVISION,
                    self.device.unit(),
                    ekwk.as_mut_ptr(),
                    &mut ekwk_len,
                    ek.as_mut_ptr(),
                    &mut ek_len,
                    out,
                )
            }
        })?;
        // A failed create can reuse the same catalog ID. Discard the
        // unpublished inline key and let the first I/O unwrap the record
        // the committed create actually installed.
        drop(key);
        Ok(apfuse_fs::device::NewFileKey {
            wrapped_ekwk: ekwk[..ekwk_len].to_vec(),
            wrapped_ek: ek[..ek_len].to_vec(),
        })
    }
}

/// The key revision a new file key is made at, as the C module made them.
const NEW_KEY_REVISION: u16 = 1;

// The engine's own reads and writes: metadata, keybags, and the data of the
// files it copies itself. Tweaks are counted in blocks.
impl KeyedIo for Cipher {
    fn writes(&self) -> bool {
        Cipher::writes(self)
    }

    fn write_volume_blocks(&self, paddr: u64, tweak: u64, buf: &[u8]) -> io::Result<()> {
        self.device
            .write(self.volume.as_ptr(), paddr, tweak, buf)
            .map_err(io_error)
    }

    fn makes_file_keys(&self) -> bool {
        self.file_keys()
    }

    fn new_file_key(&self, class: u32, crypto_id: u64) -> io::Result<apfuse_fs::device::NewFileKey> {
        self.make_file_key(class, crypto_id).map_err(io_error)
    }

    fn write_file_blocks(
        &self,
        crypto: FileCrypto<'_>,
        paddr: u64,
        dun: u64,
        buf: &[u8],
    ) -> io::Result<()> {
        let key = self
            .file_key(crypto.crypto_id, || {
                Ok((
                    crypto.protection_class,
                    crypto.wrapped_ekwk.to_vec(),
                    crypto.wrapped_ek.to_vec(),
                ))
            })
            .map_err(io_error)?;
        self.device.write(key, paddr, dun, buf).map_err(io_error)
    }

    fn read_block(&self, paddr: u64, _: usize, buf: &mut [u8]) -> io::Result<()> {
        self.device
            .read(self.volume.as_ptr(), paddr, paddr, buf)
            .map_err(io_error)
    }

    fn read_volume_block(&self, paddr: u64, dun: u64, _: usize, buf: &mut [u8]) -> io::Result<()> {
        self.device
            .read(self.volume.as_ptr(), paddr, dun, buf)
            .map_err(io_error)
    }

    fn read_file_block(
        &self,
        crypto: FileCrypto<'_>,
        paddr: u64,
        dun: u64,
        _: usize,
        buf: &mut [u8],
    ) -> io::Result<()> {
        let key = self
            .file_key(crypto.crypto_id, || {
                Ok((
                    crypto.protection_class,
                    crypto.wrapped_ekwk.to_vec(),
                    crypto.wrapped_ek.to_vec(),
                ))
            })
            .map_err(io_error)?;
        self.device.read(key, paddr, dun, buf).map_err(io_error)
    }
}

/// The Secure Enclave, through the C side.
struct Enclave<'a> {
    cx: &'a Container,
    device: Device,
}

impl SecureEnclave for Enclave<'_> {
    type Key = Key;
    type Error = Errno;

    fn read(&self, range: PRange, key: Option<&Key>) -> KResult<Vec<u8>> {
        let blocks = range.block_count.get();
        let start = u64::try_from(range.start())
            .ok()
            .filter(|&s| s.saturating_add(blocks) <= self.cx.block_count())
            .ok_or(Error::OutOfBounds {
                paddr: range.start(),
            })?;
        let mut buf = Block::zeroed(blocks as usize * self.device.block_size);
        match key {
            Some(key) => self.device.read(key.as_ptr(), start, start, &mut buf)?,
            None => self
                .cx
                .device()
                .read_at(start * self.device.block_size as u64, &mut buf)
                .map_err(|_| Errno::IO)?,
        }
        Ok(buf.to_vec())
    }

    fn media_key(&self, wrapped: &[u8], class: u32) -> KResult<Key> {
        Key::make(|out| {
            // SAFETY: `wrapped` is valid for the call; `out` is writable.
            unsafe {
                apfs_sep_media_key(
                    self.device.dev,
                    wrapped.as_ptr(),
                    wrapped.len(),
                    class,
                    self.device.unit(),
                    out,
                )
            }
        })
    }

    fn volume_key(&self, user: Option<Credential<'_>>, wrapped: &[u8]) -> KResult<Option<Key>> {
        let (secret, secret_len) = raw(user.map(|u| u.secret));
        let (record, record_len) = raw(user.map(|u| u.record));
        let key = Key::make(|out| {
            // SAFETY: every buffer is valid for the call, or null with no
            // length; `out` is writable.
            unsafe {
                apfs_sep_volume_key(
                    self.device.dev,
                    secret,
                    secret_len,
                    record,
                    record_len,
                    wrapped.as_ptr(),
                    wrapped.len(),
                    self.device.unit(),
                    out,
                )
            }
        });
        match key {
            Ok(key) => Ok(Some(key)),
            Err(Errno::ACCES | Errno::PERM | Errno::KEYREJECTED) => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn load_class_keys(
        &self,
        uuid: &[u8; 16],
        user: Option<Credential<'_>>,
        wrapped: &[u8],
    ) -> KResult<()> {
        let (secret, secret_len) = raw(user.map(|u| u.secret));
        let (record, record_len) = raw(user.map(|u| u.record));
        // SAFETY: every buffer is valid for the call, or null with no length.
        check(unsafe {
            apfs_sep_load_class_keys(
                uuid.as_ptr(),
                secret,
                secret_len,
                record,
                record_len,
                wrapped.as_ptr(),
                wrapped.len(),
            )
        })
    }
}

/// Unlock the volume in `slot`, if it is encrypted, and have the container
/// read its blocks through the result.
///
/// No passphrase for a volume that needs one is `ENOKEY`, which is what
/// mount.apfs asks for one on; a passphrase that unlocks nothing is `EACCES`.
#[inline(never)]
pub(crate) fn unlock(
    cx: &mut Container,
    dev: *mut c_void,
    slot: usize,
    passphrase: Option<&[u8]>,
) -> KResult<Option<Arc<Cipher>>> {
    let Some(vol) = encrypted(cx, slot)? else {
        return Ok(None);
    };
    let unlocked = if cx.superblock().mkb_locker.is_empty() {
        with_passphrase(cx, dev, &vol, passphrase)
    } else {
        with_enclave(cx, dev, &vol, passphrase)
    };
    let cipher = match unlocked {
        Ok(cipher) => Arc::new(cipher),
        Err(Errno::NOKEY) if passphrase.is_some() => {
            crate::kwarn!("apfs: the passphrase does not unlock volume {slot}");
            return Err(Errno::ACCES);
        }
        Err(Errno::NOKEY) => {
            crate::kwarn!("apfs: volume {slot} is encrypted; mount it with its passphrase");
            return Err(Errno::NOKEY);
        }
        Err(e) => return Err(e),
    };
    cx.unlock_external(cipher.clone());
    Ok(Some(cipher))
}

/// What unlocking an encrypted volume needs to know of it.
struct Encrypted {
    uuid: [u8; 16],
    group: Option<[u8; 16]>,
    /// One key for the whole volume, rather than one for each file.
    onekey: bool,
}

/// The volume in `slot`, if it is encrypted. Its superblock is large, and
/// stays in this frame rather than in the frames of the reads that follow.
#[inline(never)]
fn encrypted(cx: &Container, slot: usize) -> KResult<Option<Encrypted>> {
    let sb = Volume::superblock_in_slot(cx, slot)?;
    Ok(sb.is_encrypted().then(|| Encrypted {
        uuid: sb.vol_uuid,
        group: sb.group_id().copied(),
        onekey: sb.fs_flags.get() & fs_flag::ONEKEY != 0,
    }))
}

/// A volume whose key only the passphrase wraps: the engine unwraps it, and
/// the module reads with it as APFS encrypts, in 512-byte units.
#[inline(never)]
fn with_passphrase(
    cx: &Container,
    dev: *mut c_void,
    vol: &Encrypted,
    passphrase: Option<&[u8]>,
) -> KResult<Cipher> {
    if !vol.onekey {
        crate::kwarn!("apfs: a volume with a key for every file needs the Secure Enclave");
        return Err(Errno::OPNOTSUPP);
    }
    let bag = Keybag::of_container(cx)?.ok_or(Error::Malformed(
        "an encrypted volume in a container with no keybag",
    ))?;
    let range = bag
        .volume_bag(&vol.uuid, vol.group.as_ref())
        .ok_or(Error::Malformed(
            "the container's keybag does not locate the volume's",
        ))?;
    let passphrase = passphrase.ok_or(Errno::NOKEY)?;
    let users = Keybag::read(cx, range.start(), range.block_count.get(), &vol.uuid)?;
    let vek = VolumeKey::unlock(&bag, &users, &vol.uuid, passphrase)?;
    let device = Device {
        dev,
        block_size: cx.block_size(),
        units: (cx.block_size() / xts::UNIT) as u64,
    };
    let volume = Key::make(|out| {
        // SAFETY: the key is valid for the call, and copied; `out` is writable.
        unsafe { apfs_key_raw(dev, vek.vek.as_ptr(), vek.vek.len(), device.unit(), out) }
    })?;
    Ok(Cipher {
        device,
        volume,
        uuid: vol.uuid,
        files: None,
        class_keys: None,
    })
}

/// A volume on Apple silicon, whose keys the Secure Enclave unwraps.
#[inline(never)]
fn with_enclave(
    cx: &Container,
    dev: *mut c_void,
    vol: &Encrypted,
    passphrase: Option<&[u8]>,
) -> KResult<Cipher> {
    if cx.block_size() != ENCLAVE_UNIT {
        crate::kwarn!("apfs: the controller decrypts 4 KiB blocks, not these");
        return Err(Errno::OPNOTSUPP);
    }
    let device = Device {
        dev,
        block_size: ENCLAVE_UNIT,
        units: 1,
    };
    let enclave = Enclave { cx, device };
    let unlocked = keybag::unlock_with_enclave(
        &enclave,
        cx.superblock(),
        cx.block_size(),
        &vol.uuid,
        vol.group.as_ref(),
        passphrase,
    )?;
    Ok(Cipher {
        device,
        volume: unlocked.key,
        uuid: vol.uuid,
        files: (!vol.onekey).then(|| {
            apfuse_fs::sync::mutex(BTreeMap::new(), apfuse_fs::sync::lock_class::FILE_KEYS)
        }),
        class_keys: Some(unlocked.wrapped),
    })
}

impl Engine {
    /// What a mapped extent is read with: its key and the DUN of its first
    /// byte, or nothing on a volume that is not encrypted.
    pub(crate) fn extent_key<V: View>(
        &self,
        vol: &Reader<V>,
        e: &Extent,
    ) -> KResult<(*const c_void, u64)> {
        match &self.cipher {
            Some(cipher) => cipher.extent(vol, e),
            None => Ok((ptr::null(), 0)),
        }
    }
}

/// The owner records of the volume `volume` (in the volume group `group`,
/// which must be the volume's own; null for a volume in none) for the user
/// `user`, for the Linux owner proof that
/// creates a new stub's boot policy: that user's unlock record and the
/// volume's key, both still wrapped (see [`keybag::owner_records`]). No
/// password is sent; nothing is unwrapped but the container's media key,
/// which only the controller can use and which is freed before returning.
///
/// `*unlock_len` and `*key_len` give the room in `unlock` and `key`. When
/// either is too small nothing is copied, both lengths are set to what is
/// needed and the call fails with `EOVERFLOW`. A volume, group or user this
/// container does not hold, or a volume no password protects, is `ENOKEY`,
/// whichever it was; a container without the enclave's keybag is
/// `EOPNOTSUPP`. A keybag that cannot be read or is damaged, and an enclave
/// that does not answer, keep their own error.
///
/// # Safety
/// `engine` is open and `dev` is its mount's device, both held for the
/// call; `volume`, `user` and, when not null, `group` point to 16 bytes;
/// `unlock` and `key` are writable for `*unlock_len` and `*key_len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn apfs_engine_owner_records(
    engine: *const Engine,
    dev: *mut c_void,
    volume: *const u8,
    group: *const u8,
    user: *const u8,
    unlock: *mut u8,
    unlock_len: *mut usize,
    key: *mut u8,
    key_len: *mut usize,
) -> i32 {
    // SAFETY: per the contract above.
    let engine = unsafe { &*engine };
    let uuid = |p: *const u8| -> [u8; 16] {
        // SAFETY: per the contract above, `p` points to 16 bytes.
        unsafe { core::ptr::read_unaligned(p.cast::<[u8; 16]>()) }
    };
    let (volume, user) = (uuid(volume), uuid(user));
    let asked = (!group.is_null()).then(|| uuid(group));
    // Held for the call, so the container's view stays put.
    let held = engine.session.read();
    let cx = held.published().container();
    if cx.superblock().mkb_locker.is_empty() || cx.block_size() != ENCLAVE_UNIT {
        return status(Err(Errno::OPNOTSUPP));
    }
    // The group is the volume's own, from the container's metadata: one
    // the caller names must be it, so both records are of one volume group.
    let group = match volume_group(cx, &volume) {
        Ok(Some(group)) if group == asked => group,
        Ok(_) => return status(Err(Errno::NOKEY)),
        Err(e) => return status(Err(e)),
    };
    let enclave = Enclave {
        cx,
        device: Device {
            dev,
            block_size: ENCLAVE_UNIT,
            units: 1,
        },
    };
    let found = keybag::owner_records(
        &enclave,
        cx.superblock(),
        cx.block_size(),
        &volume,
        group.as_ref(),
        &user,
    );
    let records = match found {
        Ok(r) => r,
        // Every miss is `NOKEY` already, whichever it was. Anything else is
        // not a miss: a damaged keybag, or an enclave that is still starting.
        Err(e) => return status(Err(e)),
    };
    // SAFETY: per the contract above: `unlock` and `key` are writable for
    // the lengths given, and the lengths are written back.
    unsafe {
        let unlock = core::slice::from_raw_parts_mut(unlock, *unlock_len);
        let key = core::slice::from_raw_parts_mut(key, *key_len);
        let (copied, result) = match records.copy_into(unlock, key) {
            Ok(lens) => (lens, Ok(())),
            Err(needed) => (needed, Err(Errno::OVERFLOW)),
        };
        (*unlock_len, *key_len) = copied;
        status(result)
    }
    // `records` wipes itself when it goes.
}

/// `Some(group)` of the volume `uuid` of the container (`Some(None)` for a
/// volume in no group), or `None` when no volume of the container has that
/// UUID. Each superblock is large, and stays in this frame.
#[inline(never)]
fn volume_group(cx: &Container, uuid: &[u8; 16]) -> KResult<Option<Option<[u8; 16]>>> {
    for (slot, _) in cx.superblock().volumes() {
        let sb = Volume::superblock_in_slot(cx, slot)?;
        if &sb.vol_uuid == uuid {
            return Ok(Some(sb.group_id().copied()));
        }
    }
    Ok(None)
}
