// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! Keybags: where an encrypted container keeps its wrapped keys.
//!
//! A container's keybag lists, for each volume, the volume's key wrapped by
//! that volume's own key-encryption key, and where the volume's own keybag
//! lives. The volume's keybag lists, for each user who can unlock it, the
//! key-encryption key wrapped by a key derived from that user's password.
//!
//! Older containers use UUID-keyed AES-XTS around the keybags. Apple-silicon
//! containers use the SEP media key and ANS instead.

#[allow(unused_imports)]
use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use apfuse_core::le::{U16, U32};
use apfuse_core::nx::{NxSuperblock, PRange};
use apfuse_core::object::Paddr;
use apfuse_core::pod;
use apfuse_core::{Error, Result};
use apfuse_crypto::Zeroize;
use apfuse_crypto::xts::Xts;

use crate::block::Block;
use crate::container::Container;

pub const KB_VERSION: u16 = 2;

/// The most blocks a keybag may take.
const MAX_BAG_BLOCKS: u64 = 64;

/// The object type a container's keybag carries, which is `keys` in ASCII.
pub const OBJECT_TYPE_KEYBAG: u32 = 0x6b65_7973;
/// A volume's keybag says `recs` instead: it holds unlock records.
pub const OBJECT_TYPE_UNLOCK_RECORDS: u32 = 0x7265_6373;
pub const OBJECT_TYPE_MEDIA_KEYBAG: u32 = 0x6d6b_6579;

/// What a keybag entry holds.
pub mod tag {
    /// The wrapped key of the volume the entry's UUID names.
    pub const VOLUME_KEY: u16 = 2;
    /// Where the volume's own keybag is, as a `PRange`.
    pub const VOLUME_UNLOCK_RECORDS: u16 = 3;
    /// A hint, shown while the volume is still locked.
    pub const VOLUME_PASSPHRASE_HINT: u16 = 4;
    /// The wrapped key-encryption key of one user.
    pub const WRAPPING_M_KEY: u16 = 5;
    pub const VOLUME_M_KEY: u16 = 6;
    pub const MEDIA_KEY: u16 = 7;
}

#[derive(Clone, Copy, Debug)]
#[repr(C)]
struct LockerHeader {
    version: U16,
    keys: U16,
    bytes: U32,
    padding: [u8; 8],
}
apfuse_core::on_disk!(LockerHeader, 16, 4);

#[derive(Clone, Copy, Debug)]
#[repr(C)]
struct EntryHeader {
    uuid: [u8; 16],
    tag: U16,
    len: U16,
    padding: [u8; 4],
}
apfuse_core::on_disk!(EntryHeader, 24, 2);

/// One record of a keybag.
#[derive(Clone, Debug)]
pub struct Entry {
    pub uuid: [u8; 16],
    pub tag: u16,
    pub data: Vec<u8>,
}

/// What a keybag entry says about one wrapped key.
#[derive(Clone, Debug, Default)]
pub struct KeyBlob {
    pub uuid: [u8; 16],
    pub flags: u64,
    /// The key, wrapped as RFC 3394 describes.
    pub wrapped: Vec<u8>,
    /// Present for a key wrapped by a password.
    pub salt: [u8; 16],
    pub iterations: u64,
}

/// The value of the first field with this tag, at the head of `buf`.
fn der_field(buf: &[u8], tag: u8) -> Option<&[u8]> {
    let (found, value, _) = der_next(buf)?;
    (found == tag).then_some(value)
}

/// Step over one DER field, returning its tag, value and what follows.
fn der_next(buf: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *buf.first()?;
    let first = *buf.get(1)? as usize;
    let (len, at) = if first < 0x80 {
        (first, 2)
    } else {
        // The long form: the low bits say how many bytes the length takes.
        let n = first & 0x7f;
        if n == 0 || n > 4 {
            return None;
        }
        let bytes = buf.get(2..2 + n)?;
        (
            bytes.iter().fold(0usize, |a, &b| (a << 8) | b as usize),
            2 + n,
        )
    };
    let value = buf.get(at..at.checked_add(len)?)?;
    Some((tag, value, buf.get(at + len..)?))
}

/// Skip fields until one carries `tag`, and return from there.
fn seek(mut buf: &[u8], tag: u8) -> Option<&[u8]> {
    loop {
        let (found, _, next) = der_next(buf)?;
        if found == tag {
            return Some(buf);
        }
        buf = next;
    }
}

/// Decrypt a keybag in place, its first 512-byte unit numbered `first`.
///
/// The key is the UUID of whatever the keybag belongs to, which is on the
/// disk in plain sight: it hides nothing, and is not meant to. What protects
/// the volume is that the keys inside are wrapped. Each unit is numbered by
/// where it sits on the device, which is why a keybag is only ever read
/// whole. The cipher's key schedules live in this frame alone, and not in
/// the caller's, which a kernel's stack holds while it reads the device.
#[inline(never)]
fn decrypt_bag(buf: &mut [u8], first: u64, uuid: &[u8; 16]) -> Result<()> {
    let xts = Xts::with_repeated(&uuid[..]).ok_or(Error::Malformed("bad keybag key"))?;
    xts.decrypt(buf, first);
    Ok(())
}

/// A decrypted keybag.
#[derive(Clone, Debug, Default)]
pub struct Keybag {
    pub entries: Vec<Entry>,
}

impl Keybag {
    /// Read and decrypt the keybag at `range`, keyed by `uuid`.
    pub fn read(cx: &Container, start: Paddr, blocks: u64, uuid: &[u8; 16]) -> Result<Self> {
        if blocks == 0 || blocks > MAX_BAG_BLOCKS {
            return Err(Error::Malformed("keybag length out of range"));
        }
        let bs = cx.block_size();
        let mut buf = Block::zeroed(bs * blocks as usize);
        for i in 0..blocks {
            let block = cx.read(start + i as Paddr)?;
            buf[i as usize * bs..(i as usize + 1) * bs].copy_from_slice(&block);
        }
        decrypt_bag(
            &mut buf,
            start as u64 * (bs / apfuse_crypto::xts::UNIT) as u64,
            uuid,
        )?;
        Self::from_blocks(&buf, bs)
    }

    /// The container's keybag, which a container without hardware keys
    /// encrypts under its own UUID; `None` when it has none.
    pub fn of_container(cx: &Container) -> Result<Option<Self>> {
        let sb = cx.superblock();
        if sb.keylocker.is_empty() {
            return Ok(None);
        }
        let (start, blocks) = (sb.keylocker.start(), sb.keylocker.block_count.get());
        Self::read(cx, start, blocks, &sb.uuid).map(Some)
    }

    /// Take apart a keybag as its `block_size` blocks read once decrypted.
    ///
    /// Its checksum covers the whole of it or only its first block; one that
    /// checks out neither way was decrypted with the wrong key.
    pub fn from_blocks(buf: &[u8], block_size: usize) -> Result<Self> {
        let first = buf
            .get(..block_size)
            .ok_or(Error::Malformed("short keybag"))?;
        if !apfuse_core::checksum::verify(buf) && !apfuse_core::checksum::verify(first) {
            return Err(Error::Malformed("keybag does not check out"));
        }
        Self::parse(buf)
    }

    /// Take apart a decrypted keybag.
    ///
    /// The block is an object like any other: a header saying it holds keys,
    /// and then the locker.
    pub fn parse(buf: &[u8]) -> Result<Self> {
        let object = pod::get::<apfuse_core::object::ObjPhys>(buf)
            .ok_or(Error::Malformed("short keybag"))?;
        if !matches!(
            object.ty.get(),
            OBJECT_TYPE_KEYBAG | OBJECT_TYPE_UNLOCK_RECORDS | OBJECT_TYPE_MEDIA_KEYBAG
        ) {
            return Err(Error::BadMagic {
                expected: OBJECT_TYPE_KEYBAG,
                found: object.ty.get(),
            });
        }
        let buf = buf
            .get(size_of::<apfuse_core::object::ObjPhys>()..)
            .ok_or(Error::Malformed("short keybag"))?;
        let header = pod::get::<LockerHeader>(buf).ok_or(Error::Malformed("short keybag"))?;
        if header.version.get() != KB_VERSION {
            return Err(Error::BadMagic {
                expected: KB_VERSION as u32,
                found: header.version.get() as u32,
            });
        }
        let end = (header.bytes.get() as usize)
            .checked_add(size_of::<LockerHeader>())
            .filter(|&e| e <= buf.len())
            .ok_or(Error::Malformed("keybag runs past its blocks"))?;

        let mut entries = Vec::with_capacity(header.keys.get() as usize);
        let mut at = size_of::<LockerHeader>();
        for _ in 0..header.keys.get() {
            let head = pod::get_at::<EntryHeader>(buf, at)
                .ok_or(Error::Malformed("short keybag entry"))?;
            let from = at + size_of::<EntryHeader>();
            let len = head.len.get() as usize;
            let data = buf
                .get(
                    from..from
                        .checked_add(len)
                        .ok_or(Error::Malformed("keybag entry length"))?,
                )
                .ok_or(Error::Malformed("keybag entry runs past its blocks"))?;
            entries.push(Entry {
                uuid: head.uuid,
                tag: head.tag.get(),
                data: data.to_vec(),
            });
            // Entries are laid out on sixteen-byte boundaries.
            at = (from + len).next_multiple_of(16);
            if at > end {
                break;
            }
        }
        Ok(Self { entries })
    }

    /// The wrapped key a keybag entry carries, and what unwraps it.
    ///
    /// The entry is a small DER structure: an outer sequence with a digest and
    /// some flags, then an inner one naming the volume, holding the wrapped
    /// key, and — for a key wrapped by a password rather than by another key —
    /// the salt and iteration count that turn the password into the key that
    /// unwraps it.
    pub fn blob(entry: &Entry) -> Option<KeyBlob> {
        let outer = der_field(&entry.data, 0x30)?;
        let inner = der_field(seek(outer, 0xa3)?, 0xa3)?;
        let mut blob = KeyBlob::default();
        let mut rest = inner;
        while let Some((tag, value, next)) = der_next(rest) {
            match tag {
                0x81 if value.len() == 16 => blob.uuid.copy_from_slice(value),
                0x82 if value.len() == 8 => {
                    blob.flags = u64::from_le_bytes(value.try_into().ok()?);
                }
                0x83 => blob.wrapped = value.to_vec(),
                0x84 => {
                    blob.iterations = value.iter().fold(0u64, |a, &b| (a << 8) | b as u64);
                }
                0x85 if value.len() == 16 => blob.salt.copy_from_slice(value),
                _ => {}
            }
            rest = next;
        }
        (!blob.wrapped.is_empty()).then_some(blob)
    }

    /// The first entry with this uuid and tag.
    pub fn find(&self, uuid: &[u8; 16], tag: u16) -> Option<&Entry> {
        self.entries
            .iter()
            .find(|e| e.tag == tag && &e.uuid == uuid)
    }

    /// Every entry with this tag, whatever it names.
    pub fn all(&self, tag: u16) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(move |e| e.tag == tag)
    }

    /// Where, by the container's keybag, the keybag of the volume `uuid` is.
    /// A volume in a group may have it recorded under the group's UUID.
    pub fn volume_bag(&self, uuid: &[u8; 16], group: Option<&[u8; 16]>) -> Option<PRange> {
        let entry = self
            .find(uuid, tag::VOLUME_UNLOCK_RECORDS)
            .or_else(|| group.and_then(|g| self.find(g, tag::VOLUME_UNLOCK_RECORDS)))?;
        pod::get::<PRange>(&entry.data)
    }
}

/// Everything needed to read an encrypted volume, once a password has opened
/// the way to it.
#[derive(Clone)]
pub struct VolumeKey {
    /// The key the volume's own blocks are encrypted with.
    pub vek: [u8; 32],
}

impl Drop for VolumeKey {
    fn drop(&mut self) {
        self.vek.zeroize();
    }
}

impl VolumeKey {
    /// Work out a volume's key from a password.
    ///
    /// Three steps, each checking the one before: the password and the salt in
    /// the volume's keybag make the key that unwraps the key-encryption key,
    /// which unwraps the volume's key. Every unwrapping carries an integrity
    /// value, so a wrong password is refused rather than producing rubbish.
    pub fn unlock(
        container: &Keybag,
        volume: &Keybag,
        uuid: &[u8; 16],
        password: &[u8],
    ) -> Result<Self> {
        let wrapped_vek = container
            .find(uuid, tag::VOLUME_KEY)
            .and_then(Keybag::blob)
            .ok_or(Error::Malformed(
                "the container names no key for this volume",
            ))?;

        for entry in volume.all(tag::VOLUME_UNLOCK_RECORDS) {
            let Some(kek) = Keybag::blob(entry) else {
                continue;
            };
            if kek.iterations == 0 || kek.iterations > MAX_ITERATIONS {
                continue;
            }
            let mut derived = [0u8; 32];
            apfuse_crypto::kdf::pbkdf2_sha256(
                password,
                &kek.salt,
                kek.iterations as u32,
                &mut derived,
            );
            // A wrapped key is only as long as the key inside it plus the
            // integrity value; the width says which cipher wrapped it.
            let width = if kek.wrapped.len() > 24 { 32 } else { 16 };
            let Some(mut unwrapped) =
                apfuse_crypto::kdf::unwrap_key(&derived[..width], &kek.wrapped)
            else {
                derived.zeroize();
                continue;
            };
            let vek = apfuse_crypto::kdf::unwrap_key(&unwrapped, &wrapped_vek.wrapped);
            unwrapped.zeroize();
            let Some(mut vek) = vek else {
                derived.zeroize();
                continue;
            };
            let mut key = [0u8; 32];
            let n = vek.len().min(32);
            key[..n].copy_from_slice(&vek[..n]);
            // An AES-128 volume key is half as long as XTS needs. The tweak
            // half is not the data half again: it is derived from it and the
            // volume's UUID, so that the two halves differ.
            if n == 16 {
                let mut seed = [0u8; 32];
                seed[..16].copy_from_slice(&key[..16]);
                seed[16..].copy_from_slice(uuid);
                key[16..].copy_from_slice(&apfuse_crypto::sha256::digest_zeroize(&seed)[..16]);
                seed.zeroize();
            }
            derived.zeroize();
            vek.zeroize();
            return Ok(Self { vek: key });
        }
        Err(Error::NeedsKey)
    }
}

/// The protection class a container's media key is wrapped for.
pub const MEDIA_KEY_CLASS: u32 = 14;

/// A user's password and the unlock record it is tried against.
#[derive(Clone, Copy, Debug)]
pub struct Credential<'a> {
    pub secret: &'a [u8],
    pub record: &'a [u8],
}

/// The Secure Enclave, as an Apple-silicon container needs it.
///
/// On Apple silicon no key is ever unwrapped where software can see it. The
/// enclave unwraps each one into a form only the storage controller can use,
/// so the keybags those keys protect are read through the controller too.
/// Which records it is handed, and in what order, is APFS's business and is
/// decided here; the calls themselves are the platform's.
pub trait SecureEnclave {
    /// A key the enclave unwrapped, which the storage controller reads with.
    type Key;
    type Error: From<Error>;

    /// The blocks of `range`, as they lie or read through `key`.
    fn read(
        &self,
        range: PRange,
        key: Option<&Self::Key>,
    ) -> core::result::Result<Vec<u8>, Self::Error>;

    /// Unwrap the container's media key, which its keybags are encrypted with.
    fn media_key(&self, wrapped: &[u8], class: u32)
    -> core::result::Result<Self::Key, Self::Error>;

    /// Unwrap a volume's key with a user's credential, or with none for a
    /// volume that no user's password protects. `None` when the enclave
    /// refuses the credential.
    fn volume_key(
        &self,
        user: Option<Credential<'_>>,
        wrapped: &[u8],
    ) -> core::result::Result<Option<Self::Key>, Self::Error>;

    /// Have the enclave hold the class keys that the volume's per-file keys
    /// are wrapped with, for as long as the volume is mounted.
    fn load_class_keys(
        &self,
        uuid: &[u8; 16],
        user: Option<Credential<'_>>,
        wrapped: &[u8],
    ) -> core::result::Result<(), Self::Error>;
}

/// A volume the enclave unlocked: its key, and the wrapped key it came from,
/// which unloading the volume's class keys names again.
pub struct Unlocked<K> {
    pub key: K,
    pub wrapped: Vec<u8>,
}

/// Unlock the volume `uuid`, of the volume group `group` if it is in one,
/// through the Secure Enclave.
///
/// The media keybag, which is not encrypted, holds the container's media key.
/// That key reads the container's keybag, which holds the volume's key and,
/// for a volume a password protects, where the volume's own keybag is: one
/// unlock record for each user, tried in turn until the enclave accepts one.
/// A volume with no such keybag is unlocked by the enclave alone. Either way
/// the volume's class keys are loaded with the same credential, so that its
/// files' keys can be unwrapped.
pub fn unlock_with_enclave<E: SecureEnclave>(
    enclave: &E,
    nx: &NxSuperblock,
    block_size: usize,
    uuid: &[u8; 16],
    group: Option<&[u8; 16]>,
    password: Option<&[u8]>,
) -> core::result::Result<Unlocked<E::Key>, E::Error> {
    let media = read_through(enclave, nx.mkb_locker, None, block_size)?;
    let wrapped = media
        .find(&nx.uuid, tag::MEDIA_KEY)
        .ok_or(Error::Malformed(
            "the media keybag names no key for the container",
        ))?;
    let media_key = enclave.media_key(&wrapped.data, MEDIA_KEY_CLASS)?;
    let bag = read_through(enclave, nx.keylocker, Some(&media_key), block_size)?;
    let wrapped = bag
        .find(uuid, tag::VOLUME_KEY)
        .ok_or(Error::Malformed(
            "the container names no key for this volume",
        ))?
        .data
        .clone();
    let Some(range) = bag.volume_bag(uuid, group) else {
        let key = enclave.volume_key(None, &wrapped)?.ok_or(Error::NeedsKey)?;
        enclave.load_class_keys(uuid, None, &wrapped)?;
        return Ok(Unlocked { key, wrapped });
    };
    let secret = password.ok_or(Error::NeedsKey)?;
    let users = read_through(enclave, range, Some(&media_key), block_size)?;
    for entry in users.all(tag::VOLUME_UNLOCK_RECORDS) {
        if entry.data.is_empty() {
            continue;
        }
        let user = Credential {
            secret,
            record: &entry.data,
        };
        if let Some(key) = enclave.volume_key(Some(user), &wrapped)? {
            enclave.load_class_keys(uuid, Some(user), &wrapped)?;
            return Ok(Unlocked { key, wrapped });
        }
    }
    Err(Error::NeedsKey.into())
}

/// What the enclave needs to check one user's password for a volume: that
/// user's unlock record and the volume's key, both as the keybags hold them,
/// still wrapped. Neither is any use without the enclave and the password.
pub struct OwnerRecords {
    pub unlock_record: Vec<u8>,
    pub volume_key: Vec<u8>,
}

impl OwnerRecords {
    /// Copy both records into `unlock` and `key`, all or nothing. Too
    /// little room in either is `Err` with the lengths that are needed;
    /// `Ok` has the lengths copied.
    pub fn copy_into(
        &self,
        unlock: &mut [u8],
        key: &mut [u8],
    ) -> core::result::Result<(usize, usize), (usize, usize)> {
        let lens = (self.unlock_record.len(), self.volume_key.len());
        if lens.0 > unlock.len() || lens.1 > key.len() {
            return Err(lens);
        }
        unlock[..lens.0].copy_from_slice(&self.unlock_record);
        key[..lens.1].copy_from_slice(&self.volume_key);
        Ok(lens)
    }
}

impl Drop for OwnerRecords {
    fn drop(&mut self) {
        self.unlock_record.zeroize();
        self.volume_key.zeroize();
    }
}

/// The records [`unlock_with_enclave`] would try for `user` on the volume
/// `uuid` (of the volume group `group`, if it is in one), read through the
/// enclave without trying any of them: no password is sent, so nothing
/// counts against the user. A volume, group or user the container does not
/// hold, or a volume no password protects, is [`Error::NeedsKey`], whichever
/// it was.
pub fn owner_records<E: SecureEnclave>(
    enclave: &E,
    nx: &NxSuperblock,
    block_size: usize,
    uuid: &[u8; 16],
    group: Option<&[u8; 16]>,
    user: &[u8; 16],
) -> core::result::Result<OwnerRecords, E::Error> {
    let media = read_through(enclave, nx.mkb_locker, None, block_size)?;
    let wrapped = media
        .find(&nx.uuid, tag::MEDIA_KEY)
        .ok_or(Error::Malformed(
            "the media keybag names no key for the container",
        ))?;
    let media_key = enclave.media_key(&wrapped.data, MEDIA_KEY_CLASS)?;
    let bag = read_through(enclave, nx.keylocker, Some(&media_key), block_size)?;
    // Every miss below is the same answer, which does not say what was
    // missing: a volume, group or user of another container, or none.
    let volume_key = bag
        .find(uuid, tag::VOLUME_KEY)
        .ok_or(Error::NeedsKey)?
        .data
        .clone();
    let range = bag.volume_bag(uuid, group).ok_or(Error::NeedsKey)?;
    let users = read_through(enclave, range, Some(&media_key), block_size)?;
    let unlock_record = users
        .find(user, tag::VOLUME_UNLOCK_RECORDS)
        .ok_or(Error::NeedsKey)?
        .data
        .clone();
    Ok(OwnerRecords {
        unlock_record,
        volume_key,
    })
}

/// The keybag at `range`, read through the enclave.
fn read_through<E: SecureEnclave>(
    enclave: &E,
    range: PRange,
    key: Option<&E::Key>,
    block_size: usize,
) -> core::result::Result<Keybag, E::Error> {
    if range.is_empty() || range.block_count.get() > MAX_BAG_BLOCKS {
        return Err(Error::Malformed("keybag length out of range").into());
    }
    Ok(Keybag::from_blocks(&enclave.read(range, key)?, block_size)?)
}

/// The password this process was started with, if it was given one.
///
/// Held here rather than in the environment: on Linux another process can read
/// `/proc/<pid>/environ`, and every child we spawn would inherit it.
static PASSWORD: crate::sync::Mutex<Option<Vec<u8>>> = crate::sync::Mutex::new(None);

/// Give the process the password its encrypted containers are opened with.
pub fn set_password(password: &[u8]) {
    if let Ok(mut slot) = PASSWORD.lock() {
        if let Some(old) = slot.as_mut() {
            old.zeroize();
        }
        *slot = Some(password.to_vec());
    }
}

/// Forget the password, wiping it where it sat.
pub fn forget_password() {
    if let Ok(mut slot) = PASSWORD.lock()
        && let Some(mut old) = slot.take()
    {
        old.zeroize();
    }
}

/// Open a container, unlocking it if a password has been set.
///
/// An encrypted volume is unreadable below its superblock without the key, so
/// this is where every entry point starts.
pub fn open(dev: crate::sync::Arc<dyn crate::Device>) -> Result<Container> {
    let mut cx = Container::open(dev)?;
    unlock_configured(&mut cx, None)?;
    Ok(cx)
}

pub fn open_volume(dev: crate::sync::Arc<dyn crate::Device>, slot: usize) -> Result<Container> {
    let selector = apfuse_core::volume_select::VolumeSelector {
        slot: Some(slot),
        uuid: None,
    };
    open_selected(dev, selector).map(|(cx, _)| cx)
}

/// Resolve the volume before unlocking and retain the checkpoint used for
/// selection. The caller uses this same container for traversal or mutation.
pub fn open_selected(
    dev: crate::sync::Arc<dyn crate::Device>,
    selector: apfuse_core::volume_select::VolumeSelector,
) -> Result<(Container, usize)> {
    use apfuse_core::volume_select::LookupError;
    let mut cx = Container::open(dev)?;
    let (slot, oid) = selector
        .resolve(cx.superblock(), |slot, _| {
            crate::Volume::superblock_in_slot(&cx, slot).map(|sb| sb.vol_uuid)
        })
        .map_err(|err| match err {
            LookupError::NotFound => Error::Malformed("no volume matches the selector"),
            LookupError::DuplicateUuid => Error::Malformed("duplicate APFS volume UUID"),
            LookupError::Read(err) => err,
        })?;
    unlock_configured(&mut cx, Some(oid))?;
    Ok((cx, slot))
}

fn unlock_configured(cx: &mut Container, volume_oid: Option<u64>) -> Result<()> {
    // Taking it out of the environment on first use keeps it from reaching
    // anything we go on to run.
    #[cfg(feature = "std")]
    if PASSWORD.lock().is_ok_and(|slot| slot.is_none())
        && let Some(from_env) = std::env::var_os("APFUSE_PASSWORD")
    {
        // SAFETY: no other thread reads the environment; this is the only
        // place that touches this variable.
        unsafe { std::env::remove_var("APFUSE_PASSWORD") };
        set_password(from_env.as_encoded_bytes());
    }
    let held = PASSWORD.lock().ok().and_then(|slot| slot.clone());
    if let Some(mut password) = held {
        let unlocked = unlock_with_password_for_volume(cx, &password, volume_oid);
        password.zeroize();
        unlocked?;
    }
    Ok(())
}

/// Unlock a container's volumes with one password.
///
/// Returns whether anything was unlocked. A container with no keybag is not
/// encrypted and needs nothing; one whose volumes do not take this password
/// is left as it was.
/// How long a keybag may ask us to spend turning a password into a key.
///
/// The count comes off the device, so it is something an image can choose;
/// macOS uses low tens of thousands.
const MAX_ITERATIONS: u64 = 10_000_000;

pub fn unlock_with_password(cx: &mut Container, password: &[u8]) -> Result<bool> {
    unlock_with_password_for_volume(cx, password, None)
}

fn unlock_with_password_for_volume(
    cx: &mut Container,
    password: &[u8],
    volume_oid: Option<u64>,
) -> Result<bool> {
    let Some(bag) = Keybag::of_container(cx)? else {
        return Ok(false);
    };

    for (slot, oid) in cx.volume_slots() {
        if volume_oid.is_some_and(|wanted| wanted != oid) {
            continue;
        }
        let vsb = crate::Volume::superblock_in_slot(cx, slot)?;
        if !vsb.is_encrypted() {
            continue;
        }
        let Some(range) = bag.volume_bag(&vsb.vol_uuid, vsb.group_id()) else {
            continue;
        };
        let volume_bag = Keybag::read(
            cx,
            range.start_paddr.get(),
            range.block_count.get(),
            &vsb.vol_uuid,
        )?;
        let Ok(key) = VolumeKey::unlock(&bag, &volume_bag, &vsb.vol_uuid, password) else {
            continue;
        };
        let xts = apfuse_crypto::Xts::new(&key.vek).ok_or(Error::Malformed("bad volume key"))?;
        cx.unlock(xts);
        return Ok(true);
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apfuse_core::le::{I64, U64};
    use apfuse_core::object::ObjPhys;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    const BS: usize = 4096;
    const CONTAINER: [u8; 16] = [0xc0; 16];
    const VOLUME: [u8; 16] = [0x50; 16];
    const GROUP: [u8; 16] = [0x60; 16];

    fn range(start: i64) -> PRange {
        PRange {
            start_paddr: I64::new(start),
            block_count: U64::new(1),
        }
    }

    /// A keybag block holding `entries`, sealed as macOS seals one.
    fn bag(ty: u32, entries: &[([u8; 16], u16, &[u8])]) -> Vec<u8> {
        let mut block = vec![0u8; BS];
        let locker = size_of::<ObjPhys>();
        let first = locker + size_of::<LockerHeader>();
        let mut at = first;
        for (uuid, tag, data) in entries {
            block[at..at + 16].copy_from_slice(uuid);
            block[at + 16..at + 18].copy_from_slice(&tag.to_le_bytes());
            block[at + 18..at + 20].copy_from_slice(&(data.len() as u16).to_le_bytes());
            at += size_of::<EntryHeader>();
            block[at..at + data.len()].copy_from_slice(data);
            at = (at + data.len()).next_multiple_of(16);
        }
        block[24..28].copy_from_slice(&ty.to_le_bytes());
        block[locker..locker + 2].copy_from_slice(&KB_VERSION.to_le_bytes());
        block[locker + 2..locker + 4].copy_from_slice(&(entries.len() as u16).to_le_bytes());
        block[locker + 4..locker + 8].copy_from_slice(&((at - first) as u32).to_le_bytes());
        apfuse_core::checksum::seal(&mut block);
        block
    }

    fn container_bag(records_under: Option<[u8; 16]>) -> Vec<u8> {
        let records = range(300);
        let mut entries = vec![(VOLUME, tag::VOLUME_KEY, &b"wrapped volume key"[..])];
        if let Some(uuid) = records_under {
            entries.push((uuid, tag::VOLUME_UNLOCK_RECORDS, pod::as_bytes(&records)));
        }
        bag(OBJECT_TYPE_KEYBAG, &entries)
    }

    #[test]
    fn a_keybag_that_does_not_check_out_is_refused() {
        let mut block = container_bag(Some(VOLUME));
        assert_eq!(Keybag::from_blocks(&block, BS).unwrap().entries.len(), 2);
        block[100] ^= 1;
        assert!(Keybag::from_blocks(&block, BS).is_err());
    }

    #[test]
    fn a_volume_keybag_is_found_under_the_volume_or_its_group() {
        let start = |bag: &Keybag, group| bag.volume_bag(&VOLUME, group).map(|r| r.start());
        let own = Keybag::from_blocks(&container_bag(Some(VOLUME)), BS).unwrap();
        assert_eq!(start(&own, Some(&GROUP)), Some(300));
        let grouped = Keybag::from_blocks(&container_bag(Some(GROUP)), BS).unwrap();
        assert_eq!(start(&grouped, Some(&GROUP)), Some(300));
        assert_eq!(start(&grouped, None), None);
    }

    /// An enclave that takes the password `pw` with one unlock record, and
    /// writes down every request it is sent.
    struct Enclave {
        bags: BTreeMap<i64, Vec<u8>>,
        accepts: &'static [u8],
        requests: RefCell<Vec<String>>,
    }

    impl Enclave {
        fn new(records_under: Option<[u8; 16]>, accepts: &'static [u8]) -> Self {
            let media = [(CONTAINER, tag::MEDIA_KEY, &b"wrapped media key"[..])];
            let users = [
                ([1; 16], tag::VOLUME_UNLOCK_RECORDS, &b"alice"[..]),
                ([1; 16], tag::VOLUME_PASSPHRASE_HINT, &b"a hint"[..]),
                ([2; 16], tag::VOLUME_UNLOCK_RECORDS, &b"bob"[..]),
            ];
            let bags = BTreeMap::from([
                (100, bag(OBJECT_TYPE_MEDIA_KEYBAG, &media)),
                (200, container_bag(records_under)),
                (300, bag(OBJECT_TYPE_UNLOCK_RECORDS, &users)),
            ]);
            Self {
                bags,
                accepts,
                requests: RefCell::default(),
            }
        }

        fn note(&self, request: String) {
            self.requests.borrow_mut().push(request);
        }
    }

    fn text(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    fn named(user: Option<Credential<'_>>) -> String {
        user.map_or("-".into(), |u| {
            format!("{}/{}", text(u.secret), text(u.record))
        })
    }

    impl SecureEnclave for Enclave {
        type Key = &'static str;
        type Error = Error;

        fn read(&self, range: PRange, key: Option<&&'static str>) -> Result<Vec<u8>> {
            self.note(format!(
                "read {} with {}",
                range.start(),
                key.unwrap_or(&"-")
            ));
            self.bags.get(&range.start()).cloned().ok_or(Error::Io)
        }

        fn media_key(&self, wrapped: &[u8], class: u32) -> Result<&'static str> {
            self.note(format!("media key {} class {class}", text(wrapped)));
            Ok("media")
        }

        fn volume_key(
            &self,
            user: Option<Credential<'_>>,
            wrapped: &[u8],
        ) -> Result<Option<&'static str>> {
            self.note(format!("volume key {} as {}", text(wrapped), named(user)));
            let fits = user.is_none_or(|u| u.secret == b"pw" && u.record == self.accepts);
            Ok(fits.then_some("volume"))
        }

        fn load_class_keys(
            &self,
            uuid: &[u8; 16],
            user: Option<Credential<'_>>,
            wrapped: &[u8],
        ) -> Result<()> {
            assert_eq!(uuid, &VOLUME);
            self.note(format!("class keys {} as {}", text(wrapped), named(user)));
            Ok(())
        }
    }

    fn unlock(enclave: &Enclave, password: Option<&[u8]>) -> Result<Unlocked<&'static str>> {
        let mut nx: NxSuperblock = pod::get(&[0; size_of::<NxSuperblock>()]).unwrap();
        nx.uuid = CONTAINER;
        nx.mkb_locker = range(100);
        nx.keylocker = range(200);
        unlock_with_enclave(enclave, &nx, BS, &VOLUME, Some(&GROUP), password)
    }

    #[test]
    fn each_user_record_is_tried_until_the_enclave_takes_one() {
        let enclave = Enclave::new(Some(GROUP), b"bob");
        let unlocked = unlock(&enclave, Some(b"pw")).unwrap();
        assert_eq!(unlocked.key, "volume");
        assert_eq!(unlocked.wrapped, b"wrapped volume key");
        assert_eq!(
            enclave.requests.into_inner(),
            [
                "read 100 with -",
                "media key wrapped media key class 14",
                "read 200 with media",
                "read 300 with media",
                "volume key wrapped volume key as pw/alice",
                "volume key wrapped volume key as pw/bob",
                "class keys wrapped volume key as pw/bob",
            ]
        );
    }

    #[test]
    fn empty_user_record_is_skipped() {
        let mut enclave = Enclave::new(Some(GROUP), b"bob");
        let users = [
            ([0; 16], tag::VOLUME_UNLOCK_RECORDS, &b""[..]),
            ([2; 16], tag::VOLUME_UNLOCK_RECORDS, &b"bob"[..]),
        ];
        enclave
            .bags
            .insert(300, bag(OBJECT_TYPE_UNLOCK_RECORDS, &users));
        let unlocked = unlock(&enclave, Some(b"pw")).unwrap();
        assert_eq!(unlocked.key, "volume");
        assert_eq!(
            enclave.requests.into_inner()[4..],
            [
                "volume key wrapped volume key as pw/bob",
                "class keys wrapped volume key as pw/bob",
            ]
        );
    }

    #[test]
    fn a_volume_no_user_protects_needs_no_password() {
        let enclave = Enclave::new(None, b"");
        unlock(&enclave, None).unwrap();
        assert_eq!(
            enclave.requests.into_inner()[3..],
            [
                "volume key wrapped volume key as -",
                "class keys wrapped volume key as -",
            ]
        );
    }

    fn records(enclave: &Enclave, user: [u8; 16]) -> Result<OwnerRecords> {
        let mut nx: NxSuperblock = pod::get(&[0; size_of::<NxSuperblock>()]).unwrap();
        nx.uuid = CONTAINER;
        nx.mkb_locker = range(100);
        nx.keylocker = range(200);
        owner_records(enclave, &nx, BS, &VOLUME, Some(&GROUP), &user)
    }

    #[test]
    fn owner_records_are_read_without_trying_a_password() {
        let enclave = Enclave::new(Some(GROUP), b"bob");
        let r = records(&enclave, [2; 16]).unwrap();
        assert_eq!(r.unlock_record, b"bob");
        assert_eq!(r.volume_key, b"wrapped volume key");
        // Only reads and the media key: nothing the enclave counts against a
        // user, and no class keys loaded.
        assert_eq!(
            enclave.requests.into_inner(),
            [
                "read 100 with -",
                "media key wrapped media key class 14",
                "read 200 with media",
                "read 300 with media",
            ]
        );
    }

    #[test]
    fn owner_records_copy_all_or_nothing() {
        let r = OwnerRecords {
            unlock_record: b"bob".to_vec(),
            volume_key: b"wrapped volume key".to_vec(),
        };
        let (mut u, mut k) = ([0u8; 8], [0u8; 32]);
        assert_eq!(r.copy_into(&mut u, &mut k), Ok((3, 18)));
        assert_eq!(&u[..3], b"bob");
        assert_eq!(&k[..18], b"wrapped volume key");
        // Short room in either: nothing copied, the needed lengths given.
        let (mut u, mut k) = ([0u8; 2], [0u8; 32]);
        assert_eq!(r.copy_into(&mut u, &mut k), Err((3, 18)));
        assert!(u.iter().chain(k.iter()).all(|&b| b == 0));
        let (mut u, mut k) = ([0u8; 8], [0u8; 17]);
        assert_eq!(r.copy_into(&mut u, &mut k), Err((3, 18)));
        assert!(u.iter().chain(k.iter()).all(|&b| b == 0));
    }

    #[test]
    fn owner_records_need_the_user_and_a_password_protected_volume() {
        // A user with no record, and the hint, which is not a record.
        let enclave = Enclave::new(Some(GROUP), b"bob");
        assert!(matches!(records(&enclave, [3; 16]), Err(Error::NeedsKey)));
        // A volume no password protects has no records to give.
        let enclave = Enclave::new(None, b"");
        assert!(matches!(records(&enclave, [1; 16]), Err(Error::NeedsKey)));
        assert!(
            !enclave
                .requests
                .into_inner()
                .iter()
                .any(|r| r.starts_with("volume key") || r.starts_with("class keys"))
        );
    }

    #[test]
    fn a_missing_or_wrong_password_unlocks_nothing() {
        let enclave = Enclave::new(Some(VOLUME), b"bob");
        assert!(matches!(unlock(&enclave, None), Err(Error::NeedsKey)));
        assert_eq!(enclave.requests.into_inner().len(), 3);

        let enclave = Enclave::new(Some(VOLUME), b"bob");
        assert!(matches!(
            unlock(&enclave, Some(b"nope")),
            Err(Error::NeedsKey)
        ));
        let requests = enclave.requests.into_inner();
        assert_eq!(requests.len(), 6);
        assert!(!requests.iter().any(|r| r.starts_with("class keys")));
    }
}
