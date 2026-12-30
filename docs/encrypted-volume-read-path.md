# Encrypted APFS volumes with SEP and ANS inline crypto

## In the Rust-engine module

Status (2026-12-30): **reads (including FileVault passphrase and
`apple_sep.keystore_only=1`); writes to volumes with one key; volume-key and
experimental per-file-key (`APFS_OWN_KEYS=1`) writes validated on Apple silicon
hardware against macOS 27.2.1 `fsck_apfs`.**

- Volumes protected by a passphrase alone are read and written in KVM and
  agree with the userspace engine file for file (`encrypted-suite.sh`,
  `encrypted-write-suite.sh`).
- The Secure Enclave path read real volumes on a MacBook Neo (J700, stock
  Fedora 7.3.0-41 kernel, 2026-11-25): the Data volume of the Fedora stub's
  container, which has a key for each file and no password, unlocked
  through SEP with no prompt and read whole, every node decrypting under the
  volume key. The macOS Data volume on the same disk asked for its
  passphrase, as a FileVault volume should, and was left alone.
- A volume with a key for each file, which is how FileVault keeps a Data
  volume on Apple silicon, can be mounted for writing with `-o experiment`
  (without it, it mounts read-only), including modern hybrid per-file-key
  volumes carrying `fs_flags 0x100` and `incompat 0x40` (the physical
  key-upgrade rolling B-tree at superblock `+0x418`). The writer validates the
  `0x40`/`0x100` coupling and key-upgrade tree header at open, preserves the
  physical tree and extended superblock fields across checkpoints, refuses
  mutating inodes actively marked `KEY_UPGRADE_IN_PROGRESS` (`0x00800000`), and
  refuses snapshot creation/deletion on `0x40` volumes until physical tree
  deep-copy is implemented. By default new regular files
  are created as protection class C and written under the volume key
  (`FEXT_CRYPTO_FLAG`, `CRYPTO_SW_ID`, `PROT_CLASS_EXPLICIT` clear), and the
  module logs that it does so
  (`crates/apfuse-fs/src/ops.rs`, `crates/apfs-kmod/src/mount.rs`).
  Extended attributes too large to keep inline are written under the volume
  key as well. Cloning
  a whole file is refused on such a volume, and so is cloning a range of a
  file's own-key extents to a different offset, since their tweak depends
  on where they sit in the file; volume-key extents clone normally.
  `crates/apfuse-fs/tests/file_keys.rs` holds all of this against a
  software stand-in for the enclave that ciphers by key and DUN, so a block
  under the wrong key or tweak reads back as noise. On a MacBook Air M2 (J413,
  System Firmware `20457.41.3`), both volume-key writes (`-o rw,experiment`)
  and experimental per-file-key writes (`APFS_OWN_KEYS=1`,
  `-o rw,experiment,own_keys` with the `apple_sep` `"volume_uuid"` fix in
  `aurora-silicon/linux#8962`) have been validated on a disposable macOS 27.2.1
  (`26B131`) SEP-encrypted hybrid volume (`incompat 0x41`, `fs_flags 0x100`),
  passing cold Linux remount, `apfuse space --check-allocation`, offline macOS
  27.2.1 `fsck_apfs -n -x` (exit code 0), and bit-for-bit macOS read-back of
  all files and extended attributes with xART unchanged. On the same hardware,
  `apple_sep.keystore_only=1` read-only mounts decrypted both a passwordless
  SEP volume (macOS Class C/D per-file keys) and a FileVault passphrase volume
  (`--passphrase-fd`) bit-for-bit with xART writes disabled and raw xART
  digests unchanged (`aurora-silicon/apfs#116`).

### Experimental file key creation

The module build defaults to volume-key creation. A validation build with
`make -C kmod LLVM=1 APFS_OWN_KEYS=1` enables the `own_keys` mount option.
It requires `rw,experiment,own_keys` together, a writable live encrypted
volume with `ONEKEY` clear, a unique nonzero volume UUID, 4096-byte blocks
and SEP-backed keys. An unsupported request fails before orphan recovery.
Shared mounts must agree on the policy and remounts cannot enable it.

Each new regular file gets an empty stream, a stream reference,
`PROT_CLASS_EXPLICIT` (required on `0x100` volumes for classes 3, 4 and 7) and a
`CRYPTO_STATE` under its inode ID in one transaction. The key returned by
`apfs_sep_new_file_key` is discarded after wrapping. The first I/O unwraps the
stored record through the normal read path. This lets a failed create reuse
the same ID without reusing a cached key. Key creation or attribute failure
aborts the entire operation. Existing files and streamed xattrs keep their
usual policy. Own-key extents use logical block numbers as tweaks.

**macOS 27.2.1 hardware validation:** validated on a MacBook Air M2 (J413,
System Firmware `20457.41.3`) with `aurora-silicon/linux#8962` against a
disposable macOS `27.2.1` (`26B131`) hybrid volume (`incompat 0x41`,
`fs_flags 0x100`): empty, buffered, `O_DIRECT`, sparse, overwrite + truncate,
same-offset `FICLONERANGE`, hardlink, symlink, rename, and inline + 16 KiB
out-of-line xattrs all passed cold Linux remount,
`apfuse space --check-allocation`, offline macOS `fsck_apfs -n -x` (exit code
0, 0 errors/warnings), and bit-for-bit macOS read-back with xART unchanged.
Wider validation across additional macOS versions and Apple silicon generations
is still welcome; a revert cannot remove records already written to disk.

### Who decides what

The engine owns every APFS rule: which keybag records unlock a volume, which
key each extent and each metadata block is read with, its tweak, and how a
key's data units are numbered (`crates/apfs-kmod/src/crypto.rs`, and in
`apfuse-fs` `keybag::unlock_with_enclave`, `file::Extent::cipher` and
`Container::read_mapped`). The C side (`kmod/crypto.c`, `dev.c`, `file.c`)
holds keys the way Linux does and makes the calls to the Secure Enclave.
`kmod/apfs_engine.h` is the whole interface:

| Function | Does |
| --- | --- |
| `apfs_key_raw` | a raw key: AES-XTS on the CPU through the crypto API |
| `apfs_sep_media_key`, `apfs_sep_volume_key`, `apfs_sep_file_key` | ask SEP to unwrap a key; the result is an inline key (`BLK_CRYPTO_KEY_TYPE_HW_WRAPPED`) the controller uses |
| `apfs_sep_load_class_keys`, `apfs_sep_unload_class_keys` | SEP holds a volume's class keys while it is mounted |
| `apfs_key_free` | evict and wipe a key |
| `apfs_dev_read_crypt` | read whole data units with a key, from a DUN |
| `struct apfs_extent` `key`, `dun` | what iomap reads a mapped extent with |

A container with a media keybag is an Apple-silicon disk, and its keys come
from SEP. Any other encrypted volume has its key wrapped by the passphrase
alone: the engine unwraps it (PBKDF2, RFC 3394) and gives the module the raw
key. That key cannot be a blk-crypto key: APFS encrypts these volumes with
AES-XTS over two 128-bit keys, and inline encryption, hardware or fallback,
offers only AES-256-XTS. The module decrypts them with the crypto API's
`xts(aes)` instead, in place after the read, in a worker for file data.

### Tweaks and data units

Every tweak is a block number; a DUN counts the key's data units.

| What | Key | Tweak of its first block |
| --- | --- | --- |
| a node the volume's object map flags `OMAP_VAL_ENCRYPTED` | volume | its physical block |
| an extent with `FEXT_CRYPTO_FLAG` | volume | the extent's crypto id |
| an extent without it (one key per file) | the file's, from the crypto state its crypto id names | its logical block in the file |
| a keybag on Apple silicon | media | its physical block |

A raw key's data unit is 512 bytes, as APFS defines it on disk, so the DUN of
a block is its tweak times block size / 512, and each 512 bytes take the next.
An SEP key's data unit is the controller's 4 KiB block and its DUN is the
tweak itself, as in the C module below; other block sizes are refused.
Keybags of a passphrase-only container are XTS under their owner's UUID and
the engine decrypts them itself.

Only the nodes the object map flags are encrypted, and only those are read
through the key: the NX superblock, checkpoint maps, ephemeral objects, space
manager and bitmaps, the volume superblock, its object map, extent reference
and snapshot trees stay as they lie. (`read_checked` still decrypts an
unflagged block that fails its checksum, which the userspace writer's own
reads rely on.) A writer must encrypt exactly the blocks it flags, with the
volume key at the DUN of the block it writes them to, and set
`OBJ_ENCRYPTED` in the header as well; see the format notes.

The engine keeps the plaintext in its own block cache and file data lands in
the page cache: the block device's own cache never holds decrypted bytes.
Unmounting closes the engine in `put_super`, after the inodes are gone and
while the device is still held: SEP unloads the class keys, then every key is
evicted and freed with `kfree_sensitive`, the crypto API wiping its key
schedule the same way. The passphrase is read from its descriptor at mount,
used and wiped.

### Snapshots

`snapshot=NAME` mounts a snapshot of an encrypted volume, read-only, with what
unlocks the live volume: the container's keybag holds one key for both. The
object map, looked up at the snapshot's transaction, says which of its nodes
are encrypted. Its own catalog records each extent's tweak, and the crypto
state of each file with its own key, so a file since deleted from the live
volume still opens.

The unlock follows the live superblock. A frozen superblock that differs from
it in its encryption mode (`UNENCRYPTED`, `ONEKEY`, or `HYBRID_PFK`), is
refused as malformed. While the live volume has an encryption rolling state its
snapshots are refused, as the volume is. Mounting a snapshot through the Secure
Enclave has not been tried on hardware yet.

### Writing

On a volume with one key, the engine numbers every run of file data it
records by where it sits (`FEXT_CRYPTO_FLAG`, crypto id = its first block), as
macOS does, so the DUN of any block written is its own block number in the
key's units. Everything written is encrypted exactly as it is read:

| What | Through |
| --- | --- |
| a node the engine flags `OBJ_ENCRYPTED` (the filesystem tree) | `KeyedIo::write_volume_blocks`, at commit, into `apfs_dev_write_crypt` |
| file data the engine writes itself (preallocation, zeroing, expanding a compressed file) | the same |
| file data the page cache writes back | the ioend's bio: an inline key as its crypto context, a raw key as an encrypted bounce copy written in its place (`apfs_crypt_submit_write`) |
| the rest of a block a write only partly covers | read through the key first (`apfs_crypt_read_range_sync`) |

The engine's caches and the page cache hold plaintext; nothing they keep is
written without going through the key, and a copy made for the device is
wiped when it is freed.

### Testing

`harness/kvm/encrypted-suite.sh` mounts the macOS-made `encrypted` fixture of
`read-suite.sh` (a FileVault volume between two plain ones) and a copy that
`encrypted-populate.sh` fills through the CLI's software encryption with a file
of sixteen extents, holes, sizes on and off block boundaries, a hard link, a
clone, a 64 KiB attribute in its own stream, and 160 long names. Each volume
mounts through `mount.apfs --passphrase-fd`, and its listing, content digests
included, must match `apfuse walk` with the passphrase, whose software
decryption is the reference; the vault is read again by unaligned `pread`,
`mmap` and eight tasks at once, and its sparse file's holes and data are
where SEEK_DATA, SEEK_HOLE and FIEMAP say. The mount syscall checks that a
mount without the passphrase, with a wrong one and with an empty one is
refused (`ENOKEY`, `EACCES`, `EINVAL`), that the passphrase never shows among
the options, and that the volume is refused again once unmounted. The module then unloads. `apfuse-fs`'s unit tests hold
the record selection SEP is sent to a fake enclave, and the tweak rules to
extents.

### Validating on Apple silicon

On the M2 Pro, running the kernel the module was built for, with the Aurora
SEP driver up and no other APFS module loaded. Everything is read-only.
While SEP's key store is still starting it answers `EAGAIN`, which
`mount.apfs` waits out.

1. Build: `harness/kvm/build-module.sh` and `make -C kmod mount.apfs`.
2. Find the container and the volume: `lsblk -o NAME,PARTTYPENAME`, then
   `target/release/apfuse info /dev/nvme0n1pN`; note the Data volume's slot.
3. `sudo insmod kmod/apfs.ko`
4. `sudo mkdir -p /mnt/fv && sudo kmod/mount.apfs /dev/nvme0n1pN /mnt/fv -o
   ro,volume=SLOT`, and give a FileVault user's login password when asked. A
   Data volume without FileVault mounts without asking.
5. `dmesg | grep apfs` shows `mounted volume SLOT "Data"` and nothing else:
   a checksum error means a metadata block was read with the wrong key or
   DUN, `-EACCES` a refused password, `-ENODEV` or `-EAGAIN` SEP not ready.
6. Read: `sudo ls -R /mnt/fv/Users/USER | wc -l`; `sha256sum` a few files and
   compare with `shasum -a 256` of the same files in macOS; `head -c 16` of
   a database under `~/Library` (one key per file) shows `SQLite format 3`.
7. `sudo umount /mnt/fv`; `dmesg` must not show `did not unload the volume's
   class keys`. Mounting again must ask for the password again; interrupt it.
8. `sudo rmmod apfs`.

## The C module before it

Before the Rust engine, a C module read and wrote encrypted volumes on
Apple silicon through the same split: Linux hands the volume's keybag
records and the user's password to the Secure Enclave driver, the enclave
returns keys that only the NVMe controller can use, and ordinary block-layer
inline encryption carries each key and its DUN to the controller with every
bio. Plaintext keys never reach Linux. A disposable encrypted volume passed
concurrent create, append, rename, truncate, delete, remount and reboot
checks with it (2026-09-13).

What the engine needs from the platform is only the interface in
`kmod/apfs_engine.h` above. The Secure Enclave and NVMe inline-crypto
support live in the Aurora kernel's SEP and Apple NVMe drivers, not here.

The on-disk side is plain APFS: the wrapped keys are in the container
keybag and the volume keybag, as the Apple File System Reference describes,
and the engine parses them (`apfuse-fs/src/keybag.rs`). On volumes with one
key the extent's crypto ID is its physical block and the DUN base, with
`FEXT_CRYPTO_FLAG` set; on volumes with a key for each file each protected
file has a crypto-state record and its logical block number is the DUN.
Rewritten encrypted metadata keeps the encrypted object bit and is written
under the volume key; checkpoint maps, ephemeral container objects,
allocation bitmaps and the NX superblock stay plaintext. A transaction waits
for and flushes every payload write before it publishes the new checkpoint.
