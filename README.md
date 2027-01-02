# APFS Linux RS

APFS Linux RS develops a Linux kernel filesystem for Apple File System
containers. The `apfs` module uses the same Rust on-disk code as the
userspace driver for metadata checksums, checkpoint geometry, B-tree traversal,
node serialization and split planning, inode extended fields, and Unicode directory names. Whole-file and range reflinks use the shared
Rust extent and reference-count code. Both frontends also use the Rust zlib,
LZVN and LZFSE decoders for inline and resource-fork data. Open-unlink recovery,
hard-link field encoding, extent relocation, allocation bitmap searches and updates,
space-manager ownership checks, bitmap-ring rotation, free-queue node encoding,
and lifetime data-block accounting also run in the
shared Rust core. Linux VFS integration, page-cache I/O and the
kernel transaction engine are currently in C. Migrating the remaining
filesystem logic to the shared Rust implementation is ongoing.

## Status and risks

This is experimental filesystem code. **Back up first, and never write to
the only copy of anything you care about.** Each point says what it rests on;
"untested" means no run has covered it.

Mounting and writing
- **Writing:** a volume without encryption mounts for writing unless
  `-o ro` is given, in the kernel module and in the FUSE mount
  (`apfuse-mount`). Writing an encrypted volume needs `-o experiment` in
  both; without it the volume mounts read-only and the kernel log or
  `apfuse-mount` says why (`crates/apfs-kmod/src/mount.rs`,
  `crates/apfuse-fuse/src/mount.rs`). Sealed System volumes, snapshots, and
  volumes with an unsupported key-upgrade layout (such as incompatible feature
  `0x40` without hybrid encryption `fs_flags 0x100`) also mount read-only,
  with a note, whatever was asked for. To mount such a volume in a second
  place while it is mounted, give `-o ro` there: without it Linux says
  "busy", because it asks for writing. Writes are covered by the KVM suites
  (write, crash, fsx, ENOSPC, namespace, FUSE:
  [docs/kvm-write-suites.md](docs/kvm-write-suites.md)) and by bare-metal
  runs on a MacBook Neo (J700) and a MacBook Air M2 (J413).
- **Before you unplug a disk mounted with `apfuse-mount`:** wait until that
  process has ended. `umount` returns earlier, and the last writes may not be
  on the disk yet. If the process ends with an error, they may be missing.
- **Inspection CLI (`apfuse`)** has commands that write (format, volume
  create/delete, snapshot management). Point them at images or disposable
  disks. `aurora-stub` (boot stub management, [docs/stub-updates.md](docs/stub-updates.md))
  has only been run against images.
- **After a failed commit** (for example an I/O error mid-transaction) the
  mount stops writing and returns `EIO` until it is unmounted and mounted
  again (`crates/apfuse-fs/src/session.rs`, `broken`).

Encrypted volumes
- **Passphrase-only volumes:** read and written in KVM
  (`harness/kvm/encrypted-suite.sh`, `encrypted-write-suite.sh`), and on a
  MacBook Air M2 (J413) at c1531d5 with a disposable loop image: a read-only
  mount matched `apfuse walk`; a `rw,experiment` mount passed the write
  workloads (basic, fallocate, clone, mmap, dirty, open files, names,
  fsx 3000); after a cold remount every entry still matched `apfuse walk`,
  `apfuse verify` and `space --check-allocation` were clean, and a
  relocated encryption-tweak extent (the apfs-linux-rs#37 fix) decrypted
  correctly.
- **Apple silicon, Secure Enclave:** a Data volume with no password (the
  Fedora stub's) unlocked through the Secure Enclave and read in full on a
  MacBook Neo (J700, 2026-11-25,
  [docs/encrypted-volume-read-path.md](docs/encrypted-volume-read-path.md)).
  On a MacBook Air M2 (J413, System Firmware `20457.41.3`, macOS `27.2.1`),
  read-only unlock of both a passwordless SEP-encrypted volume (macOS Class C
  and Class D per-file-key files) and a FileVault passphrase-protected volume
  (`diskutil apfs addVolume ... -passphrase`, `--passphrase-fd`) succeeded with
  bit-for-bit content and xattr verification under both default SEP attach and
  `apple_sep.keystore_only=1`, with xART unchanged (`aurora-silicon/apfs#116`).
  OpenDirectory user-login macOS Data mounts have also been reported on M3 Max
  and M5 hardware under full SEP attach (`aurora-silicon/apfs#116`); combining
  a live macOS user-login Data volume with `keystore_only=1` remains untested.
- **Writing to volumes with a key for each file** (how FileVault keeps a
  Data volume on Apple silicon): new regular files default to protection
  class C under the volume key, and extended attributes too large to keep
  inline are written under the volume key too (`crates/apfuse-fs/tests/file_keys.rs`).
  Cloning a whole file is refused on these volumes, and so is cloning a range
  of a file's own-key extents to a different offset; volume-key extents clone
  normally (`ops.rs` `clone_file`, `data.rs`). On a MacBook Air M2 (J413,
  System Firmware `20457.41.3`), volume-key (`-o rw,experiment`) writes to a
  disposable macOS 27.2.1 (`26B131`) SEP-encrypted hybrid volume
  (`incompat 0x41`, `fs_flags 0x100`) — create, 256 KiB writeback, sparse,
  overwrite + truncate, shifted-offset `FICLONERANGE`, inline and 16 KiB
  out-of-line xattrs, hardlink, symlink, rename, and unlink — passed cold
  Linux remount, `apfuse space --check-allocation`, offline macOS 27.2.1
  `fsck_apfs -n -x` (exit code 0, 0 errors/warnings), and bit-for-bit content
  and xattr read-back in macOS, with xART unchanged. The
  [experimental build option](docs/encrypted-volume-read-path.md#experimental-file-key-creation)
  (`APFS_OWN_KEYS=1`, `-o rw,experiment,own_keys`) requests a fresh per-file
  Class C key from the Secure Enclave at creation; with the `apple_sep`
  `"volume_uuid"` DER parameter fix (`aurora-silicon/linux#8962`), the same
  disposable macOS 27.2.1 volume passed buffered write, `O_DIRECT`, sparse,
  truncate, same-offset `FICLONERANGE`, hardlink/symlink, inline + 16 KiB
  xattrs, cold Linux remount, `apfuse space --check-allocation`, offline macOS
  27.2.1 `fsck_apfs -n -x` (exit code 0, 0 errors/warnings), and bit-for-bit
  macOS read-back of all files and xattrs, with xART unchanged.
- A writable kernel mount of an encrypted volume whose keys the platform
  cannot write with is refused with `EROFS` (`crates/apfs-kmod/src/mount.rs`).
- **Snapshots of encrypted volumes** mount read-only with the live volume's
  passphrase or Secure Enclave keys. One that was encrypted another way than
  the live volume is now, or whose volume is changing keys, is refused.

Other limits
- **Compression:** zlib, LZVN and LZFSE files are read; LZBITMAP and other
  codecs return an error. Nothing is written compressed: writing to a
  compressed file expands it and stores it uncompressed
  (`crates/apfs-kmod/src/data.rs`, `make_writable`).
- **Hybrid per-file-key volumes (`incompat 0x40` / `fs_flags 0x100`):**
  encrypted volumes made by macOS 27 carry `incompat 0x40` (`KEY_UPGRADE_TREE`)
  coupled with `fs_flags 0x100` (`HYBRID_PFK`) and mount for writing with
  `-o experiment`. The writer validates and preserves the physical key-upgrade
  tree, refuses mutating files marked `KEY_UPGRADE_IN_PROGRESS`, and refuses
  creating or deleting snapshots on these volumes. Volumes with an unsupported
  `0x40`/`0x100` layout fall back to read-only. Verified on a disposable
  macOS 27.2.1 (`26B131`, System Firmware `20457.41.3`) SEP-encrypted volume on
  J413 with offline `fsck_apfs -n -x` (exit code 0) and bit-for-bit read-back.
- **Sealed System volumes** are read-only; writing one is refused.
- **Snapshots made by Linux are new.** Creating and deleting snapshots from
  Linux is covered by the KVM suites and checked with macOS's `fsck_apfs`
  ([docs/kmod.md](docs/kmod.md)), but has had far less use than reading the
  ones macOS makes.

Build the module against a prepared, Rust-enabled kernel with the matching
Rust compiler. Mount with `-o ro` to keep a volume read-only. Use an APFS container
partition or a disposable image on a loop device. Linux handles partition
selection on physical GPT disks. The Rust tools can inventory a whole-disk image and
open a bounded container with an explicit GPT partition number. The kernel mount,
image selection and build instructions are in
[docs/installing.md](docs/installing.md).

The optional FUSE mount, inspection CLI and Cargo packages retain their
original names for compatibility.

| crate | purpose |
| --- | --- |
| `apfuse-core` | on-disk format: zero-copy structures, B-tree nodes, checksums |
| `apfuse-fs` | mounting, tree traversal, filesystem semantics |
| `apfuse-compress` | decmpfs decompression |
| `apfuse-crypto` | AES, AES-XTS, SHA-256, HMAC, PBKDF2, key unwrapping |
| `apfuse-fuse` | `apfuse-mount`, the read-write mount for Linux |
| `apfuse-cli` | `apfuse` inspection and checking tool |
| `aurora-stub` | creates, checks and updates an Aurora boot stub ([docs/stub-creation.md](docs/stub-creation.md), [docs/stub-updates.md](docs/stub-updates.md)) |

The Rust-backed module has per-workload Linux measurements, macOS round-trip
checks and checkpoint recovery tests. The validation report identifies the
kernel, image and sync method used for each comparison.
[Rust-backed module validation](docs/kmod.md#rust-backed-module-validation)
Runs marked "(private archive)" in the docs were made in this project's
earlier private development tree and their logs are not public.

## Correctness

The public format documentation and macOS's actual behaviour disagree in
places; where they do, macOS wins. `harness/oracle` builds corpus images with
macOS's own `newfs_apfs` and populates them through the real filesystem, so
every structure this driver parses has been produced by the reference
implementation. Layout constants carry the offsets that were confirmed against
those images rather than the ones the documentation implies.

Two harnesses decide whether the driver is right, and neither of them is this
driver's opinion of itself:

    harness/linux/parity.sh <image>      mount on Linux, diff against macOS
    harness/linux/write-parity.sh        build a tree on Linux, let macOS judge
    harness/linux/differential.sh        the same operations, twice, compared
    harness/linux/crash.sh               kill the driver mid-write
    harness/oracle/snapshot-suite.sh     take a snapshot, let macOS read it
    harness/linux/snapshot-differential.sh   freeze a volume, then rewrite it
    harness/linux/snapshot-chain.sh      three snapshots, taken apart in turn
    harness/linux/snapshot-parity.sh     mount a snapshot on both sides
    harness/linux/names.sh               names and links a folding volume folds
    harness/linux/openfiles.sh           files that outlive their last name

    harness/linux/multi-volume.sh        both volumes of a mixed container
    harness/linux/torture.sh             tar, rsync, git, make and fio, checked
    harness/linux/concurrent.sh          many writers at once, each verifying
    harness/linux/fullup.sh              what a full volume does
    harness/linux/clones.sh              writing to a file macOS cloned
    harness/linux/compressed-write.sh    writing to, copying, changing and
                                         removing a file macOS compressed
    harness/linux/tools.sh               cp, tar, rsync and du over a tree,
                                         every byte and block compared — run
                                         over compressed files and cloned ones
    harness/linux/fallocate.sh           reserving, punching and zeroing
    harness/linux/posix.sh               shared mappings, appends, sendfile,
                                         copy_file_range every way it is asked
    harness/linux/casesens.sh            a volume that does not fold case
    harness/linux/scale.sh               a directory of twenty thousand, and
                                         a file past four gigabytes

    harness/linux/rootfs.sh              unpack a Linux root filesystem onto a
                                         volume and chroot into it

    harness/linux/kmod-parity.sh         the kernel module against macOS
    harness/linux/kmod-tools.sh          the same tools, through the module
    harness/linux/kmod-fuzz.sh           damaged images, mounted in the kernel
    harness/run-all.sh                   all of them, one line per check

Everything above runs from that last one, which reports a line per check and
says plainly when one could not run — a check nothing runs stops being true.
`APFUSE_OPTS=...` puts mount options into every mount it makes, so the same
checks can be taken again over a different transport.

`APFUSE_VOLUME=n` picks a volume within the container, which is what
`mkmulti.sh` builds a corpus for: one container holding an encrypted volume
and an unencrypted one, the shape a real macOS disk has. The keybag belongs to
the container, so a driver that takes the cipher to be the container's rather
than each volume's puts the unencrypted volume's file data through it the
moment the container is unlocked — and nothing checks file data.

The first mounts a macOS-authored image through the driver and diffs a full
recursive listing — modes, owners, link counts, sizes, content digests,
extended attributes — against what macOS sees for the same image. The second
runs the other way: Linux creates the whole tree through the driver's own
mount, then `fsck_apfs` checks the structure and macOS reads the tree back.

`differential.sh` applies the same seeded sequence of operations — create,
write, truncate, unlink, rename, link, symlink, chmod, extended attributes,
copy, reserve, punch, zero — to the driver and to a filesystem that is known to
work, comparing the result of every call and diffing the two trees at the end. A failure is
reproducible from its seed. `crash.sh` kills the driver mid-write and checks
that what is left is a volume macOS still accepts. Both run against a plain
volume and an encrypted one.

Snapshots run the oracle backwards. macOS will not create one on an ordinary
volume — `fs_snapshot_create` needs an entitlement AMFI refuses to a
self-signed binary — so the driver writes them and macOS judges: `fsck_apfs`
checks the structure, `diskutil apfs listSnapshots` confirms macOS sees it, and
`mount_apfs -s` reads it back. `snapshot-differential.sh` freezes a volume,
writes thousands more operations over it, and checks that what was frozen has
not moved.

LZVN's only public description is the decoder in Apple's open-source lzfse
reference (`lzvn_decode_base.c`, BSD-3-Clause), so it has its own check:

    cargo run --release -p apfuse-cli --example lzvn_sweep

expands every compressed file macOS holds and compares each against what the
kernel reads back — 15,267 of them on the machine this was written against,
byte for byte.

`tests/hostile.rs` damages real images and walks what is left, including
damage with the checksum recomputed so the parsers have to believe it. The
mount is built with `panic = "abort"`, so a block that tripped an index would
take the filesystem down rather than the request.

## What works

Reading: containers and volumes, sealed volumes with their hashed trees,
encrypted volumes given the password, snapshots, object maps, directories with
hashed or plain keys, case folding and normalisation, extended attributes, hard
links, symbolic links, sparse files, clones, and compressed files — LZVN,
LZFSE and zlib, in the attribute or in a resource fork, which is how macOS stores most of
its own binaries.

A file whose last name goes while something still holds it open is moved to
the volume's private directory, as macOS does, and taken away when the last
handle closes — so the open-then-unlink pattern every temporary file uses
works. A mount that ends before that leaves it for the next one to sweep.

Writing: create, mkdir, mknod, unlink, rmdir, rename, link, symlink, write,
truncate, setattr, setxattr, removexattr, fsync, and cloning through
`copy_file_range` — on a plain volume, an encrypted one with a single key, or
one that has snapshots. Taking a snapshot is a write like any other. Operations
accumulate in one transaction and are published as one checkpoint.

The kernel module and FUSE both support `FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE`
through the shared Rust extent editor. Punching releases fully covered
reservations past EOF, preserves partially covered hidden blocks, and clears
requested bytes in visible partial blocks. The file keeps its length.
[Kernel range behavior and measurements](docs/kmod.md#hole-punching)

Both backends support `FALLOC_FL_ZERO_RANGE`, including `KEEP_SIZE` beyond
EOF. Covered holes acquire initialized physical blocks. The kernel uses
the shared Rust extent editor for full-block COW and retains the surrounding
bytes at partial edges. FUSE also implements ordinary preallocation with
initialized blocks. A later COW overwrite can still require free space.
[Zero-range behavior and tests](docs/kmod.md#zero-range)

`lseek(2)` with `SEEK_HOLE` and `SEEK_DATA`, so that `cp`, `tar` and `rsync`
skip a sparse file's holes instead of reading a megabyte of zeros.

Snapshots: taking one, mounting it, writing the volume underneath it, and
letting any of them go again — including one from the middle of a chain, where
its records merge into the next snapshot's rather than into the volume's.

Not yet: writing compressed files, the LZBITMAP codec and Fusion containers.
Writing to a volume whose files each have a key of their own works only as
described under Status and risks. Writing a sealed volume is refused rather
than done badly.

Every listing carries what macOS records and a caller can ask for: type, mode,
owner, group, link count, length, modification and change times, content
digest, extended attributes — and, since they turned out to be where a bug
could hide, the creation time and the number of blocks the file occupies. The
reader is compared against the volume as macOS shows it with the compression
attributes visible; a mount is compared against what a caller on macOS would
see, which hides them.

Linux can be installed onto an APFS volume and run from it — a distribution
unpacked with its device nodes, capabilities and access control lists, a
package manager installing over the network, and a compiler building and
running a program, all on a volume `fsck_apfs` still calls clean afterwards.
A disposable Arch Linux root on a Case-sensitive SEP-encrypted macOS 27.2.1
volume (`incompat 0x48`, `fs_flags 0x100`) has also booted directly on bare
metal (MacBook Air M2, J413) to PID 1 `systemd` under
`apple_sep.keystore_only=1`, completing live `pacman -U` installation,
case-sensitivity and `fsync` checks, cold read-back, and
`apfuse space --check-allocation` with xART unchanged.
`docs/asahi.md` covers what that would take to become a real install beside
macOS, in the container macOS is already using, without shrinking anything.

Linux tests also exercise the older, normalization-sensitive directory layout
using disposable `mkapfs -z` images. In that layout the UTF-8 bytes identify
the name, so composed and decomposed accents can identify different files.
The workload checks exclusive creation, hard links, rename, unlink and lookup
after remount in all three name modes.
[Directory name workload](harness/linux/name-layout.py)

## Compression coverage

The shared decoder reads decmpfs types 1, 3, 4, 7, 8, 9, 11 and 12
(uncompressed, zlib, LZVN and LZFSE). Other codecs, including LZBITMAP,
return an unsupported-format error. Nothing is written compressed.

## Sealed volumes and snapshots

The kernel and userspace readers support SHA-256 sealed System volumes
read-only. When the seal is intact they verify the catalog root, child nodes,
and logical file data. When macOS has marked the seal broken
(`APFS_SEAL_BROKEN`, for example while a staged software update modifies the
live System volume alongside its intact booted snapshot), the volume still
mounts read-only: container/volume metadata, object-map and physical
file-extent-tree checksums remain verified while catalog tree and file data
hashes are not verified, and both the kernel module and FUSE log this clearly.
A broken seal never satisfies `seal_sha256=<64 hex digits>`. Both frontends
can select a named snapshot, of an encrypted volume too, with
`snapshot=<name>`. Apple boot policy and signing are separate from this file
reader.
[Sealed-volume validation](docs/kmod.md#sealed-system-volumes).

## FUSE transport

Requests can be carried on an io_uring instead of on `/dev/fuse`: `-o uring`
asks for it, and `-o uring,sqpoll` also lets the kernel poll the submission
queue, so answering a request costs no system call at all. Both need a kernel
built with `CONFIG_FUSE_IO_URING` and its `enable_uring` module parameter
turned on before the mount, because the kernel only offers the protocol flag
when it is. The polled ring is the fastest of the three by a clear margin —
creating a file 156 µs to 122, reading one 43 to 31, stat 28 to 17 — and
`harness/bench/transports.sh` measures all three back to back.

Neither is the default. They are newer than everything around them, the polled
one costs a kernel thread per ring, and the ordinary transport is what a decade
of Linux filesystems have been debugged on. All three carry the whole suite —
forty-seven checks each, and a transport that only the benchmarks had been run
over would not be worth quoting numbers for:

    harness/run-all.sh
    APFUSE_OPTS=uring harness/run-all.sh
    APFUSE_OPTS=uring,sqpoll harness/run-all.sh

## License

Each file's `SPDX-License-Identifier` line gives its licence; the texts are
in [LICENSES/](LICENSES).

- The shared Rust crates, the FUSE frontend, the CLI, `aurora-stub`, the
  test harness and the docs: MIT or GPL-2.0-only, at your option
  (`MIT OR GPL-2.0-only`).
- The kernel module (`kmod/` and `crates/apfs-kmod`): GPL-2.0-only
  (`kmod/apfs_uapi.h`: `GPL-2.0-only WITH Linux-syscall-note`). It links the
  dual-licensed crates.

The Unicode tables in `crates/apfuse-core/src/unicode/tables.rs` are generated
from the Unicode Character Database, which is under the Unicode License v3
([LICENSES/Unicode-3.0.txt](LICENSES/Unicode-3.0.txt)).

The LZFSE decoder (`crates/apfuse-compress/src/lzfse.rs`) is derived from the
[lzfse reference implementation](https://github.com/lzfse/lzfse), Copyright (c)
2015-2016 Apple Inc., under the BSD 3-Clause license
([LICENSES/BSD-3-Clause-lzfse.txt](LICENSES/BSD-3-Clause-lzfse.txt)). The LZVN decoder
(`crates/apfuse-compress/src/lzvn.rs`) follows the opcode table of the same
reference's `lzvn_decode_base.c` and carries the same notice.

The test harness patches for [apfsprogs](https://github.com/linux-apfs/apfsprogs)
(`harness/kvm/apfsprogs.patch`, `harness/oracle/apfsck-fixed-toc.patch`,
`harness/linux/apfsck-stub.py`) modify GPL-2.0-only code and are GPL-2.0-only.

Apple, APFS, FileVault and macOS are trademarks of Apple Inc. This project is
not affiliated with or endorsed by Apple. It is written from the public
Apple File System Reference and from observing on-disk behaviour.
