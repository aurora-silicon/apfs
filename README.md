# APFS Linux RS

APFS Linux RS develops a Linux kernel filesystem for Apple File System
containers. The `apfs` module uses the same Rust on-disk code as the
userspace driver for metadata checksums, checkpoint geometry, B-tree traversal,
node serialization and split planning, inode extended fields, and Unicode directory names. Whole-file and range reflinks use the shared
Rust extent and reference-count code. Both frontends also use the Rust zlib
and LZVN decoders for inline and resource-fork data. Open-unlink recovery,
hard-link field encoding, extent relocation, allocation bitmap searches and updates,
space-manager ownership checks, bitmap-ring rotation, free-queue node encoding,
and lifetime data-block accounting also run in the
shared Rust core. Linux VFS integration, page-cache I/O and the
kernel transaction engine are currently in C. Migrating the remaining
filesystem logic to the shared Rust implementation is ongoing.

## Status and risks

This is experimental filesystem code. **Back up first, and never write to
the only copy of anything you care about.**

- **Read-only by default.** A mount without options never writes to the
  device.
- **Writing is experimental.** It needs `-o experiment` and is refused
  without it. It is tested on disposable images and test volumes, not on
  data anyone depends on.
- **FileVault on Apple silicon is untested on hardware.** Unlocking a macOS
  FileVault Data volume with the user's password, and writing to volumes
  with a key for each file (the Secure Enclave path), have not been tested on
  real Macs.
- **Passphrase-only encrypted volumes** are tested in virtual machines only.
- **Compression:** files compressed with LZFSE are read but never written
  compressed; LZBITMAP and other codecs return an error.
- **Volumes with a key for each file:** cloning and extended attributes too
  large to keep inline are refused.
- **Sealed System volumes** are read-only.
- **Snapshots made by Linux are new.** Creating and deleting snapshots from
  Linux has had far less testing than reading the ones macOS makes.

Build the module against a prepared, Rust-enabled kernel with the matching
Rust compiler. The default mount is read-only. Use an APFS container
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

The Rust-backed module has per-workload Linux measurements, macOS round-trip
checks and checkpoint recovery tests. The validation report identifies the
kernel, image and sync method used for each comparison.
[Rust-backed module validation](docs/kmod.md#rust-backed-module-validation)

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

LZVN has no published specification, so it has its own check:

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

Not yet: writing compressed files, the LZFSE and LZBITMAP codecs, Fusion
containers, and writing a volume whose files each have a key of their own.
Writing a sealed volume is refused rather than done badly.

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
read-only. They verify the catalog root, child nodes, and logical file data.
The `seal_sha256=<64 hex digits>` mount option binds a mount to a supplied
root. Both frontends can select an unencrypted named snapshot with
`snapshot=<name>`. Apple boot policy and signing are separate from this file reader.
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

Licensed under either of the MIT license or the GNU General Public License,
version 2 only, at your option (`SPDX-License-Identifier: MIT OR GPL-2.0-only`).
The texts are in [LICENSES/](LICENSES). The kernel module declares
`MODULE_LICENSE("Dual MIT/GPL")`.

The Unicode tables in `crates/apfuse-core/src/unicode/tables.rs` are generated
from the Unicode Character Database, which is under the Unicode License v3
([LICENSES/Unicode-3.0.txt](LICENSES/Unicode-3.0.txt)).

The LZFSE decoder (`crates/apfuse-compress/src/lzfse.rs`) is derived from the
[lzfse reference implementation](https://github.com/lzfse/lzfse), Copyright (c)
2015-2016 Apple Inc., under the BSD 3-Clause license
([LICENSES/BSD-3-Clause-lzfse.txt](LICENSES/BSD-3-Clause-lzfse.txt)).

The test harness patches for [apfsprogs](https://github.com/linux-apfs/apfsprogs)
(`harness/kvm/apfsprogs.patch`, `harness/oracle/apfsck-fixed-toc.patch`) modify
GPL-2.0-only code and are GPL-2.0-only.

Apple, APFS, FileVault and macOS are trademarks of Apple Inc. This project is
not affiliated with or endorsed by Apple. It is written from the public
Apple File System Reference and from observing on-disk behaviour.
