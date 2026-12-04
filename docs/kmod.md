# The kernel module

`kmod/` builds the Linux `apfs` filesystem. All of the filesystem's logic is
the Rust engine the FUSE mount also uses, built freestanding for the kernel by
`crates/apfs-kmod` and linked into the module as one object; the C files are
VFS, iomap and block I/O glue around it (`kmod/apfs_engine.h` is the
interface). The kernel needs no Rust support of its own, but must have been
built with clang.

    make -C kmod LLVM=1
    insmod kmod/apfs.ko
    mount -t apfs -o ro /dev/loop0 /mnt/apfs

`-o volume=n` picks a volume within the container, `-o volume_uuid=UUID` picks
one by its UUID, and `-o snapshot=NAME` mounts one of its snapshots. A mount
for writing takes `-o experiment` while the write path is new, and is checked
by the write suites of [kvm-write-suites.md](kvm-write-suites.md). An encrypted
volume needs its passphrase, which `kmod/mount.apfs` asks for and hands to the
kernel as a file descriptor (`passphrase_fd=`), never as a mount option:

    make -C kmod mount.apfs
    kmod/mount.apfs /dev/loop0 /mnt/apfs -o ro,volume=1
    kmod/mount.apfs /dev/loop0 /mnt/apfs -o rw,experiment,volume=1

One with a single key for everything (a disk image, an external disk) can be
written; one with a key for each file, as FileVault keeps a Data volume on
Apple silicon, is mounted read-only, because every file it makes needs a new
key from the Secure Enclave.

A volume whose key only the passphrase protects (a disk image, an external
disk) is decrypted on the CPU; on Apple silicon the Secure Enclave unwraps the
keys and the NVMe controller decrypts inline. The module therefore builds only
against a kernel with the Aurora SEP interface and inline encryption
(`CONFIG_APPLE_SEP_FV_INTERFACE`, `CONFIG_BLK_INLINE_ENCRYPTION`).
[encrypted-volume-read-path.md](encrypted-volume-read-path.md) has the design.
`harness/kvm/read-suite.sh` holds the module against the `apfuse` CLI and
against the C module it replaced, on Apple- and Linux-made volumes, in a KVM
guest; `harness/kvm/encrypted-suite.sh` does the same for encrypted volumes.

## Where it stands (2026-11-25)

Every suite below passes against the module built from the Rust engine, in
KVM guests running the host's own kernel (7.3.0-1-28-ARCH, 16 KiB pages):

| Suite | Result |
|---|---|
| `read-suite.sh`: the module against the CLI and the C module, Apple- and Linux-made volumes | 129 / 129 |
| `encrypted-suite.sh`: FileVault volumes, read | 19 / 19 |
| `encrypted-write-suite.sh`: a FileVault volume with one key, written, read back cold, held against the CLI's decryption | 19 / 19 |
| `write-suite.sh`: names, links, attributes, ACLs, extents, space, clones, mmap, fsx, concurrency, I/O errors, each image through `apfsck -cuw` and the CLI | 93 / 93 |
| `fsx-suite.sh`, 16 x 10,000 random operations against a model | 20 / 20 |
| `namespace-suite.sh` | 42 / 42 |
| `crash-suite.sh`: guests killed mid-workload, 180 trials | 180 / 180 |
| `fault-suite.sh`: device-mapper faults under a mounted volume | 28 / 28 |
| `enospc-suite.sh`: full volumes and volume quotas | 21 / 21 |
| `fuse-suite.sh`: the FUSE server of the same engine, written, checked, and read back by the module | 14 / 14 |
| `harness/linux/aurora-stub.sh`: the stub tool, which writes through the same engine, on images of this Mac's stub | every scenario |

The C module this replaced fails `apfsck -c` on every volume it writes
(block zero is never rewritten), changes nothing on a rename to another
spelling of the same name, gets ENOSPC with a quarter to a half of a volume
unused, and cannot write a volume with a quota; see
[kvm-write-suites.md](kvm-write-suites.md) for these and for the benchmarks.

How a write goes:

- Every change is an operation on the engine's open transaction
  (`apfuse_fs::session`), which publishes it as a checkpoint when it is full,
  half a second old, or asked to by `fsync` or `sync`. A checkpoint is two
  device round trips: everything it names, as plugged bios with one wait,
  then its superblock with `REQ_PREFLUSH | REQ_FUA`.
- File data is delayed. `write()` and a fault on a shared mapping promise
  room for the blocks they dirty, so ENOSPC (or EDQUOT) comes then, not at
  writeback. Writeback rewrites a block of the file's where it lies when
  nothing else references it (no clone, no snapshot), as ext4 and XFS do,
  and otherwise maps the run to blocks held for the write that no
  checkpoint names; the write is recorded from the mount's workqueue once it
  lands, and a failed one gives the blocks back. No checkpoint names data
  that is not on the device, and no commit waits for data. A block written
  since the last `fsync` may therefore hold the old bytes or the new after
  a crash, which is what POSIX promises and what the crash suite checks;
  see [File-data checkpoints and overwrites](#file-data-checkpoints-and-overwrites).
- A file whose last name goes is reaped on the workqueue once nothing holds
  it; an operation that finds no room waits for pending reaps and tries once
  more, and `statfs` waits for them.
- An operation that fails part-way breaks the session: the volume takes no
  more changes until it is mounted again, and the log says why, once.

On this Mac's own NVMe, read-only and through the CLI (the same engine,
userspace): every container's allocation maps check out, the 80 GB macOS
container's included; the sealed macOS 27 system volume walks whole, all
514,409 entries and their attributes; and `/bin`, `/sbin` and `/usr` read
back with every block checked against the seal. The module itself has not
been loaded on this machine.

On a MacBook Neo (J700), the module ran on real hardware, loaded into the
stock Fedora kernel (7.3.0-41.fc44.aurora, built for it from linux-aurora
6f618bcc with the distribution's own config and clang 22.1.8):

- read-only on the internal NVMe (`harness/hw/nvme-row.sh`, every
  unencrypted volume through a read-only loop device, an encrypted one from
  its partition set read-only for the mount): the allocation maps of all
  four containers check out; every volume mounts, the sealed macOS System
  volume among them, whose 486,601 entries read whole with every block
  checked against the seal; the Fedora stub's Data volume unlocks through
  the Secure Enclave; each listing matches the CLI's, except one Recovery
  volume where both modules see a tree the CLI's walk misses;
- the write suite (93), fsx (20) and the ENOSPC suite (21) on image files in
  the Neo's `/tmp`, through `guest.py --remote`; the namespace suite's
  power-loss trial needs a guest and is the only one that does not run.

What it does not do yet: clone on a volume with a key for each file
(FileVault on Apple silicon), whose other writes are in but not yet tried on
hardware; write a snapshot or a sealed system volume; O_DIRECT and NFS
export.

The sections below describe the earlier kernel implementation, whose C
engine handled transactions and writes: the Rust-backed validation section
reports its Linux and macOS results by workload, with the image, hardware and
sync settings where available, and the later historical measurements
describe the implementation before that.

## Rust-backed module validation

On the M2 Pro running Linux 7.3.0-1-28-ARCH, the module loaded dynamically
and passed create, unlink, rename and checkpoint tests on disposable images
in both case modes. The host smoke test uses `mkapfs`, a private mount
namespace and loop devices created for the test.

    sudo insmod kmod/apfs.ko
    sudo harness/linux/kmod-local-smoke.sh
    sudo rmmod apfs

A separate run created three directories of 2,000 empty files each and called
`fsync` on each directory before stopping the timer. On a 256 MiB tmpfs-backed
loop image the median was 126,207 files/s. All 6,000 files survived remount,
and the resulting image passed the independent Linux `apfsck` checker.
This measures in-memory backing.

### Allocation checks and large containers

Large containers can add a level of chunk-info address blocks (CABs) to
their allocation map. The shared Rust core validates each group's index,
child count, physical identity and checkpoint generation. Both writers
copy changed CABs into the internal pool and queue their old addresses for
later release. Unchanged groups retain their block addresses.

The Linux module wrote two case-distinct files on a sparse 17 TiB,
4 KiB-block, case-sensitive image made by `mkapfs`. Metadata and file data
changed two of its three CAB groups. A cold read-only remount recovered both
contents. The Rust userspace writer also preserved case-distinct names and a
snapshot on a 9 TiB image with two groups. Linux `apfsck` accepted the
resulting images. To compare the allocation indices of a seed and a written
image independently, run `python3 harness/oracle/cab-check.py before.img
after.img 0 1`, listing each CAB index the workload changed.

The kernel and userspace writers check bitmap ownership and rotate the
internal-pool bitmap slots through the shared Rust core. Both also encode the
free queue with the Rust B-tree serializer. Apple's checker found a stale
maximum value length when a queue that had contained only single-block
releases acquired an eight-byte count. The root trailer now records that
transition even when the records span multiple leaves.

Both write paths rejected 15 allocation inconsistencies on each of the 4 KiB
and 16 KiB block-size fixtures. Every complete image retained its SHA-256 digest. The cases include
reserved blocks marked free with a balanced free count, duplicate ownership
of a bitmap slot, missing and unowned internal-pool blocks, and inconsistent
queue or table metadata. The read-only allocator check also examined 660
chunks across all four APFS containers on the M2 Pro's NVMe.
[Regression harness](../harness/linux/allocation-guards.py)

Apple formatted case-sensitive 512 GiB and 2 TiB sparse containers. Both
Linux writers created distinct `Data` and `data` files, overwrote and synced
a 4 KiB block 200 times after warmup, and wrote a sparse marker beyond 1 TiB.
The kernel's 2 TiB image placed the 4 KiB file beyond the 1 TiB physical
offset. Independent Linux `apfsck` and Apple's `fsck_apfs -n` accepted all
four returned images. macOS mounted each image read-only and verified the
names, final block, hole and marker. [Apple verification and workload](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44921080391)

Median time per 4 KiB overwrite and sync is in milliseconds. Linux ran on the
M2 Pro and macOS on a hosted runner. Both used image-backed storage.

| Logical container size | Linux kernel fsync | Linux FUSE fsync | macOS fsync | macOS F_FULLFSYNC |
| --- | ---: | ---: | ---: | ---: |
| 512 GiB | 1.268 | 1.252 | 0.093 | 2.181 |
| 2 TiB | 1.256 | 1.363 | 0.095 | 1.866 |

Apple's full-sync operation explicitly requests a device-cache flush. The
backing devices and hosts differed, and the test did not simulate power loss.
[Apple fsync documentation](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/fsync.2.html)

### File-data checkpoints and overwrites

**Policy since 2026-11-25:** the Rust-engine module rewrites an unshared
block of a file in place, whichever checkpoint first named it, and copies on
write only what a clone or a snapshot shares and what a hole leaves to fill.
It used to copy on write every block a published checkpoint named, which
kept each checkpoint's file data as it was until the checkpoint after it,
at the price of splitting the file's extents on every overwrite: a random
4 KiB overwrite with `fsync` ran at a third of the C module's rate on the
Neo. The C module on `main` writes in place too. What macOS does is not yet
measured: [`harness/macos/oracle.pl`](../harness/macos/oracle.pl) asks it
with `F_LOG2PHYS_EXT` on an APFS RAM disk, on any Mac that can run it.

The text below describes the earlier, copy-on-write implementation.

A seven-byte buffered overwrite used to change the contents of an already
published checkpoint as soon as Linux wrote the dirty page. The kernel now
redirects published blocks during writeback, including writes through a
shared mapping held across fsyncs. A checkpoint waits for its submitted data
bios. Rust supplies the same bitmap search and update routines to both
frontends and validates the physical and logical bounds of a relocation.

On disposable images with 4 KiB and 16 KiB APFS blocks, two successive
checkpoint captures preserved every expected byte of a 64 KiB file. Fault
injection covered failed metadata publication, file data I/O, clone source
reads, partial overwrites, shared mappings and truncation. Eight writers
completed 256 concurrent overwrite/fsync cycles and their files matched after
remount. Extending a 317-byte file with a 64 KiB preallocated extent returned
zeros across its newly visible gap for both pwrite and truncate.
[Device-mapper fault test](../harness/linux/kmod-write-errors.py)

Large private-directory orphans can exhaust a small container's free queue
before the device runs out of blocks. The kernel now retires their leading
physical claims in bounded transactions. An injected error interrupted the
second recovery checkpoint on a 64 MiB Apple-formatted image. The next mount
resumed from the first remaining extent. Apple's checker accepted the
intermediate and recovered containers. Its driver also verified the contents
of the overwrite checkpoints and the case-sensitive and case-insensitive
round trips from both Linux frontends. [Apple verification](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44917893560)

File extents now use the same Rust decoder for kernel reads, truncate,
unlink and orphan recovery, and for Rust userspace reads and edits. It checks
the record widths, block alignment and full address range. Truncate and
unlink check that successive records advance in catalog order. The kernel
also uses the shared B-tree search for pinned nodes and decoded edit nodes.

On 4 KiB and 16 KiB disposable volumes, both frontends truncated a sparse
file with 149 written runs and unlinked a hard-linked peer with 137 inline
and streamed attributes. A read-only remount verified the retained bytes,
hole boundaries and final size through either frontend. An independent
catalog walk found 42 ordered records in each output, and the allocation-map
checks passed at both block sizes. Linux `apfsck` accepted the 4 KiB results. On 16 KiB images it rejected the object-map root's
fixed table size. That checker requires 1,812 bytes for the root table.
The tested Apple-created input used 1,808 bytes. The Linux writer at
that revision emitted 1,824. The current geometry is described below.
[Fragmented truncate and unlink workload](../harness/linux/extent-release.py)

On the M2 Pro, a read-only whole-disk scan matched all six Linux GPT
partition extents and verified the allocation maps in four APFS containers.
A block-level read-only view of the macOS System partition also yielded
identical metadata and contents through the updated kernel and FUSE drivers
for 1,173 regular files in `bin`, `sbin`, `usr/bin` and `usr/sbin`
(567,783,451 bytes).

For native macOS verification, unpack the retained extent images and run
`bash harness/oracle/kernel-roundtrip.sh check-extents IMAGE_DIRECTORY`.
This attaches each fixture read-only, runs Apple's checker, verifies all
four Linux outputs and benchmarks the same seeded file with native APFS.

The overwrite benchmark writes an already committed 8 MiB file, then issues
256 pseudorandom 4 KiB overwrites. Each timed batch includes the requested
sync. The kernel now groups consecutive dirty folios into bios of up to 1 MiB.
The Rust extent editor can exchange up to 16 plain extent records in one
transaction edit. It preserves untouched edge blocks, stops at allocation or
crypto boundaries, and separates edits when the free queue has limited room.
Adjacent catalog keys are removed one leaf at a time.

On the 16 KiB-page M2 Pro with transparent huge pages disabled, FIEMAP
reported 512 extents after the baseline's first sequential overwrite and
846 on each sequential pass after random patching. With batched writeback
the corresponding counts were eight and 34. On file-backed copies of the
same Apple-formatted seed, median throughput was as follows, in MiB/s.

| Workload | Linux baseline `aade42c` | Linux batched | Hosted macOS fsync | Hosted macOS F_FULLFSYNC |
| --- | ---: | ---: | ---: | ---: |
| Sequential overwrite | 594.3 | 785.8 | 2,617.1 | 1,522.6 |
| Random 4 KiB overwrite | 150.3 | 137.0 | 47.7 | 47.6 |

Linux ran 20 samples per build in alternating baseline/candidate order.
macOS ran 15 per sync method. The host hardware, backing storage and flush
semantics differ. On Linux with tmpfs backing, sequential throughput rose
from 1,070.6 to 2,342.3 MiB/s and random throughput from 390.1 to 504.3 MiB/s.
The file-backed random result was lower than the baseline in this run.
[Benchmark](../harness/bench/overwrite.py) and [macOS run with Linux measurements](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44925605143).

A second 20-sample file-backed comparison included ordered checkpoint writes.
The baseline measured 564.6 MiB/s sequential and 131.3 MiB/s random. The
updated driver measured 782.0 and 139.0 MiB/s. Sequential throughput improved
in both comparisons. Random throughput on file-backed storage varied in
direction. The loop device emulated FUA in both runs.
[Second Linux measurement set](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44928178184)

Tests covered concurrent mmap and buffered writes to one file, its unchanged
clone after remount, failed data I/O inside a multi-folio batch, and failed
checkpoint publication after a 3 MiB overwrite. Apple verified the old and
new checkpoint contents, a fragmented overwrite with 1,024 surviving neighbor
files, both case modes, and a 2 TiB image. Independent Linux `apfsck` passed
the checkpoint captures, fragmented workloads on uncompressed fixtures, and
the 2 TiB image. The Linux checker reports the same compressed-resource
diagnostic on the original and returned compressed fixture. Apple's checker
accepted that fixture. [Fault and recovery harness](../harness/linux/kmod-write-errors.py)

### Round trip through the Apple driver

macOS 15.8.2 created and seeded a case-sensitive and a case-insensitive volume.
The M2 Pro Linux module mounted each image writable, changed the seed file,
wrote past EOF, created a hard link and symlink, renamed a Unicode filename,
changed an xattr, mode and modification time, and inserted and removed
directory entries across multiple B-tree nodes. Linux checked the result again
after remount. Apple's `fsck_apfs -n` accepted both returned containers and
volumes. macOS mounted both read-only and verified the expected bytes and
metadata. [Formatting run](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44890919273)
and [verification run](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44891000084).

The same Python workload created 2,000 empty files and called `fsync` on
their directory, five times on each operating system. The median was 119,974
files/s on the native M2 Pro Linux host and 36,496 files/s on the GitHub
`macos-15` runner. Both used a case-sensitive Apple-formatted image backed by
a host file. The machines, backing filesystems, virtualization and cache
conditions differed. A same-hardware comparison is still outstanding.

To repeat it, push the source to a `validation/apfs-oracle-*` branch of this
repository, or run the macOS workflow manually. Download its
`macos-apfs-fixtures` artifact into a directory called `seeds`. On Linux
with the module loaded, use a new output directory:

    sudo harness/linux/kmod-macos-roundtrip.sh seeds linux-output

On a Mac, run `bash harness/oracle/kernel-roundtrip.sh check linux-output`.
To exercise the Rust CLI and FUSE frontend, run the Linux harness with
`--fuse` before the two directory arguments. For hosted validation, put the two generated gzip files under `oracle-input/`
on the validation branch and push it. The workflow checks these synthetic
fixtures and reports the result for each volume.

### Object-map version retirement

Before replacing a virtual object's mapping, the writer looks up the
predecessor in the transaction-visible physical object map. The shared Rust
decoder returns the stored transaction ID and distinguishes a live mapping,
a deletion marker and an absent key. A read failure stops the edit. The
kernel also propagates errors when releasing replaced metadata blocks, and
both frontends reject an out-of-range volume allocation count before
publishing a checkpoint.

When the previous mapping occupies a transaction-owned leaf and changing its
key preserves the order and parent separator, the Rust editor updates its XID
and value in place. Boundary keys use the normal tree editor. Snapshot-visible
mappings stay where they are.

The userspace writer records a deletion marker when removing a catalog object
still visible to a snapshot. When deleting snapshots it checks the staged
object map's node identities, levels, separators, ordering and totals before
retiring entries. A deletion marker owns no physical storage. For older images
with extra live mappings, the writer verifies the catalog generations reached
from the deleted snapshot, the live volume and every retained snapshot before
reclaiming legacy nodes.

On 4 KiB and 16 KiB disposable images, the workload removed 2,400 of 3,200
files and replaced each surviving file's attribute twice. The independent
object-map walker verified a single live version per OID and checked the
target block's checksum, OID and XID. A device-mapper read fault confined to
the committed container object-map root made fsync return `EIO`. A read-only
remount recovered the previous checkpoint XID and original file contents.
[Retirement workload](../harness/linux/fixed-node-growth.py) ·
[Object-map verifier](../harness/oracle/fixed-tables.py) ·
[Checkpoint tests](../harness/linux/kmod-write-errors.py)

A 320-file snapshot fixture retained the original contents and the later
80-file view. Deleting the two snapshots in either order preserved the
remaining view. The final map contained no obsolete versions or deletion
markers. A separate older image with 2,400 retired catalog nodes and no
deletion markers went from 4,190 mappings to 895 after snapshot deletion.
The live catalog had exactly 895 nodes. Linux `apfsck` accepted the
snapshot history, both deletion orders, the legacy recovery and both 4 KiB
writer outputs. The 16 KiB object-map layout still draws the checker
diagnostic described below. For native macOS checks, run
`bash harness/oracle/kernel-roundtrip.sh check-omap IMAGE_DIRECTORY`.
[Snapshot retention workload](../harness/linux/omap-snapshot-retirement.sh)

Four native M2 Pro trials per build used fresh copies of the same Apple-formatted
16 KiB seed on CPU 6. Retiring 2,400 files and rewriting 800 attributes twice,
including eight directory fsyncs, took medians of 173.19 ms at `1dc3c44`
and 152.17 ms with the updated module. This measures the Linux kernel
implementations on the same host. For the matching macOS workload, run
`bash harness/oracle/kernel-roundtrip.sh benchmark-omap IMAGE_DIRECTORY`.
Each of its four trials writes a fresh copy of the included benchmark seed.

### Fixed-size object maps and free queues

In a fixed-layout APFS node, each table entry uses four bytes for its key
and value offsets. The shared Rust writer reserves complete pairs for
fixed-layout records and grows the table when additional records fit. It
checks stored key and value widths against the sizes the reader will infer.
In a free-queue leaf, the key alone represents a one-block release. Both
writers now budget these records by their encoded size and use the same Rust
packer for leaves and index nodes. A 4 KiB root with a one-node budget held
170 one-block releases in the regression test. The same budget correctly
refused 170 separated two-block releases. New object-map and free-queue
nodes draw from a checked container object-ID counter.
[Apple File System Reference, B-trees](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)

In the untouched Apple fixtures, object-map leaf tables occupied 448 bytes
on 4 KiB nodes and 1,808 bytes on 16 KiB nodes. Free-queue leaf tables
occupied 576 and 2,328 bytes. The updated writer reproduced these nominal
layouts. A read-only sample of the M2 Pro's existing 4 KiB object maps also
found 448-byte leaf tables and 576-byte internal tables. These are measured
layouts for the stated geometries. A dense leaf containing ghost records can
require a larger table.

Kernel and FUSE each added 3,200 files with 3,000-byte attributes to copies
of Apple's 4 KiB and 16 KiB seeds. Both writers split the volume object map
and verified every attribute after remount. A separate image parser followed
all reachable object-map and free-queue nodes, checked their checksums,
key ordering, child separators, alignment and occupied byte ranges, and
matched the record counts and queue totals to the roots and spaceman.
[Growth workload](../harness/linux/fixed-node-growth.py) · [Fixed-node verifier](../harness/oracle/fixed-tables.py)

Kernel and FUSE also read back all 3,200 attributes from each other's images.
An ordinary file creation and write on a disposable copy of a prior Linux
16 KiB image changed its active object-map leaf tables from 1,824 to 1,808
bytes and its free-queue leaf tables from 2,336 to 2,328 bytes. The file
contents survived reopening. Existing images require no conversion step.

On the native M2 Pro, 128 disjoint single-block hole punches followed by
fsync took a median of 5.26 ms with the prior module (`990a87e`) and
5.92 ms with the updated module. Each build ran 20 timed batches on four
fresh copies of the same 16 KiB Apple seed, with CPU 6 affinity. The observed
ranges were 1.75–11.41 ms and 1.69–10.60 ms, respectively.
[Hole-punch workload](../harness/bench/punch.py)

Unmodified Linux `apfsck` accepted both 4 KiB outputs. It requires exactly
1,812 bytes in a 16 KiB fixed object-map leaf table, which cannot place the
key area on an eight-byte boundary when it follows the 56-byte header.
It rejected the 1,808-byte layout on the untouched Apple input and both
new outputs. The native macOS read-only check for the four exported images
is `bash harness/oracle/kernel-roundtrip.sh check-fixed IMAGE_DIRECTORY`.

A diagnostic build of upstream Linux `apfsck` at `b9c4cb4` changes one
calculation. It rounds the nominal four-byte table-entry count down to an
even number for object maps and spaceman free queues. With that patch the
checker accepted the unmodified Apple 16 KiB seed, the kernel fixed-node
growth and object-map retirement images, and the kernel and FUSE hidden
reservation images tested here. It still rejected an older Linux object map
with a 1,824-byte table. These results used the patched Linux checker.
[Checker patch](../harness/oracle/apfsck-fixed-toc.patch) ·
[Upstream checker source](https://github.com/linux-apfs/apfsprogs/blob/b9c4cb404f88ffab6c4f260bbab29a8fb4784907/apfsck/btree.c)

### Directory removal and replacement

Kernel and Rust userspace writers check the transaction-visible catalog before
removing an empty directory or replacing it during rename. A directory
record blocks removal with `ENOTEMPTY`. A failed catalog read returns its
I/O error. An empty range must agree with the signed child count, including
pending kernel parent updates. The image CLI also checks intermediate path
components and rejects moving a directory into itself or a descendant before
editing either name.

The shared Rust lower-bound lookup borrows one catalog node at a time and
remembers the nearest right-hand subtree in case the requested key falls
between leaves. It checks each visited node's object ID, type, level and
layout. The kernel reads staged nodes directly and pins committed nodes for
the duration of a search step.

On disposable plain, case-sensitive hashed and case-insensitive hashed
volumes, both frontends refused to replace a directory with 180 children,
then accepted replacement after the last unlink. On the 16 KiB plain fixture,
a device-mapper error on the first child leaf returned `EIO` from both
rmdir and rename. Restoring the device allowed a retry on the same mount.
Each refused CLI subtree move and non-directory path left the entire image
byte-identical. [Directory removal workload](../harness/linux/directory-removal.py)

The M2 Pro timed 1,000 empty-directory removals and one parent fsync on
disposable copies of the same Apple-formatted case-sensitive seed. Ten passes
per build across two mounts each gave medians of 10.81 ms at `e62c904` and
9.03 ms with the Rust lookup. The ranges overlapped. The same benchmark runs
in the native macOS fixture workflow. [Directory removal benchmark](../harness/bench/rmdir.py)

Linux `apfsck` accepted the four 4 KiB kernel and FUSE results. It rejected
the 16 KiB object-map root layout on both outputs and on an untouched
Apple-formatted image. The independent catalog walk and allocation checks
passed on all six outputs. The native read-only verification command is
`bash harness/oracle/kernel-roundtrip.sh check-directories IMAGE_DIRECTORY`.

### Linux POSIX ACLs

The kernel stores the bytes returned by Linux's POSIX ACL serializer under
`system.posix_acl_access` and `system.posix_acl_default`. Earlier versions
discarded the serializer's returned buffer and persisted a different buffer.
The inode cache could mask the error until remount. The corrected reader
validates the complete ACL before caching it. A malformed existing ACL
requires replacement from a known-good source.

A create transaction records the child inode, inherited access and default
ACLs, directory entry and parent update together. Linux supplies the owner,
group and setgid inheritance. The kernel and userspace writers now share the
Rust constructor and encoder for the fixed inode fields. Updating an ACL or
changing its permission mask stages the inode mode and ACL in the same
transaction. Streamed ACLs use the existing APFS xattr storage path.
Multi-key encrypted volumes retain their restriction on creating new xattr
streams.

On disposable 4 KiB and 16 KiB images, cold mounts verified inheritance,
mask changes, setgid groups and named-user access. The same workload passed
on Linux tmpfs. A full APFS image refused a chmod and a child creation with
a 62,436-byte ACL. The old mode and ACL remained intact and both operations
succeeded after space was freed. Failed checkpoint publication preserved the
previous mode, access ACL and parent default ACL. A native M2 Pro mount also
round-tripped `setfacl` and `getfacl` across remount.
[ACL workload](../harness/linux/posix_acl.py) · [Checkpoint tests](../harness/linux/kmod-write-errors.py)

The Rust reader verified the streamed payloads byte for byte. FUSE verified
the 600-user ACL metadata from the kernel images on read-only remounts.
Linux `apfsck` accepted both 4 KiB images and rejected the 16 KiB object-map
layout, which it also rejects on an untouched Apple-created image. The
independent catalog walk and the allocation-map checks passed on all four
outputs. For Apple's checker and native readback of the Linux xattrs, run
`bash harness/oracle/kernel-roundtrip.sh check-acl IMAGE_DIRECTORY`.

Ordinary creation without a default ACL was timed on the M2 Pro, using the
same Apple-formatted seed and one CPU. The previous module (`d6a36ba`) and
the updated module each ran ten passes across two fresh mounts. Median time
for 2,000 creates and one directory fsync was 13.50 ms and 13.10 ms,
respectively. The observed timing ranges overlapped.

### Directory splits, inode fields and device numbers

A previous kernel build could lose a name during a cascading B-tree split.
A parent node retained a pointer to a separator key that the next split reused.
The regression appeared while renaming 2,000 short names to 255-byte names.
The kernel now keeps each key in its source node for the lifetime of the
edit. Both frontends use the shared Rust split planner, which accounts for
each node's table of contents and the root trailer. The regression checks
the complete directory and the inode number behind every name after remount.
Apple verified all 2,000 inode identities and checked the returned images from
both frontends in both case modes. [Round-trip results](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44907876572).

The shared Rust extended-field codec checks field identities, lengths,
alignment and output capacity before rewriting an inode. An edit preserves
unrelated fields and their flags. Temporary buffers use actual inode lengths
and the B-tree node capacity. Tests cover records above 1 KiB, more than
16 fields, and removal of a file with a 3,000-byte embedded attribute.

APFS device nodes use Darwin's 8-bit major and 24-bit minor number. The
kernel and FUSE convert this at the Linux boundary. Linux reports
`EOVERFLOW` for an unrepresentable device number. Creating a 0:0 device
returns `EOPNOTSUPP` because Apple's checker diagnoses that on-disk value.
Earlier Linux builds stored Linux-encoded device numbers. Existing special
nodes from those builds need their intended major and minor checked against
their original manifest. Regular files use a separate inode type.
[XNU device encoding](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/types.h)
and [Apple's zero-device diagnostic](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44905291825).

### Timestamp persistence and fsync

The shared Rust timestamp codec preserves pre-1970 values and the fractional
seconds at both signed 64-bit nanosecond limits. The kernel gives a new inode
the same creation instant in memory and on disk. Link count and ctime changes
are staged together. A directory's pending child-count update preserves a
later explicit mtime or ctime, including an mtime of zero. This fixes the
archive-restore case where setting a directory's timestamp after creating
its children appeared to succeed until remount.

On 4 KiB and 16 KiB Apple-formatted images, both Linux mounts read an
Apple-set 1900 birth time and wrote nanosecond timestamps on regular files,
directories and symlinks. Apple's checker accepted all four Linux outputs.
A read-only macOS mount compared all four inode times with the values seen
on Linux and verified the hard-link and concurrent writeback results. Linux
`apfsck` passed both 4 KiB outputs. It rejected the 16 KiB object-map table
on the untouched Apple input and the outputs. In the mapped-write test,
FUSE could deliver an outstanding store after a timestamp change. The
verified archive ordering flushes mapped stores before setting final times.
[Native timestamp workload](../harness/oracle/inode-times.c) ·
[Concurrent writeback workload](../harness/linux/time-writeback.py) ·
[Apple verification](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44944804282)

An fsync of a timestamped inode can now include cached, metadata-dirty peers
in its checkpoint. A fixed-size per-mount table holds recent inode numbers.
The VFS retains ownership of dirty state and inode lifetimes. A collision,
eviction, busy peer, or full transaction can reduce batching. Each file's
own fsync still performs its synchronous writeback and checks for errors.
Injecting a checkpoint failure preserved both files' previously synced
timestamps on remount.

The workload updated 64 files with distinct post-2038 nanosecond values,
then synced every descriptor. On the M2 Pro, the checkpoint XID advanced
from 4 to 68 on the previous revision and from 4 to 5 on the updated one.
Eight interleaved runs per Linux revision used CPU 6 and fresh copies of
the same raw Apple image. The hosted macOS 15 runner used the same seed
and script for three runs per sync mode. Figures are medians of run medians.

| Measurement | Linux before (`f66ac8f`) | Linux updated (`2fda53f`) | macOS fsync | macOS F_FULLFSYNC |
| --- | ---: | ---: | ---: | ---: |
| Timestamp update, µs/file | 0.655 | 0.544 | 7.100 | 7.469 |
| Update and sync all 64 files, ms | 51.268 | 0.903 | 0.482 | 2.133 |

The M2 Pro and hosted macOS runner have different hardware and backing
storage. [Benchmark](../harness/bench/inode-times.py) ·
[Linux samples and checkpoint counts](https://github.com/aurora-silicon/apfs-linux-rs/blob/8ce2c03537d7936d0ff969a3fdb6eb81b0c545a9/linux-time-results.json) ·
[macOS timings](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44944804282)

### Sparse extent boundaries

The file extent length field holds 56 bits. The Rust encoder divides longer
runs into block-aligned records and preserves the physical and crypto addresses
where applicable. A 64 MiB image is sufficient to exercise the boundary.
Previously, a truncate just above 64 PiB failed with `EUCLEAN` in the module
and left nonconsecutive extents in the FUSE image. The kernel's sparse seek
operations now also update the open file position used by the next read.

Both writers grew and shrank holes spanning multiple records and wrote the
last byte of a file of length `2^63 - 1`. Apple checked all four returned
images (4 KiB and 16 KiB blocks), mounted them read-only, and verified file
sizes, holes, seek positions and marker bytes. Linux `apfsck` also passed
both 4 KiB results and detected the original FUSE gap.
[Sparse workload](../harness/linux/sparse-boundaries.py) ·
[Apple checks](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44933893275)

### Directory records and read errors

**Checkpoint selection.** A normal mount reads the entire descriptor ring.
A readable, incomplete commit leaves the preceding complete checkpoint
eligible. A device read error in the ring makes the latest XID uncertain and
returns `EIO`. In the two-checkpoint fixture, the old module mounted XID 1
when XID 2's commit block was unreadable. The updated module refused both
read-only and writable mounts. With the device mapping restored, it mounted
XID 2. All mount attempts left the regular image byte-identical.
[Checkpoint fault test](../harness/linux/checkpoint-read-errors.py)

**Object maps and stat.** Rust resolves physical object-map nodes for both
ordinary reads and kernel transactions that see staged blocks. It checks
node identity, level, key and value bounds, XID and the mapped block range.
EIO during descent reaches the caller. A read-only cross-check against a
full tree walk matched 238,514 entries across the four APFS containers on
the M2 Pro NVMe. The 7,000-file test image exercised a multi-leaf volume map.

Faulting a symlink target block, a resource-fork catalog leaf, or an
object-map leaf returned `EIO` on Linux. Restoring the block restored the
correct metadata on the same mount. For the fault harness, use a disposable
16 KiB-block fixture and run `metadata-stat-errors.py seed MODE MOUNT` on an
empty mounted volume. Use a normalization-sensitive volume for `omap`.
The `link` input uses a legacy streamed symlink, which can be generated with
the FUSE writer from `5436589`. Unmount, then run the harness as root with
`kernel` or the path to the FUSE binary, the mode, and the image path.
[Metadata fault test](../harness/linux/metadata-stat-errors.py)

The module loaded dynamically on the M2 Pro running `7.3.0-1-28-ARCH`.
Thirteen injected write and checkpoint failures passed on private loop images,
including clone, punch, writeback, mmap and truncate cases. The QEMU run
verified the Apple-created filename fixtures in both modern name modes and
read back the macOS directory edits in all three layouts. It also exported
four kernel-written images. FUSE checked their file contents, names, links and
attributes on read-only remounts. Linux `apfsck` accepted the catalog exhaustion
image and reported its known 255-byte filename limit on the three long-name
images. To check the exported `raw.img`, `sensitive.img`, `folding.img`
and `catalog.img` on macOS, use `bash harness/oracle/kernel-roundtrip.sh
check-metadata IMAGE_DIRECTORY`. This attaches each image read-only.

Kernel create, link, rename and orphan handling use the shared Rust encoder
for plain and hashed directory keys and the fixed part of their values.
Directory listing decodes each entry in Rust. The kernel copies the validated
records into a bounded batch before handing names to the VFS.

Linux FUSE wrote fixtures in all three name modes through this encoder.
After checking them, macOS moved a Linux-created name across directories,
added a hard link under a 763-byte component, appended through that link,
and removed the original alias. Both macOS and Linux read the resulting
contents and verified inode identity and link count after remount.
[Native check](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44953592057) ·
[macOS edits and returned images](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44953858485)

To exercise a read failure, populate a disposable image with
`python3 harness/linux/name-layout.py write MODE MOUNT` and unmount it.
Use `raw` for a normalization-sensitive volume, `sensitive` for a
case-sensitive hashed volume, or `folding` for a case-insensitive volume.
With the module loaded in a test guest, run the fault test as root:

```sh
python3 harness/linux/kmod-readdir-error.py populated.img
```

The test first records the complete listing. It then makes a middle catalog
leaf unreadable through a read-only device-mapper mapping. It requires
`getdents64` to return `EIO`, restores the mapping and retries on the same
open directory. The combined listings must contain every original entry
exactly once. The previous kernel module reported EOF after 169 of 606
entries on the 16 KiB raw fixture.
[Directory workload](../harness/linux/name-layout.py) ·
[Read-error regression](../harness/linux/kmod-readdir-error.py)

**Directory creation benchmark.** Each timed pass created 2,000 empty files
with exclusive creation in one directory and ended after its final fsync.
Every name was checked after a read-only remount. The input in every pass
was the same 64 MiB, 4 KiB-block, normalization-sensitive seed. The M2 Pro
ran six interleaved passes per Linux backend with the workload on CPU 6.
Hosted macOS ran three fresh-image passes. Hardware and backing storage
differ, and the timing includes the filesystem's implementation of fsync.

| Backend | Samples in ms | Median in ms |
| --- | --- | ---: |
| Linux kernel | 10.529, 17.909, 12.446, 15.980, 27.799, 14.562 | 15.271 |
| Linux FUSE | 49.406, 49.497, 50.798, 57.490, 55.318, 95.454 | 53.058 |
| Hosted macOS | 57.500, 52.043, 51.104 | 52.043 |

[Timed workload](https://github.com/aurora-silicon/apfs-linux-rs/blob/67e9b29cb9b85a50cf291f44f1393da0b33b36cc/bench-names.py) ·
[Input image](https://github.com/aurora-silicon/apfs-linux-rs/blob/67e9b29cb9b85a50cf291f44f1393da0b33b36cc/name-4k/seed-raw.img.gz) ·
[Native macOS run](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44951426000)

### Hole punching

The kernel module implements `fallocate(FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE)`.
The VFS path revokes writable mappings and drains dirty data before releasing
storage. The shared Rust code preserves the unaffected edges and their crypto
identifiers, releases the displaced physical references and merges adjacent
ordinary holes within the on-disk length limit. Partial edges that already
read as holes stay sparse. A punch covering every visible byte in the last
block can release that block, including when EOF is unaligned. The original
file length stays visible. Linux block counts reflect the changed allocation
on the live mount as well as after remount. When the request crosses EOF,
both frontends look up the last recorded extent. They release fully covered
hidden reservations and retain partial hidden blocks. Ordinary kernel
preallocation still returns `EOPNOTSUPP`.
[Reservation workload](../harness/linux/reservation-release.py)

On the M2 Pro, writable mounts of 4 KiB and 16 KiB images released hidden
blocks from empty files, preserved partly covered reservations and left a
clone sibling's storage intact. Both results survived a cold remount.
Kernel and FUSE also read each other's outputs. The snapshot retained its
original block counts, and a failed kernel checkpoint restored the previously
synced reservation. All 21 kernel write-error cases passed. The independent
Linux checker accepted both 4 KiB reservation images. On the 16 KiB fixtures
it reported the same B-tree node diagnostic on the input and outputs.
GitHub declined the hosted macOS reservation check before the job started
because of the account billing or spending limit. The six inputs are
available for independent native checks.
[Linux-written images](https://github.com/aurora-silicon/apfs-linux-rs/tree/0d6edab71eb0b89d7bd3d52d84e1aaa7de0bd4cf/reservation-input) ·
[Native macOS reservation check](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/45097489258)

A whole-file punch can replace a supported compressed payload with a sparse
stream without decoding it into new data blocks. Both backends cleared a
72 MiB file with less than 72 MiB available and preserved the contents of its
compressed clone. Partial punches retain bytes outside the request. The FUSE
writer publishes complete batches of logical and physical-reference edits
when the free queue is under pressure. In the 4 KiB fixture a punch replaced
1,536 interleaved data blocks and the intervening holes with a single 12 MiB
hole record. The previous FUSE binary returned `ENOSPC` on this workload.

Apple's filesystem checker passed on twelve returned images. Read-only macOS mounts verified the
unaligned edges, dirty-mapping races, large holes up to the signed file-size
limit, allocation counts, compressed siblings, and reuse of space after a
full-volume refusal. Additional FUSE images preserved a retained snapshot
and an encrypted volume's partial blocks. Linux `apfsck` accepted both
ordinary 4 KiB results. It rejected the 16 KiB object-map table on the
untouched Apple seed as well as the outputs. Device-mapper tests verified
that an unreadable partial edge returns `EIO` and can be retried, a whole
block can be discarded without reading its old contents, and a failed
checkpoint preserves the previously synced clone and source.
[Range workload](../harness/linux/punch-ranges.py) ·
[Native macOS verification](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44949247008)

The benchmark punches 128 disjoint 16 KiB ranges in a committed 8 MiB file,
including the final sync. It checks every byte and the allocated size.
Six interleaved runs per Linux backend used CPU 6 on the M2 Pro. Three
hosted macOS runs per sync mode used the same Apple-formatted seed.
The figures are medians of run medians. Hardware and backing storage differ.

| Backend and sync | Elapsed ms |
| --- | ---: |
| Previous FUSE (`80af27d`), fsync | 7.563 |
| Updated FUSE, fsync | 5.358 |
| Updated kernel, fsync | 3.121 |
| macOS, fsync | 2.934 |
| macOS, F_FULLFSYNC | 10.820 |

[Benchmark](../harness/bench/punch.py) ·
[Linux samples](https://github.com/aurora-silicon/apfs-linux-rs/blob/d4ed78fe488da26567a1be7c1684adc7d1a112bb/linux-punch-results.json) ·
[macOS timings](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44949247008)

The reservation fix ran the same 128-range workload on five fresh copies
of the archived benchmark seed, pinned to CPU 6 on the M2 Pro. The median
of the five run medians was 3.424 ms with `fsync`. The earlier hosted macOS
`fsync` result on this seed was 2.934 ms. The hosts and backing storage
differ. [Linux samples and seed digest](https://github.com/aurora-silicon/apfs-linux-rs/blob/0d6edab71eb0b89d7bd3d52d84e1aaa7de0bd4cf/reservation-input/linux-punch.json)

### Zero range

The kernel implements `FALLOC_FL_ZERO_RANGE` with and without `KEEP_SIZE`.
A shared Rust planner identifies blocks containing visible bytes outside the
request. The kernel drains dirty mappings, uses the page cache for partial
edges, and redirects committed or shared whole blocks through the Rust COW
editor. Missing blocks are initialized before a checkpoint can publish them.
Whole-block zeroing can complete even when the old payload is unreadable.
A failed partial-edge read returns `EIO` and can be retried.

`KEEP_SIZE` allocates storage throughout the requested interval, including
past EOF, and preserves the visible file size throughout the operation.
FUSE uses the same size rule for zero ranges and ordinary preallocation.
The default kernel preallocation mode remains unsupported. A durable
guarantee for future overwrites at capacity needs to account for the space
required by COW and checkpoint metadata.

For compressed files, the shared Rust calculation counts the blocks needed
for expansion and the requested range before the Linux writer changes the
stream. The kernel can reuse blocks it just expanded. The FUSE zero writer
allocates replacements. FUSE also checks ordinary reservations before
detaching a clone. On the 128 MiB test image a disjoint 64 MiB request
against a 72 MiB compressed file previously returned `ENOSPC` after
expansion. Both frontends now preserve the compressed storage and all visible
bytes across a cold remount. A second request overlapped 64 MiB of the
original file and extended it by 8 MiB. Kernel zeroing and ordinary FUSE
allocation both succeeded and preserved the expected contents. The independent
Linux checker rejects the large compressed-resource metadata on the input and
both refusal images. Their catalog dumps match.
[Compressed capacity workload](../harness/linux/reservation-release.py)

The range workload covers dirty shared mappings, clones, fragmented files,
partial edges, growth over hidden allocations, empty files and the signed
file-size limit. Linux cross-mounted the 4 KiB and 16 KiB results in both
directions. The independent Linux checker passed the 4 KiB kernel and FUSE
images. It rejected the 16 KiB object-map layout, a diagnostic also observed
on untouched 16 KiB seeds. Kernel fault tests covered an unreadable edge,
an unreadable old whole block, a failed destination write and a failed
checkpoint after zeroing a clone. The full set of 17 injected I/O failure
cases passed on the M2 Pro using private loop images.
[Range workload](../harness/linux/zero-range.py) ·
[Fault and recovery tests](../harness/linux/kmod-write-errors.py)

On a fresh 64 MiB image the kernel zeroed a 36 MiB range twice before fsync.
The second call reused the transaction's exclusive blocks with less than
36 MiB free. A separate fixture extended a 317-byte file over nonzero
preallocation. Its newly visible bytes read as zero and its 64 KiB of
backing remained allocated. Kernel tests also zeroed partial compressed
resource forks and an entire inline compressed file while preserving their
siblings. FUSE verified the range workload on a software-encrypted image
and preserved the frozen contents of a snapshot during growth.

The kernel results from Apple-formatted inputs are named `zero-4096.img`
and `zero-16384.img`. On macOS, `bash harness/oracle/kernel-roundtrip.sh
check-zero IMAGE_DIRECTORY` attaches them read-only, runs Apple's checker,
and verifies contents, allocation and EOF.

### Running out of space

The kernel previously let file data consume blocks needed to publish its
checkpoint. On a 32 MiB test image a full-volume write returned `ENOSPC`,
then an unlink on the same mount returned `EIO`. Both writers now use the
shared Rust admission policy to keep metadata headroom. The kernel also
reserves replacement blocks for buffered overwrites and writable faults.
On writable mounts `f_bfree` includes that headroom and `f_bavail` reports
what is available for file data. Released blocks still age through the normal
checkpoint retention period.

On Apple-formatted 64 MiB images with 4 KiB and 16 KiB blocks, both writers
preserved the acknowledged writes, unlinked a 3 MiB file at capacity and
accepted another synced write on the same mount. The kernel delivered
`SIGBUS` on a sparse writable mapping when it ran out of backing space.
After unmount, Apple's checker and a read-only macOS mount checked the
returned images. Linux `apfsck` passed the 4 KiB images. It rejected the
16 KiB object-map table on Apple's untouched input as well as on the outputs.
[Pressure workload](../harness/linux/space-pressure.py) ·
[macOS verification](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44932493440)

On the M2 Pro, four interleaved scratch-image runs per revision measured a
cost for this change. Median sequential overwrite throughput through fsync
went from 784.8 to 648.9 MiB/s. Random 4 KiB overwrite throughput went from
149.9 to 114.0 MiB/s. Each figure is the median of four run medians. Both
revisions ran on Linux using the same workload and seed.

### Dirty and shared overwrites

A successful buffered copy now keeps its writeback reservation without taking
the tree lock a second time. A short copy rolls back just the new reservations
in its uncopied tail. The kernel also removes newly shared physical ranges
from the set eligible for in-place writeback. The Rust extent editor then
allocates the clone's replacement blocks at writeback. A full overwrite
avoids a synchronous read and copy of the old data. A failed user copy can
leave the original physical blocks shared.

The Linux comparison alternated eight fresh 64 MiB Apple-created loop images
per revision on the M2 Pro, pinned to CPU 6. The native macOS runs used the
same seed and scripts on a hosted macOS 15 runner, with three fresh images
per sync mode. Each figure is the median of the run medians. Host hardware,
backing storage and cache behavior differ. The timed repeated-write row
excludes fsync. The remaining rows include the requested sync.

| Workload | Linux before (`b096295`) | Linux updated (`fc13c9c`) | macOS fsync | macOS F_FULLFSYNC |
| --- | ---: | ---: | ---: | ---: |
| Repeated 4 KiB writes to dirty data, ns/write | 836 | 760 | 1,059 | — |
| 8 MiB sequential overwrite, MiB/s | 716 | 787 | 2,674 | 1,705 |
| 256 random 4 KiB overwrites, MiB/s | 144 | 140 | 52.6 | 58.9 |
| Overwrite an entire 8 MiB clone, MiB/s | 469 | 1,036 | 1,594 | 1,196 |
| 256 scattered seven-byte clone writes, ms | 7.91 | 4.44 | 34.41 | 32.55 |

The repeated-write macOS figure pools all six runs, which used ordinary
fsync outside the timer. Both returned Linux images passed Apple's filesystem
check and read-only verification of the clone, short-copy, mapped-write and
out-of-space results. Linux `apfsck` also accepted the 4 KiB image and gave
the same object-map objection on the 16 KiB output and untouched Apple input.
[Linux measurements and input digest](https://github.com/aurora-silicon/apfs-linux-rs/blob/33e6c5adccd581249ca7ae318d94655b1fc91543/linux-results.json) ·
[Apple checks and timings](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44935935020) ·
[Clone workload](../harness/bench/clone-overwrite.py) ·
[Repeated-write workload](../harness/bench/redirty.py)

The space manager coalesces contiguous free runs from the same transaction
and retains their original release generation. Both writers budget checkpoint
batches against the free-queue node limit and check the final tree size before
publication. The kernel rebuilds both queues before discarding its transaction,
keeping the internal-pool queue's child nodes when the main queue is written.

The secondary Linux checker runs on compression-free split fixtures in
`apfsck-input/<backend>/`. These can be made on a fresh Apple image by
running `kernel-roundtrip.py split` on the mounted volume, then
`verify-split` after remount. The full round-trip fixtures, including
compressed resource forks, go in `oracle-input/<backend>/` for Apple's
checker. Upstream `apfsck` reports a resource-fork metadata error on the
untouched compressed Apple input as well as on the edited images.
[Linux and Apple checker results](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44907876572).

The case-sensitive rename workload uses five timed passes of 2,000 renames
after one warmup. Each pass includes a parent-directory fsync. The M2 Pro
Linux host measured a median of 61,205 renames/s, and the hosted macOS
15.8.2 runner measured 9,674 renames/s. Machine, storage and cache conditions
differed. [Workload](../harness/oracle/kernel-roundtrip.py) and
[macOS run](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44905995659).

### Read-only NVMe coverage

A QEMU guest received all four APFS container partitions from the M2 Pro
through read-only host loop devices and read-only virtio block devices.
The kernel opened 14 of the 16 volume roots, including the sealed macOS
System volume. Both encrypted Data volumes required SEP hardware absent from the guest. A separate
block-enforced read-only mount of the Linux installation's Preboot volume
reproduced the reference content and namespace hashes across 99 files.

### Sealed System volumes

The read-only kernel path and FUSE support the SHA-256 format found on the
M2 Pro. Both authenticate headerless catalog nodes against the exact hash
their parent supplies, starting from the volume's integrity metadata.
Plain data uses the physical file-extent tree. For compressed forks, the
file-info record names the fork stream and covers expanded logical bytes.
An embedded decmpfs payload can be entirely covered by its catalog leaf.
Partial reads verify complete hash ranges, including padding at EOF.

`seal_sha256=<64 hex digits>` requires the mount to match a root obtained
independently. `apfuse info` reports the verified on-disk digest. The reader
does not validate Apple's boot signatures. Kernel support currently covers
unencrypted APFS System volumes with intact SHA-256 seals.

The M2 Pro kernel and FUSE compared 574,407,776 bytes across 1,176 regular-file
paths on the System volume, plus symlink metadata, partial reads and mmap samples. The
kernel rejected a writable mount on a writable disposable overlay. A
read-only device-mapper test returned a zero block in place of real file
data. Both readers rejected the read. A second mount of an already-mounted
device also rejected a different root pin.

On a hosted Mac, the Rust reader's verified catalog root matched the running
System snapshot name and six OS files matched the native macOS reads
byte-for-byte by SHA-256. [Native macOS comparison](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44910933549).

    sudo harness/linux/kmod-sealed-read.sh /dev/nvme0n1p2 0 bin sbin usr/bin usr/sbin
    sudo python3 harness/linux/sealed-read-errors.py sealed-image.raw 0 System/Library/CoreServices/SystemVersion.plist target/release/apfuse

On five System files totaling 38,558,973 bytes per pass, retaining the
catalog hash cursor across readahead and reusing the fork descriptor raised
median verified-read throughput from 299.8 to 358.2 MiB/s on the same M2 Pro.
The measurements used alternating kernel builds, ten timed passes per build
and one warmup per mount. Each pass requested file-page eviction while
leaving the underlying device cache warm. This compares two Linux
implementations. [Reproducible workload](../harness/bench/sealed-reads.py).

### Named snapshot views

`snapshot=<name>` selects a read-only view in both frontends. The name index
and the metadata record must agree. The metadata supplies the physical frozen
volume superblock and extent-reference tree. The live volume's object map
resolves virtual objects at the frozen transaction. This handles Apple's
snapshots with a zero object-map pointer in the frozen superblock and images
created by earlier versions of this driver. The kernel currently supports
unencrypted snapshots. Separate loop devices allow simultaneous kernel views
of different generations of the same image.

On the M2 Pro the kernel and FUSE mounted the named macOS update snapshot
with its seal pinned and verified the same 574,407,776 bytes as the live
System view. On macOS 15 the Rust CLI selected the booted snapshot by its
name and required the matching root digest. The reads matched native macOS.
Apple also mounted two Linux-created snapshots after the live file had been
renamed and overwritten. Both snapshot contents and the live contents
matched in both case modes, and both filesystem checkers accepted the images
while the snapshots were present. [Apple and Linux checks](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44913239831).

    mount -t apfs -o ro,volume=0,snapshot=first /dev/loop0 /mnt/apfs
    apfuse cat --volume=0 --snapshot=first /snapshot-views/original image.raw

A separate directory-index test created 64 snapshots of one file. The CLI
read every generation, and the kernel read the first, intermediate and last
generations across multiple index leaves. Deleting the oldest of two
snapshots preserved the later view and passed the independent checker.

### Open files after unlink or replacement

The kernel and FUSE use the same Rust code to park an open file that loses
its last name. The private directory entry and zero link count reach the
same checkpoint as the name removal. Final close releases the file's
remaining records. A writable mount checks for parked files from an earlier
session and recovers them before exposing the volume. A clean mount needs
only a private-directory lookup. When recovery is necessary, one scan checks
all candidates for surviving directory and sibling references before deletion.
This also handles the one-link private entries written by older FUSE versions.

macOS supplied checkpoints taken with two open files, one unlinked and one
replaced by rename. Both Linux frontends recovered those images in both case
modes. In the reverse direction, Linux kept writing through the open handles,
preserved a clone and hard links, and reclaimed a stream-backed xattr at
close or recovery. Apple checked and mounted all returned images, including
writable recovery of the still-open checkpoints. The independent Linux
checker also accepted the images. [Apple fixtures](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44901193867)
and [Apple and Linux checks](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44904058292).

To repeat on Linux, download the `apple-orphan-checkpoints` artifact from the
orphan recovery workflow, unpack it into `seeds`, build the workspace and
load the module. Each command creates its own output directory and writes
only generated copies of the regular-file fixtures.

    sudo unshare -m --propagation private bash harness/linux/orphan-recovery.sh kmod seeds kernel-output
    sudo unshare -m --propagation private bash harness/linux/orphan-recovery.sh fuse seeds fuse-output

A separate abrupt-stop test terminated a QEMU guest after four workers had
unlinked and synced 128 open files, once per case mode. Before recovery each
volume had 180 data blocks allocated over its lifetime, 50 freed and 130 live.
After Linux recovery the figures were 180, 178 and 2 respectively. The two
remaining blocks held the original named files. Apple independently recovered
the interrupted images and its checker accepted the volumes both before and
after recovery. File data and stream-backed attributes contribute to these
counters when their physical storage is allocated and when the last owner
releases it. [Recovery and checker run](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44904058292)
and [Apple File System Reference, volume superblock](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf).

The Rust userspace writer also created a snapshot holding four data blocks,
unlinked the file, then deleted the snapshot. The lifetime allocation and
release totals each rose by four and the live data-block count returned to
28. Apple and Linux checked both case modes.
[Snapshot checks](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44904233164).

The open/unlink/close benchmark starts with 512 empty files, includes a parent
directory fsync in each timed sample, and reports the median of five samples
after one warmup. The M2 Pro Linux host measured 68,276 files/s on a
case-sensitive image and 66,869 files/s on a case-folding image. The hosted
macOS 15.8.2 runner measured 33,296 and 33,190 files/s respectively using
copies of the same images and the same script. The host filesystems, caches
and hardware differ. [Workload](../harness/bench/open-unlink.py) and
[macOS benchmark](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44904058292).

### Compressed files and resource forks

The kernel module runs the Rust zlib and LZVN decoders. Inline payloads and
both resource-fork index layouts share validation with FUSE. First write
streams expanded contents into freshly allocated extents before the
transaction removes the compressed representation. Truncation to zero skips
expansion. When expansion would exceed the free space, the write returns
`ENOSPC` and the original remains readable.

A resource fork requires a stream-backed APFS xattr even when its entire
value is a few bytes. Both backends also spill ordinary large xattrs to
streams. A replacement builds the new value before releasing the previous
one. Linux's 64 KiB xattr interface limit applies to user calls; the driver
reads internal compression resource forks by offset.

Each streamed attribute owns its stream ID through its xattr descriptor.
Across two Apple-created compression fixtures, all 22 such streams had
extent records and no separate `DSTREAM_ID` record. The independent Linux
checker rejected the extra count written by earlier Linux versions.
It accepted the corrected creation, cloning, replacement and unlink
fixtures. Replacing an older attribute also removed its surplus count.
File data streams keep their own clone reference counts.
[Attribute stream workload](../harness/linux/xattr-streams.py)

The shared Rust decoder uses `xdata_len` for embedded attributes. A streamed
attribute has a fixed-size descriptor even when this length field is zero or
65535. On a disposable case-sensitive image, Linux cloned both encodings,
replaced one source attribute, removed its resource fork and unlinked a
second clone. Both frontends preserved the surviving clone across remount.
[Apple File System Reference, extended attribute values](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)

A kernel value read now checks the caller's buffer and copies the complete
attribute under one tree lock. Concurrent replacement between an 83-byte
embedded value and a 5,200-byte stream produced complete values or
`ERANGE` with a short buffer.
[Concurrent replacement test](../harness/linux/xattr-replacement.py)

The M2 Pro read 137 attributes on the same read-only loop image using the
previous module (`50483a3`) and the updated module. Each timed pass made
70,144 calls on one CPU after warmup. There were 12 passes per build and
operation across four mounts each, with the build order alternated in pairs.
Median whole-value read time fell from 1,198 ns to 750 ns per call. Size-only
queries took 739 ns and 593 ns, respectively. Individual size-query timings
overlapped. The benchmark also supports native macOS through `fgetxattr`.
[Attribute lookup benchmark](../harness/bench/xattr-lookup.c)

#### Conditional extended attributes

The shared Rust code checks Linux create-only and replace-only requests
against record presence. An existing zero-length value counts as present.
The kernel tree lock and the FUSE writer lock serialize each check with its
mutation. A replacement preserves the existing APFS attribute flags while
selecting embedded or streamed storage for the new value.

The owner's change time and wrapping 32-bit write generation travel with
the attribute edit. An ordinary attribute edit preserves the file's data
stream, its extended fields, and reserved inode bytes. A resource-fork
change also updates the inode's fork flags and allocation count. A directory
with uncommitted child-count changes retains the change time of a later
attribute operation when the checkpoint is written.
[APFS inode and xattr layout](https://developer.apple.com/support/downloads/Apple-File-System-Reference.pdf)

Replacing an application fork on an inline-compressed file requires an
existing fork. Creating an application fork on a fork-compressed file
expands the file and releases its dedicated compression fork. Both cases
preserve the original file bytes. FUSE isolates compound edits that expand
a compressed file, so a failure after expansion can restore its previous
representation. The capacity fixture has a 32,000-byte inline-compressed
file with an independent user fork. It exercises a refused 64 KiB
replacement followed by a smaller replacement that fits.
[Attribute conditions workload](../harness/linux/xattr-conditions.py) ·
[Checkpoint error tests](../harness/linux/kmod-write-errors.py)

The replacement benchmark times 1,024 alternating 96-byte replacements on
one file and includes its final `fsync`. The read-only native fixture check
is `bash harness/oracle/kernel-roundtrip.sh check-xattrs IMAGE_DIRECTORY`.
The `benchmark-xattrs` phase uses four fresh copies of `benchmark-seed.img`.
[Replacement benchmark](../harness/bench/xattr-replace.py)

The fixture generator uses macOS `tar --hfsCompression` and Apple's
compression framework. For a manual Mac run, set `FSCMP` to the path of the
framework CLI. The hosted workflow builds its pinned revision automatically.
[Compression framework CLI](https://github.com/Siguza/fscmp).

Apple verified the file contents and metadata after partial writes, conversion
of a 72 MiB file and truncation under low free space. The unchanged large
fork measured 17,393,354 bytes. Both case modes also passed creation,
replacement and removal of application resource forks and 64 KiB regular
xattrs. The workflow treats warnings from `fsck_apfs` as failures even when
the checker exits successfully. [Kernel verification](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44900576100)
and [FUSE verification](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44899676802).

The following measurements compare kernel modules on the M2 Pro. Both were
built locally with the same compilers. Six trials alternated with the ordering
reversed each pair. Each trial timed 200 reads of the same synthetic file,
with the reader pinned to CPU 6. `POSIX_FADV_DONTNEED` evicted decoded file
pages before each read and `mincore` checked eviction. The backing image was
warm, and every read was checked against its expected contents.

| Decoded data, median MiB/s | Previous module (`842e551`) | Shared Rust decoder |
| --- | ---: | ---: |
| Inline zlib | 897 | 968 |
| Resource-fork zlib | unsupported | 1,410 |
| Inline LZVN | 1,379 | 3,465 |
| Resource-fork LZVN | 1,072 | 4,351 |

    taskset -c 6 python3 harness/bench/compressed-read.py /mnt/apfs --iterations 200 --include-zlib-fork

### Recovery after writeback errors

The mount checks both file-data and block-device writeback errors before
publishing a checkpoint. A failed settle stops further mutations until
remount. Dirty names or contents visible in cache before unmount do not
establish what reached disk. A fresh mount selects the last complete
checkpoint. The device-mapper regression covers both a file extent failing
writeback and a checkpoint failing to write, followed by restoration of device
service and a read-only remount. A shared-block read error before a copy
accepts bytes permits a retry on the same mount. A checkpoint error after
writing the replacement clone blocks preserves both previously synced siblings
on remount.

    sudo harness/linux/kmod-write-errors.py

## Why there is one at all

The Rust driver answers every question correctly and pays a context switch for
each one. `docs/benchmarks.md` measures what that costs: the driver's own work
is between a twentieth and a fiftieth of a FUSE round trip, so on Linux the
interface is the wall. Reading a file the kernel has already cached should
touch no filesystem code at all, and through FUSE it cannot.

## What it reads

The checkpoint and the object map; the filesystem tree; inodes, directories,
symbolic links, extended attributes and file data; sparse files, clones, hard
links, and the two ways macOS spells a directory entry key. Compressed files
are expanded — zlib and LZVN, inline or in a resource fork, which is how macOS
stores most of its own binaries.

On Apple silicon, the Aurora SEP and ANS integration unlocks encrypted volumes
and keeps opaque keys in the hardware path. FileVault passwords are delivered
through `mount.apfs`; they are never mount options. The module opens supported sealed volumes and named snapshots read-only. Each unsupported operation is refused rather than
half-answered.

## What holds it to macOS

    harness/linux/kmod-parity.sh <image>    mount it, diff against macOS
    harness/linux/kmod-tools.sh <image>     cp, tar, rsync over compressed files
    harness/linux/kmod-fuzz.sh <image> [n]  damaged images, sealed again
    harness/bench/kmod.sh <image>           developer workloads against ext4
    harness/bench/kmod-read.sh <image>      one large file, against ext4
    harness/bench/devtools.sh <image>       macOS, ext4, FUSE and the module

`kmod-parity.sh` compares every column the FUSE driver is held to: the path,
the type, the mode, the owner, the group, the link count, the size, the
modification and change times, the creation time, the blocks occupied, a
digest of the contents, and every extended attribute with a digest of its
value. All fourteen corpus images match byte for byte, including the two large
ones at 19,354 and 22,043 entries.

Holding it to all of those columns rather than a subset is what found the last
four bugs, three of which a stripped-down comparison had been hiding: the
extended field numbers for a device node and for a sparse file's holes were
each off by one, `com.apple.system.*` was being handed out where macOS refuses
it, and — the one that mattered — a volume was only being treated as hashed
when it folded case, which read every directory on a case-sensitive volume as
empty.

`kmod-fuzz.sh` is the one that is not about macOS. It damages a structure and
then recomputes the checksum over it, so nothing is caught for free and the
bounds checks are the only defence; then it mounts, walks, reads, lists
attributes, and unmounts, and fails if the kernel says anything at all.

## What makes it quick

Nothing here is a trick; they are the four things that were actually costing
time, in the order they were found.

**One descent per file.** Every record belonging to one object sits together
in the tree, sorted by what kind it is: the inode, then its attributes, then
its extents. The descent that reads the inode is already standing on the rest,
so the resource fork's size, the compression header, the attribute names and
the file's first extent all come back with it. `ls -l` asks every file it lists
for its attribute names, and that used to be a second descent per file; a read
of the file was a third.

**The object map, remembered.** Every step down the filesystem tree names its
child by object id, and an object id has to be looked up in the object map,
which is another tree. A descent of three levels was four descents. The mount
is read-only and the transaction is fixed, so an answer is good for the life of
the mount; a direct-mapped table of eight thousand of them holds what a working
set needs.

**A directory read once.** Entries are keyed by name, not by position, so a
cookie cannot name one. Restarting the walk for each `getdents` and counting
past what was already handed back makes listing a directory cost the square of
its length. The walk is kept in the open file instead.

**The hash a name is filed under.** On a volume that compares names in any form
but their raw bytes — which is every volume macOS makes — an entry's key
carries a CRC-32C of the name's code points, and the entries sort by it. A
lookup descends to the one bucket the name could be in. Before that it walked
the whole directory, which is O(n) per path component on a filesystem people
would put a source tree on.

Reads go through `iomap` with large folios: one mapping call covers a whole
extent rather than a block, and the page cache holds a file in pieces of up to
half a megabyte instead of four kilobytes. Measured both ways on the same
image, large folios were ahead on all four read shapes — 0.82 against 0.74 on
cold sequential, 1.11 against 0.80 warm, 0.89 against 0.73 on cold random,
1.20 against 0.98 warm.

## The numbers, and one correction to how they were taken

Against a native Linux filesystem holding the same tree, in the same virtual
machine. Both sides alternate pass by pass rather than one finishing before the
other starts: timing one and then the other measures the machine drifting as
much as it measures the filesystems, and the same tree came out four times
apart between two consecutive runs before this was fixed.

The other correction was worth more. The control was on the guest's own root
filesystem while the module read a loop device over an image file — a
filesystem on a disk against a filesystem on a file on a filesystem. The extra
layer is not the driver's doing, and it was worth 20% on every read. Both sides
now sit on a loop device over an image of their own, and the numbers below are
from after that was fixed.

Thousands of small files — a source checkout with its history and an installed
dependency tree, 19,354 entries (`harness/bench/kmod.sh`, best of six passes,
alternating; two runs shown because the spread matters more than any one
number):

| workload | ext4 | module | ratio | ratio again |
| --- | ---: | ---: | ---: | ---: |
| find-all | 0.017 s | 0.017 s | 1.00x | 1.00x |
| walk-stat | 0.058 s | 0.058 s | 1.00x | 0.91x |
| walk-read | 0.153 s | 0.143 s | 1.07x | 1.52x |
| du | 0.043 s | 0.043 s | 1.00x | 1.00x |
| grep-tree | 0.343 s | 0.339 s | 1.01x | 0.97x |
| read-all | 0.119 s | 0.121 s | 0.98x | 1.00x |
| ls -lR | 0.061 s | 0.063 s | 0.97x | 1.00x |
| git status | 0.004 s | 0.004 s | 1.00x | 1.00x |
| git log --stat | 0.411 s | 0.389 s | 1.06x | 0.95x |
| git fsck | 0.329 s | 0.320 s | 1.03x | 1.01x |

Level with ext4, which is the point: these are metadata workloads and ext4 is
what a Linux filesystem is expected to cost. Against macOS's own APFS on the
same image — `harness/bench/devtools.sh`, which runs all four — the module is
between 1.4x and 8.2x ahead on eight of the ten, and behind on `git log` and
`git fsck`, where both Linux filesystems lose equally because the time is
git's own processing rather than the filesystem's.

One 1 GiB file (`harness/bench/kmod-read.sh`, four passes each, alternating):

| workload | ext4 | module | ratio |
| --- | ---: | ---: | ---: |
| sequential, cold | 0.162 s | 0.145 s | **1.12x** |
| sequential, warm | 0.040 s | 0.041 s | 0.99x |
| random 4 KiB, cold | 2.175 s | 1.796 s | **1.21x** |
| random 4 KiB, warm | 0.022 s | 0.017 s | **1.28x** |

6643 MB/s against 7430 MB/s on the cold sequential read. The module is ahead
there because the file is one contiguous extent where ext4's copy of it is
eight — `filefrag` on the mount says so, which the module answers because it
implements FIEMAP. The warm sequential read is a tie, and is meant to be: it
is a copy out of the page cache with no filesystem in it.

## Writing

The kernel writes changed file data and metadata to copy-on-write blocks.
It waits for file-data bios, encrypted metadata and block-device writeback,
then checks for I/O errors before publishing the new descriptor-ring NX
superblock. One synchronous bio carries both `REQ_PREFLUSH` and `REQ_FUA`.
The buffer-cache copy is updated after the bio succeeds.

The preflush makes the checkpoint's dependencies durable before the device
writes the superblock. Force Unit Access (FUA) requests durable completion
of that write. On a write-back device with native FUA this removes the
separate postflush. Linux supplies the postflush on devices that need to
emulate FUA, and issues an ordinary write on write-through storage.
[Linux block-layer cache semantics](https://docs.kernel.org/block/writeback_cache_control.html)

The NBD regression harness keeps separate volatile and durable copies of a
disposable image and checks the actual requests received from the kernel.
Across 15 cases, a failed preflush prevented publication, and an interrupted
checkpoint recovered the previous file contents. A lost acknowledgment after
durable completion returned an fsync error even though the new checkpoint
survived. The mount refused further changes after each injected error.
Remounting the durable copy checked every file byte.

Linux `apfsck` accepted all 15 recovered images and a 2 TiB image exercising
the same code. Apple's checker identified the intentionally torn descriptor
in the three torn-sector cases, selected the preceding complete checkpoint
and reported a healthy container. macOS mounted all 15 snapshots read-only
and verified the expected generation. In a disposable guest with the kernel
module loaded and an idle `/dev/nbd0`, the following exercises a lost native
FUA acknowledgment on a small regular APFS seed image.
[Cache harness](../harness/linux/kmod-checkpoint-cache.py) and
[Apple recovery verification](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44928178184).

    python3 harness/linux/kmod-checkpoint-cache.py seed.img --fua --fault commit-fua-ack

What is here:

- the space manager and its chunk bitmaps, the blocks indexing them, and the
  internal pool those come from — a reserved region that exists so the
  allocator need not allocate from the thing it is in the middle of changing
- free queues, so a released block is not reused until four checkpoints have
  passed and no reader can still be entitled to it
- a B-tree writer for both shapes of tree: physical, where a node names its
  children by address, and virtual, where it names them by identifier and the
  object map is what has to change
- the chain above the tree: the volume's map, the header naming it, the volume
  superblock, the container's map, the container superblock
- `mkdir`, `create`, `rmdir`, `unlink`, `rename`, `link`, `symlink`, `mknod`,
  `setattr`, `setxattr` and `removexattr`
- writing, truncating and mapping files: extents, holes, and mappings that can
  be written through

### The awkward parts

**A file with more than one name.** An APFS inode knows the name it was made
with and the directory it was made in, and that is enough for a file with one
name. A second name means the inode can no longer say which of them it is, so
each name gets a record of its own and a second record maps that name's
identifier back to the file. Going back down to one name folds the last of
those into the inode again, because that is what every file macOS wrote looks
like.

**Shared file contents.** On unencrypted, uncompressed regular files the
module implements `FICLONE` and `FICLONERANGE`. A full clone can point a
second inode at the same data stream. A write through one owner separates the
stream's extent records, then allocates private storage for the shared blocks
being modified. A range clone updates the destination records and preserves
both edges of any partially replaced extent. The Rust core implements the
range walk, stream record copy and reference-count splits for both frontends.
FIEMAP reports shared data, including when the files have distinct stream IDs.

The clone round trip starts with Apple-created clones. Linux checks physical
mappings before and after an overwrite, a non-overlapping clone within one
file, a partial truncate, preservation of destination xattrs, and sparse clones
larger than 4 GiB on a 128 MiB image. Apple checked the returned containers
and mounted both case modes read-only to verify their bytes and metadata.
[Kernel result](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44894005627)
and [Rust userspace result](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44894008109).

The full-file clone benchmark creates 1,000 clones of an 8 MiB source and
calls `fsync` on the destination directory before stopping the timer. The
five native Linux passes measured 90,179, 90,525, 93,249, 84,090 and 91,174
clones/s. The five hosted macOS passes measured 16,800, 17,280, 18,052,
16,811 and 17,366 clones/s. Linux used open plus `FICLONE`; macOS used
`clonefile(2)`. Both timed destination creation and the directory sync.
The M2 Pro Linux host and the hosted macOS VM have different hardware and
storage. [macOS benchmark](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44894348832)
and [Apple check after the Linux benchmark](https://github.com/aurora-silicon/apfs-linux-rs/actions/runs/44894444567).

**A compressed file.** macOS keeps its contents in an attribute and marks the
inode — and usually made it by cloning the original first, so its record
points at the original's blocks even though nothing is in them. What macOS
does about the compression when you write is stop compressing, so that is what
happens here.

**A hole.** macOS writes a record for one, with no address on it, rather than
leaving a gap between records. A gap is read as a file that is not all there:
`open` succeeds and the read comes back ENOENT.

**A node that will not halve.** An extended attribute can be three kilobytes
and its neighbours a few dozen bytes, and such a node cannot be cut in half —
whichever side the large record lands on is still too big. Sometimes it takes
three pieces. So a node is cut into as many as it takes, and a split hands up
as many separators as it made.

### What holds it to macOS

    harness/linux/kmod-write-suite.sh          all of it
    harness/linux/kmod-write-suite.sh rename   just the ones matching

Fifty-nine cases, each judged three ways. `treecheck.py` reads the volume's
tree straight off the image and checks that it is a tree: keys strictly
increasing in walk order, every separator equal to its child's first key, no
block reached twice, no node below the root empty, and the counts the root
records matching what walking it finds. `fsck_apfs -n` then checks the
structure, and any `warning:` counts as a failure, because a warning means a
number this driver wrote does not say what macOS computes from the same
volume. Then the volume is walked on macOS and compared with the walk from
before, by path.

The comparison is by path rather than by line. A change to a volume moves more
than the thing it was about — making a file in a directory changes that
directory's child count and the time on it — so a path that stays is allowed
to differ in its link count and its times, and in nothing else: not what it
is, its permissions, its owner, its length, the space it takes, what is in it,
or its extended attributes. A case can also name paths it is *meant* to
change, and then macOS has to see each of them differently afterwards.

    kmod-write.sh <image> none            a mount that changes nothing writes nothing
    kmod-write.sh <image> 'mkdir …' '/x'  and one that does, changes exactly that

`treecheck.py` was validated against five macOS-written images before it was
trusted about ours. That mattered: reasoning about a split bug from the code
alone had already produced a wrong fix that made things worse.

### What makes writing quick

**Fletcher-64 eight words at a time.** It is two additions per word that each
depend on the one before, so a processor can only have one of them in flight.
Weighting the words instead — each counted as many times as there are words
after it — makes the dependency one addition per eight. It was thirty per cent
of the whole cost of making a file.

**A block checked once, when it arrives.** What a checksum is for is a device
handing back something other than what was written; a block already in memory
was checked when it arrived. A buffer remembers that it was, and a block
staged in a transaction is checksummed once, when it finally goes to the
device, rather than on each of the thousands of times a directory being filled
rewrites the same node.

**A descent that looks without touching.** Reading every node on the way down
and taking each apart — a copy of the block and a list of every record in it —
to look at one entry was most of what an insert cost. A level is only taken
apart if it turns out it has to change, which it usually does not: a node
written back into its own block is still named the same, and a parent whose
separator is still right has nothing to write.

**A record that goes straight into the leaf.** When nothing but the leaf
changes, and the leaf is in a block this transaction already owns, the record
goes where there is room for it: the table of contents has spare slots and the
space between the keys and the values is exactly what it is for. Four
kilobytes rebuilt to add forty bytes was the rest of it.

**The counts, kept in memory.** How many records a tree holds lives in its
root, and every insert changes it — which would mean writing the root on every
insert however far from the root the insert landed. It is put back when the
transaction settles, which is the first moment anything else can read it. A
directory's count of children is deferred the same way: two thousand files in
one directory was two thousand rewrites of the same record.

**Two allocation cursors.** A file's blocks and the tree's blocks are taken in
the same breath — sixteen for the contents, one for the node that says where
they are — and out of one cursor they come out interleaved, which turns what
the device could have written as one long run into sixteen short ones. Started
half a volume apart, each kind stays together.

### The numbers

Against ext4 on the same kind of device, in the same virtual machine, both
sides alternating pass by pass:

| workload | ext4 | module | ratio |
| --- | ---: | ---: | ---: |
| create 20,000 empty files | 152,207/s | 289,855/s | **1.90x** |
| create 2,000 empty files | 139,860/s | 338,983/s | **2.42x** |
| write one 256 MiB file | 4031 MiB/s | 4803 MiB/s | **1.19x** |
| write the same file again | 3754 MiB/s | 5981 MiB/s | **1.59x** |
| write 4,000 files of 64 KiB | 26,059/s | 27,027/s | **1.04x** |

    harness/bench/kmod-write.sh <image>    making files, against ext4
    harness/bench/kmod-data.sh <image>     putting bytes in them, against ext4

macOS's own APFS creates about 12,700 files a second on the same hardware.

## What is missing

Encrypted or compressed kernel reflinks and block deduplication return
`EOPNOTSUPP`. These paths need key-sharing, compression and comparison
semantics beyond sharing ordinary file extents.

New stream-backed xattrs on multi-key encrypted volumes need an attribute-key
ownership implementation. The kernel refuses those writes.

Encrypted mounts require the Aurora SEP and ANS kernel interfaces. The module
refuses sealed writes and kernel writes to a volume with snapshots. Snapshot
creation and deletion use the Rust userspace writer.
