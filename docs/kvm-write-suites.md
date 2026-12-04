# Write suites for the kernel module

Six suites under `harness/kvm` decide whether a writable `apfs.ko` is ready.
Each boots the host's own kernel in throwaway KVM guests (`guest.py`), loads
the module it is given and nothing else of the host's, and works only on
sparse image files under `~/.cache/apfs-kvm/SUITE`. They were developed
against the C module, which can write, so that they run unchanged against
the Rust engine's module once its write path lands:

    harness/kvm/write-suites.sh MODULE [--bench]     # all of them
    harness/kvm/fsx-suite.sh MODULE                  # or one

| Suite | What it does | Time on the M2 Pro |
|---|---|---|
| `fsx-suite.sh` | seeded random file I/O against an in-memory model (`fsx.py`) | 55 s |
| `namespace-suite.sh` | namespace and metadata semantics (`namespace.py`) | 10 s |
| `crash-suite.sh` | guests killed mid-workload, then checked (`crash.py`) | 4.5 min |
| `fault-suite.sh` | device-mapper faults under a mounted volume (`fault.py`) | 20 s |
| `enospc-suite.sh` | full volumes and volume quotas (`enospc.py`) | 15 s |
| `bench-suite.sh` | write-path benchmarks, not pass/fail (`bench.py`) | 70 s |

Every image a suite writes ends with two checks on the host: `apfsck -cuw`
(apfsprogs, built by `tools.sh`), and an independent re-read through the
`apfuse` CLI (`apfuse walk`), whose listing must agree line for line with the
module's own listing of the same volume (names, modes, owners, links, sizes,
times, blocks, content and attribute hashes) and must hold what the workload
expects, the contents of every file it knows, computed from what it wrote
rather than read back.

## Results

Every check prints one line, `STATUS ID [DETAIL]`, and a suite ends with

    SUMMARY fsx: 19 passed, 0 failed, 1 known, 2 skipped in 53s

`SKIP` means the module does not offer what the check needs (an fallocate
mode, `RENAME_EXCHANGE`, `FS_IOC_SETFLAGS`) and names it. `KNOWN` is a
failure listed in `harness/kvm/lib/known-failures` for that very module, by
the first digits of its SHA-256, with the reason; the same failure from any
other module is a `FAIL`. A suite exits 1 if anything failed, including a
kernel warning, oops, lockdep or KASAN report in any guest, a guest that
never finished, or a suite that stopped early.

The results stay under `~/.cache/apfs-kvm/SUITE/run` until the suite runs
again: `results.txt`, each guest's `console-N.log`, and what each guest
handed back (listings, expectations, failure logs). The images are removed
when the suite ends unless `APFS_KVM_KEEP` is set.

### The Rust-engine module

On 2026-11-25, the module built from the Rust engine at the head of
`kernel/rust-engine` passes every check of every suite: fsx 20, namespace
42, crash 180, fault 28 and ENOSPC 21, with nothing known or skipped. It
rewrites block zero at unmount, changes the stored spelling on a rename to
another spelling of the same name, takes `RENAME_EXCHANGE`,
`FS_IOC_GETFLAGS` and every fallocate mode the suites ask for, writes
volumes with a quota, and returns ENOSPC only when the room is really gone.

Names follow macOS: up to 255 UTF-16 code units, which in UTF-8 is up to
765 bytes, as Apple's own driver takes them; `apfsprogs.patch` lets apfsck
hold names that long, and `ns/*/long-names` checks that rule. (The note on
the C module below was written when the suite expected 255 bytes.)
Attribute names stop at macOS's 127 bytes, with ERANGE past it.

`fuse-suite.sh` writes a volume through `apfuse-mount`, the FUSE server of
the same engine, with `write_checks.py`'s workloads; the image passes
`apfsck -cuw` and the CLI's checks, and the kernel module reads it back
identically. FUSE carries no `FICLONE`, and a rename that differs only in
case never reaches the server (the kernel sees one inode on both sides), so
those two workloads are left out.

Benchmarks, interleaved with the C module, three runs of each, medians,
tmpfs-backed images (the disk-backed rows of these runs swung by a factor of
two with other lanes building on the host's disk, and are left out):

| Test | 2026-11-25 morning, Rust / C | 2026-11-25 evening, Rust / C |
|---|---|---|
| create | 0.38 | 0.93 |
| create-fsync | 1.06 | 2.18 |
| fsync-append | 0.92 | 1.12 |
| rand-overwrite, 4 KiB + fsync | 0.63 | 3.10 |
| seq-write | 1.28 | 1.60 |
| seq-read (cold) | 1.19 | 1.15 |
| untar, 5,000 files | 1.44 | 2.15 |
| walk-cold | 1.07 | 1.42 |
| walk-warm | 0.78 | 0.77 to 1.34 |

What changed in between: an unshared block of a file is rewritten where it
lies instead of copied on write (random overwrite); a node this transaction
already wrote is edited in place, an overflowing node splits where it was
appended to, a create trusts the VFS's lookup and describes the inode it
wrote without reading it back, and a directory's record is touched in one
walk (create); an inode read with no attributes says so, so listxattr and
ACL lookups cost nothing for it (walks); object-map caches are made lazily,
and a commit seals each node once (every fsync). In the engine alone a
create is about 3.9 µs, of which three tree descents and their edits are
nearly all; a no-op change costs 0.08 µs.

The C module's own fsync calls `sync_inodes_sb` without `s_umount`, which
7.3.0-41 warns about on every call; that is why it is not run on the Neo.
### The C module

At `work/apfs-large-index-XJwkc1d3/kguest/apfs.ko` (SHA-256 `cafdc2d3…`) the
C module fails these, all listed as known:

- `fsck/*/block-zero`: it never writes the container superblock back to
  block zero, so `apfsck -c` reports every volume it wrote as not unmounted
  cleanly. apfsck compares block zero last, so that finding means every
  other check passed.
- `ns/ci/case-only-rename`, `ns/*/normalisation-rename`: a rename that
  changes only case, or only Unicode normalisation, does nothing. The new
  spelling looks up the old dentry, so the VFS sees one inode and returns
  success without calling the filesystem; macOS changes the stored name.
- `ns/*/long-names`: names are limited to 255 characters rather than 255
  bytes, so a 256-byte name is made, which apfsck rejects as too long and
  which `statfs` (`f_namemax` 255) says cannot exist. (macOS does the same:
  the suite now checks for 255 UTF-16 code units; see above.)
- `enospc/data-one`, `enospc/data-four`: buffered writes get ENOSPC with a
  quarter to a half of the free space unused while their data is dirty
  (22 of 30 MiB, 174 of 253 MiB); fsync after each chunk fills it all.

It also refuses `RENAME_EXCHANGE`, `FS_IOC_GETFLAGS` and fallocate without
`FALLOC_FL_PUNCH_HOLE` or `FALLOC_FL_ZERO_RANGE` (skipped), and a 255-byte
xattr name (the suite uses 250 bytes). Everything else passes, including
all 30 crash trials and every fault case.

Its benchmark medians over three runs, on 2026-11-24 with the desktop in
use, which makes the numbers rough:

| Test | Disk image | tmpfs image |
|---|---|---|
| create | 235,000 files/s | 226,000 files/s |
| create-fsync | 402 files/s | 1,419 files/s |
| seq-write | 577 MiB/s | 823 MiB/s |
| seq-read (cold) | 1,548 MiB/s | 1,570 MiB/s |
| rand-overwrite, 4 KiB + fsync | 343 ops/s | 1,440 ops/s |
| fsync-append p50 / p99 | 1.9 / 9.4 ms | 0.56 / 4.2 ms |
| untar, 5,000 files | 3,721 files/s | 5,560 files/s |
| walk-cold / walk-warm | 26,700 / 224,000 entries/s | 71,800 / 531,000 entries/s |

## The suites

**fsx** (`fsx-suite.sh MODULE [--seeds A-B] [--ops N] [--procs P]`): one
process per seed (default 1-8) on a file of its own, 10,000 operations
each: write after lseek, pwrite, read, truncate up and down, punch, zero
range and fallocate with and without `KEEP_SIZE`, mapped reads and writes
(with and without msync), fsync, fdatasync, close and reopen, dropped
caches and remounts. Every read and size is held against the model, and so
are the zeros past the end of the file in its last page and every hole
`SEEK_HOLE` reports. Then four processes at once on files of their own, and
four on one shared file, each owning every fourth 64 KiB stripe. A failing
run leaves `fsx-NAME.log` in the results, and `fsx-suite.sh MODULE --replay
LOG` applies exactly its operations again on a fresh volume.

**namespace** (`namespace-suite.sh MODULE`): on a case-insensitive, a
case-sensitive and a byte-exact volume: every inode type with its mode,
device number and target; the errors of creation and removal; hard links
and their counts; renames over files, over open files, over directories,
between parents, into themselves; `RENAME_NOREPLACE` and
`RENAME_EXCHANGE`; case and Unicode normalisation in lookups and renames;
255-byte names in four scripts and refusals past them; a tree deeper than
`PATH_MAX`; open-unlinked files and their space; xattrs inline, at the
inline limit, streamed and at 64 KiB, with the create and replace flags;
POSIX access and default ACLs and what new files and directories inherit;
chmod, chown and nanosecond `utimensat`; statx birth time; `chattr +i` and
`+a`; and a 20,000-entry directory listed while another process adds and
removes entries, then walked with telldir and seekdir. Each test checks
again after a remount. Last, a guest is killed holding a 64 MiB
open-unlinked file, and a fresh guest must find it reaped, its space
returned and its inode gone.

**crash** (`crash-suite.sh MODULE [--trials N] [--seed S] [--max-delay T]`):
each trial (default 30) copies a fresh volume, runs a seeded workload of
creates, writes, appends, truncates, punches, renames, unlinks, fsyncs,
fdatasyncs and syncs, and kills the guest at a seeded moment up to T
seconds (default 8) in. The workload journals each durability call to a
separate device with `O_DIRECT|O_DSYNC` once it returns. The killed image
must pass `apfsck -uw`; a fresh guest then replays the operations up to the
first one the journal lacks and checks that every file made durable and not
touched since is at its durable path with its durable contents, that
nothing durably deleted is back, that no file is in two places, and that
no file holds bytes it was never given: contents are 16-byte cells naming
the file, the operation and the offset, and zeros are accepted only where a
hole could be. It then writes and remounts once more, and the image must
pass `apfsck -cuw` and the re-read. `--seed S` reproduces a run; a failing
trial names its seed.

Killing QEMU stops the guest dead, but every write the guest completed has
reached the image file, so a trial models a machine that loses power with
a disk that loses nothing it acknowledged. It does not reorder or drop
unflushed writes.

**fault** (`fault-suite.sh MODULE [CASE...]`): a filled volume is copied for
each case, and the case runs in a guest of its own with the device behind a
device-mapper table: reads of one file's blocks fail (`data-read`); reads
of a third of the catalog's nodes fail (`meta-read`); reads of the
checkpoint descriptor area, then of the catalog root, fail at mount
(`mount-read`); writes to the checkpoint areas fail (`commit-write`);
writes to everything else fail (`tree-write`); every write fails one second
in two while files are made durable, with a remount after each refusal
(`flaky-write`); and one read in ten is corrupted (`corrupt-read`). Reads
must fail with EIO or EUCLEAN and never return other data or lose a name,
no fsync may succeed without its writes, and with the faults gone a fresh
mount must hold everything made durable before them. `host.py targets`
finds the blocks: the checkpoint areas from block zero, and the newest copy
of each catalog node, by scanning the image.

**enospc** (`enospc-suite.sh MODULE [CASE...]`): small fresh volumes filled
by one writer, by four at once, by pages written through a mapping and
msync()ed, by empty files and directories, and by 60,000-byte attributes;
and a 128 MiB container whose volume `host.py quota` gives a 16 MiB quota.
The refusal must be ENOSPC (or EDQUOT) from the call that asked for the
space: every byte a write accepted must survive fsync and a remount, and so
must every page msync accepted (a refused page may be SIGBUS). Data must
fill at least 80% of what `statfs` called free. Then everything is deleted,
the space must come back once later checkpoints let the space manager's
free queue drain, and half of it must fit again.

**bench** (`bench-suite.sh MODULE [--runs N]`): see `bench.py`. Each run
(default 3) times every workload on a fresh 2 GiB volume, once on the
host's disk and once in tmpfs (`APFS_BENCH_TMPFS`, default `/dev/shm`), with
QEMU's writeback cache so that guest flushes reach the host. It prints
`BENCH {json}` lines and a table of medians, kept as `bench.txt`.

## Settings

| Variable | Meaning | Default |
|---|---|---|
| `APFS_MOUNT_OPTS` | what a writable mount needs besides rw | `experiment` |
| `APFUSE` | the CLI that re-reads every image | `target/release/apfuse` |
| `APFS_KVM_CACHE` | images and results | `~/.cache/apfs-kvm` |
| `APFS_KVM_KEEP` | keep the images when a suite ends | unset |

If `APFUSE` does not exist, the suite builds it with
`nice -n 19 ionice -c2 -n7 cargo build --release -p apfuse-cli -j4`. Guests
get 1 GiB of memory and wait for the host to have it to spare.

### On a real machine

`APFS_GUEST_REMOTE=DEST` runs every guest of a suite on the ssh destination
instead (`harness/kvm/remote.py`): the images go there sparse and come back
the same way, become loop devices at `/dev/disk/NAME` inside a mount
namespace whose root is an overlay over the machine's, and the module is
loaded for the run and unloaded after it. The machine must run the kernel
the module was built for; `harness/kvm/build-module.sh` builds against any
tree prepared with `make modules_prepare` (`APFS_KBUILD_KDIR`,
`APFS_KBUILD_OUT`). `APFS_REMOTE_SUDO` names a local command that runs its
arguments as root there, when `sudo -n` does not; `APFS_REMOTE_TMP` where
the images go (default `/tmp`). A suite that kills a guest to cut its power
cannot run this way.

For the machine's own disk, `harness/hw/kit.sh DEST MODULE [C_MODULE]` puts
`harness/hw/nvme-row.sh` there with what it needs; as root, `run.sh` reads
every volume read-only through the module (and the C module), holds each
listing against the CLI's, checks that files with a known format decrypt
to it, and times the System volume through both modules and FUSE.

On the MacBook Neo (J700, stock Fedora 7.3.0-41, 2026-11-25) the write
suite passed 93 of 93, fsx 20, ENOSPC 21, and the namespace suite all but
its power-loss trial.

## Layout

`harness/kvm/lib` is shared: `apfstest.py` (result lines, mounts, the
syscalls Python lacks, the outbox the guest hands files back through,
expectations), `host.py` (apfsck, the re-read, the quota and fault-target
helpers), `results.py` (known failures and the summary), `suite.sh` (the
host side of every suite) and `known-failures`. A new known failure is one
line there: the module's SHA-256 prefix, a glob over result IDs, the reason.
