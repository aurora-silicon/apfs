# Benchmarks

`harness/bench/run.sh <device> <mountpoint>` runs the same six workloads
through both implementations and prints the ratio. The macOS side is
`harness/bench/native_bench.c`, compiled with `-O2`, so the comparison measures
the two filesystems rather than the cost of driving the syscalls.

Both sides survey the volume with the same rules — deepest path, widest
directory, largest file — so they operate on the same objects, and the random
read workload uses the same generator so both touch the same offsets.

## What the numbers mean

Metadata workloads compare like with like: both implementations start from a
cold cache and end up with their working set resident.

Read workloads do not, and the ratio for them is not yet meaningful. macOS
serves a re-read from the unified buffer cache, which is a memcpy; the driver
under test is a command-line tool reading a device, so every read reaches the
storage stack. Measured against the ceiling the device actually offers, the
driver's sequential read is at parity:

    dd bs=1m over the raw device      774-822 MB/s
    apfuse readseq                    779 MB/s

so the shortfall against macOS's 11.7 GB/s is entirely the page cache, not the
driver. The comparison becomes fair once the driver is mounted as a filesystem
and the kernel's page cache backs it too, which is how it will be measured from
then on.

## Current results

4 GiB raw image: one 1 GiB file, one 64 MiB file, and 20,000 small files across
2,000 directories. Apple M4 Pro, macOS 27.

| workload | macOS | apfuse | ratio |
| --- | ---: | ---: | ---: |
| walk (stat every file) | 299,534 ops/s | 4,615,369 ops/s | **15.4x** |
| lookup (resolve a path) | 878,158 ops/s | 3,694,450 ops/s | **4.2x** |
| readdir | 2,192,473 ops/s | 120,234,081 ops/s | **54.8x** |
| readall (read every file) | 1.17 GB/s | 1.11 GB/s | 0.95x |
| readseq | 11.7 GB/s | 1.17 GB/s | see above |
| readrandom | 4.35 GB/s | 57.6 MB/s | see above |

`readall` reaching parity is the honest read comparison available today: it
touches 20,000 files, so it is dominated by per-file metadata rather than by
whether the bytes came from cache.

## Developer workloads

`harness/bench/devtools.sh` runs the operations a checkout, a dependency
install and a build reduce to — thousands of small files, deep directories,
repeated stat and open — against the same image three ways: macOS's own APFS,
a native Linux filesystem in the test virtual machine, and this driver mounted
through FUSE in that same machine.

Two numbers are reported. Wall time is what a developer feels, but for
tool-driven workloads it also carries whatever the tool costs, and `git`,
`ls` and `grep` are not the same build on the two systems. System time is the
part the kernel and the filesystem are responsible for, and is the number a
filesystem can actually move.

The native Linux column is a control rather than a handicap: Linux's dentry
and page caches beat macOS's badly on tree traversal, so the gap between the
control and the driver is what FUSE's round trips cost.

2 GiB image: a source tree with git history and an installed dependency tree,
19,354 entries. Apple M4 Pro; the guest has ten cores and 16 GiB.

| workload | macOS wall / sys | Linux native | apfuse wall / sys | wall | **sys** |
| --- | ---: | ---: | ---: | ---: | ---: |
| find-all | 0.088 / 0.080 | 0.013 / 0.000 | 0.013 / 0.000 | **6.8x** | — |
| walk-stat | 0.089 / 0.050 | 0.046 / 0.020 | 0.044 / 0.010 | **2.0x** | **5.0x** |
| walk-read | 0.414 / 0.340 | 0.122 / 0.060 | 0.121 / 0.070 | **3.4x** | **4.9x** |
| du | 0.060 / 0.050 | 0.035 / 0.020 | 0.032 / 0.020 | **1.9x** | **2.5x** |
| grep-tree | 2.648 / 0.470 | 0.264 / 0.070 | 0.264 / 0.050 | **10.0x** | **9.4x** |
| read-all | 0.394 / 0.400 | 0.104 / 0.090 | 0.107 / 0.090 | **3.7x** | **4.4x** |
| ls-recursive | 0.201 / 0.150 | 0.047 / 0.020 | 0.362 / 0.100 | 0.56x | **1.5x** |
| git status | 0.017 / 0.010 | 0.003 / 0.000 | 0.002 / 0.000 | **8.5x** | — |
| git log --stat | 0.190 / 0.050 | 0.264 / 0.010 | 0.268 / 0.010 | 0.71x | **5.0x** |
| git fsck | 0.240 / 0.050 | 0.257 / 0.010 | 0.260 / 0.010 | 0.92x | **5.0x** |

On the time a filesystem is responsible for, the driver is ahead of macOS on
every one of these. On several it is also ahead of the native Linux filesystem
holding the same tree.

`git log --stat` and `git fsck` lose on wall time and win on system time,
because they are bound by git's own processing rather than by the filesystem:
against macOS, `git fsck` spends 0.24 s of user time on Linux versus 0.18 s,
while spending 0.01 s of system time versus 0.03 s. The driver matches the
native Linux filesystem to within one percent on both, so no filesystem change
can move them.

`ls -lR` is the one workload where wall time still favours macOS, and it is
the clearest measure of what FUSE costs. The `ls` in Debian trixie asks every
file for its attribute list — 16,773 `listxattr` calls over this tree — and
each is a round trip through `/dev/fuse` where a kernel filesystem answers
without leaving the kernel. It was twice as slow again until the driver
started telling the kernel that a name is *not* there in a form it can cache:
that alone removed 16,681 lookups. Twenty thousand repeated stats of a
missing file now cost 12 ms rather than a round trip each, which is the shape
of what a compiler's include-path search does.

## Writing

`harness/bench/writes.sh` builds a fresh 2 GiB volume with `newfs_apfs` and
runs the same work through macOS, a native Linux filesystem, and the driver.
These are what a checkout, a dependency install and a build reduce to.

The macOS column is the best of several runs, because it is measured on the
host and the host is the noisiest thing here; the Linux columns are measured
inside the virtual machine and repeat to within a few percent. Where a macOS
figure below is not corroborated by an earlier run it is marked, because a
comparison against a number that moves is not a comparison.

| workload | macOS wall / sys | Linux native | apfuse wall / sys | wall | sys |
| --- | ---: | ---: | ---: | ---: | ---: |
| create-many (2000 files) | 0.136 / 0.110 | 0.021 / 0.010 | 0.153 / 0.030 | 0.89x | **3.7x** |
| create-deep (500 files, deep paths) | 0.065 / 0.060 | 0.011 / 0.010 | 0.077 / 0.010 | 0.84x | **6.0x** |
| append-64m | 0.022 / 0.000 | 0.005 / 0.000 | 0.025 / 0.000 | 0.88x | — |
| rewrite (300 files, twice) | 0.046 / 0.020 | 0.014 / 0.000 | 0.034 / 0.000 | **1.35x** | **2.0x** |
| remove-tree (1500 files) | 0.179 / 0.120 | 0.020 / 0.010 | 0.202 / 0.030 | 0.89x | **4.0x** |

Measured with `-o uring,sqpoll`. On the ordinary transport the same five are
0.52x, 0.49x, 0.61x, 0.75x and 0.62x — so answering a request without a system
call roughly halved the distance to macOS, and passed it on one.

Writing is still the other way round from reading. The driver spends a third
to a sixth of the kernel time macOS does on every one of these, and on four of
the five it still finishes later, because a create is six round trips and
seventy microseconds of the driver's own work against macOS's sixty-eight
microseconds for the whole thing. The same work with no mount in the way — the
driver writing an image directly, one checkpoint per batch, which is what a
mount does — creates 40,120 files a second against macOS's 12,753 on the same
machine. That is the same conclusion as `ls -lR`: what is left is the
interface, not the filesystem.

Against the native Linux filesystem, writing is not close and will not be: it
creates a file in about ten microseconds entirely inside the kernel, and six
round trips do not fit inside ten microseconds at any price per trip. That one
wants the kernel module, not a faster transport.

## Where the time actually goes

`cargo run --release -p apfuse-cli --example opbench <image>` times the
operations a FUSE request turns into, with no mount involved:

| operation | cost |
| --- | ---: |
| load an inode | 141 ns |
| load an inode and its extents | 210 ns |
| resolve a name | 247 ns |
| list a file's attributes | 167 ns |
| read the first 4 KiB of a file | 846 ns |

A FUSE round trip is four to ten microseconds. The driver's own work is between
a twentieth and a fiftieth of that, so on Linux the interface is the wall, not
the filesystem — which is the argument for the kernel module rather than
anything left to tune in the server.


## The transport, measured

`ls -lR` over the 19,354-entry tree makes 33,454 `listxattr` calls: 16,773 that
succeed, one per file, and 16,681 that fail with `ENOENT` because `ls` asks
about a bare name from a directory it has already left. Every one of the first
kind is a round trip; the second kind is a negative lookup, cached after the
first time each name is seen. At six microseconds a round trip that is two
tenths of a second, which is the whole of the gap against macOS on that
workload. Nothing in the filesystem moves it.

Creating a file costs six round trips, and the mount's own `stats` option says
which. Two thousand files written through the mount:

| request | count | served in |
| --- | ---: | ---: |
| lookup | 2002 | 4.8 µs |
| create | 2000 | 12.1 µs |
| write | 2000 | 18.1 µs |
| release | 2000 | 5.7 µs |
| getattr | 2001 | 7.4 µs |
| getxattr | 2000 | 3.5 µs |

The first four are the operation. The other two are the kernel's:

`getattr` is the permission check on the parent directory. Creating a file
invalidates that directory's cached attributes, so the next create's check on
it fetches them again. It goes away only by dropping `default_permissions` and
checking permissions in the server instead — which would mean reimplementing
what the kernel already does correctly, with the full credential context this
side does not have. It is kept.

`getxattr` is `security.capability`, which the kernel reads before writing to
a file to decide whether a set-user-ID bit should go. `FUSE_HANDLE_KILLPRIV_V2`
is meant to end that — the filesystem says it will drop the bits itself, and
this one does — and it is negotiated, but this kernel asks anyway. The request
is answered without touching the volume, in three and a half microseconds,
which is the cheapest thing the mount does.

## FUSE over io_uring

It is implemented, and `-o uring` asks for it. The kernel here has
`CONFIG_FUSE_IO_URING`, offers protocol 7.45, and carries the whole shape of
it in `/usr/include/linux/fuse.h`; the module's `enable_uring` parameter has
to be turned on before the mount, because the kernel only offers the flag when
it is.

The whole test suite passes over it — every parity check, the differential,
the torture run, snapshots, crash consistency, concurrency, all forty-seven —
which is the only reason it is worth quoting numbers for. Two thousand files,
best of three, against the same workload on the ordinary transport:

| | reads and writes | io_uring | io_uring, polled |
| --- | ---: | ---: | ---: |
| create a file | 156 µs | 212 µs | **122 µs** |
| read a file | 43 µs | 51 µs | **31 µs** |
| stat a file | 28 µs | 38 µs | **17 µs** |

A ring on its own is worth little, and on a quiet machine it measured slower
than the reads and writes it replaced. That is not as strange as it looks: it
removes one of the two system calls a request used to cost — the answer to one
request and the fetch of the next are the same submission — but something must
still be told the reply is there, and `io_uring_enter` is that something. One
system call instead of two, and a little more bookkeeping to get there.

Polling removes the last one. A kernel thread watches the submission queue, so
putting a reply on it costs nothing at all; and because the program that made a
request is waiting on the answer, the next request usually arrives within
microseconds, so looking at the completion queue for a few thousand cycles
before asking the kernel to wait catches it without a system call either. Two
system calls per request become none, and that is where the third of the time
comes from. It costs a polling thread per ring, which is why it is asked for
rather than assumed.

The kernel wants a queue for every processor and will not use the ring until
every one of them is registered and has an entry waiting, so a mount registers
`num_possible_cpus()` queues spread over its worker threads — four entries
each, which is forty-eight megabytes of buffers on a twelve-processor machine
rather than the two hundred that a queue per ring with sixteen entries cost.

The five mistakes it took to get there are worth recording, because none of
them announced itself. The command's own opcode sits at the submission entry's
offset eight, sharing space with the offset a read would have — put it at
twenty-eight, where the flags are, and io_uring refuses the command before the
filesystem is ever asked about it, with no message anywhere. The submission
tail needs release ordering and the completion tail acquire, or the kernel is
told a command exists before its bytes arrive. The kernel counts a queue per
processor and will not use the ring until every one is registered, so
registering some of them is the same as registering none. And a request whose
only argument is a name — a lookup, an unlink — has no per-operation header at
all: the name goes in the payload and the header block is left untouched, so
reading a length out of it finds the last request's leavings and every name
arrives empty. That last one let every read pass and broke every unlink.

## The kernel module

Everything above is about the FUSE driver and the cost of the transport under
it. The kernel module has no transport: it is asked directly, and it is
measured against ext4 on the same kind of device rather than against macOS
through a different one. `docs/kmod.md` has those numbers; the short version
is that it is ahead of ext4 on every shape measured — 1.9x to 2.4x on making
files, 1.04x to 1.6x on putting bytes in them, 1.1x to 1.3x on reading them —
with a warm sequential read the one tie, which it has to be, being a copy out
of the page cache with no filesystem in it.
