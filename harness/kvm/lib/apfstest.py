# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""What the write suites share inside the KVM guest.

Results are lines on the console, `STATUS ID [DETAIL]`, with STATUS one of
PASS, FAIL or SKIP and ID a stable name without spaces (`ns/ci/rename`);
the host turns a FAIL it knows about for the module under test into KNOWN
(see lib/results.py). SKIP means the module does not offer what the check
needs, such as an fallocate mode, and says which.

Files a suite hands back to the host go under OUT and leave the guest on the
`outbox` disk when the command ends (`apfstest.py pack`). An expectation
file there (Expect) is what the host holds the `apfuse` listing of the
image against, and `walk` is the module's own listing of the same volume.
"""

import array
import ctypes
import errno
import fcntl
import hashlib
import json
import os
import struct
import sys
import tarfile
import time
import traceback

libc = ctypes.CDLL(None, use_errno=True)
OUT = "/tmp/out"
AT_FDCWD = -100
MOUNT_OPTS = os.environ.get("APFS_MOUNT_OPTS", "experiment")


def emit(status, ident, detail=""):
    print(f"{status} {ident}{' ' + detail if detail else ''}", flush=True)


class Skip(Exception):
    """The module does not offer what a check needs."""


class Fail(Exception):
    """A check found the module doing something else than it should."""


def check(cond, what):
    if not cond:
        raise Fail(what)


def expect_errno(codes, fn, *args, **kwargs):
    """Call fn and require it to fail with one of CODES (an errno or a tuple)."""
    codes = codes if isinstance(codes, tuple) else (codes,)
    try:
        result = fn(*args, **kwargs)
        if fn is os.open:
            os.close(result)
    except OSError as e:
        if e.errno in codes:
            return e.errno
        raise Fail(f"{fn.__name__}{args!r}: {e.strerror}, wanted "
                   f"{'/'.join(errno.errorcode[c] for c in codes)}") from None
    raise Fail(f"{fn.__name__}{args!r} succeeded, wanted "
               f"{'/'.join(errno.errorcode[c] for c in codes)}")


def unsupported(e):
    return isinstance(e, OSError) and e.errno in (errno.EOPNOTSUPP, errno.ENOTTY, errno.ENOSYS)


def run_tests(tests):
    """Run (ID, function) pairs, one result line each. A function may return
    a detail string. Returns how many failed."""
    failed = 0
    for ident, fn in tests:
        try:
            emit("PASS", ident, fn() or "")
        except Skip as e:
            emit("SKIP", ident, str(e))
        except Exception as e:
            failed += 1
            emit("FAIL", ident, f"{type(e).__name__}: {e}")
            for frame in traceback.extract_tb(e.__traceback__)[-3:]:
                print(f"    {os.path.basename(frame.filename)}:{frame.lineno} {frame.line}")
    return failed


# -- the system

def oserror(what):
    err = ctypes.get_errno()
    return OSError(err, f"{what}: {os.strerror(err)}")


def drop_caches():
    os.sync()
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3\n")


def mount(dev, mnt, rw=True):
    """Mount an APFS volume, with MOUNT_OPTS when writable, raising OSError
    with the kernel's errno."""
    os.makedirs(mnt, exist_ok=True)
    opts = MOUNT_OPTS if rw else ""
    libc.mount.argtypes = [ctypes.c_char_p] * 3 + [ctypes.c_ulong, ctypes.c_char_p]
    if libc.mount(dev.encode(), mnt.encode(), b"apfs", 0 if rw else 1, opts.encode()):
        raise oserror(f"mount {dev}")


def umount(mnt):
    if libc.umount(mnt.encode()):
        raise oserror(f"umount {mnt}")


def remount(dev, mnt):
    """Unmount, drop every cache and mount again for writing: what is read
    next comes from the device."""
    umount(mnt)
    drop_caches()
    mount(dev, mnt)


FALLOC_KEEP_SIZE, FALLOC_PUNCH_HOLE, FALLOC_ZERO_RANGE = 0x1, 0x2, 0x10
libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_long, ctypes.c_long]


def fallocate(fd, mode, offset, length):
    if libc.fallocate(fd, mode, offset, length):
        raise oserror(f"fallocate mode {mode:#x}")


RENAME_NOREPLACE, RENAME_EXCHANGE = 1, 2
libc.renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
                           ctypes.c_uint]


def rename2(old, new, flags):
    if libc.renameat2(AT_FDCWD, os.fsencode(old), AT_FDCWD, os.fsencode(new), flags):
        raise oserror(f"renameat2 {flags:#x}")


STATX_BTIME = 0x800
AT_SYMLINK_NOFOLLOW = 0x100


def birth_ns(path):
    """The birth time statx gives, in nanoseconds, or None if it gives none."""
    buf = ctypes.create_string_buffer(256)
    if libc.statx(AT_FDCWD, os.fsencode(path), AT_SYMLINK_NOFOLLOW, 0xFFF, buf):
        raise oserror(f"statx {path}")
    if not struct.unpack_from("=I", buf, 0)[0] & STATX_BTIME:
        return None
    sec, nsec = struct.unpack_from("=qI", buf, 80)
    return sec * 1_000_000_000 + nsec


FS_IOC_GETFLAGS, FS_IOC_SETFLAGS = 0x80086601, 0x40086602
FS_IMMUTABLE_FL, FS_APPEND_FL = 0x10, 0x20


def inode_flags(fd, value=None):
    """FS_IOC_GETFLAGS, or FS_IOC_SETFLAGS when VALUE is given."""
    buf = array.array("l", [0 if value is None else value])
    fcntl.ioctl(fd, FS_IOC_GETFLAGS if value is None else FS_IOC_SETFLAGS, buf)
    return buf[0]


libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                      ctypes.c_long]
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.msync.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int]
PROT_READ, PROT_WRITE, MAP_SHARED, MS_SYNC = 1, 2, 1, 4


class Mapping:
    """A shared mapping of LENGTH bytes of a file from page-aligned OFFSET.

    Python's own mmap refuses to map past the end of a file; this one maps
    what the kernel allows, the whole of the page that holds the end, so the
    bytes after the end can be read and must be zeros."""

    def __init__(self, fd, offset, length, write=False):
        prot = PROT_READ | (PROT_WRITE if write else 0)
        self.length = length
        self.addr = libc.mmap(None, length, prot, MAP_SHARED, fd, offset)
        if self.addr in (None, ctypes.c_void_p(-1).value):
            raise oserror("mmap")

    def read(self, at, n):
        return ctypes.string_at(self.addr + at, n)

    def write(self, at, data):
        ctypes.memmove(self.addr + at, data, len(data))

    def sync(self, at=0, length=None):
        if libc.msync(self.addr + at, self.length - at if length is None else length, MS_SYNC):
            raise oserror("msync")

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        libc.munmap(self.addr, self.length)


def free_blocks(mnt):
    st = os.statvfs(mnt)
    return st.f_bavail


def reclaim(mnt, want, seconds=30):
    """Free blocks once they reach WANT, or after SECONDS.

    The blocks of a deleted file wait in the space manager's free queue
    until later checkpoints retire it, so each round makes and removes a
    small file and syncs: a checkpoint for the queue to drain into."""
    deadline = time.monotonic() + seconds
    tick = os.path.join(mnt, ".reclaim-tick")
    while True:
        os.sync()
        got = free_blocks(mnt)
        if got >= want or time.monotonic() > deadline:
            return got
        with open(tick, "wb") as f:
            f.write(b"tick")
        os.unlink(tick)
        time.sleep(0.2)


def fsync_path(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_durably(path, data):
    """Write a file, fsync it and fsync its directory."""
    with open(path, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    fsync_path(os.path.dirname(path))


BLOCK = 4096


def pattern(name, size, start=0):
    """Bytes [start, start + size) of the file NAME, in 4 KiB blocks that
    each name the file and their own place, so that a block read back
    after a failure is either the right one or zeros. START and SIZE are
    multiples of 4 KiB."""
    head = hashlib.sha256(name.encode()).digest()
    return b"".join((head + i.to_bytes(8, "little")) * (BLOCK // 40) + bytes(BLOCK % 40)
                    for i in range(start // BLOCK, (start + size) // BLOCK))


def no_garbage(name, data):
    """What is wrong with DATA as a part-written pattern(NAME), or None."""
    want = pattern(name, len(data) - len(data) % BLOCK)
    for at in range(0, len(want), BLOCK):
        block = data[at:at + BLOCK]
        if block != want[at:at + BLOCK] and block != bytes(BLOCK):
            return f"{name}: block {at // BLOCK} is neither its contents nor zeros"
    return None


# -- what goes back to the host

class Expect:
    """What the host must find in the image, through the `apfuse` CLI.

    Each entry names a path and the fields of `apfuse walk` that the workload
    knows: type, mode (octal string), uid, gid, nlink, size, mtime and btime
    (seconds), sha256 (of the contents or a link's target), xattrs (name to
    sha256 of the value; the listed names must be all the file has), or
    absent=True. `entries` counts what a
    directory holds."""

    def __init__(self, name="expect"):
        self.path = os.path.join(OUT, f"{name}.jsonl")
        self.rows = []

    def add(self, path, **fields):
        self.rows.append({"path": path, **fields})

    def save(self):
        os.makedirs(OUT, exist_ok=True)
        with open(self.path, "w") as f:
            for row in self.rows:
                f.write(json.dumps(row, sort_keys=True) + "\n")


def walk(mnt, name="walk"):
    """The module's listing of a volume, as harness/linux/walk.py makes it,
    for the host to hold the `apfuse` listing against."""
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import walk as walker
    rows = sorted(walker.walk(mnt), key=lambda r: r.encode("utf-8", "surrogateescape"))
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, name), "wb") as f:
        for r in rows:
            f.write(r.encode("utf-8", "surrogateescape") + b"\n")


def pack(device):
    """Write OUT to DEVICE as a tar stream for the host to unpack."""
    os.makedirs(OUT, exist_ok=True)
    with open(device, "wb") as dev:
        with tarfile.open(fileobj=dev, mode="w|") as tar:
            tar.add(OUT, arcname=".")
        dev.flush()
        os.fsync(dev.fileno())


if __name__ == "__main__":
    if sys.argv[1:2] == ["pack"]:
        pack(sys.argv[2])
