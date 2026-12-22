#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Checks of the apfs module's writing, run inside the KVM guest.

Each check runs in two halves: `write` on a writable mount, which changes
the volume and checks what it sees as it goes, and `verify` after the
volume has been unmounted and mounted again read-only, which checks that
what was written is what the volume holds. What `write` expects is kept in
/tmp, which outlives the mounts. Each prints PASS or FAIL lines, and exits
with the status they add up to.

    write_checks.py CHECK write MOUNT [ARG]
    write_checks.py CHECK verify MOUNT [ARG]

    basic       directories, files of every size, links, renames, attributes
    names       other spellings of names: lookups, renames, negative entries
                (ARG folding or sensitive)
    openfiles   files written and read after their last name went
    fallocate   preallocation, punched holes and cleared ranges
    clone       FICLONE, FICLONERANGE and copy_file_range, then copy on write
    dirty       SEEK_DATA, SEEK_HOLE and FIEMAP over data not yet written back
    mmap        shared mappings written through faults
    fsx         random reads, writes, truncates, punches and mappings against
                a model of the file
    concurrent  several processes changing the volume at once
    torture     trees unpacked, copied and synchronised, and a git repository
    snapshot    a snapshot named `frozen`, then changes to all it holds;
                `verify` checks the live volume, `frozen` the snapshot's mount
    errors      (write only) device errors under data and checkpoint writes
    crash       (write only) a workload that runs until the guest is killed
    survived    (verify) what the crash left durable is there
"""

import ctypes
import errno
import fcntl
import hashlib
import json
import mmap
import os
import random
import shutil
import stat
import struct
import subprocess
import sys
import time
import unicodedata

libc = ctypes.CDLL(None, use_errno=True)
libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]
libc.renameat2.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p,
                           ctypes.c_uint]
libc.copy_file_range.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p,
                                 ctypes.c_size_t, ctypes.c_uint]
libc.copy_file_range.restype = ctypes.c_ssize_t

KEEP_SIZE, PUNCH_HOLE, ZERO_RANGE = 0x01, 0x02, 0x10
RENAME_NOREPLACE, RENAME_EXCHANGE = 1, 2
FICLONE, FICLONERANGE = 0x40049409, 0x4020940D
FS_IOC_FIEMAP = 0xC020660B
APFS_IOC_SNAP_CREATE = 0x41084101
FIEMAP_FLAG_SYNC = 1
FIEMAP_EXTENT_LAST, FIEMAP_EXTENT_UNKNOWN, FIEMAP_EXTENT_DELALLOC = 1, 2, 4
SEEK_DATA, SEEK_HOLE = 3, 4
STATE = "/tmp/write-checks"
MIB = 1 << 20

failures = 0


def check(ok, what, *details):
    global failures
    print(f"{'PASS' if ok else 'FAIL'} {what}")
    for d in details[:20]:
        print(f"    {d}")
    failures += not ok
    return ok


def fail(*args):
    raise AssertionError(" ".join(str(a) for a in args))


def expect_errno(code, call, *args):
    try:
        call(*args)
    except OSError as e:
        if e.errno == code:
            return
        fail(f"{call.__name__}{args}: {errno.errorcode.get(e.errno)}, wanted {errno.errorcode[code]}")
    fail(f"{call.__name__}{args} succeeded, wanted {errno.errorcode[code]}")


def oscall(rc, what):
    if rc < 0:
        e = ctypes.get_errno()
        raise OSError(e, f"{what}: {os.strerror(e)}")
    return rc


def fallocate(fd, mode, offset, length):
    oscall(libc.fallocate(fd, mode, offset, length), "fallocate")


def renameat2(a, b, flags):
    oscall(libc.renameat2(-100, os.fsencode(a), -100, os.fsencode(b), flags), "renameat2")


def pattern(seed, n):
    """Bytes nobody would mistake for zeros or for another seed's."""
    out = bytearray()
    block = hashlib.sha256(str(seed).encode()).digest()
    while len(out) < n:
        out += block
        block = hashlib.sha256(block).digest()
    return bytes(out[:n])


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(MIB):
            h.update(chunk)
    return h.hexdigest()


def fsync_path(path):
    fd = os.open(path, os.O_RDONLY | (os.O_DIRECTORY if os.path.isdir(path) else 0))
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def drop_caches():
    os.sync()
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3\n")


def save(name, value):
    os.makedirs(STATE, exist_ok=True)
    with open(os.path.join(STATE, name), "w") as f:
        json.dump(value, f)


def load(name):
    with open(os.path.join(STATE, name)) as f:
        return json.load(f)


def manifest(root):
    """Every path under root: type, mode, size and contents or target."""
    out = {}
    for dirpath, dirs, files in os.walk(root):
        for name in dirs + files:
            p = os.path.join(dirpath, name)
            st = os.lstat(p)
            rel = os.path.relpath(p, root)
            if stat.S_ISREG(st.st_mode):
                body = digest(p)
            elif stat.S_ISLNK(st.st_mode):
                body = os.readlink(p)
            else:
                body = ""
            xattrs = {}
            for x in sorted(os.listxattr(p, follow_symlinks=False)):
                xattrs[x] = hashlib.sha256(os.getxattr(p, x, follow_symlinks=False)).hexdigest()
            out[rel] = [stat.filemode(st.st_mode), st.st_size, st.st_nlink, body,
                        st.st_uid, st.st_gid, st.st_mtime_ns, xattrs]
    return out


def same_manifest(what, want, have):
    missing = sorted(set(want) - set(have))
    extra = sorted(set(have) - set(want))
    changed = sorted(k for k in set(want) & set(have) if want[k] != have[k])
    details = [f"- {k}" for k in missing] + [f"+ {k}" for k in extra]
    details += [f"~ {k}: {want[k]} -> {have[k]}" for k in changed]
    return check(not details, what, *details)


# ------------------------------------------------------------------ basic

def basic(mode, mnt):
    root = os.path.join(mnt, "basic")
    if mode == "verify":
        return same_manifest("basic: the volume holds what was written", load("basic"),
                             manifest(root))
    os.mkdir(root)
    os.makedirs(os.path.join(root, "a/b/c"))
    open(os.path.join(root, "a/b/c/f"), "w").close()
    os.mkdir(os.path.join(root, "empty"))
    os.rmdir(os.path.join(root, "empty"))
    sizes = {"zero": 0, "small": 100, "block": 4096, "page": 16384, "odd": 100003,
             "big": 8 * MIB + 5, "huge": 40 * MIB}
    for i, (name, size) in enumerate(sizes.items()):
        with open(os.path.join(root, name), "wb") as f:
            f.write(pattern(i, size))
    # Appends a few bytes at a time, each extending the tail block.
    with open(os.path.join(root, "dribble"), "ab") as f:
        for i in range(300):
            f.write(b"%04d-0123456789abcdef\n" % i)
            f.flush()
    # Over the top of itself once it has been written back.
    over = os.path.join(root, "over")
    with open(over, "wb") as f:
        f.write(pattern("over", 3 * MIB))
    os.sync()
    with open(over, "r+b") as f:
        f.seek(12345)
        f.write(pattern("over2", MIB))
    want = bytearray(pattern("over", 3 * MIB))
    want[12345:12345 + MIB] = pattern("over2", MIB)
    with open(over, "rb") as f:
        if f.read() != want:
            fail("overwrite reads back wrong")
    # Shorter, then longer: the bytes past the cut read as zeros.
    cut = os.path.join(root, "cut")
    with open(cut, "wb") as f:
        f.write(pattern("cut", MIB))
    os.sync()
    os.truncate(cut, 5000)
    os.truncate(cut, 300000)
    with open(cut, "rb") as f:
        if f.read() != pattern("cut", 5000) + bytes(295000):
            fail("truncate down and up leaves stale bytes")
    # Holes before, between and after data.
    sparse = os.path.join(root, "sparse")
    with open(sparse, "wb") as f:
        for at in (MIB, 5 * MIB + 3):
            f.seek(at)
            f.write(pattern(at, 70000))
        f.truncate(9 * MIB)
    os.link(os.path.join(root, "small"), os.path.join(root, "small.link"))
    os.link(os.path.join(root, "small"), os.path.join(root, "a/small.link2"))
    os.unlink(os.path.join(root, "small"))
    os.symlink("a/b/c/f", os.path.join(root, "sym"))
    os.symlink("x" * 1000, os.path.join(root, "longsym"))
    os.chmod(os.path.join(root, "odd"), 0o751)
    os.chown(os.path.join(root, "odd"), 1234, 5678)
    os.utime(os.path.join(root, "page"), ns=(1_600_000_000_123_456_789, 1_500_000_000_987_654_321))
    os.setxattr(os.path.join(root, "block"), "user.small", b"value")
    os.setxattr(os.path.join(root, "block"), "user.large", pattern("xattr", 20000))
    os.setxattr(os.path.join(root, "a"), "user.dir", b"on a directory")
    os.setxattr(os.path.join(root, "block"), "user.gone", b"x")
    os.removexattr(os.path.join(root, "block"), "user.gone")
    expect_errno(errno.EPERM, os.setxattr, os.path.join(root, "block"),
                 "com.apple.system.Security", b"x")
    os.rename(os.path.join(root, "zero"), os.path.join(root, "a/b/zero"))
    os.rename(os.path.join(root, "a/b/c"), os.path.join(root, "c-moved"))
    with open(os.path.join(root, "victim"), "wb") as f:
        f.write(b"replaced")
    os.rename(os.path.join(root, "odd"), os.path.join(root, "victim"))
    os.mkfifo(os.path.join(root, "fifo"))
    os.mknod(os.path.join(root, "chr"), 0o600 | stat.S_IFCHR, os.makedev(1, 3))
    # Enough entries to split the directory's nodes, then most of them gone.
    many = os.path.join(root, "many")
    os.mkdir(many)
    for i in range(2000):
        open(os.path.join(many, f"f{i}"), "w").close()
    for i in range(0, 2000, 3):
        os.unlink(os.path.join(many, f"f{i}"))
    if len(os.listdir(many)) != 2000 - len(range(0, 2000, 3)):
        fail("listing after removals")
    if os.stat(many).st_nlink != 2 + len(os.listdir(many)):
        fail("directory link count", os.stat(many).st_nlink)
    fsync_path(root)
    save("basic", manifest(root))
    return check(True, "basic: written")


# --------------------------------------------------------------- snapshot

def snapshot(mode, mnt):
    root = os.path.join(mnt, "snapshot")
    if mode == "frozen":
        expect_errno(errno.EROFS, os.mkdir, os.path.join(root, "new"))
        return same_manifest("snapshot: the snapshot holds what it froze",
                             load("snapshot-frozen"), manifest(root))
    if mode == "verify":
        return same_manifest("snapshot: the live volume holds what came after",
                             load("snapshot-live"), manifest(root))
    os.makedirs(os.path.join(root, "dir/deep"))
    names = ["kept", "patched", "grown", "cut", "punched", "removed", "replaced", "moved",
             "dir/deep/removed"]
    for i, name in enumerate(names):
        with open(os.path.join(root, name), "wb") as f:
            f.write(pattern(f"frozen {name}", 300_000 * i + 5000))
    with open(os.path.join(root, "sparse"), "wb") as f:
        f.seek(3 * MIB)
        f.write(pattern("frozen sparse", 70_000))
    for name, value in (("user.small", b"frozen"), ("user.large", pattern("frozen x", 20_000))):
        os.setxattr(os.path.join(root, "kept"), name, value)
    os.sync()
    # Written, and not yet written back when the snapshot is taken.
    with open(os.path.join(root, "dirty"), "wb") as f:
        f.write(pattern("frozen dirty", 200_000))
    frozen = manifest(root)
    fd = os.open(mnt, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.ioctl(fd, APFS_IOC_SNAP_CREATE, struct.pack("=II256s", 0, 0, b"frozen"))
    os.close(fd)
    if manifest(root) != frozen:
        fail("taking a snapshot changed the live volume")

    for name, at in (("patched", 100_001), ("grown", 600_000), ("dirty", 4096), ("sparse", MIB)):
        with open(os.path.join(root, name), "r+b") as f:
            f.seek(at)
            f.write(pattern(f"live {name}", 150_000))
    os.truncate(os.path.join(root, "cut"), 4000)
    fd = os.open(os.path.join(root, "punched"), os.O_RDWR)
    fallocate(fd, PUNCH_HOLE | KEEP_SIZE, 65_536, 262_144)
    os.close(fd)
    os.unlink(os.path.join(root, "removed"))
    shutil.rmtree(os.path.join(root, "dir"))
    with open(os.path.join(root, "replacement"), "wb") as f:
        f.write(pattern("live replaced", 90_000))
    os.rename(os.path.join(root, "replacement"), os.path.join(root, "replaced"))
    os.rename(os.path.join(root, "moved"), os.path.join(root, "moved away"))
    os.setxattr(os.path.join(root, "kept"), "user.large", pattern("live x", 30_000))
    os.removexattr(os.path.join(root, "kept"), "user.small")
    # New data where the volume has just let blocks go, had it been free to.
    with open(os.path.join(root, "after"), "wb") as f:
        f.write(pattern("live after", 6 * MIB))
    os.sync()
    save("snapshot-frozen", frozen)
    save("snapshot-live", manifest(root))
    return check(True, "snapshot: taken, and the live volume changed")


# ------------------------------------------------------------------ names

def names(mode, mnt, kind):
    root = os.path.join(mnt, "names")
    folding = kind == "folding"
    if mode == "verify":
        return same_manifest(f"names ({kind}): the volume holds what was written",
                             load("names"), manifest(root))
    os.mkdir(root)
    p = lambda n: os.path.join(root, n)
    nfc, nfd = unicodedata.normalize("NFC", "café"), unicodedata.normalize("NFD", "café")
    with open(p("Foo"), "w") as f:
        f.write("foo")
    if os.path.exists(p("foo")) != folding:
        fail("lookup of another case")
    # A name looked for and not found must not hide it once it is made
    # under another spelling.
    if os.path.exists(p("BAR")):
        fail("BAR exists")
    open(p("bar"), "w").close()
    if os.path.exists(p("BAR")) != folding:
        fail("a cached miss hid a name made under another spelling")
    # Normalisation folds on both kinds of volume mkapfs makes.
    with open(p(nfc), "w") as f:
        f.write("nfc")
    if not os.path.exists(p(nfd)):
        fail("lookup of another normal form")
    # A rename to another spelling of a name changes the spelling.
    renameat2(p("Foo"), p("FOO") if folding else p("Foo2"), 0)
    renameat2(p(nfc), p(nfd), 0)
    listing = sorted(os.listdir(root))
    want = sorted(["FOO" if folding else "Foo2", "bar", nfd])
    if listing != want:
        fail("respelling", listing, want)
    # Onto another spelling of another file: that file is replaced, and the
    # rename is refused with NOREPLACE.
    with open(p("victim"), "w") as f:
        f.write("victim")
    with open(p("mover"), "w") as f:
        f.write("mover")
    if folding:
        expect_errno(errno.EEXIST, renameat2, p("mover"), p("VICTIM"), RENAME_NOREPLACE)
        fd = os.open(p("victim"), os.O_RDONLY)
        os.stat(p("victim"))
        renameat2(p("mover"), p("VICTIM"), 0)
        if open(p("victim")).read() != "mover" or os.read(fd, 100) != b"victim":
            fail("replacing another spelling of another file")
        os.close(fd)
        if "VICTIM" not in os.listdir(root) or "victim" in os.listdir(root):
            fail("replaced spelling", os.listdir(root))
    else:
        renameat2(p("mover"), p("victim"), 0)
    # Exchange swaps what two names refer to, directories included.
    os.mkdir(p("dir"))
    with open(p("dir/inside"), "w") as f:
        f.write("inside")
    renameat2(p("bar"), p("dir"), RENAME_EXCHANGE)
    if not os.path.isfile(p("dir")) or open(p("bar/inside")).read() != "inside":
        fail("exchange")
    # Unlinking through another spelling.
    if folding:
        open(p("Gone"), "w").close()
        os.unlink(p("GONE"))
        if os.path.exists(p("gone")) or os.path.exists(p("Gone")):
            fail("unlink through another spelling")
    fsync_path(root)
    save("names", manifest(root))
    return check(True, f"names ({kind}): written")


# -------------------------------------------------------------- openfiles

def openfiles(mode, mnt):
    root = os.path.join(mnt, "open")
    if mode == "verify":
        have = sorted(os.listdir(root))
        return check(have == ["kept"], "open files: nothing but what kept a name", *have)
    os.mkdir(root)
    fds = []
    for i in range(20):
        path = os.path.join(root, f"f{i}")
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
        os.write(fd, pattern(i, 100000))
        fds.append(fd)
        os.unlink(path)
    os.sync()
    for i, fd in enumerate(fds):
        os.pwrite(fd, b"after unlink", 50000)
        os.fsync(fd)
    drop_caches()
    for i, fd in enumerate(fds):
        want = bytearray(pattern(i, 100000))
        want[50000:50012] = b"after unlink"
        if os.pread(fd, 200000, 0) != want:
            fail("open file after its name went", i)
    # Renamed over while open.
    with open(os.path.join(root, "kept"), "wb") as f:
        f.write(b"new")
    old = os.open(os.path.join(root, "kept"), os.O_RDONLY)
    with open(os.path.join(root, "next"), "wb") as f:
        f.write(b"next")
    os.rename(os.path.join(root, "next"), os.path.join(root, "kept"))
    if os.read(old, 10) != b"new":
        fail("a file renamed over reads what it held")
    os.close(old)
    free = os.statvfs(mnt).f_bfree
    for fd in fds:
        os.close(fd)
    time.sleep(1)
    os.sync()
    time.sleep(1)
    if os.statvfs(mnt).f_bfree < free:
        fail("closing unlinked files gave nothing back", free, os.statvfs(mnt).f_bfree)
    return check(True, "open files: written")


# -------------------------------------------------------------- fallocate

def fallocate_check(mode, mnt):
    root = os.path.join(mnt, "falloc")
    if mode == "verify":
        want = load("falloc")
        bad = []
        for name, digest_want in want.items():
            if digest(os.path.join(root, name)) != digest_want:
                bad.append(name)
        return check(not bad, "fallocate: contents after remount", *bad)
    os.mkdir(root)
    bs = os.statvfs(mnt).f_frsize
    out = {}

    def model(name, data):
        path = os.path.join(root, name)
        with open(path, "rb") as f:
            if f.read() != bytes(data):
                fail(name, "reads back wrong")
        out[name] = hashlib.sha256(bytes(data)).hexdigest()

    # Preallocation grows the file, or with KEEP_SIZE only its blocks.
    path = os.path.join(root, "prealloc")
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
    os.write(fd, pattern("pre", 5000))
    fallocate(fd, 0, 0, MIB)
    if os.fstat(fd).st_size != MIB or os.fstat(fd).st_blocks * 512 < MIB:
        fail("preallocation", os.fstat(fd))
    fallocate(fd, KEEP_SIZE, MIB, MIB)
    if os.fstat(fd).st_size != MIB or os.fstat(fd).st_blocks * 512 < 2 * MIB:
        fail("preallocation keeping the size", os.fstat(fd))
    os.pwrite(fd, b"x", 3 * MIB)
    os.close(fd)
    data = bytearray(pattern("pre", 5000)) + bytes(3 * MIB - 5000) + b"x"
    model("prealloc", data)
    # Punched holes, at block edges and inside blocks.
    path = os.path.join(root, "punched")
    data = bytearray(pattern("punch", 2 * MIB))
    with open(path, "wb") as f:
        f.write(data)
    fd = os.open(path, os.O_RDWR)
    before = os.fstat(fd).st_blocks
    for at, n in ((bs, 4 * bs), (3 * bs + 17, 1000), (10 * bs - 5, 3 * bs + 10), (MIB, MIB)):
        fallocate(fd, PUNCH_HOLE | KEEP_SIZE, at, n)
        data[at:at + n] = bytes(n)
    os.fsync(fd)
    if os.fstat(fd).st_blocks >= before:
        fail("punching gave nothing back")
    if os.lseek(fd, MIB, SEEK_HOLE) != MIB:
        fail("punched range is not a hole")
    os.close(fd)
    model("punched", data)
    # Cleared ranges, keeping the size and not.
    path = os.path.join(root, "zeroed")
    data = bytearray(pattern("zero", MIB))
    with open(path, "wb") as f:
        f.write(data)
    fd = os.open(path, os.O_RDWR)
    for at, n, keep in ((100, 5000, True), (3 * bs, 2 * bs, True), (MIB - 10, 3 * bs, False)):
        fallocate(fd, ZERO_RANGE | (KEEP_SIZE if keep else 0), at, n)
        if at + n > len(data):
            data += bytes(at + n - len(data))
        data[at:at + n] = bytes(n)
    os.close(fd)
    model("zeroed", data)
    expect_errno(errno.EOPNOTSUPP, fallocate, os.open(os.path.join(root, "zeroed"), os.O_RDWR),
                 0x08, 0, bs)
    save("falloc", out)
    return check(True, "fallocate: written")


# ------------------------------------------------------------------ clone

def clone(mode, mnt):
    root = os.path.join(mnt, "clone")
    if mode == "verify":
        want = load("clone")
        bad = [n for n, d in want.items() if digest(os.path.join(root, n)) != d]
        return check(not bad, "clone: contents after remount", *bad)
    os.mkdir(root)
    bs = os.statvfs(mnt).f_frsize
    src = os.path.join(root, "src")
    data = pattern("src", 4 * MIB + 123)
    with open(src, "wb") as f:
        f.write(data)
    free = os.statvfs(mnt).f_bfree
    with open(src, "rb") as s, open(os.path.join(root, "whole"), "wb") as d:
        fcntl.ioctl(d.fileno(), FICLONE, s.fileno())
    if os.statvfs(mnt).f_bfree < free - 16:
        fail("a clone took space", free - os.statvfs(mnt).f_bfree)
    with open(src, "rb") as s, open(os.path.join(root, "part"), "wb") as d:
        d.truncate(MIB)
        arg = struct.pack("=qQQQ", s.fileno(), bs * 3, 64 * bs, bs * 5)
        fcntl.ioctl(d.fileno(), FICLONERANGE, arg)
    part = bytearray(MIB)
    part[5 * bs:69 * bs] = data[3 * bs:67 * bs]
    with open(src, "rb") as s, open(os.path.join(root, "copied"), "wb") as d:
        n = libc.copy_file_range(s.fileno(), None, d.fileno(), None, len(data), 0)
        if n != len(data):
            fail("copy_file_range", n)
    # Writing to a clone copies only what it touches, and leaves the source.
    with open(os.path.join(root, "whole"), "r+b") as f:
        f.seek(bs + 7)
        f.write(b"changed")
    os.sync()
    whole = bytearray(data)
    whole[bs + 7:bs + 14] = b"changed"
    expect = {"src": data, "whole": whole, "part": part, "copied": data}
    for name, want in expect.items():
        with open(os.path.join(root, name), "rb") as f:
            if f.read() != bytes(want):
                fail(name, "reads back wrong")
    os.unlink(src)
    del expect["src"]
    drop_caches()
    for name, want in expect.items():
        with open(os.path.join(root, name), "rb") as f:
            if f.read() != bytes(want):
                fail(name, "reads back wrong once the source is gone")
    save("clone", {n: hashlib.sha256(bytes(d)).hexdigest() for n, d in expect.items()})
    return check(True, "clone: written")


# ------------------------------------------------------------------ dirty

def fiemap(fd, flags=0):
    head = struct.pack("=QQIIII", 0, (1 << 64) - 1, flags, 0, 64, 0)
    buf = bytearray(head + bytes(56 * 64))
    fcntl.ioctl(fd, FS_IOC_FIEMAP, buf)
    count = struct.unpack_from("=I", buf, 20)[0]
    return [struct.unpack_from("=QQQQQI", buf, 32 + 56 * i) for i in range(count)]


def dirty(mode, mnt):
    if mode == "verify":
        return check(True, "dirty: nothing to verify")
    path = os.path.join(mnt, "dirty")
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
    os.ftruncate(fd, 8 * MIB)
    os.pwrite(fd, b"d" * 100, 3 * MIB)
    # Not yet written back: SEEK_DATA, SEEK_HOLE and FIEMAP still see it.
    if os.lseek(fd, 0, SEEK_DATA) != 3 * MIB:
        fail("SEEK_DATA over unwritten data", os.lseek(fd, 0, SEEK_DATA))
    if os.lseek(fd, 3 * MIB, SEEK_HOLE) <= 3 * MIB:
        fail("SEEK_HOLE inside unwritten data")
    ext = fiemap(fd)
    if not any(e[0] <= 3 * MIB < e[0] + e[2] and e[5] & FIEMAP_EXTENT_DELALLOC for e in ext):
        fail("FIEMAP does not report the unwritten data as waiting", ext)
    ext = fiemap(fd, FIEMAP_FLAG_SYNC)
    if not any(e[0] <= 3 * MIB < e[0] + e[2] and e[1] and not e[5] & FIEMAP_EXTENT_UNKNOWN
               for e in ext):
        fail("FIEMAP with SYNC does not place the data", ext)
    if os.lseek(fd, 0, SEEK_DATA) != 3 * MIB or os.lseek(fd, 3 * MIB + 100, SEEK_DATA) < 3 * MIB:
        fail("SEEK_DATA after writeback")
    os.close(fd)
    return check(True, "dirty: written")


# ------------------------------------------------------------------- mmap

def mmap_check(mode, mnt):
    path = os.path.join(mnt, "mapped")
    if mode == "verify":
        return check(digest(path) == load("mmap"), "mmap: contents after remount")
    data = bytearray(pattern("map", 3 * MIB + 77))
    with open(path, "wb") as f:
        f.write(data)
        f.truncate(6 * MIB)
    data += bytes(6 * MIB - len(data))
    with open(path, "r+b") as f, mmap.mmap(f.fileno(), 0) as m:
        for at in range(0, 6 * MIB, 40000):
            m[at:at + 9] = b"mmapped!!"
            data[at:at + 9] = b"mmapped!!"
        m.flush()
        for at in range(17, 6 * MIB, 300000):
            m[at] = 0x55
            data[at] = 0x55
    drop_caches()
    with open(path, "rb") as f:
        if f.read() != bytes(data):
            fail("mapped writes read back wrong")
    save("mmap", hashlib.sha256(bytes(data)).hexdigest())
    return check(True, "mmap: written")


# -------------------------------------------------------------------- fsx

def fsx(mode, mnt, ops="4000"):
    path = os.path.join(mnt, "fsx")
    if mode == "verify":
        return check(digest(path) == load("fsx"), "fsx: contents after remount")
    rnd = random.Random(1234)
    limit = 3 * MIB
    model = bytearray()
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o644)
    counts = {}

    def compare(what):
        got = os.pread(fd, len(model) + 1000, 0)
        if got != bytes(model):
            at = next((i for i in range(min(len(got), len(model))) if got[i] != model[i]),
                      min(len(got), len(model)))
            fail(f"{what}: differs at {at}, size {len(got)} want {len(model)}")

    for n in range(int(ops)):
        op = rnd.choice(["write", "write", "write", "read", "truncate", "punch", "zero",
                         "mapwrite", "mapread", "fsync", "prealloc", "drop"])
        counts[op] = counts.get(op, 0) + 1
        size = len(model)
        if op == "write":
            at = rnd.randrange(limit)
            data = bytes(rnd.getrandbits(8) for _ in range(rnd.randrange(1, 70000)))[:limit - at]
            os.pwrite(fd, data, at)
            if at > size:
                model += bytes(at - size)
            model[at:at + len(data)] = data
        elif op == "read" and size:
            at = rnd.randrange(size)
            n_ = rnd.randrange(1, 100000)
            if os.pread(fd, n_, at) != bytes(model[at:at + n_]):
                fail(f"op {n}: read {at}+{n_}")
        elif op == "truncate":
            new = rnd.randrange(limit)
            os.ftruncate(fd, new)
            model = model[:new] + bytes(max(0, new - size))
        elif op in ("punch", "zero") and size:
            at = rnd.randrange(size)
            n_ = rnd.randrange(1, 200000)
            keep = op == "punch" or rnd.random() < 0.5
            fallocate(fd, (PUNCH_HOLE | KEEP_SIZE) if op == "punch" else
                      ZERO_RANGE | (KEEP_SIZE if keep else 0), at, n_)
            end = min(at + n_, size) if keep else at + n_
            if end > len(model):
                model += bytes(end - len(model))
            model[at:end] = bytes(end - at)
        elif op == "prealloc":
            at = rnd.randrange(limit)
            n_ = rnd.randrange(1, 100000)
            keep = rnd.random() < 0.5
            fallocate(fd, KEEP_SIZE if keep else 0, at, n_)
            if not keep and at + n_ > size:
                model += bytes(at + n_ - size)
        elif op in ("mapwrite", "mapread") and size:
            with mmap.mmap(fd, size) as m:
                at = rnd.randrange(size)
                n_ = min(rnd.randrange(1, 50000), size - at)
                if op == "mapwrite":
                    data = bytes(rnd.getrandbits(8) for _ in range(n_))
                    m[at:at + n_] = data
                    model[at:at + n_] = data
                elif m[at:at + n_] != bytes(model[at:at + n_]):
                    fail(f"op {n}: mapped read {at}+{n_}")
        elif op == "fsync":
            os.fsync(fd)
        elif op == "drop":
            drop_caches()
        if n % 200 == 0:
            compare(f"op {n} ({op})")
    compare("the end")
    os.close(fd)
    save("fsx", hashlib.sha256(bytes(model)).hexdigest())
    return check(True, f"fsx: {ops} operations, {counts}")


# ------------------------------------------------------------- concurrent

def concurrent(mode, mnt, workers="6"):
    root = os.path.join(mnt, "concurrent")
    if mode == "verify":
        return same_manifest("concurrent: the volume holds what was written",
                             load("concurrent"), manifest(root))
    os.mkdir(root)
    os.mkdir(os.path.join(root, "shared"))
    pids = []
    for w in range(int(workers)):
        pid = os.fork()
        if pid == 0:
            rnd = random.Random(w)
            mine = os.path.join(root, f"w{w}")
            os.mkdir(mine)
            try:
                for i in range(300):
                    name = os.path.join(mine, f"f{i % 40}")
                    choice = rnd.random()
                    if choice < 0.5:
                        with open(name, "ab") as f:
                            f.write(pattern((w, i), rnd.randrange(1, 300000)))
                    elif choice < 0.6 and os.path.exists(name):
                        os.unlink(name)
                    elif choice < 0.7 and os.path.exists(name):
                        os.rename(name, os.path.join(root, "shared", f"w{w}-{i}"))
                    elif choice < 0.8:
                        os.makedirs(os.path.join(mine, f"d{i % 7}", "sub"), exist_ok=True)
                    elif choice < 0.85 and os.path.exists(name):
                        os.truncate(name, rnd.randrange(400000))
                    elif choice < 0.9 and os.path.exists(name):
                        fsync_path(name)
                    else:
                        os.listdir(os.path.join(root, "shared"))
                os._exit(0)
            except Exception as e:
                print(f"    worker {w}: {e!r}")
                os._exit(1)
        pids.append(pid)
    bad = [pid for pid in pids if os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])]
    os.sync()
    save("concurrent", manifest(root))
    return check(not bad, f"concurrent: {workers} workers", *bad)


# ---------------------------------------------------------------- torture

def torture(mode, mnt):
    root = os.path.join(mnt, "torture")
    src = os.path.dirname(os.__file__)
    if mode == "verify":
        bad = []
        for copy in ("tar", "cp", "rsync"):
            r = subprocess.run(["diff", "-r", "-q", src, os.path.join(root, copy) + src],
                               capture_output=True, text=True)
            if r.returncode:
                bad += r.stdout.splitlines()[:5]
        if os.path.isdir(os.path.join(root, "git")):
            r = subprocess.run(["git", "-C", os.path.join(root, "git"), "fsck", "--full"],
                               capture_output=True, text=True)
            if r.returncode:
                bad += r.stderr.splitlines()[:5]
        return check(not bad, "torture: the trees match their source", *bad)
    os.mkdir(root)
    for copy in ("tar", "cp", "rsync"):
        os.mkdir(os.path.join(root, copy))
    tar = subprocess.Popen(["tar", "cf", "-", src], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL)
    subprocess.run(["tar", "xf", "-", "-C", os.path.join(root, "tar")], stdin=tar.stdout,
                   check=True, stderr=subprocess.DEVNULL)
    tar.wait()
    subprocess.run(["cp", "-a", "--parents", src, os.path.join(root, "cp")], check=True)
    subprocess.run(["rsync", "-a", "--relative", src, os.path.join(root, "rsync")], check=True)
    # Changing a copy in place, as rsync does when sources move on.
    subprocess.run(["rsync", "-a", "--relative", "--inplace", "--no-whole-file", src,
                    os.path.join(root, "rsync")], check=True)
    if shutil.which("git"):
        repo = os.path.join(root, "git")
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@t",
                   GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@t", HOME="/tmp")
        git = lambda *a: subprocess.run(["git", "-C", repo, *a], env=env, check=True,
                                        capture_output=True)
        os.mkdir(repo)
        git("init", "-q")
        for i in range(30):
            with open(os.path.join(repo, f"file{i % 7}"), "a") as f:
                f.write(pattern(i, 5000).hex())
            git("add", "-A")
            git("commit", "-q", "-m", f"change {i}")
        git("gc", "-q")
    bad = []
    for copy in ("tar", "cp", "rsync"):
        r = subprocess.run(["diff", "-r", "-q", src, os.path.join(root, copy) + src],
                           capture_output=True, text=True)
        if r.returncode:
            bad += r.stdout.splitlines()[:5]
    return check(not bad, "torture: written", *bad)


# ----------------------------------------------------------------- errors

def dmsetup(*args):
    subprocess.run(["dmsetup", *args], check=True)


def swap_table(name, table):
    dmsetup("load", name, "--table", table)
    dmsetup("suspend", "--nolockfs", "--noflush", name)
    dmsetup("resume", name)


def errors(mode, dev):
    """Data writeback that fails leaves the file as it was and the mount
    working; a checkpoint that fails to write leaves the volume at the last
    one, and nothing more is written. Each case runs on its own mapping of
    the device and is judged by remounting the device afterwards."""
    if mode == "verify":
        return check(True, "errors: judged as they ran")
    sectors = int(subprocess.check_output(["blockdev", "--getsz", dev]))
    good = f"0 {sectors} linear {dev} 0"
    bad = f"0 {sectors} error"
    mnt = "/mnt/err"
    os.makedirs(mnt, exist_ok=True)
    stable = pattern("stable", 100000)
    for case in ("data", "checkpoint", "remount"):
        name = f"apfs-{case}"
        dmsetup("create", name, "--table", good)
        # No udev in the guest to make the node.
        dmsetup("mknodes", name)
        try:
            subprocess.run(["mount", "-t", "apfs", "-o", "rw,experiment",
                            f"/dev/mapper/{name}", mnt], check=True)
            if case == "data":
                with open(os.path.join(mnt, f"stable-{case}"), "wb") as f:
                    f.write(stable)
                    f.flush()
                    os.fsync(f.fileno())
                fd = os.open(os.path.join(mnt, f"stable-{case}"), os.O_RDWR)
                os.pwrite(fd, b"lost" * 1000, 3000)
                swap_table(name, bad)
                expect_errno(errno.EIO, os.fsync, fd)
                swap_table(name, good)
                os.close(fd)
                # The file kept what it had on disk, and the mount goes on.
                drop_caches()
                with open(os.path.join(mnt, f"stable-{case}"), "rb") as f:
                    got = f.read()
                if got != stable:
                    at = next((i for i in range(min(len(got), len(stable)))
                               if got[i] != stable[i]), min(len(got), len(stable)))
                    fail("a failed write changed the file", f"size {len(got)}, from {at}:",
                         got[at:at + 16])
                with open(os.path.join(mnt, "after"), "wb") as f:
                    f.write(b"after")
                    f.flush()
                    os.fsync(f.fileno())
            elif case == "checkpoint":
                with open(os.path.join(mnt, "pending"), "wb") as f:
                    f.write(b"pending")
                    f.flush()
                    # The data lands; the checkpoint naming it does not.
                    libc.sync_file_range(f.fileno(), 0, 0, 7)
                    swap_table(name, bad)
                    expect_errno(errno.EIO, os.fsync, f.fileno())
                swap_table(name, good)
                # Nothing more is published from a broken session.
                expect_errno(errno.EIO, os.mkdir, os.path.join(mnt, "after-error"))
                fd = os.open(mnt, os.O_RDONLY)
                try:
                    expect_errno(errno.EIO, os.fsync, fd)
                finally:
                    os.close(fd)
            else:
                # A device that fails the final checkpoint leaves the last one.
                with open(os.path.join(mnt, "unpublished"), "wb") as f:
                    f.write(b"x")
                swap_table(name, bad)
            r = subprocess.run(["umount", mnt], capture_output=True, text=True)
            if r.returncode:
                fail("umount", r.stderr)
            swap_table(name, good)
            subprocess.run(["mount", "-t", "apfs", "-o", "ro", f"/dev/mapper/{name}", mnt],
                           check=True)
            have = sorted(os.listdir(mnt))
            want = {"data": ["after", "stable-data"], "checkpoint": ["stable-data", "after"],
                    "remount": ["after", "stable-data"]}[case]
            if have != sorted(want):
                fail(case, "left", have, "wanted", want)
            subprocess.run(["umount", mnt], check=True)
        finally:
            subprocess.run(["umount", mnt], capture_output=True)
            dmsetup("remove", name)
        check(True, f"errors: {case}")
    return True


# ------------------------------------------------------------------ crash

def crash(mode, mnt):
    """Write and fsync files until the guest is killed, printing what each
    fsync made durable; `survived` checks those against the volume."""
    root = os.path.join(mnt, "crash")
    os.mkdir(root)
    fsync_path(mnt)
    rnd = random.Random(7)
    open_fds = []
    for i in range(1 << 30):
        name = os.path.join(root, f"f{i}")
        data = pattern(("crash", i), rnd.randrange(1, 400000))
        with open(name, "wb") as f:
            f.write(data)
            if i % 3 == 0:
                f.flush()
                os.fsync(f.fileno())
                fsync_path(root)
                print(f"DURABLE {i} {hashlib.sha256(data).hexdigest()}", flush=True)
        if i % 5 == 0 and i:
            os.unlink(os.path.join(root, f"f{i - 1}"))
        if i % 11 == 0:
            fd = os.open(name, os.O_RDONLY)
            open_fds.append(fd)
            os.unlink(name)


def survived(mode, mnt, durable):
    root = os.path.join(mnt, "crash")
    bad = []
    with open(durable) as f:
        for line in f:
            _, i, want = line.split()
            path = os.path.join(root, f"f{i}")
            if not os.path.exists(path):
                if int(i) % 11 == 0 or (int(i) + 1) % 5 == 0:
                    continue
                bad.append(f"f{i} is gone")
            elif digest(path) != want:
                bad.append(f"f{i} differs")
    return check(not bad, "crash: everything an fsync made durable survived", *bad)


CHECKS = {
    "basic": basic, "names": names, "openfiles": openfiles, "fallocate": fallocate_check,
    "clone": clone, "dirty": dirty, "mmap": mmap_check, "fsx": fsx,
    "concurrent": concurrent, "torture": torture, "errors": errors, "crash": crash,
    "survived": survived, "snapshot": snapshot,
}


def main():
    name, mode, target, *args = sys.argv[1:]
    try:
        CHECKS[name](mode, target, *args)
    except Exception as e:
        check(False, f"{name} {mode}: {e!r}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
