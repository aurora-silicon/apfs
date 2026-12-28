#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Namespace and metadata semantics of a writable APFS mount, in the guest.

    namespace.py run DEV MNT KIND
    namespace.py orphan-prepare DEV MNT
    namespace.py orphan-check DEV MNT FREE

KIND says how the volume compares names: ci, case-insensitive (mkapfs'
default, which is normalisation-insensitive too), cs, case-sensitive but
normalisation-insensitive (-s), or bx, byte-exact (-s -z). `run` makes each test a directory of its own at
the top of the volume, checks what POSIX and Linux say the calls do, then
remounts and checks that the result is what reached the device. Each test
leaves its last state behind and, if it passed, what the apfuse CLI must
find of it goes to OUT/expect-KIND.jsonl; OUT/walk-KIND is the module's
listing of the whole volume.

`orphan-prepare` leaves a large file open after its last name is gone and
waits to be killed; `orphan-check`, in a fresh guest on the same image,
checks that the file was reaped and its space came back.
"""

import contextlib
import errno
import hashlib
import io
import os
import random
import stat
import struct
import subprocess
import sys
import time
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, HERE)
import apfstest as t  # noqa: E402
from apfstest import Fail, Skip, check, expect_errno  # noqa: E402
import read_checks  # noqa: E402

MiB = 1 << 20
ALL = ("ci", "cs", "bx")
# Blocks a volume may keep of what deleted files held: the metadata of the
# directories and files made meanwhile.
SLACK = 64


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Test:
    """One test's directory, the volume it is on and what it expects."""

    def __init__(self, dev, mnt, kind, name):
        self.dev, self.mnt, self.kind = dev, mnt, kind
        self.expect = t.Expect()
        self.root = os.path.join(mnt, name)
        os.mkdir(self.root)

    def p(self, *parts):
        return os.path.join(self.root, *parts)

    def rel(self, path):
        return "/" + os.path.relpath(path, self.mnt)

    def write(self, path, data, mode=0o644):
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode), "wb") as f:
            f.write(data)

    def read(self, path):
        with open(path, "rb") as f:
            return f.read()

    def remount(self):
        t.remount(self.dev, self.mnt)

    def want(self, path, **fields):
        self.expect.add(self.rel(path), **fields)

    def want_file(self, path, data, **fields):
        self.want(path, type="f", size=len(data), sha256=sha(data), **fields)


# -- creation and removal

def test_types(c):
    """Every kind of inode, with its mode, device number or target."""
    # macOS takes targets of up to 1023 bytes; a longer one may be refused.
    targets = {"short": "t", "long": "x/" * 511 + "y"}
    # A device number macOS can hold too: an 8-bit major, a 24-bit minor.
    nodes = {"fifo": ("p", stat.S_IFIFO | 0o640, 0), "chr": ("c", stat.S_IFCHR | 0o600, os.makedev(1, 3)),
             "blk": ("b", stat.S_IFBLK | 0o660, os.makedev(8, 70000)),
             "sock": ("s", stat.S_IFSOCK | 0o755, 0)}
    for name, (_, mode, rdev) in nodes.items():
        os.mknod(c.p(name), mode, rdev)
    for name, target in targets.items():
        os.symlink(target, c.p(f"sym-{name}"))
    try:
        os.symlink("z" * 4095, c.p("sym-longest"))
        targets["longest"] = "z" * 4095
    except OSError as e:
        if e.errno != errno.ENAMETOOLONG:
            raise
    os.mkdir(c.p("dir"), 0o750)
    c.write(c.p("file"), b"contents", 0o600)

    def verify():
        for name, (_, mode, rdev) in nodes.items():
            st = os.lstat(c.p(name))
            check(st.st_mode == mode, f"{name}: mode {st.st_mode:o}, wanted {mode:o}")
            if stat.S_ISCHR(mode) or stat.S_ISBLK(mode):
                check(st.st_rdev == rdev, f"{name}: device {os.major(st.st_rdev)}:"
                      f"{os.minor(st.st_rdev)}, wanted {os.major(rdev)}:{os.minor(rdev)}")
        for name, target in targets.items():
            got = os.readlink(c.p(f"sym-{name}"))
            check(got == target, f"sym-{name}: target of {len(got)} bytes, wanted {len(target)}")
        check(stat.S_IMODE(os.stat(c.p("dir")).st_mode) == 0o750, "dir: mode")
        check(c.read(c.p("file")) == b"contents", "file: contents")
    verify()
    c.remount()
    verify()
    for name, (kind, mode, _) in nodes.items():
        c.want(c.p(name), type=kind, mode=f"{stat.S_IMODE(mode):04o}")
    for name, target in targets.items():
        c.want(c.p(f"sym-{name}"), type="l", size=len(target), sha256=sha(target.encode()))
    c.want(c.p("dir"), type="d", mode="0750", entries=0)
    c.want_file(c.p("file"), b"contents", mode="0600")


def test_errors(c):
    """The errors creating and removing names must give."""
    os.mkdir(c.p("d"))
    c.write(c.p("d", "f"), b"x")
    c.write(c.p("f"), b"y")
    expect_errno(errno.EEXIST, os.mkdir, c.p("d"))
    expect_errno(errno.EEXIST, os.mkdir, c.p("f"))
    expect_errno(errno.EEXIST, os.open, c.p("f"), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    expect_errno(errno.EEXIST, os.symlink, "t", c.p("f"))
    expect_errno(errno.EEXIST, os.link, c.p("f"), c.p("d", "f"))
    expect_errno(errno.EEXIST, os.mknod, c.p("f"), stat.S_IFIFO | 0o644)
    expect_errno(errno.ENOTEMPTY, os.rmdir, c.p("d"))
    expect_errno(errno.ENOTDIR, os.rmdir, c.p("f"))
    expect_errno(errno.EISDIR, os.unlink, c.p("d"))
    expect_errno(errno.EPERM, os.link, c.p("d"), c.p("dlink"))
    expect_errno(errno.ENOENT, os.open, c.p("missing"), os.O_RDONLY)
    expect_errno(errno.ENOENT, os.mkdir, c.p("missing", "sub"))
    expect_errno(errno.ENOTDIR, os.stat, c.p("f", "sub"))
    expect_errno(errno.ENOENT, os.unlink, c.p("missing"))
    expect_errno(errno.EINVAL, os.rmdir, c.p("d", "."))
    os.unlink(c.p("d", "f"))
    os.rmdir(c.p("d"))
    expect_errno(errno.ENOENT, os.stat, c.p("d"))
    c.remount()
    expect_errno(errno.ENOENT, os.stat, c.p("d"))
    check(sorted(os.listdir(c.root)) == ["f"], f"left behind: {sorted(os.listdir(c.root))}")
    c.want(c.p("d"), absent=True)
    c.want_file(c.p("f"), b"y")


def test_links(c):
    """Hard links across directories and their counts, through unlinks,
    renames onto each other and a remount."""
    data = os.urandom(70000)
    c.write(c.p("f"), data)
    for d in ("a", "b"):
        os.mkdir(c.p(d))
    names = [c.p("f")] + [c.p(d, f"l{i}") for d in ("a", "b") for i in range(5)]
    for n in names[1:]:
        os.link(c.p("f"), n)
    ino = os.stat(c.p("f")).st_ino
    for n in names:
        st = os.stat(n)
        check((st.st_ino, st.st_nlink) == (ino, 11), f"{n}: inode {st.st_ino} links {st.st_nlink}")
    for n in names[1:4]:
        os.unlink(n)
    # Two names of one file: rename does nothing and succeeds.
    os.rename(names[4], names[5])
    check(os.path.exists(names[4]) and os.path.exists(names[5]), "rename between links of a file")
    kept = [names[0]] + names[4:]
    check(os.stat(c.p("f")).st_nlink == 8, f"{os.stat(c.p('f')).st_nlink} links after three unlinks")
    c.remount()
    for n in kept:
        st = os.stat(n)
        check((st.st_ino, st.st_nlink) == (ino, 8), f"{n} after remount: links {st.st_nlink}")
        check(c.read(n) == data, f"{n}: contents")
    for n in kept:
        c.want_file(n, data, nlink=8)
    for n in names[1:4]:
        c.want(n, absent=True)


# -- renames

def test_rename(c):
    """Renames to new names, over files, over open files and over
    directories, and directories between parents."""
    c.write(c.p("a"), b"a-data")
    os.rename(c.p("a"), c.p("b"))
    check(not os.path.exists(c.p("a")) and c.read(c.p("b")) == b"a-data", "rename to a new name")

    # Over a file with another name, and held open: the replaced inode
    # keeps its other name and its open handle.
    c.write(c.p("c"), b"c-data")
    os.link(c.p("c"), c.p("c2"))
    held = os.open(c.p("c"), os.O_RDONLY)
    os.rename(c.p("b"), c.p("c"))
    check(c.read(c.p("c")) == b"a-data", "the target does not hold the source's contents")
    check(os.stat(c.p("c2")).st_nlink == 1, f"the replaced file has {os.stat(c.p('c2')).st_nlink} links")
    check(os.pread(held, 64, 0) == b"c-data", "an open handle on the replaced file")
    os.close(held)

    # Over a file nothing else names, which goes once it is closed.
    c.write(c.p("victim"), os.urandom(3 * MiB))
    held = os.open(c.p("victim"), os.O_RDONLY)
    c.write(c.p("new"), b"new")
    os.rename(c.p("new"), c.p("victim"))
    check(len(os.pread(held, 4 * MiB, 0)) == 3 * MiB, "a replaced, open file lost its contents")
    os.close(held)

    for d in ("empty", "full", "src", "p1", "p2"):
        os.mkdir(c.p(d))
    c.write(c.p("full", "x"), b"x")
    c.write(c.p("src", "inner"), b"inner")
    os.rename(c.p("src"), c.p("empty"))
    check(c.read(c.p("empty", "inner")) == b"inner", "a directory over an empty one")
    expect_errno((errno.ENOTEMPTY, errno.EEXIST), os.rename, c.p("empty"), c.p("full"))
    expect_errno(errno.EISDIR, os.rename, c.p("c"), c.p("full"))
    expect_errno(errno.ENOTDIR, os.rename, c.p("full"), c.p("c"))
    expect_errno(errno.EINVAL, os.rename, c.p("p1"), c.p("p1", "inside"))

    # A directory between parents: link counts and `..` follow it.
    os.mkdir(c.p("p1", "moved"))
    c.write(c.p("p1", "moved", "f"), b"moved")
    before = os.stat(c.p("p1")).st_nlink, os.stat(c.p("p2")).st_nlink
    os.rename(c.p("p1", "moved"), c.p("p2", "moved"))
    after = os.stat(c.p("p1")).st_nlink, os.stat(c.p("p2")).st_nlink
    check(after == (before[0] - 1, before[1] + 1), f"parent links {before} became {after}")
    check(os.stat(c.p("p2", "moved", "..")).st_ino == os.stat(c.p("p2")).st_ino, "`..` of a moved dir")
    c.write(c.p("p2", "file"), b"file")
    os.rename(c.p("p2", "file"), c.p("p1", "file"))
    after = os.stat(c.p("p1")).st_nlink
    c.remount()
    check(os.stat(c.p("p2", "moved", "..")).st_ino == os.stat(c.p("p2")).st_ino,
          "`..` of a moved dir after remount")
    check(os.stat(c.p("p1")).st_nlink == after, "p1 links after remount")
    check(c.read(c.p("victim")) == b"new", "victim after remount")
    c.want_file(c.p("c"), b"a-data", nlink=1)
    c.want_file(c.p("c2"), b"c-data", nlink=1)
    c.want_file(c.p("victim"), b"new")
    c.want_file(c.p("empty", "inner"), b"inner")
    c.want_file(c.p("p2", "moved", "f"), b"moved")
    c.want_file(c.p("p1", "file"), b"file")
    for gone in ("a", "b", "src", "new", "p1/moved", "p2/file"):
        c.want(c.p(gone), absent=True)


def test_rename_noreplace(c):
    c.write(c.p("a"), b"a")
    c.write(c.p("b"), b"b")
    expect_errno(errno.EEXIST, t.rename2, c.p("a"), c.p("b"), t.RENAME_NOREPLACE)
    check((c.read(c.p("a")), c.read(c.p("b"))) == (b"a", b"b"), "a refused rename changed something")
    t.rename2(c.p("a"), c.p("c"), t.RENAME_NOREPLACE)
    c.remount()
    check(not os.path.exists(c.p("a")) and c.read(c.p("c")) == b"a", "RENAME_NOREPLACE to a new name")
    c.want_file(c.p("c"), b"a")
    c.want_file(c.p("b"), b"b")
    c.want(c.p("a"), absent=True)


def test_rename_exchange(c):
    c.write(c.p("a"), b"a")
    os.mkdir(c.p("d"))
    os.mkdir(c.p("p"))
    c.write(c.p("p", "b"), b"bb")
    try:
        t.rename2(c.p("a"), c.p("p", "b"), t.RENAME_EXCHANGE)
    except OSError as e:
        if e.errno in (errno.EINVAL, errno.EOPNOTSUPP):
            raise Skip(f"RENAME_EXCHANGE: {e.strerror}") from None
        raise
    check((c.read(c.p("a")), c.read(c.p("p", "b"))) == (b"bb", b"a"), "two files did not swap")
    t.rename2(c.p("a"), c.p("d"), t.RENAME_EXCHANGE)
    check(os.path.isdir(c.p("a")) and c.read(c.p("d")) == b"bb", "a file and a directory")
    t.rename2(c.p("a"), c.p("p", "b"), t.RENAME_EXCHANGE)
    check(os.stat(c.p("p", "b", "..")).st_ino == os.stat(c.p("p")).st_ino, "`..` after an exchange")
    c.remount()
    check(c.read(c.p("a")) == b"a" and os.path.isdir(c.p("p", "b")), "after remount")
    c.want_file(c.p("a"), b"a")
    c.want_file(c.p("d"), b"bb")
    c.want(c.p("p", "b"), type="d")


# -- names

def test_case(c):
    """Case on a case-insensitive volume: one name answers to every case
    of it, and the name stays as it was made."""
    c.write(c.p("Readme.txt"), b"readme")
    ino = os.stat(c.p("Readme.txt")).st_ino
    for other in ("README.TXT", "readme.txt", "rEADME.tXT"):
        check(os.stat(c.p(other)).st_ino == ino, f"{other} is another file")
    expect_errno(errno.EEXIST, os.open, c.p("README.txt"), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
    os.mkdir(c.p("Dir"))
    c.write(c.p("DIR", "x"), b"x")
    c.remount()
    check(sorted(os.listdir(c.root)) == ["Dir", "Readme.txt"], f"after remount {os.listdir(c.root)}")
    check(c.read(c.p("readme.TXT")) == b"readme" and c.read(c.p("dir", "X")) == b"x", "contents")
    c.want_file(c.p("Readme.txt"), b"readme")
    c.want_file(c.p("Dir", "x"), b"x")


def test_case_rename(c):
    """A rename that changes only case changes what is listed, as on
    macOS, for a file and for a directory."""
    c.write(c.p("Readme.txt"), b"readme")
    os.mkdir(c.p("Dir"))
    os.rename(c.p("Readme.txt"), c.p("README.TXT"))
    os.rename(c.p("Dir"), c.p("DIR"))
    check(sorted(os.listdir(c.root)) == ["DIR", "README.TXT"], f"listed as {sorted(os.listdir(c.root))}")
    c.remount()
    check(sorted(os.listdir(c.root)) == ["DIR", "README.TXT"], f"after remount {os.listdir(c.root)}")
    c.want_file(c.p("README.TXT"), b"readme")
    c.want(c.p("DIR"), type="d")
    c.want(c.p("Readme.txt"), absent=True)


def test_case_distinct(c):
    """Case on a case-sensitive volume: two names, two files."""
    c.write(c.p("name"), b"lower")
    c.write(c.p("NAME"), b"upper")
    os.rename(c.p("name"), c.p("Name"))
    c.remount()
    check(sorted(os.listdir(c.root)) == ["NAME", "Name"], f"listed as {os.listdir(c.root)}")
    expect_errno(errno.ENOENT, os.stat, c.p("name"))
    c.want_file(c.p("NAME"), b"upper")
    c.want_file(c.p("Name"), b"lower")


UNICODE = ["caf\u00e9", "\u00c5ngstr\u00f6m", "\ud55c\uad6d\uc5b4", "\u0395\u03bb\u03bb\u03b7\u03bd\u03b9\u03ba\u03ac",
           "e\u0301\u0302"]


def forms():
    """(NFC, NFD) of each test word whose two forms differ."""
    for word in UNICODE:
        nfc, nfd = unicodedata.normalize("NFC", word), unicodedata.normalize("NFD", word)
        if nfc != nfd:
            yield nfc, nfd


def test_unicode(c):
    """Names in composed and decomposed form: one name on a normalisation-
    insensitive volume, kept in the form it was made in, and two on a
    byte-exact one."""
    insensitive = c.kind != "bx"
    listed = set()
    for i, (nfc, nfd) in enumerate(forms()):
        c.write(c.p(nfc), f"nfc-{i}".encode())
        listed.add(nfc)
        c.want_file(c.p(nfc), f"nfc-{i}".encode())
        if insensitive:
            check(os.stat(c.p(nfd)).st_ino == os.stat(c.p(nfc)).st_ino, f"{nfd!r} is another file")
            expect_errno(errno.EEXIST, os.open, c.p(nfd), os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            c.want(c.p(nfd), absent=True)
        else:
            expect_errno(errno.ENOENT, os.stat, c.p(nfd))
            c.write(c.p(nfd), f"nfd-{i}".encode())
            listed.add(nfd)
            c.want_file(c.p(nfd), f"nfd-{i}".encode())
    c.remount()
    check(set(os.listdir(c.root)) == listed, f"listed {sorted(os.listdir(c.root))!r}")
    return f"{len(listed)} names"


def test_normalisation_rename(c):
    """A rename between the composed and decomposed forms of a name on a
    normalisation-insensitive volume changes what is listed."""
    for i, (nfc, nfd) in enumerate(forms()):
        c.write(c.p(nfc), f"nfc-{i}".encode())
        os.rename(c.p(nfc), c.p(nfd))
        c.want_file(c.p(nfd), f"nfc-{i}".encode())
        c.want(c.p(nfc), absent=True)
    want = {nfd for _, nfd in forms()}
    check(set(os.listdir(c.root)) == want, f"listed {sorted(os.listdir(c.root))!r}")
    c.remount()
    check(set(os.listdir(c.root)) == want, f"after remount {sorted(os.listdir(c.root))!r}")


def units(name):
    """How long macOS counts a name: in UTF-16 code units."""
    return len(name.encode("utf-16-le")) // 2


def test_long_names(c):
    """255 UTF-16 code units is the longest name, as on macOS, which in UTF-8
    is up to 765 bytes; longer ones fail cleanly wherever a name is made."""
    names = ["a" * 255, "é" * 255, "語" * 255, "🎉" * 127 + "a"]
    for i, name in enumerate(names):
        check(units(name) == 255, f"test name {i} is {units(name)} units")
        c.write(c.p(name), name.encode())
    os.mkdir(c.p("d" * 255))
    # A name the module takes although it should not is undone at once, so
    # that the image is still worth checking.
    first = c.p(names[0])
    makers = [(lambda p: os.close(os.open(p, os.O_CREAT | os.O_WRONLY)), os.unlink),
              (os.mkdir, os.rmdir), (lambda p: os.symlink("t", p), os.unlink),
              (lambda p: os.link(first, p), os.unlink),
              (lambda p: os.rename(first, p), lambda p: os.rename(p, first))]
    accepted = set()
    for name in ["b" * 256, "é" * 256, "🎉" * 128]:
        for make, undo in makers:
            try:
                make(c.p(name))
            except OSError as e:
                check(e.errno == errno.ENAMETOOLONG, f"a {units(name)}-unit name: {e.strerror}")
                continue
            accepted.add(units(name))
            undo(c.p(name))
    check(not accepted, f"names of {sorted(accepted)} units were made")
    c.remount()
    check(sorted(os.listdir(c.root)) == sorted(names + ["d" * 255]), "listing after remount")
    for name in names:
        check(c.read(c.p(name)) == name.encode(), f"{name[:8]}...: contents")
        c.want_file(c.p(name), name.encode())


def test_deep_tree(c):
    """A tree deeper than PATH_MAX, made and read through directory
    descriptors, then removed from the bottom up."""
    depth, part = 200, "deep-" + "n" * 50
    fds = [os.open(c.root, os.O_RDONLY | os.O_DIRECTORY)]
    for _ in range(depth):
        os.mkdir(part, dir_fd=fds[-1])
        fds.append(os.open(part, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fds[-1]))
    fd = os.open("bottom", os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=fds[-1])
    os.write(fd, b"bottom")
    os.close(fd)
    for fd in fds:
        os.close(fd)
    c.remount()
    fd = os.open(c.root, os.O_RDONLY | os.O_DIRECTORY)
    for _ in range(depth):
        inner = os.open(part, os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
        os.close(fd)
        fd = inner
    bottom = os.open("bottom", os.O_RDONLY, dir_fd=fd)
    check(os.read(bottom, 64) == b"bottom", "the file at the bottom")
    os.close(bottom)
    # Remove all but the top KEPT levels, which a path still reaches.
    os.unlink("bottom", dir_fd=fd)
    kept = 50
    for _ in range(depth - kept):
        parent = os.open("..", os.O_RDONLY | os.O_DIRECTORY, dir_fd=fd)
        os.close(fd)
        fd = parent
        os.rmdir(part, dir_fd=fd)
    os.close(fd)
    path = "/".join([c.rel(c.root)] + [part] * kept)
    c.expect.add(path, type="d", entries=0)
    return f"{depth} levels, {depth * (len(part) + 1)}-byte path"


# -- open files

def test_open_unlinked(c):
    """A file open after its last name is gone stays usable through its
    handles, and its space comes back once the last one is closed."""
    os.sync()
    free = t.free_blocks(c.mnt)
    held = []
    for i in range(20):
        fd = os.open(c.p(f"f{i}"), os.O_RDWR | os.O_CREAT, 0o644)
        os.write(fd, bytes([i]) * (MiB if i else 8 * MiB))
        held.append(fd)
    os.fsync(held[0])
    second = os.open(c.p("f0"), os.O_RDONLY)
    for i in range(20):
        os.unlink(c.p(f"f{i}"))
    check(os.listdir(c.root) == [], f"unlinked names still listed: {os.listdir(c.root)}")
    check(os.fstat(held[0]).st_nlink == 0, f"{os.fstat(held[0]).st_nlink} links after unlink")
    os.pwrite(held[0], b"after", 8 * MiB)
    os.fsync(held[0])
    check(os.pread(second, 5, 8 * MiB) == b"after", "a second handle")
    check(os.pread(held[0], 16, 0) == bytes(16), "contents through the handle")
    reopened = os.open(f"/proc/self/fd/{held[0]}", os.O_RDONLY)
    check(os.fstat(reopened).st_size == 8 * MiB + 5, "reopened through /proc")
    for fd in random.Random(1).sample(held, len(held)) + [second, reopened]:
        os.close(fd)
    got = t.reclaim(c.mnt, free - SLACK)
    c.remount()
    got = max(got, t.reclaim(c.mnt, free - SLACK))
    check(got >= free - SLACK, f"{free - got} blocks of {free} did not come back")
    for i in range(20):
        c.want(c.p(f"f{i}"), absent=True)


# -- attributes

def test_xattrs(c):
    """Inline and streamed values, the create and replace flags, listing,
    removal, many names and names as long as macOS takes (127 bytes), and
    what may not have them."""
    f = c.p("f")
    c.write(f, b"f")
    values = {"user.small": b"v", "user.empty": b"", "user.3803": os.urandom(3803),
              "user.3804": os.urandom(3804), "user.3805": os.urandom(3805),
              "user.large": os.urandom(60000), "user.max": os.urandom(65536),
              "trusted.t": b"trusted", "user." + "n" * 122: b"long name"}
    for name, value in values.items():
        os.setxattr(f, name, value, os.XATTR_CREATE)
    expect_errno(errno.EEXIST, os.setxattr, f, "user.small", b"x", os.XATTR_CREATE)
    expect_errno(errno.ENODATA, os.setxattr, f, "user.missing", b"x", os.XATTR_REPLACE)
    expect_errno(errno.ENODATA, os.getxattr, f, "user.missing")
    # macOS reads names of up to 127 bytes, so none longer is made.
    expect_errno(errno.ERANGE, os.setxattr, f, "user." + "n" * 123, b"x")
    expect_errno(errno.ERANGE, os.setxattr, f, "user." + "n" * 251, b"x")
    # Inline to streamed and back, and a removal of each kind.
    big, small = os.urandom(20000), b"small again"
    os.setxattr(f, "user.small", big, os.XATTR_REPLACE)
    os.setxattr(f, "user.large", small, os.XATTR_REPLACE)
    values["user.small"], values["user.large"] = big, small
    for name in ("user.3804", "user.max"):
        os.removexattr(f, name)
        del values[name]
    expect_errno(errno.ENODATA, os.removexattr, f, "user.max")
    os.mkdir(c.p("d"))
    os.setxattr(c.p("d"), "user.on-dir", b"dir")
    os.symlink("f", c.p("link"))
    expect_errno(errno.EPERM, os.setxattr, c.p("link"), "user.x", b"x", follow_symlinks=False)
    many, numerous = c.p("many"), {f"user.attr{i:03d}": os.urandom(i * 37) for i in range(200)}
    c.write(many, b"")
    for name, value in numerous.items():
        os.setxattr(many, name, value)

    def verify():
        check(sorted(os.listxattr(f)) == sorted(values), f"listed {sorted(os.listxattr(f))}")
        for name, value in values.items():
            got = os.getxattr(f, name)
            check(got == value, f"{name}: {len(got)} bytes, wanted {len(value)}")
        check({n: os.getxattr(many, n) for n in os.listxattr(many)} == numerous,
              f"{len(os.listxattr(many))} of 200 attributes, or other values")
        check(os.getxattr(c.p("d"), "user.on-dir") == b"dir", "attribute on a directory")
    verify()
    c.remount()
    verify()
    c.want_file(f, b"f", xattrs={n: sha(v) for n, v in values.items()})
    c.want(c.p("d"), type="d", xattrs={"user.on-dir": sha(b"dir")})
    c.want(many, type="f", xattrs={n: sha(v) for n, v in numerous.items()})


ACL_TAGS = {"u": (1, 2), "g": (4, 8), "m": (0x10, 0x10), "o": (0x20, 0x20)}


def acl_xattr(text):
    """The system.posix_acl_* value Linux keeps for an ACL given in
    setfacl's short form: version 2, then (tag, perm, id) by tag and id."""
    entries = []
    for entry in text.split(","):
        kind, who, perms = entry.split(":")
        tag = ACL_TAGS[kind][1 if who else 0]
        perm = sum(bit for ch, bit in zip("rwx", (4, 2, 1)) if ch in perms)
        entries.append((tag, int(who) if who else 0xFFFFFFFF, perm))
    body = b"".join(struct.pack("<HHI", tag, perm, ident) for tag, ident, perm in sorted(entries))
    return struct.pack("<I", 2) + body


def getfacl(path, default=False):
    args = ["getfacl", "-cpnE", "-d" if default else "-a", path]
    out = subprocess.run(args, capture_output=True, text=True, check=True).stdout
    return sorted(line for line in out.splitlines() if line and not line.startswith("#"))


def setfacl(*args):
    subprocess.run(["setfacl", *args], check=True, capture_output=True)


def test_acls(c):
    """Access and default ACLs, what new files and directories inherit,
    chmod's effect on the mask, and removal."""
    f, d = c.p("f"), c.p("d")
    c.write(f, b"acl")
    os.mkdir(d, 0o755)
    try:
        setfacl("-m", "u:1234:r-x,g:2345:rw-,m::rwx", f)
    except subprocess.CalledProcessError as e:
        if b"not supported" in e.stderr:
            raise Skip("setfacl: operation not supported") from None
        raise
    access = "u::rw-,u:1234:r-x,g::r--,g:2345:rw-,m::rwx,o::r--"
    setfacl("-m", "d:u::rwx,d:u:1234:rwx,d:g::r-x,d:m::rwx,d:o::---", d)
    default = "u::rwx,u:1234:rwx,g::r-x,m::rwx,o::---"
    # A new file takes the default list, masked by the mode it was made with.
    fd = os.open(c.p("d", "new"), os.O_CREAT | os.O_WRONLY, 0o640)
    os.close(fd)
    os.mkdir(c.p("d", "sub"), 0o777)
    # With a mask, chmod's group bits set the mask.
    os.chmod(f, 0o640)
    access = "u::rw-,u:1234:r-x,g::r--,g:2345:rw-,m::r--,o::---"
    c.write(c.p("plain"), b"plain")
    setfacl("-m", "u:99:rwx", c.p("plain"))
    setfacl("-b", c.p("plain"))

    def short(text):
        return sorted(e.replace("user:", "u:").replace("group:", "g:").replace("mask:", "m:")
                      .replace("other:", "o:") for e in text)

    def verify():
        check(short(getfacl(f)) == sorted(access.split(",")), f"access ACL {getfacl(f)}")
        check(short(getfacl(d, True)) == sorted(default.split(",")), f"default ACL {getfacl(d, True)}")
        new = short(getfacl(c.p("d", "new")))
        check(new == sorted("u::rw-,u:1234:rwx,g::r-x,m::r--,o::---".split(",")), f"inherited {new}")
        sub = short(getfacl(c.p("d", "sub"))), short(getfacl(c.p("d", "sub"), True))
        check(sub == (sorted(default.split(",")),) * 2, f"a subdirectory inherited {sub}")
        check("system.posix_acl_access" not in os.listxattr(c.p("plain")), "setfacl -b left an ACL")
        check(stat.S_IMODE(os.stat(f).st_mode) == 0o640, f"mode {os.stat(f).st_mode:o}")
    verify()
    c.remount()
    verify()
    c.want_file(f, b"acl", mode="0640", xattrs={"system.posix_acl_access": sha(acl_xattr(access))})
    c.want(d, type="d", xattrs={"system.posix_acl_default": sha(acl_xattr(default))})
    c.want(c.p("d", "sub"), type="d", xattrs={"system.posix_acl_access": sha(acl_xattr(default)),
                                              "system.posix_acl_default": sha(acl_xattr(default))})
    c.want_file(c.p("d", "new"), b"", xattrs={
        "system.posix_acl_access": sha(acl_xattr("u::rw-,u:1234:rwx,g::r-x,m::r--,o::---"))})
    c.want_file(c.p("plain"), b"plain", xattrs={})


def test_attributes(c):
    """chmod, chown and utimensat to the nanosecond, and what each does to
    the change time."""
    modes = [0o7777, 0o0, 0o4755, 0o2750, 0o1777, 0o644]
    owners = [(1000, 1000), (65534, 65534), (4_000_000_000, 4_000_000_001), (0, 0)]
    times = [(1_234_567_890_123_456_789, 1_000_000_001), (1, 2), (0, 0),
             (9_000_000_000_999_999_999, 4_102_444_800_000_000_001)]
    files = {}
    for i in range(max(len(modes), len(owners), len(times))):
        path = c.p(f"f{i}")
        c.write(path, b"%d" % i)
        before = os.stat(path).st_ctime_ns
        time.sleep(0.01)
        mode, owner, stamp = modes[i % len(modes)], owners[i % len(owners)], times[i % len(times)]
        # chown first: it clears set-user-ID and set-group-ID.
        os.chown(path, *owner)
        os.chmod(path, mode)
        os.utime(path, ns=stamp)
        check(os.stat(path).st_ctime_ns > before, f"f{i}: chmod left the change time")
        files[path] = (mode, owner, stamp)
    last = c.p(f"f{len(modes) - 1}")
    os.chown(last, -1, 7)
    mode, owner, stamp = files[last]
    files[last] = mode, (owner[0], 7), stamp
    os.mkdir(c.p("now"))
    os.utime(c.p("now"))
    now = time.time_ns()

    def verify():
        for path, (mode, owner, stamp) in files.items():
            st = os.stat(path)
            got = (stat.S_IMODE(st.st_mode), (st.st_uid, st.st_gid), (st.st_atime_ns, st.st_mtime_ns))
            check(got == (mode, owner, stamp), f"{os.path.basename(path)}: {got}, wanted "
                  f"{(mode, owner, stamp)}")
        check(abs(os.stat(c.p("now")).st_mtime_ns - now) < 2_000_000_000, "UTIME_NOW")
    verify()
    c.remount()
    verify()
    for path, (mode, owner, stamp) in files.items():
        c.want(path, mode=f"{mode:04o}", uid=owner[0], gid=owner[1], mtime=stamp[1] // 10**9)


def test_birth_time(c):
    """statx reports a birth time, which writes, renames, chmod and a later
    mtime leave alone."""
    start = time.time_ns()
    c.write(c.p("f"), b"born")
    born = t.birth_ns(c.p("f"))
    if born is None:
        raise Skip("statx gives no birth time")
    check(start - 2_000_000_000 <= born <= time.time_ns() + 2_000_000_000,
          f"born {born}, created between {start} and now")
    time.sleep(0.05)
    with open(c.p("f"), "ab") as f:
        f.write(b" again")
    os.chmod(c.p("f"), 0o600)
    os.rename(c.p("f"), c.p("g"))
    os.utime(c.p("g"), ns=(born + 10**10, born + 10**10))
    check(t.birth_ns(c.p("g")) == born, "the birth time changed")
    c.remount()
    check(t.birth_ns(c.p("g")) == born, "the birth time changed across a remount")
    c.want(c.p("g"), btime=born // 10**9, mtime=(born + 10**10) // 10**9)


def test_inode_flags(c):
    """chattr +i and +a: what an immutable and an append-only file refuse."""
    f = c.p("f")
    c.write(f, b"flags")
    fd = os.open(f, os.O_RDONLY)
    try:
        flags = t.inode_flags(fd)
        t.inode_flags(fd, flags | t.FS_IMMUTABLE_FL)
    except OSError as e:
        if t.unsupported(e) or e.errno == errno.EINVAL:
            raise Skip(f"FS_IOC_GETFLAGS/SETFLAGS: {e.strerror}") from None
        raise
    finally:
        os.close(fd)
    expect_errno(errno.EPERM, os.open, f, os.O_WRONLY)
    expect_errno(errno.EPERM, os.unlink, f)
    expect_errno(errno.EPERM, os.rename, f, c.p("g"))
    expect_errno(errno.EPERM, os.link, f, c.p("g"))
    expect_errno(errno.EPERM, os.chmod, f, 0o600)
    expect_errno(errno.EPERM, os.truncate, f, 0)
    expect_errno(errno.EPERM, os.setxattr, f, "user.x", b"x")
    c.remount()
    fd = os.open(f, os.O_RDONLY)
    check(t.inode_flags(fd) & t.FS_IMMUTABLE_FL, "the immutable flag did not survive a remount")
    t.inode_flags(fd, (t.inode_flags(fd) & ~t.FS_IMMUTABLE_FL) | t.FS_APPEND_FL)
    os.close(fd)
    expect_errno(errno.EPERM, os.open, f, os.O_WRONLY)
    expect_errno(errno.EPERM, os.truncate, f, 0)
    expect_errno(errno.EPERM, os.unlink, f)
    with open(f, "ab") as out:
        out.write(b" appended")
    fd = os.open(f, os.O_RDONLY)
    t.inode_flags(fd, t.inode_flags(fd) & ~t.FS_APPEND_FL)
    os.close(fd)
    os.chmod(f, 0o600)
    c.want_file(f, b"flags appended", mode="0600")


# -- a large directory

def test_big_directory(c):
    """20,000 entries, listed while another process adds and removes
    entries: every entry there for the whole listing appears in it exactly
    once, and nothing appears that never existed. Then telldir and seekdir
    over the whole directory, before and after a remount."""
    rng = random.Random(4)
    # Short enough for read_checks' 64-byte getdents buffer.
    names = [f"entry-{i:05d}-" + "x" * rng.randrange(0, 30) for i in range(20000)]
    for name in names:
        os.close(os.open(c.p(name), os.O_CREAT | os.O_WRONLY, 0o644))
    victims = set(rng.sample(names, 2000))
    added = [f"added-{i:04d}" for i in range(2000)]
    child = os.fork()
    if child == 0:
        try:
            for i, victim in enumerate(sorted(victims)):
                os.close(os.open(c.p(added[i]), os.O_CREAT | os.O_WRONLY, 0o644))
                os.unlink(c.p(victim))
        finally:
            os._exit(0)
    stable = {n.encode() for n in names} - {v.encode() for v in victims}
    possible = stable | {n.encode() for n in victims} | {n.encode() for n in added}
    scans, bad = 0, []
    while True:
        done = os.waitpid(child, os.WNOHANG)[0] != 0
        listing = read_checks.getdents(c.root, 4096)
        scans += 1
        seen = set(listing)
        if len(seen) != len(listing):
            bad.append(f"scan {scans}: {len(listing) - len(seen)} names listed twice")
        if stable - seen:
            bad.append(f"scan {scans}: {len(stable - seen)} stable names missing")
        if seen - possible:
            bad.append(f"scan {scans}: {len(seen - possible)} names that never existed")
        if done:
            break
    check(not bad, "; ".join(bad[:4]))
    final = len(names) - len(victims) + len(added)
    seekdir(c.root, final)
    c.remount()
    seekdir(c.root, final)
    c.expect.add(c.rel(c.root), type="d", entries=final)
    for name in sorted(victims)[:20]:
        c.want(c.p(name), absent=True)
    return f"{scans} listings during the changes"


def test_list_and_remove(c):
    """A directory emptied while it is listed: each call's names are removed
    before the next call, as `git clean` does, and none may be missed. The
    names share their first bytes, which a byte-exact volume sorts by."""
    count = 3000
    for i in range(count):
        os.close(os.open(c.p(f"file-{i:05d}"), os.O_CREAT | os.O_WRONLY, 0o644))
    removed = 0
    for names in read_checks.getdents_calls(c.root, 4096):
        for name in names:
            os.unlink(os.path.join(os.fsencode(c.root), name))
        removed += len(names)
    left = len(os.listdir(c.root))
    check(removed == count and not left,
          f"the listing reached {removed} of {count} entries, {left} are left")
    c.want(c.root, type="d", entries=0)


def seekdir(path, count):
    """read_checks' telldir/seekdir check, its report folded into ours."""
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        failed = read_checks.check_readdir(path, count)
    check(not failed, said.getvalue().strip().replace("\n", "; "))


TESTS = [
    ("types", ALL, test_types),
    ("errors", ALL[:1], test_errors),
    ("links", ALL[:1], test_links),
    ("rename", ALL[:1], test_rename),
    ("rename-noreplace", ALL[:1], test_rename_noreplace),
    ("rename-exchange", ALL[:1], test_rename_exchange),
    ("case", ("ci",), test_case),
    ("case-only-rename", ("ci",), test_case_rename),
    ("case-distinct", ALL[1:], test_case_distinct),
    ("unicode", ALL, test_unicode),
    ("normalisation-rename", ALL[:2], test_normalisation_rename),
    ("long-names", ALL, test_long_names),
    ("deep-tree", ALL[:1], test_deep_tree),
    ("open-unlinked", ALL[:1], test_open_unlinked),
    ("xattrs", ALL[:1], test_xattrs),
    ("acls", ALL[:1], test_acls),
    ("attributes", ALL[:1], test_attributes),
    ("birth-time", ALL[:1], test_birth_time),
    ("inode-flags", ALL[:1], test_inode_flags),
    ("big-directory", ALL, test_big_directory),
    ("list-and-remove", ALL, test_list_and_remove),
]


def run(dev, mnt, kind):
    os.umask(0)
    t.mount(dev, mnt)
    expect = t.Expect(f"expect-{kind}")

    def runner(fn, name):
        c = Test(dev, mnt, kind, name)
        detail = fn(c)
        expect.rows += c.expect.rows
        return detail

    t.run_tests([(f"ns/{kind}/{name}", lambda fn=fn, name=name: runner(fn, name))
                 for name, kinds, fn in TESTS if kind in kinds])
    expect.save()
    t.walk(mnt, f"walk-{kind}")
    t.umount(mnt)
    return 0


ORPHAN_MIB = 64


def orphan_prepare(dev, mnt):
    """A file held open after its last name went, made durable that way,
    and the guest then killed (namespace-suite.sh) with it still open."""
    t.mount(dev, mnt)
    with open(os.path.join(mnt, "kept"), "wb") as f:
        f.write(b"kept" * 1024)
        f.flush()
        os.fsync(f.fileno())
    os.sync()
    print(f"ORPHAN_FREE {t.free_blocks(mnt)}", flush=True)
    fd = os.open(os.path.join(mnt, "orphan"), os.O_RDWR | os.O_CREAT, 0o644)
    for _ in range(ORPHAN_MIB):
        os.write(fd, os.urandom(MiB))
    os.fsync(fd)
    print(f"ORPHAN_INO {os.fstat(fd).st_ino}", flush=True)
    os.unlink(os.path.join(mnt, "orphan"))
    os.sync()
    t.fsync_path(mnt)
    print("ORPHAN_READY", flush=True)
    time.sleep(600)
    raise Fail("the guest was not killed")


def orphan_check(dev, mnt, free):
    def body():
        t.mount(dev, mnt)
        expect_errno(errno.ENOENT, os.stat, os.path.join(mnt, "orphan"))
        with open(os.path.join(mnt, "kept"), "rb") as f:
            check(f.read() == b"kept" * 1024, "the file kept beside it")
        got = t.reclaim(mnt, int(free) - SLACK)
        t.remount(dev, mnt)
        got = max(got, t.reclaim(mnt, int(free) - SLACK))
        t.umount(mnt)
        check(got >= int(free) - SLACK, f"{int(free) - got} blocks of the "
              f"{ORPHAN_MIB} MiB orphan did not come back")
        return f"{got} blocks free, {free} before the orphan"
    t.run_tests([("ns/orphan-after-crash", body)])
    return 0


def main():
    cmd, args = sys.argv[1], sys.argv[2:]
    if cmd == "run":
        return run(*args)
    if cmd == "orphan-prepare":
        return orphan_prepare(*args)
    return orphan_check(*args)


if __name__ == "__main__":
    sys.exit(main())
