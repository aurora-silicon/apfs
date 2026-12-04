#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise conditional Linux xattrs and verify ctime after a cold APFS mount."""
import argparse
import concurrent.futures
import errno
import json
import os
import subprocess
from pathlib import Path
import threading
import time

from xattr_value import read_xattr


KEY = "user.condition"
FORK = "com.apple.ResourceFork"
LARGE = bytes(range(256)) * 24


def expect_error(code, call, *args):
    try:
        call(*args)
    except OSError as exc:
        if exc.errno == code:
            return
        raise
    raise AssertionError(f"{call.__name__} unexpectedly succeeded")


def sync(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write(root):
    root.mkdir()
    directory = root / "dir"
    directory.mkdir()
    path = root / "file"
    path.touch()
    for p in (path, directory):
        expect_error(errno.ENODATA, os.setxattr, p, KEY, LARGE, os.XATTR_REPLACE)
        os.setxattr(p, KEY, b"", os.XATTR_CREATE)
        before_refusal = p.stat().st_ctime_ns
        expect_error(errno.EEXIST, os.setxattr, p, KEY, LARGE, os.XATTR_CREATE)
        assert p.stat().st_ctime_ns == before_refusal
        assert os.getxattr(p, KEY) == b""
        os.setxattr(p, KEY, LARGE, os.XATTR_REPLACE)
        expect_error(errno.EEXIST, os.setxattr, p, KEY, b"x", os.XATTR_CREATE)
        assert os.getxattr(p, KEY) == LARGE
        os.setxattr(p, KEY, b"kept", os.XATTR_REPLACE)
        os.setxattr(p, "user.remove", LARGE)
        sync(p)
    # A pending namespace edit carries both directory times. A later xattr
    # edit supersedes the change time while preserving the modification time.
    (directory / "child").touch()
    expected = {}
    for p in (directory, path):
        before = p.stat()
        time.sleep(.02)
        os.removexattr(p, "user.remove")
        after = p.stat()
        assert after.st_ctime_ns > before.st_ctime_ns, p
        assert after.st_mtime_ns == before.st_mtime_ns, p
        sync(p)
        expected[p.name] = [after.st_mtime_ns, after.st_ctime_ns]

    fork_file = root / "resource"
    fork_file.touch()
    os.setxattr(fork_file, FORK, b"", os.XATTR_CREATE)
    assert os.getxattr(fork_file, FORK) == b"" and fork_file.stat().st_blocks == 0
    os.setxattr(fork_file, FORK, LARGE, os.XATTR_REPLACE)
    assert os.getxattr(fork_file, FORK) == LARGE
    bs = os.statvfs(root).f_frsize
    assert fork_file.stat().st_blocks * 512 == ((len(LARGE) + bs - 1) // bs) * bs
    os.setxattr(fork_file, FORK, b"", os.XATTR_REPLACE)
    sync(fork_file)

    competing = root / "race"
    competing.touch()
    barrier = threading.Barrier(8)

    def create(i):
        value = bytes([i]) * (5200 if i % 2 else 42)
        barrier.wait(timeout=8)
        try:
            os.setxattr(competing, KEY, value, os.XATTR_CREATE)
            return value
        except OSError as exc:
            if exc.errno != errno.EEXIST:
                raise

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        winner, = [v for v in pool.map(create, range(8)) if v is not None]
    assert os.getxattr(competing, KEY) == winner
    sync(competing)
    (root / "winner").write_bytes(winner)
    (root / "times").write_text(json.dumps(expected))
    verify(root)


def verify(root):
    times = json.loads((root / "times").read_text())
    for name, expected in times.items():
        p = root / name
        st = p.stat()
        assert [st.st_mtime_ns, st.st_ctime_ns] == expected, (p, st, expected)
        assert read_xattr(p, KEY) == b"kept"
        if hasattr(os, "listxattr"):
            names = os.listxattr(p)
            expect_error(errno.ENODATA, os.getxattr, p, "user.remove")
        else:
            names = subprocess.check_output(["/usr/bin/xattr", p], text=True).splitlines()
        assert KEY in names and "user.remove" not in names
    assert read_xattr(root / "race", KEY) == (root / "winner").read_bytes()
    assert (root / "dir" / "child").is_file()
    assert read_xattr(root / "resource", FORK) == b""
    assert (root / "resource").stat().st_blocks == 0


def compressed(root, writing):
    p = root / "expand72m"
    before = p.stat()
    assert before.st_size == 72 << 20 and before.st_blocks * 512 < 1 << 20
    if writing:
        for key in (FORK, "com.apple.decmpfs"):
            expect_error(errno.ENODATA, os.setxattr, p, key, b"new", os.XATTR_REPLACE)
        sync(p)
    after = p.stat()
    assert (after.st_blocks, after.st_ctime_ns) == (before.st_blocks, before.st_ctime_ns)
    with p.open("rb") as f:
        for i in range(1152):
            assert f.read(65536) == bytes([i % 251]) * 65536
    # Inline compression leaves this unrelated resource fork in the file.
    p = root / "zlib-inline-edit"
    if writing:
        before = p.stat()
        expect_error(errno.EEXIST, os.setxattr, p, FORK, b"new", os.XATTR_CREATE)
        assert p.stat().st_ctime_ns == before.st_ctime_ns
        os.setxattr(p, FORK, b"new", os.XATTR_REPLACE)
        sync(p)
    assert read_xattr(p, FORK) == b"new"
    assert p.read_bytes() == (root / "zlib-inline").read_bytes()
    p = root / "zlib-fork-edit"
    if writing:
        os.setxattr(p, FORK, b"user fork", os.XATTR_CREATE)
        sync(p)
    assert read_xattr(p, FORK) == b"user fork"
    assert p.read_bytes() == (root / "zlib-fork").read_bytes()


def capacity(root, writing):
    p = root / "zlib-inline-edit"
    if writing:
        space = os.statvfs(root)
        bs = space.f_frsize
        before = p.stat()
        decoded = (before.st_size + bs - 1) // bs
        assert decoded + 2 <= space.f_bavail < decoded + 65536 // bs
        expect_error(errno.ENOSPC, os.setxattr, p, FORK, bytes(65536), os.XATTR_REPLACE)
        sync(p)
        after = p.stat()
        assert (before.st_ctime_ns, before.st_blocks) == (after.st_ctime_ns, after.st_blocks)
        os.setxattr(p, FORK, b"fits", os.XATTR_REPLACE)
        sync(p)
    assert read_xattr(p, FORK) == b"fits"
    assert p.read_bytes() == (root / "zlib-inline").read_bytes()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("write", "verify", "compressed", "verify-compressed", "capacity", "verify-capacity"))
    parser.add_argument("mount", type=Path)
    args = parser.parse_args()
    if args.action.endswith("compressed"):
        compressed(args.mount / "kernel-roundtrip" / "compressed", args.action == "compressed")
    elif args.action.endswith("capacity"):
        capacity(args.mount / "kernel-roundtrip" / "compressed", args.action == "capacity")
    else:
        {"write": write, "verify": verify}[args.action](args.mount / "xattr-conditions")
    print(f"PASS {args.action} extended attribute conditions")
