#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Compare metadata and authenticated reads through two read-only mounts."""
import hashlib
import mmap
import os
from pathlib import Path
import stat
import sys


def compare(native, fuse, paths):
    manifest = hashlib.sha256()
    files = size = 0
    for name in paths:
        try:
            left, right = native / name, fuse / name
            a, b = left.lstat(), right.lstat()
            assert (a.st_ino, a.st_mode, a.st_size) == (b.st_ino, b.st_mode, b.st_size), name
            manifest.update(os.fsencode(name) + b"\0")
            if stat.S_ISLNK(a.st_mode):
                assert os.readlink(left) == os.readlink(right), name
            elif stat.S_ISREG(a.st_mode):
                with left.open("rb") as na, right.open("rb") as fu:
                    for offset in (1, 4095, 16381, max(0, a.st_size - 31), a.st_size):
                        assert os.pread(na.fileno(), 63, offset) == os.pread(fu.fileno(), 63, offset), (name, offset)
                    if a.st_size:
                        with mmap.mmap(na.fileno(), 0, access=mmap.ACCESS_READ) as pages:
                            at = a.st_size // 2
                            assert pages[at:at+97] == os.pread(fu.fileno(), 97, at), name
                    while chunk := na.read(1 << 20):
                        assert chunk == fu.read(len(chunk)), name
                        manifest.update(chunk)
                    assert na.tell() == fu.tell() == a.st_size, name
                files += 1
                size += a.st_size
        except (OSError, AssertionError) as exc:
            exc.add_note(f"while checking {name}")
            raise
    print(f"{files} regular files, {size} bytes, manifest {manifest.hexdigest()}", flush=True)


if __name__ == "__main__":
    native, fuse = map(Path, sys.argv[1:3])
    names = set()
    for raw in sys.argv[3:]:
        p = Path(raw)
        assert not p.is_absolute() and ".." not in p.parts
        if stat.S_ISDIR((native / p).lstat().st_mode):
            left = sorted(os.listdir(native / p))
            assert left == sorted(os.listdir(fuse / p)), raw
            names.update(p / entry for entry in left)
        else:
            names.add(p)
    compare(native, fuse, sorted(names))
