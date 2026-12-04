#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Check inline symlink creation, size, bytes and link count on a disposable image."""
import ctypes
import errno
import os
from pathlib import Path
import sys


def target(n):
    return (b"../abc/" * ((n + 6) // 7))[:n]


def exercise(operation, mount):
    root = Path(mount) / "symlink-targets"
    writing = operation == "write"
    if writing:
        root.mkdir()
    call = ctypes.CDLL(None, use_errno=True).readlink
    call.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t]
    call.restype = ctypes.c_ssize_t
    for n in [1, 255, 1023, 1024, 3071, 3072, 3802, 3803]:
        path = os.fsencode(root / str(n))
        if writing:
            os.symlink(target(n), path)
        assert os.lstat(path).st_size == n
        # macOS Python can truncate its readlink result to the platform
        # PATH_MAX. Supply space for the complete value to the syscall.
        buf = ctypes.create_string_buffer(n + 1)
        assert call(path, buf, len(buf)) == n and buf.raw[:n] == target(n)
    alias = root / "alias"
    if writing:
        for n in [3804, 4095]:
            try:
                os.symlink(target(n), os.fsencode(root / str(n)))
            except OSError as exc:
                assert exc.errno == errno.ENAMETOOLONG, exc
            else:
                raise AssertionError("accepted a target that would require a stream")
        os.link(root / "3803", alias, follow_symlinks=False)
    assert alias.lstat().st_nlink == 2
    assert alias.lstat().st_ino == (root / "3803").lstat().st_ino
    assert alias.lstat().st_size == 3803
    assert set(os.listdir(root)) == {"1", "255", "1023", "1024", "3071", "3072", "3802", "3803", "alias"}


if __name__ == "__main__":
    op, mount = sys.argv[1:]
    if op not in ("write", "verify"):
        raise SystemExit("expected write or verify")
    exercise(op, mount)
