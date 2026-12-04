#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise an ordinary streamed xattr and a resource fork on a disposable image."""
import os
import sys
from pathlib import Path

from xattr_value import read_xattr


def verify(path, wide, fork):
    assert path.read_bytes() == b"file data"
    assert read_xattr(path, "user.wide") == wide
    assert read_xattr(path, "com.apple.ResourceFork") == fork


def exercise(root, op):
    source, copy = root / "source", root / "copy"
    before, after = b"A" * 5000, bytes(range(256)) * 32
    fork, new_fork = b"small fork", b"replaced fork"
    if op == "seed":
        source.write_bytes(b"file data")
        os.setxattr(source, "user.wide", before)
        os.setxattr(source, "com.apple.ResourceFork", fork)
    if op in ("seed", "verify-seed"):
        verify(source, before, fork)
    elif op in ("replace", "verify-replaced"):
        if op == "replace":
            verify(source, before, fork)
            os.setxattr(source, "user.wide", b"inline", os.XATTR_REPLACE)
            os.setxattr(source, "user.wide", after, os.XATTR_REPLACE)
            os.removexattr(source, "com.apple.ResourceFork")
            os.setxattr(source, "com.apple.ResourceFork", new_fork, os.XATTR_CREATE)
        verify(source, after, new_fork)
        if copy.exists():
            verify(copy, before, fork)
    elif op in ("unlink-source", "verify-sibling"):
        if op == "unlink-source":
            verify(source, after, new_fork)
            source.unlink()
        assert not source.exists()
        verify(copy, before, fork)
    else:
        raise SystemExit(f"unknown operation {op!r}")


if __name__ == "__main__":
    exercise(Path(sys.argv[2]), sys.argv[1])
