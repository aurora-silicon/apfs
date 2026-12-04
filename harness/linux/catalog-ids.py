#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise a disposable volume seeded with three available catalog IDs."""
import errno
import os
from pathlib import Path

from xattr_value import read_xattr
import sys

MAX_ID = (1 << 60) - 1


def refuse(call, *args):
    try:
        call(*args)
    except OSError as exc:
        if exc.errno != errno.ENOSPC:
            raise
    else:
        raise AssertionError("catalog ID exhaustion was ignored")


def exercise(root):
    for name in ("first", "second"):
        (root / name).touch(exist_ok=False)
    # One ID remains. The first hard link needs to name both siblings.
    refuse(os.link, root / "peer", root / "unpublished-alias")
    assert (root / "peer").stat().st_nlink == 1
    (root / "last").touch(exist_ok=False)
    refuse(os.mkdir, root / "overflow")
    # Existing files still admit writes and a same-directory rename.
    (root / "last").write_bytes(b"last catalog ID")
    (root / "second").rename(root / "renamed")
    with (root / "last").open("rb") as f:
        f.flush()
        os.fsync(f.fileno())


def verify(root):
    for name, expected in [("first", MAX_ID - 2), ("renamed", MAX_ID - 1), ("last", MAX_ID)]:
        assert (root / name).stat().st_ino == expected
    assert (root / "last").read_bytes() == b"last catalog ID"
    assert (root / "peer").stat().st_nlink == 1
    assert read_xattr(root / "peer", "user.marker") == b"peer"
    for name in ("overflow", "unpublished-alias", "second"):
        assert not (root / name).exists()


if __name__ == "__main__":
    op, mount = sys.argv[1:]
    root = Path(mount)
    if op == "write":
        exercise(root)
    elif op != "verify":
        raise SystemExit("expected write or verify")
    verify(root)
