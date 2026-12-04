#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise long UTF-8 components on a disposable APFS mount."""
import errno
import os
from pathlib import Path
import sys


# Long primary and secondary names exercise the directory key, inode xfield
# and hard-link sibling record. The shared prefix spans several directory batches.
def names():
    return ["界" * 249 + f"-{i:04d}" for i in range(45)]


def make(root, mode):
    root.mkdir()
    for i, name in enumerate(names()):
        (root / name).write_bytes(bytes([i]))
    primary = root / ("é" * 128)
    primary.write_bytes(b"original")
    alias = root / ("犬" * 250)
    os.link(primary, alias)
    assert os.path.samefile(primary, alias)
    primary.unlink()
    assert alias.read_bytes() == b"original" and alias.stat().st_nlink == 1
    alias.rename(root / ("龍" * 255))
    subdir = root / ("🍎" * 127)
    subdir.mkdir()
    (subdir / "child").write_bytes(b"nested")
    symlink = root / ("雪" * 255)
    symlink.symlink_to(subdir.name + "/child")

    if mode != "raw":
        for invalid in ["\u0378", "\ufdd0", "\U0010ffff", "a" + "\u0301" * 100]:
            try:
                (root / invalid).touch(exist_ok=False)
            except OSError as exc:
                assert exc.errno in (errno.EINVAL, errno.EILSEQ), exc
            else:
                raise AssertionError("accepted invalid Unicode filename")
    try:
        (root / ("x" * 256)).mkdir()
    except OSError as exc:
        assert exc.errno == errno.ENAMETOOLONG, exc
    else:
        raise AssertionError("accepted overlong ASCII filename")


def verify(root):
    expected = names() + ["龍" * 255, "雪" * 255, "🍎" * 127]
    assert sorted(os.listdir(root)) == sorted(expected)
    for i, name in enumerate(names()):
        assert (root / name).read_bytes() == bytes([i])
    assert (root / ("龍" * 255)).read_bytes() == b"original"
    assert (root / ("龍" * 255)).stat().st_nlink == 1
    assert (root / ("雪" * 255)).read_bytes() == b"nested"
    assert os.readlink(root / ("雪" * 255)) == "🍎" * 127 + "/child"


if __name__ == "__main__":
    op, mode, mount = sys.argv[1:]
    assert mode in {"raw", "sensitive", "folding"}
    root = Path(mount) / "long-name-layout"
    if op == "write":
        make(root, mode)
    elif op != "verify":
        raise SystemExit(f"unknown operation {op!r}")
    verify(root)
