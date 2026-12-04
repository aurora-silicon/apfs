#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Grow a volume object map past one leaf, then verify it after remount."""
import argparse
import ctypes
import os
from pathlib import Path
import time

from xattr_value import read_xattr

COUNT = 3200
ATTRIBUTE = "user.fixed-table"


def payload(i):
    return i.to_bytes(4, "little") * 750


if hasattr(os, "setxattr"):
    write_xattr = os.setxattr
else:
    # macOS Python has no os.setxattr. Use the native syscall so the timed
    # workload performs the same in-process operations on both platforms.
    _setxattr = ctypes.CDLL(None, use_errno=True).setxattr
    _setxattr.argtypes = (ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
                          ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int)
    _setxattr.restype = ctypes.c_int

    def write_xattr(path, name, value):
        if _setxattr(os.fsencode(path), os.fsencode(name), value, len(value), 0, 0):
            err = ctypes.get_errno()
            raise OSError(err, os.strerror(err), path)


def seed(root, count):
    directory = root / "fixed-node-growth"
    directory.mkdir()
    dfd = os.open(directory, os.O_DIRECTORY)
    try:
        for i in range(count):
            path = directory / f"entry-{i:04d}"
            path.touch(exist_ok=False)
            write_xattr(path, ATTRIBUTE, payload(i))
            if i % 200 == 199:
                os.fsync(dfd)
        os.fsync(dfd)
    finally:
        os.close(dfd)


def verify(root, count):
    directory = root / "fixed-node-growth"
    assert len(os.listdir(directory)) == count
    for i in range(count):
        path = directory / f"entry-{i:04d}"
        assert path.stat().st_size == 0
        assert read_xattr(path, ATTRIBUTE) == payload(i)


def retire(root, count):
    directory = root / "fixed-node-growth"
    dfd = os.open(directory, os.O_DIRECTORY)
    try:
        for i in range(count):
            path = directory / f"entry-{i:04d}"
            if i % 4:
                path.unlink()
            else:
                write_xattr(path, ATTRIBUTE, payload(i + count))
                write_xattr(path, ATTRIBUTE, payload(i + 2 * count))
            if i % 400 == 399 or i + 1 == count:
                os.fsync(dfd)
    finally:
        os.close(dfd)


def verify_retired(root, count):
    directory = root / "fixed-node-growth"
    expected = {f"entry-{i:04d}" for i in range(0, count, 4)}
    assert set(os.listdir(directory)) == expected
    for i in range(0, count, 4):
        path = directory / f"entry-{i:04d}"
        assert path.stat().st_size == 0
        assert read_xattr(path, ATTRIBUTE) == payload(i + 2 * count)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    actions = {"seed": seed, "verify": verify, "retire": retire, "verify-retired": verify_retired}
    parser.add_argument("action", choices=actions)
    parser.add_argument("mount", type=Path)
    parser.add_argument("--count", type=int, default=COUNT)
    args = parser.parse_args()
    if args.count <= 0:
        parser.error("count must be positive")
    start = time.perf_counter_ns()
    actions[args.action](args.mount, args.count)
    if args.action == "retire":
        print(f"retire {args.count} objects ns={time.perf_counter_ns() - start}")
    print(f"PASS {args.action} object-map workload")
