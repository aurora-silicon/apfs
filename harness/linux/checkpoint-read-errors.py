#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Distinguish unreadable checkpoint descriptors from an incomplete commit on a disposable image."""
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
from uuid import uuid4


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def descriptors(image):
    with image.open("rb") as f:
        head = f.read(4096)
        size, = struct.unpack_from("<I", head, 36)
        count, = struct.unpack_from("<I", head, 104)
        base, = struct.unpack_from("<Q", head, 112)
        assert size in (4096, 16384) and 2 <= count <= 65536
        versions = []
        for i in range(count):
            f.seek((base + i) * size)
            b = f.read(size)
            if b[32:36] == b"NXSB":
                xid, = struct.unpack_from("<Q", b, 16)
                index, = struct.unpack_from("<I", b, 136)
                versions.append((xid, base + i, base + index))
        versions.sort()
        assert len(versions) >= 2
        return size, versions[-2:]


def check(tool, device, mount, expect, rw=False):
    if tool != "kernel":
        info = subprocess.run([tool, "info", device], capture_output=True, text=True)
        if expect is None:
            assert info.returncode != 0 and "i/o error" in info.stderr.lower(), (info.stdout, info.stderr)
        else:
            assert info.returncode == 0, info.stderr
            assert int(re.search(r"^  xid\s+(\d+)$", info.stdout, re.M)[1]) == expect
        return
    libc = ctypes.CDLL(None, use_errno=True)
    flags = 0 if rw else 1  # MS_RDONLY
    if libc.mount(os.fsencode(device), os.fsencode(mount), b"apfs", ctypes.c_ulong(flags),
                  b"experiment" if rw else None):
        err = ctypes.get_errno()
        if expect is None and err == errno.EIO:
            return
        raise OSError(err, os.strerror(err))
    try:
        assert expect is not None, "kernel mounted with an unreadable descriptor"
        # This fixture first creates the named directory in checkpoint 2.
        assert (mount / "name-layout").exists() == (expect >= 2)
    finally:
        run("umount", mount)


def exercise(image, tool):
    size, (previous, latest) = descriptors(image)
    sectors = image.stat().st_size // 512
    loop = run("losetup", "--find", "--show", image)
    try:
        with tempfile.TemporaryDirectory() as tmp:
            for label, block, target, expect in [
                ("commit I/O", latest[1], "error", None),
                ("map I/O", latest[2], "error", None),
                ("older descriptor I/O", previous[1], "error", None),
                ("incomplete commit", latest[1], "zero", previous[0]),
                ("incomplete map", latest[2], "zero", previous[0]),
                ("restored media", 0, "linear", latest[0]),
            ]:
                start, length = block * size // 512, size // 512
                end = start + length
                table = f"0 {sectors} linear {loop} 0" if target == "linear" else (
                    f"0 {start} linear {loop} 0\n{start} {length} {target}\n"
                    f"{end} {sectors - end} linear {loop} {end}")
                name = "apfs-checkpoint-" + uuid4().hex[:12]
                run("dmsetup", "create", name, "--table", table)
                try:
                    check(tool, "/dev/mapper/" + name, Path(tmp), expect)
                    if expect is None and tool == "kernel":
                        check(tool, "/dev/mapper/" + name, Path(tmp), expect, rw=True)
                finally:
                    run("dmsetup", "remove", name)
                print("PASS", label)
    finally:
        run("losetup", "-d", loop)


if __name__ == "__main__":
    tool, path = sys.argv[1:]
    image = Path(path).resolve()
    if not image.is_file():
        raise SystemExit("expected a disposable regular APFS image")
    with image.open("rb") as f:
        before = hashlib.file_digest(f, "sha256").digest()
    exercise(image, tool)
    with image.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").digest() == before
