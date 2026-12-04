#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Inject a read failure on one directory leaf of a disposable name-layout image."""
import ctypes
import errno
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from uuid import uuid4


def run(*args):
    subprocess.run(args, check=True)


def leaf_range(image, parent, filename):
    # Match the parent and record type so inode name xfields never qualify.
    name = filename + b"\0"
    head = struct.pack("<Q", 9 << 60 | parent)
    blocks = []
    with image.open("rb") as f:
        f.seek(36)
        bs, = struct.unpack("<I", f.read(4))
        assert bs in (4096, 16384)
        f.seek(0)
        for i, block in enumerate(iter(lambda: f.read(bs), b"")):
            kind, subtype, flags = struct.unpack_from("<IIH", block, 24)
            if kind & 0xffff != 3 or subtype != 14 or not flags & 2:
                continue
            pos = block.find(name)
            if pos >= 12 and (block[pos - 10:pos - 2] == head or
                              block[pos - 12:pos - 4] == head):
                xid, = struct.unpack_from("<Q", block, 16)
                blocks.append((xid, i))
    _, index = max(blocks)
    return index * (bs // 512), bs // 512


def read_batch(fd):
    buf = ctypes.create_string_buffer(4096)
    call = ctypes.CDLL(None, use_errno=True).getdents64
    call.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_size_t]
    call.restype = ctypes.c_ssize_t
    n = call(fd, buf, len(buf))
    if n < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    raw = buf.raw[:n]
    names = []
    pos = 0
    while pos < n:
        reclen, = struct.unpack_from("=H", raw, pos + 16)
        assert 19 < reclen <= n - pos
        names.append(raw[pos + 19:pos + reclen].split(b"\0", 1)[0])
        pos += reclen
    return names


def exercise(image, loop, mount):
    run("mount", "-i", "-t", "apfs", "-o", "ro", loop, mount)
    try:
        directory = mount / "name-layout"
        names = os.listdir(os.fsencode(directory))
        expected = sorted([b".", b".."] + names)
        start, count = leaf_range(image, directory.stat().st_ino, names[len(names) // 2])
    finally:
        run("umount", mount)
    sectors = image.stat().st_size // 512
    end = start + count
    assert 0 < start < end < sectors
    name = "apfs-dir-" + uuid4().hex[:12]
    bad = (f"0 {start} linear {loop} 0\n{start} {count} error\n"
           f"{end} {sectors - end} linear {loop} {end}")
    run("dmsetup", "create", name, "--readonly", "--table", bad)
    try:
        run("mount", "-i", "-t", "apfs", "-o", "ro", "/dev/mapper/" + name, mount)
        try:
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                seen = []
                try:
                    while batch := read_batch(fd):
                        seen.extend(batch)
                except OSError as exc:
                    if exc.errno != errno.EIO:
                        raise
                else:
                    raise AssertionError(f"silent EOF after {len(seen)} of {len(expected)} entries")
                assert 2 < len(seen) < len(expected)
                run("dmsetup", "load", name, "--readonly", "--table", f"0 {sectors} linear {loop} 0")
                run("dmsetup", "suspend", "--nolockfs", "--noflush", name)
                run("dmsetup", "resume", name)
                while batch := read_batch(fd):
                    seen.extend(batch)
                assert sorted(seen) == expected
            finally:
                os.close(fd)
        finally:
            run("umount", mount)
    finally:
        run("dmsetup", "remove", name)


if __name__ == "__main__":
    image = Path(sys.argv[1]).resolve()
    if not image.is_file():
        raise SystemExit("expected a regular file containing the name-layout fixture")
    with tempfile.TemporaryDirectory() as mount:
        loop = subprocess.check_output(["losetup", "--read-only", "--find", "--show", image],
                                       text=True).strip()
        try:
            exercise(image, loop, Path(mount))
        finally:
            run("losetup", "-d", loop)
