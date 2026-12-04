#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Punch APFS data on Linux, then verify byte ranges and allocation on either OS."""
import ctypes
import errno
import fcntl
import mmap
import os
import runpy
from pathlib import Path
import sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

LIMIT = (1 << 63) - 1


def fallocate(fd, mode, start, length):
    call = ctypes.CDLL(None, use_errno=True).fallocate
    call.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]
    if call(fd, mode, start, length):
        raise OSError(ctypes.get_errno(), "fallocate")


def punch(fd, start, length):
    fallocate(fd, 3, start, length)


def content(bs):
    size = 48 * bs + 87
    return (bytes(range(1, 252)) * (size // 251 + 1))[:size]


def fragments(root, bs):
    count = (6 << 20) // bs
    with (root / "fragments").open("x+b", buffering=0) as a, (root / "interleaved").open("xb", buffering=0) as b:
        a.truncate(2 * count * bs)
        for i in range(count):
            assert os.pwrite(a.fileno(), b"A" * bs, 2 * i * bs) == bs
            assert b.write(b"P" * bs) == bs
        os.fsync(a.fileno())
        os.fsync(b.fileno())
        punch(a.fileno(), 0, 2 * count * bs)
        os.fsync(a.fileno())
        assert os.fstat(a.fileno()).st_blocks == 0


def mapped_race(root, bs):
    # Keep dirty bytes immediately outside both punch edges, including
    # sub-page filesystem blocks on the 16 KiB-page Linux host.
    start, end = 4 * bs + 7, 12 * bs - 11
    barrier = Barrier(2, timeout=30)
    with (root / "mapped").open("x+b", buffering=0) as f:
        assert f.write(b"M" * (16 * bs)) == 16 * bs
        f.flush()
        os.fsync(f.fileno())
        with mmap.mmap(f.fileno(), 0) as pages:
            def dirty():
                for value in range(1, 33):
                    pages[start] = value
                    barrier.wait()
                    pages[start - 1] = value
                    pages[end] = value
                    barrier.wait()

            def release():
                for _ in range(32):
                    barrier.wait()
                    punch(f.fileno(), start, end - start)
                    barrier.wait()

            with ThreadPoolExecutor(2) as pool:
                writer = pool.submit(dirty)
                worker = pool.submit(release)
                worker.result()
                writer.result()
            pages.flush()
        f.flush()
        os.fsync(f.fileno())


def exercise(root, kernel):
    root.mkdir()
    bs = os.statvfs(root).f_frsize
    data = content(bs)
    path = root / "target"
    with path.open("x+b", buffering=0) as src, (root / "clone").open("x+b", buffering=0) as dst:
        fd = src.fileno()
        padded = data.ljust(49 * bs, b"\0")
        assert src.write(padded) == len(padded)
        os.fsync(fd)
        assert os.fstat(fd).st_blocks * 512 == 49 * bs
        if kernel:
            fcntl.ioctl(dst.fileno(), 0x40049409, fd)
        else:
            assert os.copy_file_range(fd, dst.fileno(), len(padded), 0, 0) == len(padded)
        os.ftruncate(fd, len(data))
        os.ftruncate(dst.fileno(), len(data))
        os.fsync(fd)
        os.fsync(dst.fileno())
        os.link(path, root / "alias")
        with mmap.mmap(fd, 0) as pages:
            # Dirty a retained edge and an interior block on a live mapping.
            # Punch through the hard link while both file descriptors remain open.
            pages[bs + 1] = 255
            pages[5 * bs] = 254
            with (root / "alias").open("r+b", buffering=0) as alias:
                punch(alias.fileno(), bs + 11, 12 * bs + 8)
            assert pages[bs + 1] == 255 and pages[5 * bs] == 0
            assert pages[bs + 11:13 * bs + 19] == bytes(12 * bs + 8)
            assert os.fstat(fd).st_blocks * 512 == 38 * bs
            punch(fd, 4 * bs + 1, 7)
            assert os.fstat(fd).st_blocks * 512 == 38 * bs
            # Re-fault a deallocated block in the original mapping, then free it again.
            pages[5 * bs + 3] = 251
            pages.flush()
            assert os.pread(fd, 1, 5 * bs + 3) == bytes([251])
            punch(fd, 2 * bs, 11 * bs)
            assert pages[5 * bs + 3] == 0
        punch(fd, 48 * bs, bs)
        punch(fd, 100 * bs, bs)
        os.fsync(fd)
        assert os.fstat(fd).st_blocks * 512 == 37 * bs
        assert os.lseek(fd, bs, os.SEEK_HOLE) == 2 * bs
        assert os.lseek(fd, 2 * bs, os.SEEK_DATA) == 13 * bs
        assert os.pread(dst.fileno(), len(data), 0) == data

    with (root / "existing-hole").open("xb", buffering=0) as f:
        f.truncate(16 * bs)
        f.flush()
        os.fsync(f.fileno())
        # ZERO_RANGE reserves storage; punching must actually release it.
        fallocate(f.fileno(), 0x11, bs, bs)
        f.flush()
        os.fsync(f.fileno())
        assert os.fstat(f.fileno()).st_blocks * 512 == bs
        punch(f.fileno(), bs, bs)
        for start, count in [(3, 7), (bs - 2, 4), (1, 13 * bs + 5)]:
            punch(f.fileno(), start, count)
        f.flush()
        os.fsync(f.fileno())
        assert os.fstat(f.fileno()).st_blocks == 0

    with (root / "wide").open("x+b", buffering=0) as f:
        fd = f.fileno()
        f.truncate(LIMIT)
        assert os.pwrite(fd, b"L", bs) == 1
        assert os.pwrite(fd, b"R", LIMIT - 1) == 1
        os.fsync(fd)
        punch(fd, 2 * bs, LIMIT - 2 * bs)
        os.fsync(fd)
    fragments(root, bs)
    mapped_race(root, bs)
    verify(root)


def verify(root):
    bs = os.statvfs(root).f_frsize
    data = content(bs)
    expected = bytearray(data)
    expected[bs + 1] = 255
    expected[bs + 11:13 * bs + 19] = bytes(12 * bs + 8)
    expected[48 * bs:] = bytes(87)
    for name in ("target", "alias"):
        p = root / name
        assert p.read_bytes() == expected
        assert p.stat().st_blocks * 512 == 37 * bs
    assert (root / "target").samefile(root / "alias")
    assert (root / "clone").read_bytes() == data
    assert (root / "clone").stat().st_blocks * 512 == 49 * bs
    assert (root / "existing-hole").read_bytes() == bytes(16 * bs)
    assert (root / "existing-hole").stat().st_blocks == 0
    assert (root / "fragments").stat().st_blocks == 0
    assert (root / "fragments").read_bytes() == bytes(12 << 20)
    assert (root / "interleaved").read_bytes() == b"P" * (6 << 20)
    race = bytearray(b"M" * (16 * bs))
    start, end = 4 * bs + 7, 12 * bs - 11
    race[start:end] = bytes(end - start)
    race[start - 1] = race[end] = 32
    assert (root / "mapped").read_bytes() == race
    with (root / "wide").open("rb", buffering=0) as f:
        fd = f.fileno()
        assert os.fstat(fd).st_size == LIMIT and os.fstat(fd).st_blocks * 512 == bs
        assert os.pread(fd, 1, bs) == b"L" and os.pread(fd, 1, LIMIT - 1) == b"\0"
        try:
            os.lseek(fd, 2 * bs, os.SEEK_DATA)
        except OSError as exc:
            assert exc.errno == errno.ENXIO
        else:
            raise AssertionError("data found inside punched sparse range")


def compressed(mount, writing):
    fixture = runpy.run_path(str(Path(__file__).resolve().parents[1] / "oracle" / "compression.py"))
    directory = mount / "kernel-roundtrip" / "compressed"
    bs = os.statvfs(directory).f_frsize
    for name, inline in [("zlib-fork", False), ("lzvn-inline", True)]:
        original = fixture["content"](inline)
        path = directory / (name + "-edit")
        start = bs - 9
        length = len(original) - bs - start
        if writing:
            with path.open("r+b", buffering=0) as f:
                blocks = os.fstat(f.fileno()).st_blocks
                punch(f.fileno(), len(original) + bs, bs)
                assert os.fstat(f.fileno()).st_blocks == blocks
                punch(f.fileno(), start, length)
                f.flush()
                os.fsync(f.fileno())
        assert path.read_bytes() == original[:start] + bytes(length) + original[start + length:]
        assert (directory / name).read_bytes() == original


def whole_compressed(mount, writing):
    fixture = runpy.run_path(str(Path(__file__).resolve().parents[1] / "oracle" / "compression.py"))
    directory = mount / "kernel-roundtrip" / "compressed"
    p = directory / "pressure"
    size = fixture["EXPAND_CHUNKS"] * fixture["CHUNK"]
    assert p.stat().st_size == size
    if writing:
        space = os.statvfs(p)
        room = space.f_bavail * space.f_frsize
        if room >= size:
            with (directory / "punch-padding").open("xb", buffering=0) as f:
                for _ in range((room - size) // (1 << 20) + 4):
                    assert f.write(bytes(1 << 20)) == 1 << 20
                f.flush()
                os.fsync(f.fileno())
        space = os.statvfs(p)
        assert space.f_bavail * space.f_frsize < size
        with p.open("r+b", buffering=0) as f:
            assert os.pread(f.fileno(), 17, fixture["CHUNK"]) == bytes([1]) * 17
            punch(f.fileno(), 0, size)
            f.flush()
            os.fsync(f.fileno())
    assert p.stat().st_size == size and p.stat().st_blocks == 0
    chunk = fixture["CHUNK"]
    with p.open("rb") as out, (directory / "expand72m").open("rb") as sibling:
        for i in range(fixture["EXPAND_CHUNKS"]):
            assert out.read(chunk) == bytes(chunk) and sibling.read(chunk) == bytes([i % 251]) * chunk


if __name__ == "__main__":
    mode, mount = sys.argv[1:]
    root = Path(mount) / "punch-ranges"
    if mode in ("whole-compressed", "verify-whole-compressed"):
        whole_compressed(Path(mount), mode == "whole-compressed")
    elif mode in ("compressed", "verify-compressed"):
        compressed(Path(mount), mode == "compressed")
    elif mode == "verify":
        verify(root)
    elif mode in ("kernel", "fuse"):
        exercise(root, mode == "kernel")
    else:
        raise SystemExit(f"unknown punch test mode {mode!r}")
