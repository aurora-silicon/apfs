#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise ZERO_RANGE on a disposable APFS volume and verify after remount."""
import ctypes
import errno
import fcntl
import mmap
import os
from pathlib import Path
import sys


def zero(fd, offset, length, keep=False):
    call = ctypes.CDLL(None, use_errno=True).fallocate
    call.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]
    if call(fd, 0x10 | int(keep), offset, length):
        n = ctypes.get_errno()
        raise OSError(n, os.strerror(n))


def content(n):
    return (bytes(range(251)) * ((n + 250) // 251))[:n]


def exercise(root, bs):
    root.mkdir()
    original = root / "original"
    original.write_bytes(content(11 * bs + 73))
    with original.open("rb") as source, (root / "clone").open("xb") as dest:
        os.fsync(source.fileno())
        try:
            fcntl.ioctl(dest.fileno(), 0x40049409, source.fileno())
        except OSError as exc:
            if exc.errno != errno.EOPNOTSUPP:
                raise
            shared = os.copy_file_range(source.fileno(), dest.fileno(), 11 * bs, 0, 0)
            assert shared == 11 * bs
            os.pwrite(dest.fileno(), os.pread(source.fileno(), 73, shared), shared)
        os.fsync(dest.fileno())
    with original.open("r+b", buffering=0) as f, mmap.mmap(f.fileno(), 0) as pages:
        pages[7] = 92
        pages[8 * bs] = 66
        zero(f.fileno(), bs - 23, 6 * bs + 44, True)
        assert pages[7] == 92 and pages[8 * bs] == 66
        assert pages[bs - 23:7 * bs + 21] == bytes(6 * bs + 44)
        zero(f.fileno(), 8 * bs + 7, 5, True)
        f.flush()
        os.fsync(f.fileno())
    with (root / "grown").open("x+b", buffering=0) as f:
        f.write(b"prefix")
        zero(f.fileno(), 5 * bs + 7, 3 * bs + 11)
        f.flush()
        os.fsync(f.fileno())
    with (root / "retained").open("x+b", buffering=0) as f:
        f.write(b"prefix")
        zero(f.fileno(), 2 * bs + 5, 2 * bs, True)
        assert os.fstat(f.fileno()).st_size == 6
        # The three covered blocks and the original data block remain allocated.
        assert os.fstat(f.fileno()).st_blocks * 512 == 4 * bs
        zero(f.fileno(), 5, 2 * bs + 4, True)
        zero(f.fileno(), bs + 3, 7, True)
        f.flush()
        os.fsync(f.fileno())
    with (root / "empty").open("xb") as f:
        zero(f.fileno(), bs + 2, 3, True)
        f.flush()
        os.fsync(f.fileno())
    with (root / "growth").open("x+b", buffering=0) as f:
        f.write(b"growth")
        zero(f.fileno(), 4 * bs, 3 * bs, True)
        zero(f.fileno(), 12 * bs + 9, bs, True)
        assert os.fstat(f.fileno()).st_blocks * 512 == 6 * bs
        f.truncate(5 * bs + 77)
        assert os.fstat(f.fileno()).st_blocks * 512 == 6 * bs
        os.pwrite(f.fileno(), b"X", 9 * bs)
        assert os.fstat(f.fileno()).st_blocks * 512 == 7 * bs
        zero(f.fileno(), 10 * bs + 13, 7)
        assert os.fstat(f.fileno()).st_blocks * 512 == 8 * bs
        f.flush()
        os.fsync(f.fileno())
        try:
            zero(f.fileno(), 0, 1 << 40)
        except OSError as exc:
            if exc.errno != errno.ENOSPC:
                raise
        else:
            raise AssertionError("accepted range larger than the volume")
    marker = content(bs)
    with (root / "fragmented").open("x+b", buffering=0) as f, (root / "neighbor").open("xb", buffering=0) as peer:
        for i in range(192):
            os.pwrite(f.fileno(), marker, 2 * i * bs)
            peer.write(marker)
        f.flush()
        os.fsync(f.fileno())
        os.fsync(peer.fileno())
        zero(f.fileno(), 19, 383 * bs - 38, True)
        f.flush()
        os.fsync(f.fileno())
    with (root / "limit").open("xb") as f:
        limit = (1 << 63) - 1
        f.truncate(limit)
        zero(f.fileno(), limit - 5, 5, True)
        f.flush()
        os.fsync(f.fileno())


def verify(root, bs):
    expected = bytearray(content(11 * bs + 73))
    assert (root / "clone").read_bytes() == expected
    expected[7] = 92
    expected[8 * bs] = 66
    expected[bs - 23:7 * bs + 21] = bytes(6 * bs + 44)
    expected[8 * bs + 7:8 * bs + 12] = bytes(5)
    assert (root / "original").read_bytes() == expected
    grown = root / "grown"
    assert grown.read_bytes() == b"prefix" + bytes(8 * bs + 18 - 6)
    assert grown.stat().st_blocks * 512 == 5 * bs
    retained = root / "retained"
    assert retained.read_bytes() == b"prefi\0"
    assert retained.stat().st_blocks * 512 == 5 * bs
    assert (root / "empty").stat().st_size == 0
    assert (root / "empty").stat().st_blocks * 512 == bs
    growth = root / "growth"
    assert growth.stat().st_blocks * 512 == 8 * bs
    assert growth.read_bytes() == b"growth" + bytes(9 * bs - 6) + b"X" + bytes(bs + 19)
    fragmented = root / "fragmented"
    marker = content(bs)
    assert fragmented.read_bytes() == marker[:19] + bytes(383 * bs - 38) + marker[-19:]
    assert fragmented.stat().st_blocks * 512 == 383 * bs
    assert (root / "neighbor").read_bytes() == marker * 192
    with (root / "limit").open("rb") as f:
        assert os.pread(f.fileno(), 5, (1 << 63) - 6) == bytes(5)
        assert os.fstat(f.fileno()).st_blocks * 512 == bs


def capacity(root, writing):
    # Dedicated 64 MiB test image. Repeating the range can reuse blocks
    # exclusively owned by the open kernel transaction.
    path = root / "capacity"
    length = 36 << 20
    if writing:
        with path.open("xb", buffering=0) as f:
            zero(f.fileno(), 0, length)
            space = os.statvfs(root)
            assert space.f_bavail * space.f_frsize < length
            zero(f.fileno(), 0, length, True)
            f.flush()
            os.fsync(f.fileno())
    assert path.stat().st_size == length and path.stat().st_blocks * 512 == length
    with path.open("rb") as f:
        for _ in range(36):
            assert f.read(1 << 20) == bytes(1 << 20)


def compressed(root, writing):
    for name in ("zlib-fork", "lzvn-fork", "zlib-inline"):
        source = (root / name).read_bytes()
        start, stop = (0, len(source)) if name.endswith("inline") else (65531, 98308)
        with (root / (name + "-edit")).open("r+b" if writing else "rb", buffering=0) as f:
            if writing:
                assert f.read() == source
                zero(f.fileno(), start, stop - start, True)
                f.flush()
                os.fsync(f.fileno())
            expected = source[:start] + bytes(stop - start) + source[stop:]
            assert os.pread(f.fileno(), len(source), 0) == expected
            assert os.fstat(f.fileno()).st_size == len(source)


if __name__ == "__main__":
    op, mount = sys.argv[1:]
    if op in ("capacity", "verify-capacity"):
        capacity(Path(mount), op == "capacity")
        sys.exit(0)
    if op in ("compressed", "verify-compressed"):
        compressed(Path(mount) / "kernel-roundtrip" / "compressed", op == "compressed")
        sys.exit(0)
    root = Path(mount) / "zero-range"
    bs = os.statvfs(mount).f_frsize
    if op == "write":
        exercise(root, bs)
    elif op != "verify":
        raise SystemExit("expected write or verify")
    verify(root, bs)
