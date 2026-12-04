# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise wide APFS hole records on a disposable volume. Verify also runs on macOS."""
import errno
import os
from pathlib import Path
import sys

BOUNDARY = 1 << 56
MAX_SIZE = (1 << 63) - 1


def verify(root):
    bs = os.statvfs(root).f_frsize
    at = BOUNDARY + bs
    with (root / "wide-holes").open("rb", buffering=0) as f:
        fd = f.fileno()
        assert os.fstat(fd).st_size == 2 * BOUNDARY + bs
        assert os.fstat(fd).st_blocks * 512 <= 2 * bs
        assert os.pread(fd, 3, at - 1) == b"\0K\0"
        assert os.pread(fd, 2, BOUNDARY - bs - 1) == bytes(2)
        assert os.lseek(fd, 0, os.SEEK_DATA) == at
        assert f.read(1) == b"K"
        assert os.lseek(fd, at, os.SEEK_HOLE) == at + bs
        assert f.read(1) == b"\0"
        assert os.pread(fd, 1, 2 * BOUNDARY) == b"\0"
        assert os.pread(fd, 1, os.fstat(fd).st_size) == b""

    with (root / "last-byte").open("rb", buffering=0) as f:
        fd = f.fileno()
        assert os.fstat(fd).st_size == MAX_SIZE
        assert os.pread(fd, 2, MAX_SIZE - 2) == b"\0Z"
        assert os.lseek(fd, MAX_SIZE - 1, os.SEEK_DATA) == MAX_SIZE - 1
        assert f.read(1) == b"Z"
        try:
            os.lseek(fd, MAX_SIZE, os.SEEK_DATA)
        except OSError as exc:
            assert exc.errno == errno.ENXIO
        else:
            raise AssertionError("SEEK_DATA found data at EOF")


def exercise(root):
    bs = os.statvfs(root).f_frsize
    with (root / "wide-holes").open("xb", buffering=0) as f:
        fd = f.fileno()
        os.ftruncate(fd, 2 * BOUNDARY + bs)
        os.fsync(fd)
        assert os.pwrite(fd, b"K", BOUNDARY + bs) == 1
        assert os.pwrite(fd, b"T", 2 * BOUNDARY) == 1
        os.fsync(fd)
        os.ftruncate(fd, BOUNDARY + 2 * bs)
        os.ftruncate(fd, 2 * BOUNDARY + bs)
        os.fsync(fd)
    with (root / "last-byte").open("xb", buffering=0) as f:
        fd = f.fileno()
        os.ftruncate(fd, MAX_SIZE)
        os.fsync(fd)
        assert os.pwrite(fd, b"Z", MAX_SIZE - 1) == 1
        os.fsync(fd)
    verify(root)


if __name__ == "__main__":
    {"exercise": exercise, "verify": verify}[sys.argv[1]](Path(sys.argv[2]))
