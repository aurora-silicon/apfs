# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Check buffered-write reservation rollback on a disposable APFS image."""
import ctypes
import errno
import mmap
import os
from pathlib import Path
import sys


def expected_bytes(bs, page):
    size = 2 << 20
    want = bytearray(b"A" * size)
    start = bs - 11
    prefix = page // 2 + 33
    # A previous write in the rejected suffix still needs its COW reservation.
    want[start + page:start + page + bs] = b"D" * bs
    want[start:start + prefix] = b"C" * prefix
    return want


def exercise(root):
    page = mmap.PAGESIZE
    bs = os.statvfs(root).f_frsize
    want = expected_bytes(bs, page)
    with (root / "short-copy").open("x+b", buffering=0) as f:
        fd = f.fileno()
        assert f.write(b"A" * len(want)) == len(want)
        os.fsync(fd)
        before = os.fstatvfs(fd)
        start = bs - 11
        assert os.pwrite(fd, b"D" * bs, start + page) == bs
        prefix = page // 2 + 33
        with mmap.mmap(-1, 3 * page) as buf:
            buf[:page] = b"C" * page
            address = ctypes.addressof(ctypes.c_char.from_buffer(buf))
            libc = ctypes.CDLL(None, use_errno=True)
            if libc.mprotect(ctypes.c_void_p(address + page), ctypes.c_size_t(2 * page), 0):
                raise OSError(ctypes.get_errno(), "mprotect")
            with memoryview(buf)[page-prefix:] as source:
                assert os.pwrite(fd, source, start) == prefix
            with memoryview(buf)[page:] as inaccessible:
                try:
                    os.pwrite(fd, inaccessible, start + page)
                except OSError as e:
                    assert e.errno == errno.EFAULT
                else:
                    raise AssertionError("inaccessible source was accepted")

        os.fsync(fd)
        after = os.fstatvfs(fd)
        assert before.f_bfree - before.f_bavail == after.f_bfree - after.f_bavail
        assert os.pread(fd, len(want), 0) == want
    (root / "short-copy-geometry").write_text(f"{bs} {page}\n")


def verify(root):
    bs, page = map(int, (root / "short-copy-geometry").read_text().split())
    assert (root / "short-copy").read_bytes() == expected_bytes(bs, page)


if __name__ == "__main__":
    {"exercise": exercise, "verify": verify}[sys.argv[1]](Path(sys.argv[2]))
