#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Check that a getxattr syscall observes one complete value during replacement."""
import ctypes
import errno
import os
import sys
import threading
from pathlib import Path

name = b"user.replacement"
small = b"s" * 83
large = b"L" * 5200
libc = ctypes.CDLL(None, use_errno=True)
get = libc.fgetxattr
get.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t)
get.restype = ctypes.c_ssize_t


def read(fd, capacity):
    buf = ctypes.create_string_buffer(capacity)
    length = get(fd, name, buf, capacity)
    if length < 0:
        error = ctypes.get_errno()
        if error == errno.ERANGE and capacity < len(large):
            return None
        raise OSError(error, os.strerror(error))
    return buf.raw[:length]


def exercise(path):
    done = threading.Event()
    ready = threading.Event()
    errors = []
    with path.open("xb+") as file:
        fd = file.fileno()
        os.setxattr(fd, name, small)
        assert read(fd, 100) == small
        os.setxattr(fd, name, large)
        assert read(fd, 100) is None
        assert read(fd, len(large)) == large

        def reader():
            try:
                ready.set()
                while not done.is_set():
                    assert read(fd, 100) in (small, None)
                    assert read(fd, len(large)) in (small, large)
            except BaseException as error:
                errors.append(error)
                done.set()

        worker = threading.Thread(target=reader)
        worker.start()
        try:
            ready.wait()
            for iteration in range(160):
                if done.is_set():
                    break
                os.setxattr(fd, name, small if iteration % 2 == 0 else large, os.XATTR_REPLACE)
                if iteration % 16 == 15:
                    os.fsync(fd)
        finally:
            done.set()
            worker.join()
        if errors:
            raise errors[0]
    path.unlink()


if __name__ == "__main__":
    exercise(Path(sys.argv[1]) / "xattr-replacement")
    print("PASS whole xattr reads during inline and streamed replacement")
