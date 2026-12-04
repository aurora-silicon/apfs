#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Check Linux quota and reservation behavior on the two-volume fixture."""
import argparse
import concurrent.futures
import errno
import mmap
import os
import threading
import time
from pathlib import Path


def expect_error(code, fn, *args):
    try:
        fn(*args)
    except OSError as error:
        if error.errno == code:
            return
        raise
    raise AssertionError(f"{fn.__name__} unexpectedly succeeded")


def wait_available(mount, minimum):
    # A FUSE FORGET can retire the last kernel reference after unlink returns.
    deadline = time.monotonic() + 5
    while os.statvfs(mount).f_bavail < minimum and time.monotonic() < deadline:
        time.sleep(.01)
    assert os.statvfs(mount).f_bavail >= minimum


def contention(mount, verify):
    bs = os.statvfs(mount).f_frsize
    paths = [mount / "left", mount / "right"]
    if not verify:
        # A previously accepted, unsynced edit must survive a later refusal.
        marker = mount / "marker"
        marker.touch(exist_ok=False)
        os.setxattr(marker, "user.kept", b"accepted", os.XATTR_CREATE)
        expect_error(errno.EDQUOT, os.setxattr, marker, "user.refused", bytes(16 * bs))
        assert os.getxattr(marker, "user.kept") == b"accepted"
        for path in paths:
            path.touch(exist_ok=False)
        barrier = threading.Barrier(2)
        def attempt(path):
            barrier.wait(timeout=8)
            try:
                os.setxattr(path, "user.space", path.name.encode()[:1] * (8 * bs), os.XATTR_CREATE)
                return True
            except OSError as error:
                if error.errno != errno.EDQUOT:
                    raise
                return False
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            assert sorted(pool.map(attempt, paths)) == [False, True]
        fd = os.open(mount, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    winner, = [p for p in paths if "user.space" in os.listxattr(p)]
    assert os.getxattr(winner, "user.space") == winner.name.encode()[:1] * (8 * bs)
    assert os.getxattr(mount / "marker", "user.kept") == b"accepted"
    assert "user.refused" not in os.listxattr(mount / "marker")


def shared_write(mount, action):
    bs = os.statvfs(mount).f_frsize
    source, peer, ballast = (mount / name for name in ("source", "peer", "ballast"))
    original = b"S" * (64 * bs)
    if action == "share":
        source.write_bytes(original)
        with source.open("rb") as src, peer.open("xb") as dst:
            assert os.copy_file_range(src.fileno(), dst.fileno(), len(original)) == len(original)
        with ballast.open("xb", buffering=0) as file:
            while room := os.statvfs(mount).f_bavail:
                count = room
                while count:
                    try:
                        assert file.write(b"Z" * (count * bs)) > 0
                        break
                    except OSError as error:
                        if error.errno != errno.EDQUOT:
                            raise
                        count //= 2
                if not count:
                    raise AssertionError("could not fill the fixture to its quota")
            os.fsync(file.fileno())
        os.setxattr(source, "user.previous", b"kept")
    with peer.open("rb") as reader, peer.open("r+b" if action != "verify-share" else "rb", buffering=0) as fd:
        with mmap.mmap(reader.fileno(), 0, access=mmap.ACCESS_READ) as cached:
            assert cached[:] == original
            if action == "share":
                expect_error(errno.EDQUOT, os.pwrite, fd.fileno(), b"X" * len(original), 0)
                assert os.pread(fd.fileno(), len(original), 0) == original
                assert cached[:] == original
                os.fsync(fd.fileno())
            elif action == "retry-share":
                ballast.unlink()
                wait_available(mount, 8)
                assert os.pwrite(fd.fileno(), b"N" * bs, 0) == bs
                assert cached[:bs] == b"N" * bs
        if action == "retry-share":
            with mmap.mmap(fd.fileno(), 0, access=mmap.ACCESS_WRITE) as writable:
                writable[bs+7:bs+10] = b"new"
                writable.flush()
            os.fsync(fd.fileno())
            assert os.pread(reader.fileno(), 3, bs+7) == b"new"
    assert source.read_bytes() == original
    assert os.getxattr(source, "user.previous") == b"kept"


def exercise(action, mount):
    path = mount / "capacity-test"
    bs = os.statvfs(mount).f_frsize
    def available():
        return os.statvfs(mount).f_bavail
    if action == "quota":
        assert available() == 10
        path.touch(exist_ok=False)
        expect_error(errno.EDQUOT, os.setxattr, path, "user.too-large", bytes(16 * bs))
        assert not os.listxattr(path) and available() == 10
        with path.open("r+b", buffering=0) as file:
            assert file.write(b"A" * (10 * bs)) == 10 * bs
            os.fsync(file.fileno())
            assert available() == 0
            expect_error(errno.EDQUOT, os.pwrite, file.fileno(), b"C", 10 * bs)
            assert os.pwrite(file.fileno(), b"B", 1) == 1
            os.fsync(file.fileno())
        assert path.read_bytes() == b"AB" + b"A" * (10 * bs - 2)
    elif action == "verify-quota":
        assert available() == 0 and path.read_bytes() == b"AB" + b"A" * (10 * bs - 2)
    elif action == "release":
        path.unlink()
        wait_available(mount, 9)
        path.write_bytes(b"smaller")
        assert path.read_bytes() == b"smaller"
    elif action == "sibling":
        assert available() == 0
        expect_error(errno.ENOSPC, path.write_bytes, bytes(64 * bs))
    elif action in ("share", "verify-share", "retry-share"):
        shared_write(mount, action)
    elif action in ("race", "verify-race"):
        contention(mount, action == "verify-race")
    elif action == "owner":
        assert available() >= 64
        path.write_bytes(b"O" * (64 * bs))
        assert path.read_bytes() == b"O" * (64 * bs)
    else:
        assert path.read_bytes() == b"O" * (64 * bs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("quota", "verify-quota", "release", "sibling", "owner", "verify-owner", "race", "verify-race", "share", "verify-share", "retry-share"))
    parser.add_argument("mount", type=Path)
    args = parser.parse_args()
    exercise(args.action, args.mount)
    print(f"PASS {args.action} volume space policy")
