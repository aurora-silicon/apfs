#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Punch visible and reserved APFS blocks, then check storage after a cold mount."""
import argparse
import ctypes
import errno
import os
from pathlib import Path


def fallocate(file, flags, start, length):
    call = ctypes.CDLL(None, use_errno=True).fallocate
    call.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64)
    if call(file.fileno(), flags, start, length):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error))


def allocation(path, content, blocks, bs):
    assert path.read_bytes() == content, path
    count = path.stat().st_blocks * 512
    assert count == blocks * bs, (path, count, blocks * bs)


def seed(root, bs):
    root.mkdir()
    for name in ("partial", "emptied", "growth", "cloned"):
        path = root / name
        content = b"C" * bs if name == "cloned" else b""
        with path.open("xb", buffering=0) as file:
            file.write(content)
            fallocate(file, 0x11, 4 * bs, 8 * bs)
            os.fsync(file.fileno())
        allocation(path, content, 8 + bool(content), bs)
    with (root / "crossing").open("xb", buffering=0) as file:
        file.write(b"A" * (bs + 37))
        fallocate(file, 0x11, 3 * bs, 6 * bs)
        os.fsync(file.fileno())


def verify_seed(root, bs):
    for name in ("partial", "growth", "emptied"):
        allocation(root / name, b"", 8, bs)
    for name in ("cloned", "peer"):
        allocation(root / name, b"C" * bs, 9, bs)
    allocation(root / "crossing", b"A" * (bs + 37), 8, bs)


def release(root, bs):
    allocation(root / "peer", b"C" * bs, 9, bs)
    for name in ("partial", "growth"):
        with (root / name).open("r+b", buffering=0) as file:
            # Both hidden partial boundary blocks survive. The middle three go.
            fallocate(file, 3, 5 * bs + 1, 5 * bs - 2)
            fallocate(file, 3, 5 * bs + 1, 5 * bs - 2)
            fallocate(file, 3, 5 * bs + 7, 32)
            fallocate(file, 3, 40 * bs, (1 << 63) - 1 - 40 * bs)
            os.fsync(file.fileno())
            allocation(root / name, b"", 5, bs)
            if name == "growth":
                file.truncate(13 * bs)
                os.fsync(file.fileno())
    for name, start, length in (("emptied", 4 * bs, 8 * bs),
                                ("cloned", 4 * bs, 4 * bs),
                                ("crossing", bs + 5, 6 * bs)):
        with (root / name).open("r+b", buffering=0) as file:
            fallocate(file, 3, start, length)
            os.fsync(file.fileno())
    verify(root, bs)


def verify(root, bs):
    allocation(root / "partial", b"", 5, bs)
    allocation(root / "growth", bytes(13 * bs), 5, bs)
    allocation(root / "emptied", b"", 0, bs)
    allocation(root / "cloned", b"C" * bs, 5, bs)
    allocation(root / "peer", b"C" * bs, 9, bs)
    allocation(root / "crossing", b"A" * (bs + 5) + bytes(32), 4, bs)


def expect_no_space(file, mode, start, length):
    try:
        fallocate(file, mode, start, length)
    except OSError as exc:
        if exc.errno != errno.ENOSPC:
            raise
    else:
        raise AssertionError("accepted reservation beyond available storage")


def compressed_capacity(mount, action):
    path = mount / "kernel-roundtrip" / "compressed" / "expand72m"
    bs = os.statvfs(mount).f_frsize
    before = path.stat()
    assert before.st_size == 72 << 20 and before.st_blocks * 512 < 1 << 20
    if action != "verify-compressed":
        flags = (0x11, 0x10) if action == "refuse-kernel" else (1, 0, 0x11, 0x10)
        with path.open("r+b", buffering=0) as file:
            for mode in flags:
                for length in (64 << 20, (64 << 20) + bs):
                    expect_no_space(file, mode, 128 << 20, length)
                    os.fsync(file.fileno())
                    assert os.fstat(file.fileno()).st_blocks == before.st_blocks
    with path.open("rb") as file:
        for i in range(1152):
            assert file.read(65536) == bytes([i % 251]) * 65536
        assert file.read(1) == b""


def compressed_overlap(mount, action):
    path = mount / "kernel-roundtrip" / "compressed" / "expand72m"
    kernel = action.endswith("kernel")
    if not action.startswith("verify-"):
        space = os.statvfs(mount)
        assert (80 << 20) <= space.f_bavail * space.f_frsize < (144 << 20)
        with path.open("r+b", buffering=0) as file:
            assert os.fstat(file.fileno()).st_size == 72 << 20
            # The kernel reuses the expanded overlap for ZERO_RANGE. Ordinary
            # FUSE preallocation keeps the original data in that overlap.
            fallocate(file, 0x10 if kernel else 0, 8 << 20, 72 << 20)
            os.fsync(file.fileno())
    with path.open("rb") as file:
        st = os.fstat(file.fileno())
        assert st.st_size == st.st_blocks * 512 == 80 << 20
        preserved = 128 if kernel else 1152
        for i in range(1280):
            expected = i % 251 if i < preserved else 0
            assert file.read(65536) == bytes([expected]) * 65536
        assert file.read(1) == b""


def refuse_clone(root, bs):
    # The test image is 64 MiB. A single FUSE batch already exceeds its
    # available data space. Compare the cloned inode's private_id before and
    # after the mount to detect a persisted detach after the refusal.
    with (root / "cloned").open("r+b", buffering=0) as file:
        expect_no_space(file, 1, 128 << 20, 64 << 20)
        os.fsync(file.fileno())
    verify_seed(root, bs)


if __name__ == "__main__":
    actions = {"seed": seed, "verify-seed": verify_seed, "release": release, "verify": verify,
               "refuse-clone": refuse_clone}
    compressed_actions = ("refuse-kernel", "refuse-fuse", "verify-compressed")
    overlap_actions = ("overlap-kernel", "overlap-fuse", "verify-overlap-kernel", "verify-overlap-fuse")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=(*actions, *compressed_actions, *overlap_actions))
    parser.add_argument("mount", type=Path)
    args = parser.parse_args()
    if args.action in overlap_actions:
        compressed_overlap(args.mount, args.action)
    elif args.action in compressed_actions:
        compressed_capacity(args.mount, args.action)
    else:
        actions[args.action](args.mount / "punch-reservations", os.statvfs(args.mount).f_frsize)
    print(f"PASS {args.action} visible and hidden reservations")
