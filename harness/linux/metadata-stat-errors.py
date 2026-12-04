#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Verify metadata reads and retries on read-only, device-mapper-backed fixtures."""
import errno
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
from uuid import uuid4


def run(*args):
    return subprocess.check_output(args, text=True).strip()


def omap_name(n):
    return "界" * 246 + f"-{n:06d}"


def seed(root, mode):
    if mode == "omap":
        directory = root / "omap-test"
        directory.mkdir()
        fd = os.open(directory, os.O_DIRECTORY)
        try:
            for n in range(7000):
                f = os.open(omap_name(n), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644, dir_fd=fd)
                os.close(f)
            os.fsync(fd)
        finally:
            os.close(fd)
    elif mode == "fork":
        path = root / "fork-stat"
        path.write_bytes(b"file bytes")
        for i in range(96):
            os.setxattr(path, f"com.aaa.{i:03d}", bytes([i]) * 512)
        os.setxattr(path, "com.apple.ResourceFork", b"R" * 5000)
    else:
        directory = root / "link-targets"
        directory.mkdir()
        for n in (255, 4095):
            os.symlink((b"../abc/" * ((n + 6) // 7))[:n], directory / str(n))


def omap_leaf(image, bs):
    # The fixture is a raw catalog with directory 16. Identify an active
    # catalog leaf by its exact key, then find the object-map leaf naming it.
    name = omap_name(3500).encode() + b"\0"
    key = struct.pack("<QH", 9 << 60 | 16, len(name)) + name

    def leaf_records(subtype, fixed):
        with image.open("rb") as f:
            for addr, b in enumerate(iter(lambda: f.read(bs), b"")):
                oid, xid, kind, sub, flags, _, count = struct.unpack_from("<QQIIHHI", b, 8)
                if kind & 0xffff != 3 or sub != subtype or not flags & 2 or bool(flags & 4) != fixed:
                    continue
                off, span = struct.unpack_from("<HH", b, 40)
                toc = 56 + off
                for i in range(count):
                    if fixed:
                        ko, vo = struct.unpack_from("<HH", b, toc + 4*i)
                        kl = vl = 16
                    else:
                        ko, kl, vo, vl = struct.unpack_from("<HHHH", b, toc + 8*i)
                    yield xid, oid, addr, b[toc+span+ko:toc+span+ko+kl], b[bs-vo:bs-vo+vl]

    _, oid, phys = max((xid, oid, addr) for xid, oid, addr, k, _ in leaf_records(14, False) if k == key)
    _, addr = max((xid, addr) for xid, _, addr, k, v in leaf_records(11, True)
                  if struct.unpack_from("<Q", k)[0] == oid and struct.unpack_from("<Q", v, 8)[0] == phys)
    return addr


def fault_block(image, mode):
    name = b"com.apple.ResourceFork\0"
    fork_key = struct.pack("<QH", 4 << 60 | 16, len(name)) + name
    link = (b"../abc/" * 585)[:4095] + b"\0"
    blocks = []
    with image.open("rb") as f:
        f.seek(36)
        bs, = struct.unpack("<I", f.read(4))
        assert bs >= os.sysconf("SC_PAGE_SIZE"), "use an image with at least one host page per block"
        if mode == "omap":
            return omap_leaf(image, bs), bs
        f.seek(0)
        for i, data in enumerate(iter(lambda: f.read(bs), b"")):
            kind, subtype, flags = struct.unpack_from("<IIH", data, 24)
            if mode == "fork":
                if kind & 0xffff == 3 and subtype == 14 and flags & 2 and fork_key in data:
                    xid, = struct.unpack_from("<Q", data, 16)
                    blocks.append((xid, i))
            elif data.startswith(link):
                blocks.append((0, i))
    assert blocks and (mode == "fork" or len(blocks) == 1), blocks
    return max(blocks)[1], bs


def remap(name, table, dev):
    run("dmsetup", "load", name, "--readonly", "--table", table)
    run("dmsetup", "suspend", "--nolockfs", "--noflush", name)
    run("dmsetup", "resume", name)
    # Invalidate clean read-ahead pages of the synthetic backing device.
    run("blockdev", "--flushbufs", dev)


def check(mount, mode, bs, failing):
    if mode == "link":
        path = mount / "link-targets" / "4095"
        calls = [(lambda: path.lstat().st_size, 4095),
                 (lambda: os.fsencode(os.readlink(path)), (b"../abc/" * 585)[:4095])]
    elif mode == "omap":
        directory = mount / "omap-test"
        calls = [(lambda: (directory / omap_name(3500)).stat().st_size, 0),
                 (lambda: len(os.listdir(directory)), 7000)]
    else:
        path = mount / "fork-stat"
        calls = [(lambda: path.stat().st_blocks, 2 * bs // 512),
                 (lambda: os.getxattr(path, "com.apple.ResourceFork"), b"R" * 5000),
                 (lambda: len(os.listxattr(path)), 97)]
    for call, expected in calls:
        try:
            value = call()
        except OSError as exc:
            if not failing or exc.errno != errno.EIO:
                raise
        else:
            if failing:
                raise AssertionError(f"metadata read succeeded on unreadable {mode} block")
            assert value == expected


def exercise(image, mode, tool, mount, loop):
    index, bs = fault_block(image, mode)
    total = image.stat().st_size // 512
    start, count = index * bs // 512, bs // 512
    end = start + count
    assert 0 < start < end < total
    good = f"0 {total} linear {loop} 0"
    bad = (f"0 {start} linear {loop} 0\n{start} {count} error\n"
           f"{end} {total-end} linear {loop} {end}")
    name = "apfs-stat-" + uuid4().hex[:12]
    dev = "/dev/mapper/" + name
    run("dmsetup", "create", name, "--readonly", "--table", good)
    server = None
    try:
        run("blockdev", "--setra", "0", dev)
        if tool == "kernel":
            run("mount", "-i", "-t", "apfs", "-o", "ro", dev, mount)
        else:
            server = subprocess.Popen([tool, dev, mount, "-o", "foreground,ro"])
            for _ in range(200):
                if os.path.ismount(mount):
                    break
                assert server.poll() is None
                time.sleep(.05)
            assert os.path.ismount(mount)
        remap(name, bad, dev)
        check(mount, mode, bs, True)
        remap(name, good, dev)
        check(mount, mode, bs, False)
    finally:
        if os.path.ismount(mount):
            run("umount", mount)
        if server:
            if server.poll() is None:
                server.terminate()
            server.wait()
        run("dmsetup", "remove", name)


if __name__ == "__main__":
    tool, mode, arg = sys.argv[1:]
    image = Path(arg).resolve()
    if tool == "seed" and mode in ("link", "fork", "omap"):
        if not os.path.ismount(image):
            raise SystemExit("seed requires a disposable mounted APFS volume")
        seed(image, mode)
        sys.exit(0)
    if mode not in ("link", "fork", "omap") or not image.is_file():
        raise SystemExit("expected kernel or FUSE binary, link, fork or omap, and a regular fixture image")
    with tempfile.TemporaryDirectory() as tmp:
        loop = run("losetup", "--read-only", "--find", "--show", image)
        try:
            exercise(image, mode, tool, Path(tmp), loop)
        finally:
            run("losetup", "-d", loop)
    print(f"PASS {mode} metadata EIO and same-mount retry")
