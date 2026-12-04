#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Verify that allocation inconsistencies refuse writes to disposable images."""
import argparse
import errno
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "oracle"))
from treecheck import Image, fletcher64


def field(block, offset, fmt="Q"):
    return struct.unpack_from("<" + fmt, block, offset)[0]


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def spaceman_address(img):
    nx = img.nx
    base = field(nx, 112)
    index, length = struct.unpack_from("<II", nx, 136)
    for i in range(length - 1):
        mapping = img.checked(base + (index + i) % field(nx, 104, "I"))
        for j in range(field(mapping, 36, "I")):
            offset = 40 + j * 40
            if field(mapping, offset + 24) == field(nx, 152):
                return field(mapping, offset + 32)
    raise ValueError("fixture has no mapped space manager")


def make_inconsistent(path, case):
    img = Image(path)
    try:
        sm_addr = spaceman_address(img)
        sm = bytearray(img.checked(sm_addr))
        cib_addr = field(sm, field(sm, 80, "I"))
        cib = img.checked(cib_addr)
        assert field(cib, 36, "I") == 1
        bitmap = field(cib, 64)
        pool_bitmap, pool = struct.unpack_from("<QQ", sm, 168)
        active = field(sm, field(sm, 328, "I"), "H")
        reserved = {"block-zero": 0, "descriptors": field(img.nx, 112),
                    "checkpoint-data": field(img.nx, 120), "pool": pool, "ring": pool_bitmap}
        if case in reserved:
            address = bitmap
            data = bytearray(img.block(address))
            bit = reserved[case]
            # Exchange one used and one free bit. The free count stays correct.
            assert data[bit // 8] & (1 << (bit % 8))
            free = next(i for i in range(field(cib, 56, "I"))
                        if not data[i // 8] & (1 << (i % 8)))
            data[free // 8] |= 1 << (free % 8)
            data[bit // 8] &= ~(1 << (bit % 8))
        elif case in ("live-cib", "live-bitmap", "unowned-pool-block"):
            address = pool_bitmap + active
            data = bytearray(img.block(address))
            if case == "unowned-pool-block":
                bit = next(i for i in range(field(sm, 152)) if not data[i // 8] & (1 << (i % 8)))
                data[bit // 8] |= 1 << (bit % 8)
            else:
                bit = (cib_addr if case == "live-cib" else bitmap) - pool
                assert bit >= 0 and data[bit // 8] & (1 << (bit % 8))
                data[bit // 8] &= ~(1 << (bit % 8))
        else:
            address, data = sm_addr, sm
            if case == "active-on-free-list":
                struct.pack_into("<H", data, 320, active)
            elif case == "aliased-slot-tables":
                struct.pack_into("<I", data, 324, field(sm, 80, "I"))
            elif case == "queue-block-count":
                struct.pack_into("<Q", data, 200, field(sm, 200) + 1)
            elif case == "queue-node-limit":
                struct.pack_into("<H", data, 224, 0)
            elif case == "future-slot-generation":
                struct.pack_into("<Q", data, field(sm, 324, "I"), field(img.nx, 16) + 1)
            elif case == "device-free-count":
                struct.pack_into("<Q", data, 72, field(sm, 72) - 1)
            elif case == "pool-overlaps-ring":
                struct.pack_into("<Q", data, 176, pool_bitmap)
            else:
                raise ValueError(case)
            struct.pack_into("<Q", data, 0, fletcher64(data[8:]))
        with path.open("r+b") as f:
            f.seek(address * img.bs)
            f.write(data)
    finally:
        img.f.close()


def kernel_attempt(image, mount):
    loop = subprocess.check_output(["losetup", "-f", "--show", image], text=True).strip()
    try:
        subprocess.run(["mount", "-i", "-t", "apfs", "-o", "rw,experiment", loop, mount], check=True)
        try:
            try:
                (mount / "probe").mkdir()
            except OSError as e:
                if e.errno not in (errno.EUCLEAN, errno.EIO):
                    raise
            else:
                raise AssertionError("kernel accepted inconsistent allocation metadata")
        finally:
            subprocess.run(["umount", mount], check=True)
    finally:
        subprocess.run(["losetup", "-d", loop], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", default="apfuse")
    parser.add_argument("--mkfs", default="mkapfs")
    parser.add_argument("--kernel", action="store_true", help="also test the loaded kernel module")
    parser.add_argument("--private", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.kernel and not args.private:
        os.execvp("unshare", ["unshare", "--mount", "--propagation", "private", "--",
                             sys.executable, __file__, *sys.argv[1:], "--private"])
    root = Path(tempfile.mkdtemp(prefix="apfs-allocation-"))
    try:
        image, mount = root / "disk.img", root / "mnt"
        mount.mkdir()
        for case in ("block-zero", "descriptors", "checkpoint-data", "pool", "ring",
                     "live-cib", "live-bitmap", "unowned-pool-block", "future-slot-generation",
                     "active-on-free-list", "aliased-slot-tables", "device-free-count", "queue-block-count", "queue-node-limit", "pool-overlaps-ring"):
            with image.open("xb") as f:
                f.truncate(64 << 20)
            subprocess.run([args.mkfs, "-s", image], check=True)
            make_inconsistent(image, case)
            before = digest(image)
            for command in (["space", "--check-allocation"], ["mkdir", "0755", "/probe"]):
                attempt = subprocess.run([args.cli, *command, image], capture_output=True, text=True)
                if not attempt.returncode or "malformed" not in attempt.stderr.lower():
                    raise AssertionError(f"unexpected CLI result: {attempt.returncode} {attempt.stderr}")
                assert digest(image) == before, "CLI changed the image"
            if args.kernel:
                kernel_attempt(image, mount)
                assert digest(image) == before, "kernel changed the image"
            print(f"{case} rejected, image digest unchanged", flush=True)
            image.unlink()
    except BaseException:
        print(f"Failure evidence retained in {root}", file=sys.stderr)
        raise
    shutil.rmtree(root)


if __name__ == "__main__":
    main()
