#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Set space policies on a new copy of the two-volume APFS test fixture."""
import argparse
import errno
import fcntl
import importlib.util
import os
from pathlib import Path
import stat
import struct

from treecheck import Image, fletcher64, omap_lookup, tree_shape


def copy_image(source, output):
    with source.open("rb") as src:
        if not stat.S_ISREG(os.fstat(src.fileno()).st_mode):
            raise ValueError("expected a regular fixture image")
        with output.open("xb") as dest:
            try:
                fcntl.ioctl(dest.fileno(), 0x40049409, src.fileno())  # Linux FICLONE
                return
            except OSError as error:
                if error.errno not in (errno.ENOTTY, errno.EINVAL, errno.EOPNOTSUPP, errno.EXDEV):
                    raise
            while chunk := src.read(1 << 20):
                if chunk.count(0) == len(chunk):
                    dest.seek(len(chunk), os.SEEK_CUR)
                else:
                    dest.write(chunk)
            dest.truncate()


def qword(block, offset):
    return struct.unpack_from("<Q", block, offset)[0]


def configure(image_path, policy):
    spec = importlib.util.spec_from_file_location("fixed_tables", Path(__file__).with_name("fixed-tables.py"))
    fixed_tables = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fixed_tables)
    image = Image(image_path)
    try:
        nx = image.nx
        root = qword(image.checked(qword(nx, 160)), 48)
        shape = tree_shape(image.checked(root))
        sm_addr = fixed_tables.checkpoint_objects(image)[qword(nx, 152)]
        sm = bytearray(image.checked(sm_addr))
        free = qword(sm, 72)
        volumes = {i: oid for i, oid in enumerate(struct.unpack_from("<100Q", nx, 184)) if oid}
        assert set(volumes) == {0, 2} and free > 256
        assert struct.unpack_from("<QQ", sm, 184) == (0, 0)
        updates = {}
        reserved = charged = 0
        for slot, oid in volumes.items():
            address = omap_lookup(image, root, oid, qword(nx, 16), shape)
            volume = bytearray(image.checked(address))
            old_reserve, old_quota, used = struct.unpack_from("<QQQ", volume, 72)
            assert old_reserve == old_quota == 0
            if policy == "quota":
                reserve, quota = (used + 10, used + 10) if slot == 0 else (96, 0)
            elif policy == "sibling":
                reserve, quota = (0, 0) if slot == 0 else (free + used - 32, 0)
            else:
                reserve, quota = (32, used + 160) if slot == 0 else (48, 0)
            struct.pack_into("<QQ", volume, 72, reserve, quota)
            reserved += reserve
            charged += min(reserve, used)
            updates[address] = volume
        struct.pack_into("<QQ", sm, 184, reserved, charged)
        updates[sm_addr] = sm
    finally:
        image.f.close()
    with image_path.open("r+b") as output:
        for address, block in updates.items():
            struct.pack_into("<Q", block, 0, fletcher64(block[8:]))
            output.seek(address * image.bs)
            output.write(block)
        output.flush()
        os.fsync(output.fileno())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("policy", choices=("quota", "sibling", "bounded"))
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    copy_image(args.source, args.output)
    configure(args.output, args.policy)
