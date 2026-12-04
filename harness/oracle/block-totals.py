#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Compare volume lifetime counters to unique live data blocks in a small, snapshot-free fixture."""
from pathlib import Path
import re
import struct
import sys

from treecheck import Image, omap_lookup, tree_shape


def block_totals(path):
    img = Image(path)
    try:
        xid = struct.unpack_from("<Q", img.nx, 16)[0]
        omap = struct.unpack_from("<Q", img.nx, 160)[0]
        volume = struct.unpack_from("<Q", img.nx, 184)[0]
        root = struct.unpack_from("<Q", img.checked(omap), 48)[0]
        vsb = img.checked(omap_lookup(img, root, volume, xid, tree_shape(img.checked(root))))
        return (*struct.unpack_from("<QQ", vsb, 0xE0), img.bs)
    finally:
        img.f.close()


def check(image, dump):
    allocated, freed, block_size = block_totals(image)
    blocks = set()
    for size, start in re.findall(r"^  extent \d+ logical=\d+ len=(\d+) phys=(\d+) ", dump.read_text(), re.M):
        size, start = int(size), int(start)
        if start:
            assert size % block_size == 0
            blocks.update(range(start, start + size // block_size))
    assert allocated - freed == len(blocks), (image, allocated, freed, len(blocks))
    return allocated, freed, len(blocks)


if __name__ == "__main__":
    print("allocated, freed, live:", *check(Path(sys.argv[1]), Path(sys.argv[2])))
