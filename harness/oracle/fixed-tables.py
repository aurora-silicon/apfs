#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Check reachable object maps and spaceman free queues directly in a raw fixture."""
import argparse
from collections import Counter
from pathlib import Path
import struct

from treecheck import HDR, INFO_LEN, Image, omap_lookup, tree_shape


def field(block, offset, fmt="Q"):
    return struct.unpack_from("<" + fmt, block, offset)[0]


def checkpoint_objects(image):
    nx = image.nx
    base, ring = field(nx, 112), field(nx, 104, "I")
    index, length = struct.unpack_from("<II", nx, 136)
    objects = {}
    for i in range(length - 1):
        block = image.checked(base + (index + i) % ring)
        assert field(block, 24, "I") & 0xffff == 12 and field(block, 16) == field(nx, 16)
        count = field(block, 36, "I")
        assert 40 + count * 40 <= image.bs
        for j in range(count):
            oid, address = struct.unpack_from("<QQ", block, 64 + j * 40)
            assert oid not in objects
            objects[oid] = address
    return objects


def inspect_tree(image, root, subtype, resolve, unique_versions=False):
    seen = set()
    tables = Counter()
    previous = None
    records = blocks = 0
    oldest = None

    def walk(oid, parent_level=None, separator=None):
        nonlocal previous, records, blocks, oldest
        addr = resolve(oid)
        assert addr not in seen, f"duplicate node {addr}"
        seen.add(addr)
        b = image.checked(addr)
        flags, level, count, off, span = struct.unpack_from("<HHIHH", b, 32)
        is_root = parent_level is None
        leaf = level == 0
        assert field(b, 8) == oid and field(b, 28, "I") == subtype
        assert field(b, 24, "I") & 0xffff == (2 if is_root else 3)
        assert flags & 4 and bool(flags & 1) == is_root and bool(flags & 2) == leaf
        assert is_root or (count > 0 and level == parent_level - 1)
        if is_root:
            assert tree_shape(b) == (16, 16 if subtype == 11 else 8)
        key_base, end = HDR + off + span, image.bs - (INFO_LEN if is_root else 0)
        assert count * 4 <= span and key_base <= end
        tables[(level, span)] += 1
        occupied = []
        children = []
        last = None
        for i in range(count):
            ko, vo = struct.unpack_from("<HH", b, HDR + off + i * 4)
            k = key_base + ko
            assert k % 8 == 0 and k + 16 <= end
            key = struct.unpack_from("<QQ", b, k)
            assert last is None or last < key
            if not i and separator is not None:
                assert key == separator
            last = key
            occupied.append((k, k + 16))
            if vo == 0xffff:
                assert leaf and subtype == 9
                value = 1
            else:
                size = 16 if leaf and subtype == 11 else 8
                v = end - vo
                assert key_base <= v and v % 8 == 0 and v + size <= end
                occupied.append((v, v + size))
                value = field(b, v)
            if leaf:
                assert previous is None or previous < key
                if unique_versions and subtype == 11:
                    assert previous is None or previous[0] != key[0], f"obsolete mapping for {key[0]}"
                    flags, size, target = struct.unpack_from("<IIQ", b, v)
                    assert not flags & 1 and size == image.bs
                    obj = image.checked(target)
                    assert struct.unpack_from("<QQ", obj, 8) == key, (key, target)
                previous = key
                records += 1
                if subtype == 9:
                    assert value > 0
                    blocks += value
                    if oldest is None:
                        oldest = key[0]
            else:
                children.append((value, key))
        occupied.sort()
        assert all(a[1] <= c[0] for a, c in zip(occupied, occupied[1:]))
        for child, key in children:
            walk(child, level, key)
        if is_root:
            assert struct.unpack_from("<QQ", b, end + 24) == (records, len(seen))

    walk(root)
    return tables, blocks, oldest or 0


def check(path, expect_split, unique_versions=False):
    image = Image(path)
    try:
        nx = image.nx
        ct = field(image.checked(field(nx, 160)), 48)
        shape = tree_shape(image.checked(ct))
        maps = [ct]
        for oid in struct.unpack_from("<100Q", nx, 184):
            if oid:
                addr = omap_lookup(image, ct, oid, field(nx, 16), shape)
                assert addr is not None
                maps.append(field(image.checked(field(image.checked(addr), 128)), 48))
        split_volume = False
        for root in maps:
            tables, _, _ = inspect_tree(image, root, 11, lambda oid: oid, unique_versions)
            if root != ct and any(level > 0 for level, span in tables):
                split_volume = True
            print(f"omap {root}: levels and TOC bytes {dict(sorted(tables.items()))}")
        if expect_split:
            assert split_volume, "the workload did not split a volume object map"
        ephemeral = checkpoint_objects(image)
        sm = image.checked(ephemeral[field(nx, 152)])
        for i in range(3):
            count, root, oldest = struct.unpack_from("<QQQ", sm, 200 + i * 40)
            if root:
                tables, total, first = inspect_tree(image, root, 9, ephemeral.__getitem__)
                assert (total, first) == (count, oldest)
                print(f"free queue {i}: levels and TOC bytes {dict(sorted(tables.items()))}")
            else:
                assert count == oldest == 0
        print(f"PASS {path.name} fixed tables ({image.bs}-byte blocks)")
    finally:
        image.f.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("images", type=Path, nargs="+")
    parser.add_argument("--expect-split", action="store_true")
    parser.add_argument("--unique-versions", action="store_true",
                        help="require a single live mapping per object on snapshot-free, unsealed fixtures")
    args = parser.parse_args()
    for image_path in args.images:
        check(image_path, args.expect_split, args.unique_versions)
