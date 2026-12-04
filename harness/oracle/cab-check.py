#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Check CAB and CIB identities and compare their COW placement across images."""
import argparse
import runpy
import struct
from pathlib import Path

from treecheck import Image

checkpoint_objects = runpy.run_path(str(Path(__file__).with_name("fixed-tables.py")))["checkpoint_objects"]


def index_groups(path):
    image = Image(path)
    try:
        nx = image.nx
        xid = struct.unpack_from("<Q", nx, 16)[0]
        sm_oid = struct.unpack_from("<Q", nx, 152)[0]
        sm = image.checked(checkpoint_objects(image)[sm_oid])
        per = struct.unpack_from("<I", sm, 44)[0]
        count, groups = struct.unpack_from("<II", sm, 64)
        offset = struct.unpack_from("<I", sm, 80)[0]
        assert 0 < per <= (image.bs - 40) // 8
        assert groups == (count + per - 1) // per
        roots = struct.unpack_from(f"<{groups}Q", sm, offset)
        seen = set(roots)
        assert len(seen) == groups
        result = []
        for group, address in enumerate(roots):
            block = image.checked(address)
            oid, version, kind, subtype, index, length = struct.unpack_from("<QQIIII", block, 8)
            assert (oid, kind, subtype, index) == (address, 0x40000006, 0, group)
            assert 0 < version <= xid and length == min(per, count - group * per)
            children = struct.unpack_from(f"<{length}Q", block, 40)
            child_headers = []
            for i, child in enumerate(children):
                assert child not in seen
                seen.add(child)
                header = struct.unpack_from("<QQIII", image.checked(child), 8)
                assert header[0] == child and 0 < header[1] <= version
                assert header[2:] == (0x40000007, 0, group * per + i)
                child_headers.append((child, header[1]))
            result.append(((address, version), child_headers))
        return xid, result
    finally:
        image.f.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("changed", nargs="+", type=int, help="CAB indices expected to move")
    args = parser.parse_args()
    (old_xid, before), (new_xid, after) = map(index_groups, (args.before, args.after))
    assert old_xid < new_xid
    assert len(before) == len(after)
    if new_xid == old_xid + 1:
        for old, new in zip(before, after):
            if old[0] != new[0]:
                assert old[0][0] != new[0][0], "adjacent checkpoints reused a live CAB"
    moved = {i for i, (a, b) in enumerate(zip(before, after)) if a[0] != b[0]}
    changed = {i for i, (a, b) in enumerate(zip(before, after)) if a[1] != b[1]}
    assert moved == changed == set(args.changed), (moved, changed, args.changed)
    print(f"Verified {len(after)} CAB groups; changed groups {sorted(changed)}")
