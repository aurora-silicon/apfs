#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Print the records of a volume's trees, straight off the image.

The driver's own view of a tree is the thing under test, so this reads the
blocks and decodes them the way the format says, with nothing of the driver
in between. `fs` is the filesystem tree; `ext` is the tree that counts how
many files each run of blocks belongs to.
"""
import struct
import sys

from treecheck import Image, node_entries, omap_lookup, tree_shape

TYPES = {1: "snap", 2: "extent", 3: "inode", 4: "xattr", 5: "sibling",
         6: "dstream", 7: "crypto", 8: "fileext", 9: "drec", 10: "dirstats",
         11: "snapname", 12: "sibmap"}


def volume(img, which=0):
    nx = img.nx
    xid = struct.unpack_from("<Q", nx, 16)[0]
    omap_hdr = struct.unpack_from("<Q", nx, 160)[0]
    fs_oid = struct.unpack_from("<Q", nx, 184 + 8 * which)[0]
    ctree = struct.unpack_from("<Q", img.checked(omap_hdr), 48)[0]
    at = omap_lookup(img, ctree, fs_oid, xid, tree_shape(img.checked(ctree)))
    return struct.unpack_from("<Q", nx, 16)[0], img.checked(at)


def walk_virtual(img, vtree, vshape, oid, xid, out):
    at = omap_lookup(img, vtree, oid, xid, vshape)
    blk = img.checked(at)
    level, is_leaf, entries = node_entries(blk)
    for k, v in entries:
        if is_leaf:
            out.append((k, v))
        else:
            walk_virtual(img, vtree, vshape, struct.unpack_from("<Q", v, 0)[0],
                         xid, out)


def walk_physical(img, root, out, shape=None):
    blk = img.checked(root)
    if shape is None:
        shape = tree_shape(blk)
    level, is_leaf, entries = node_entries(blk, *shape)
    for k, v in entries:
        if is_leaf:
            out.append((k, v))
        else:
            walk_physical(img, struct.unpack_from("<Q", v, 0)[0], out, shape)


def main(path, which="fs", vol=0):
    img = Image(path)
    xid, vsb = volume(img, int(vol))
    if which == "ext":
        root = struct.unpack_from("<Q", vsb, 144)[0]
        if not root:
            print("no extent reference tree")
            return 0
        out = []
        walk_physical(img, root, out)
        for k, v in out:
            head = struct.unpack_from("<Q", k, 0)[0]
            length, owner = struct.unpack_from("<QQ", v, 0)
            refcnt = struct.unpack_from("<I", v, 16)[0]
            print(f"phys {head & 0x0FFFFFFFFFFFFFFF:<10} "
                  f"len {length & 0x0FFFFFFFFFFFFFFF:<10} "
                  f"kind {length >> 60} owner {owner:<6} refcnt {refcnt}")
        return 0

    vomap_hdr = struct.unpack_from("<Q", vsb, 128)[0]
    root_oid = struct.unpack_from("<Q", vsb, 136)[0]
    vtree = struct.unpack_from("<Q", img.checked(vomap_hdr), 48)[0]
    out = []
    walk_virtual(img, vtree, tree_shape(img.checked(vtree)), root_oid, xid, out)
    for k, v in out:
        head = struct.unpack_from("<Q", k, 0)[0]
        oid, ty = head & 0x0FFFFFFFFFFFFFFF, head >> 60
        name = TYPES.get(ty, str(ty))
        extra = ""
        if ty == 9 and len(k) >= 12:
            word = struct.unpack_from("<I", k, 8)[0]
            extra = " " + k[12:12 + (word & 0x3FF) - 1].decode("utf8", "replace")
        elif ty == 4 and len(k) >= 10:
            nlen = struct.unpack_from("<H", k, 8)[0]
            extra = " " + k[10:10 + nlen - 1].decode("utf8", "replace")
        elif ty == 8 and len(k) >= 16:
            off = struct.unpack_from("<Q", k, 8)[0]
            length, phys = struct.unpack_from("<QQ", v, 0)[:2]
            extra = (f" at {off} len {length & 0x0FFFFFFFFFFFFFFF} "
                     f"phys {phys}")
        elif ty == 6 and len(v) >= 4:
            extra = f" refcnt {struct.unpack_from('<I', v, 0)[0]}"
        elif ty == 3 and len(v) >= 92:
            parent, private = struct.unpack_from("<QQ", v, 0)
            nlink = struct.unpack_from("<I", v, 56)[0]
            mode = struct.unpack_from("<H", v, 80)[0]
            extra = (f" parent {parent} stream {private} nlink {nlink} "
                     f"mode {mode:o}")
        print(f"{oid:<8} {name:<9}{extra}")
    return 0


if __name__ == "__main__":
    sys.setrecursionlimit(10000)
    sys.exit(main(*sys.argv[1:]))
