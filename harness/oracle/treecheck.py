#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Read a volume's filesystem tree off an image and check that it is a tree.

A driver that writes a B-tree can produce one that answers most questions
correctly and is still not sorted: a lookup descends and finds what it wants,
while a walk — which is what reading a directory is — starts where the
separators say a run starts and never reaches what was filed before that.
Twenty-three files out of eight thousand went missing exactly that way, and
nothing above the tree could see it.

So this looks at the tree itself:

  * every key in the whole tree, in the order a walk visits them, is greater
    than the one before it
  * a separator in an index node is the first key of the child below it
  * every child named is reachable and claims the level below its parent
  * no node below the root is empty, which macOS reads as a damaged node
  * the counts the root records match what walking the tree finds

It reads the image directly. Nothing here goes through the driver, which is
the point: the driver is what is being checked.
"""
import struct
import sys

MODULUS = 0xFFFFFFFF
OBJ_TYPE_MASK = 0xFFFF
BTNODE_ROOT, BTNODE_LEAF, BTNODE_FIXED = 1, 2, 4
INFO_LEN = 40
HDR = 56


def fletcher64(body):
    n = len(body) // 4
    vals = struct.unpack_from(f"<{n}I", body)
    s1 = sum(vals) % MODULUS
    s2 = sum((n - i) * v for i, v in enumerate(vals)) % MODULUS
    low = MODULUS - ((s1 + s2) % MODULUS)
    high = MODULUS - ((s1 + low) % MODULUS)
    return (high << 32) | low


class Image:
    def __init__(self, path):
        self.f = open(path, "rb")
        head = self.read_raw(0, 4096)
        self.bs = struct.unpack_from("<I", head, 36)[0]
        self.nx = self.newest_checkpoint(head)

    def read_raw(self, block, size):
        self.f.seek(block * size)
        return self.f.read(size)

    def block(self, n):
        self.f.seek(n * self.bs)
        b = self.f.read(self.bs)
        if len(b) != self.bs:
            raise SystemExit(f"block {n} is off the end of the image")
        return b

    def checked(self, n):
        b = self.block(n)
        if fletcher64(b[8:]) != struct.unpack_from("<Q", b, 0)[0]:
            raise SystemExit(f"block {n} does not checksum")
        return b

    def newest_checkpoint(self, head):
        ndesc = struct.unpack_from("<I", head, 104)[0] & 0x7FFFFFFF
        base = struct.unpack_from("<Q", head, 112)[0]
        best = None
        for i in range(ndesc):
            b = self.block(base + i)
            if struct.unpack_from("<I", b, 24)[0] & OBJ_TYPE_MASK != 1:
                continue
            if struct.unpack_from("<I", b, 32)[0] != 0x4253584E:
                continue
            if fletcher64(b[8:]) != struct.unpack_from("<Q", b, 0)[0]:
                continue
            xid = struct.unpack_from("<Q", b, 16)[0]
            if best is None or xid > best[0]:
                best = (xid, b)
        if best is None:
            raise SystemExit("no valid checkpoint")
        return best[1]


def tree_shape(root_blk):
    """The key and value sizes a tree records, which only its root carries."""
    at = len(root_blk) - INFO_LEN
    return struct.unpack_from("<II", root_blk, at + 8)


def node_entries(blk, ksize=0, vsize=0):
    """(level, is_leaf, [(key, value)]) of a node, keys and values as bytes.

    A fixed-layout node does not say how long its records are; the tree says,
    once, in its root. So the sizes come from the caller — reading them out of
    every node finds the tree's description where a non-root node keeps
    records.
    """
    flags, level = struct.unpack_from("<HH", blk, 32)
    nkeys = struct.unpack_from("<I", blk, 36)[0]
    toc_off, toc_len = struct.unpack_from("<HH", blk, 40)
    fixed = bool(flags & BTNODE_FIXED)
    is_leaf = bool(flags & BTNODE_LEAF)
    keys_at = HDR + toc_off + toc_len
    vals_at = len(blk) - (INFO_LEN if flags & BTNODE_ROOT else 0)
    out = []
    for i in range(nkeys):
        e = HDR + toc_off + i * (4 if fixed else 8)
        if fixed:
            ko, vo = struct.unpack_from("<HH", blk, e)
            klen = ksize
            vlen = vsize if is_leaf else 8
        else:
            ko, klen, vo, vlen = struct.unpack_from("<HHHH", blk, e)
            if not is_leaf:
                vlen = 8
        key = blk[keys_at + ko:keys_at + ko + klen]
        val = b"" if vo == 0xFFFF else blk[vals_at - vo:vals_at - vo + vlen]
        out.append((key, val))
    return level, is_leaf, out


def fs_order(key, hashed):
    """What the tree sorts a filesystem key by."""
    head = struct.unpack_from("<Q", key, 0)[0]
    oid = head & 0x0FFFFFFFFFFFFFFF
    ty = head >> 60
    if ty == 9 and hashed and len(key) >= 12:          # a directory entry
        word = struct.unpack_from("<I", key, 8)[0]
        nlen = word & 0x3FF
        return (oid, ty, word >> 10, key[12:12 + max(0, nlen - 1)])
    if ty in (4, 9, 11) and len(key) >= 10:            # named: attribute, name
        nlen = struct.unpack_from("<H", key, 8)[0]
        return (oid, ty, 0, key[10:10 + max(0, nlen - 1)])
    if ty in (2, 5, 8) and len(key) >= 16:             # by a number after it
        return (oid, ty, struct.unpack_from("<Q", key, 8)[0], b"")
    return (oid, ty, 0, b"")


def omap_lookup(img, tree, oid, xid, shape=None):
    at = tree
    if shape is None:
        shape = tree_shape(img.checked(tree))
    for _ in range(16):
        blk = img.checked(at)
        level, is_leaf, entries = node_entries(blk, *shape)
        best = None
        for k, v in entries:
            koid, kxid = struct.unpack_from("<QQ", k, 0)
            if (koid, kxid) <= (oid, xid):
                best = (k, v)
            else:
                break
        if best is None:
            return None
        k, v = best
        if is_leaf:
            if struct.unpack_from("<Q", k, 0)[0] != oid:
                return None
            return struct.unpack_from("<Q", v, 8)[0]
        at = struct.unpack_from("<Q", v, 0)[0]
    raise SystemExit("object map is deeper than any tree should be")


def check(path, volume=0):
    img = Image(path)
    nx = img.nx
    xid = struct.unpack_from("<Q", nx, 16)[0]
    omap_hdr = struct.unpack_from("<Q", nx, 160)[0]
    fs_oid = struct.unpack_from("<Q", nx, 184 + 8 * volume)[0]
    ctree = struct.unpack_from("<Q", img.checked(omap_hdr), 48)[0]
    cshape = tree_shape(img.checked(ctree))
    vsb_at = omap_lookup(img, ctree, fs_oid, xid, cshape)
    if vsb_at is None:
        raise SystemExit("the container's map does not name the volume")
    vsb = img.checked(vsb_at)
    incompat = struct.unpack_from("<Q", vsb, 56)[0]
    hashed = bool(incompat & 0x9)
    vomap_hdr = struct.unpack_from("<Q", vsb, 128)[0]
    root_oid = struct.unpack_from("<Q", vsb, 136)[0]
    vtree = struct.unpack_from("<Q", img.checked(vomap_hdr), 48)[0]
    vshape = tree_shape(img.checked(vtree))

    bad = []
    seen = set()
    walked = []

    def visit(oid, expect_level, expect_first):
        at = omap_lookup(img, vtree, oid, xid, vshape)
        if at is None:
            bad.append(f"node {oid} is not in the volume's map")
            return
        if at in seen:
            bad.append(f"block {at} is reached twice")
            return
        seen.add(at)
        blk = img.checked(at)
        level, is_leaf, entries = node_entries(blk)
        if not entries and expect_level is not None:
            bad.append(f"node {oid} at block {at} holds nothing")
        if expect_level is not None and level != expect_level:
            bad.append(f"node {oid} says level {level}, parent says "
                       f"{expect_level}")
        if entries and expect_first is not None:
            first = fs_order(entries[0][0], hashed)
            if first != expect_first:
                bad.append(f"node {oid} starts at {first[:3]}, the separator "
                           f"above it says {expect_first[:3]}")
        if is_leaf:
            for k, _ in entries:
                walked.append(fs_order(k, hashed))
            return
        for k, v in entries:
            child = struct.unpack_from("<Q", v, 0)[0]
            visit(child, level - 1, fs_order(k, hashed))

    visit(root_oid, None, None)

    for i in range(1, len(walked)):
        if walked[i] <= walked[i - 1]:
            bad.append(f"out of order at {i}: {walked[i - 1][:3]} then "
                       f"{walked[i][:3]}")
            if len([b for b in bad if 'out of order' in b]) > 5:
                break

    # What the root says about the whole tree. fsck reads these back and
    # compares them with the same walk, so a stale count is a failed check
    # even when every record is where it belongs.
    root_blk = img.checked(omap_lookup(img, vtree, root_oid, xid, vshape))
    at = len(root_blk) - INFO_LEN
    key_count, node_count = struct.unpack_from("<QQ", root_blk, at + 24)
    if key_count != len(walked):
        bad.append(f"the root says {key_count} records, the walk found "
                   f"{len(walked)}")
    if node_count != len(seen):
        bad.append(f"the root says {node_count} nodes, the walk found "
                   f"{len(seen)}")

    drecs = sum(1 for w in walked if w[1] == 9)
    print(f"records {len(walked)}  directory entries {drecs}  "
          f"nodes {len(seen)}")
    for line in bad[:15]:
        print("  " + line)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.setrecursionlimit(10000)
    sys.exit(check(sys.argv[1], int(sys.argv[2]) if len(sys.argv) > 2 else 0))
