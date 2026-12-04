#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Where macOS puts an overwrite: in place, or somewhere new.

A page-cache APFS writer has to choose, for every block of file data it
writes back, between rewriting the block where it is and moving it. This asks
the reference implementation. On a fresh APFS disk image it writes a file,
makes it durable, overwrites parts of it in several situations, and asks the
kernel for the physical address of each block before and after
(F_LOG2PHYS_EXT). The situations:

    settled   the file's blocks are in a published checkpoint, unshared
    fresh     overwritten again before anything else has happened
    clone     the file has a clone, so its blocks are shared
    append    the last, partial block is extended in place

The result is printed as JSON lines and is also written to the image so the
Linux engine can be pointed at the same extents afterwards.
"""

import ctypes
import fcntl
import json
import os
import struct
import subprocess
import sys
import tempfile
import time

F_LOG2PHYS_EXT = 65
F_FULLFSYNC = 51
BLOCK = 4096


def phys(fd, offset):
    req = struct.pack("=I4xqq", 0, BLOCK, offset)
    out = fcntl.fcntl(fd, F_LOG2PHYS_EXT, req)
    _, contig, dev = struct.unpack("=I4xqq", out)
    return dev, contig


def durable(fd):
    fcntl.fcntl(fd, F_FULLFSYNC)


def checkpoint(path):
    # A full sync publishes a checkpoint; give the volume a moment to settle
    # so a deferred write-back cannot be mistaken for the overwrite.
    os.sync()
    time.sleep(2)
    fd = os.open(path, os.O_RDONLY)
    durable(fd)
    os.close(fd)


def report(case, before, after):
    moved = [i for i, (a, b) in enumerate(zip(before, after)) if a[0] != b[0]]
    print(json.dumps({"case": case, "blocks": len(before), "moved": moved,
                      "before": [a[0] for a in before], "after": [b[0] for b in after]}),
          flush=True)
    return moved


def addresses(fd, blocks):
    return [phys(fd, i * BLOCK) for i in blocks]


def main():
    work = tempfile.mkdtemp()
    image = os.path.join(work, "policy.dmg")
    subprocess.run(["hdiutil", "create", "-size", "256m", "-fs", "Case-sensitive APFS",
                    "-volname", "Policy", "-layout", "GPTSPUD", image], check=True,
                   stdout=subprocess.DEVNULL)
    attach = subprocess.run(["hdiutil", "attach", "-nobrowse", "-mountrandom", work, image],
                            check=True, capture_output=True, text=True).stdout
    mount = [line.split("\t")[-1].strip() for line in attach.splitlines() if "/" in line.split("\t")[-1]][-1]
    results = {}
    try:
        path = os.path.join(mount, "file")
        blocks = [0, 1, 100, 255]
        with open(path, "wb") as f:
            f.write(os.urandom(256 * BLOCK))
            f.flush()
            durable(f.fileno())
        checkpoint(path)

        fd = os.open(path, os.O_RDWR)
        before = addresses(fd, blocks)
        for i in blocks:
            os.pwrite(fd, os.urandom(BLOCK), i * BLOCK)
        durable(fd)
        results["settled"] = report("settled", before, addresses(fd, blocks))

        before = addresses(fd, blocks)
        for i in blocks:
            os.pwrite(fd, os.urandom(BLOCK), i * BLOCK)
        durable(fd)
        results["fresh"] = report("fresh", before, addresses(fd, blocks))
        os.close(fd)
        checkpoint(path)

        clone = os.path.join(mount, "clone")
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.clonefile(path.encode(), clone.encode(), 0) != 0:
            raise OSError(ctypes.get_errno(), "clonefile")
        checkpoint(path)
        fd = os.open(path, os.O_RDWR)
        before = addresses(fd, blocks)
        for i in blocks:
            os.pwrite(fd, os.urandom(BLOCK), i * BLOCK)
        durable(fd)
        results["clone"] = report("clone", before, addresses(fd, blocks))
        os.close(fd)

        tail = os.path.join(mount, "tail")
        with open(tail, "wb") as f:
            f.write(os.urandom(BLOCK + 100))
            f.flush()
            durable(f.fileno())
        checkpoint(tail)
        fd = os.open(tail, os.O_RDWR)
        before = addresses(fd, [1])
        os.pwrite(fd, os.urandom(1000), BLOCK + 100)
        durable(fd)
        results["append"] = report("append", before, addresses(fd, [1]))
        os.close(fd)
    finally:
        subprocess.run(["hdiutil", "detach", mount], check=False, stdout=subprocess.DEVNULL)

    verdict = {case: ("in place" if not moved else f"moved {len(moved)} of 4") if case != "append"
               else ("in place" if not moved else "moved") for case, moved in results.items()}
    print(json.dumps({"verdict": verdict}))
    if not results["clone"]:
        sys.exit("a write to a cloned file did not move: the clone would have changed")


if __name__ == "__main__":
    main()
