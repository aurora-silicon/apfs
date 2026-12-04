#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""The transaction identifier of the newest checkpoint in a container.

Which checkpoint a container is on is the one fact that says whether anything
was published. A structural check can pass on a volume nothing was written to,
so a write harness that does not look at this cannot tell "it worked" from "it
did nothing".
"""
import struct
import sys

MODULUS = 0xFFFFFFFF


def fletcher64(body: bytes) -> int:
    n = len(body) // 4
    vals = struct.unpack_from(f"<{n}I", body)
    sum1 = sum(vals) % MODULUS
    sum2 = sum((n - i) * v for i, v in enumerate(vals)) % MODULUS
    low = MODULUS - ((sum1 + sum2) % MODULUS)
    high = MODULUS - ((sum1 + low) % MODULUS)
    return (high << 32) | low


def newest(path: str) -> tuple:
    """(xid, block size, descriptor index, descriptor length)."""
    with open(path, "rb") as f:
        head = f.read(4096)
        bs = struct.unpack_from("<I", head, 36)[0]
        ndesc = struct.unpack_from("<I", head, 104)[0] & 0x7FFFFFFF
        base = struct.unpack_from("<Q", head, 112)[0]
        best = None
        for i in range(ndesc):
            f.seek((base + i) * bs)
            blk = f.read(bs)
            if len(blk) < 64:
                continue
            # A superblock, and one whose checksum still holds.
            if struct.unpack_from("<I", blk, 24)[0] & 0xFFFF != 1:
                continue
            if struct.unpack_from("<I", blk, 32)[0] != 0x4253584E:
                continue
            if fletcher64(blk[8:]) != struct.unpack_from("<Q", blk, 0)[0]:
                continue
            xid = struct.unpack_from("<Q", blk, 16)[0]
            if best is None or xid > best[0]:
                best = (
                    xid,
                    bs,
                    struct.unpack_from("<I", blk, 136)[0],
                    struct.unpack_from("<I", blk, 140)[0],
                )
    if best is None:
        raise SystemExit("no valid checkpoint")
    return best


if __name__ == "__main__":
    xid, bs, index, length = newest(sys.argv[1])
    if "--all" in sys.argv:
        print(f"xid={xid} block_size={bs} desc_index={index} desc_len={length}")
    else:
        print(xid)
