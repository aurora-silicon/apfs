#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Damage an APFS image in ways the checksum will not catch.

A filesystem in the kernel reads structures written by whoever handed it the
device. Anything it believes without checking — a length, an offset, a count —
is a way to read outside the block it came from, and in the kernel that is not
a wrong answer, it is a fault or worse.

The checksum over each object catches a bit flip in transit, which is what it
is for; it catches nothing at all about an attacker, who recomputes it. So the
damage here is done *inside* the structure and then sealed again, which is the
case the code's own bounds checks are the only defence against.
"""
import json
import os
import random
import struct
import sys

MODULUS = 0xFFFFFFFF


def fletcher64(body: bytes) -> int:
    """The checksum over an object, without the loop.

    Running the recurrence a word at a time in Python is a quarter of a
    million operations per block, and finding the objects in a gigabyte means
    doing it for every block on the device. The two running sums have closed
    forms — the first is the sum of the words, the second is each word
    weighted by how many words follow it — so both come out of one pass that
    stays inside the interpreter's own loops.
    """
    n = len(body) // 4
    vals = struct.unpack_from(f"<{n}I", body)
    sum1 = sum(vals) % MODULUS
    sum2 = sum((n - i) * v for i, v in enumerate(vals)) % MODULUS
    low = MODULUS - ((sum1 + sum2) % MODULUS)
    high = MODULUS - ((sum1 + low) % MODULUS)
    return (high << 32) | low


def seal(block: bytearray) -> None:
    block[0:8] = fletcher64(bytes(block[8:])).to_bytes(8, "little")


def is_object(block: bytes) -> bool:
    """Whether a block looks like a checksummed object rather than file data."""
    return len(block) >= 32 and fletcher64(block[8:]) == int.from_bytes(
        block[:8], "little"
    )


def object_blocks(path: str, bs: int, limit: int) -> list:
    """Where the objects are, so the damage lands on structure.

    Kept beside the image once found: the scan reads the whole device, and
    doing it again for every round would be most of the run.
    """
    cache = f"/var/tmp/apfs-objects-{os.path.basename(path)}.json"
    try:
        with open(cache) as f:
            saved = json.load(f)
        if saved.get("size") == os.path.getsize(path):
            return saved["blocks"]
    except (OSError, ValueError, KeyError):
        pass

    found = []
    with open(path, "rb") as f:
        size = f.seek(0, 2)
        f.seek(0)
        for n in range(size // bs):
            block = f.read(bs)
            if len(block) < bs:
                break
            if is_object(block):
                found.append(n)
                if len(found) >= limit:
                    break
    try:
        with open(cache, "w") as f:
            json.dump({"size": os.path.getsize(path), "blocks": found}, f)
    except OSError:
        pass
    return found


# The fields worth lying about: a B-tree node's counts and its table of
# contents, which is what every offset inside the node is measured from.
NODE_FIELDS = [
    ("nkeys", 36, 4),
    ("table_space.off", 40, 2),
    ("table_space.len", 42, 2),
    ("free_space.off", 44, 2),
    ("free_space.len", 46, 2),
]

WILD = [0, 1, 0xFF, 0x7FFF, 0xFFFF, 0xFFFFFFFF, 0x8000, 0x1000, 0xFFFE]


def damage(block: bytearray, rng: random.Random) -> str:
    """One lie, told convincingly."""
    kind = rng.randrange(4)
    if kind == 0:
        name, off, width = rng.choice(NODE_FIELDS)
        v = rng.choice(WILD) & ((1 << (width * 8)) - 1)
        block[off:off + width] = v.to_bytes(width, "little")
        return f"{name}={v:#x}"
    if kind == 1:
        # An entry in the table of contents: where a key or value is, and how
        # long. Everything the node hands out is read through these.
        toff = struct.unpack_from("<H", block, 40)[0]
        at = 56 + toff + rng.randrange(0, 64) * 2
        if at + 2 > len(block):
            at = 56 + toff
        v = rng.choice(WILD) & 0xFFFF
        block[at:at + 2] = v.to_bytes(2, "little")
        return f"toc[{at}]={v:#x}"
    if kind == 2:
        # A record's own contents: a name length, an extent length, the number
        # of extended fields on an inode.
        at = rng.randrange(56, len(block) - 8)
        block[at:at + 8] = rng.choice(WILD).to_bytes(8, "little")
        return f"record[{at}]"
    # And plain noise inside the object, which the checksum would have caught.
    at = rng.randrange(32, len(block) - 4)
    block[at] ^= 1 << rng.randrange(8)
    return f"flip[{at}]"


def main() -> int:
    src, dst, seed, count = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
    rng = random.Random(seed)
    with open(src, "rb") as f:
        bs = struct.unpack_from("<I", f.read(4096), 36)[0]
    blocks = object_blocks(src, bs, 4000)
    if not blocks:
        print("no objects found", file=sys.stderr)
        return 1

    with open(src, "rb") as f, open(dst, "wb") as g:
        while chunk := f.read(1 << 20):
            g.write(chunk)

    notes = []
    with open(dst, "r+b") as f:
        for _ in range(count):
            n = rng.choice(blocks)
            f.seek(n * bs)
            block = bytearray(f.read(bs))
            notes.append(f"{n}:{damage(block, rng)}")
            seal(block)
            f.seek(n * bs)
            f.write(block)
    print(" ".join(notes))
    return 0


if __name__ == "__main__":
    sys.exit(main())
