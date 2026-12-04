#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise concurrent fsync and mmap writeback on disjoint stripes of one file."""
from concurrent.futures import ThreadPoolExecutor
import fcntl
import mmap
import os
from pathlib import Path
import sys
from threading import Barrier


STRIPES = 4
STRIPE_BYTES = 1 << 20
ROUNDS = 16
SIZE = STRIPES * STRIPE_BYTES + 137


def stripe(index, generation):
    # Leave a partial filesystem block on both ends of each updated stripe.
    return bytes([11 * index + generation + 1]) * (STRIPE_BYTES - 60)


def write(root):
    path = root / "batched"
    with path.open("xb", buffering=0) as f:
        if f.write(bytes([211]) * SIZE) != SIZE:
            raise OSError("short initial write")
        f.flush()
        os.fsync(f.fileno())
    with path.open("rb") as src, (root / "batched-clone").open("xb") as clone:
        fcntl.ioctl(clone.fileno(), 0x40049409, src.fileno())
        os.fsync(clone.fileno())

    barrier = Barrier(STRIPES, timeout=60)

    def worker(index):
        start = index * STRIPE_BYTES + 31
        with path.open("r+b", buffering=0) as f, mmap.mmap(f.fileno(), SIZE) as pages:
            for generation in range(ROUNDS):
                payload = stripe(index, generation)
                if (generation + index) % 2:
                    pages[start:start + len(payload)] = payload
                elif os.pwrite(f.fileno(), payload, start) != len(payload):
                    raise OSError("short striped overwrite")
                barrier.wait()
                f.flush()
                os.fsync(f.fileno())

    with ThreadPoolExecutor(STRIPES) as pool:
        list(pool.map(worker, range(STRIPES)))


def verify(root):
    expected = bytearray([211]) * SIZE
    assert (root / "batched-clone").read_bytes() == expected
    for i in range(STRIPES):
        start = i * STRIPE_BYTES + 31
        payload = stripe(i, ROUNDS - 1)
        expected[start:start + len(payload)] = payload
    assert (root / "batched").read_bytes() == expected


if __name__ == "__main__":
    {"write": write, "verify": verify}[sys.argv[1]](Path(sys.argv[2]))
