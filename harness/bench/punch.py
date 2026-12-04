#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Punch 128 disjoint 16 KiB ranges in a committed 8 MiB file and sync it."""
import argparse
import ctypes
import fcntl
import json
import os
from pathlib import Path
import random
import statistics
import struct
import sys
import tempfile
import time


def measure(root, sync):
    size = 8 << 20
    width = 16 << 10
    data = random.Random(807).randbytes(size)
    offsets = [2 * width * i for i in random.Random(553).sample(range(size // (2 * width)), 128)]
    expected = bytearray(data)
    for at in offsets:
        expected[at:at + width] = bytes(width)
    if sys.platform == "darwin":
        def punch(fd, at):
            fcntl.fcntl(fd, 99, struct.pack("=IIqq", 0, 0, at, width))  # F_PUNCHHOLE
    else:
        falloc = ctypes.CDLL(None, use_errno=True).fallocate
        falloc.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]

        def punch(fd, at):
            if falloc(fd, 3, at, width):
                raise OSError(ctypes.get_errno(), "fallocate")
    samples = []
    with tempfile.TemporaryDirectory(dir=root) as directory:
        for iteration in range(6):
            p = Path(directory) / str(iteration)
            with p.open("x+b", buffering=0) as f:
                fd = f.fileno()
                assert f.write(data) == size
                sync(fd)
                start = time.perf_counter_ns()
                for at in offsets:
                    punch(fd, at)
                sync(fd)
                elapsed = (time.perf_counter_ns() - start) / 1_000_000
                assert os.fstat(fd).st_blocks * 512 == size - len(offsets) * width
                assert os.pread(fd, size, 0) == expected
            if iteration:
                samples.append(elapsed)
            p.unlink()
    print(json.dumps({"batch_ms": samples, "median": statistics.median(samples)}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--fullfsync", action="store_true")
    args = parser.parse_args()
    if args.fullfsync:
        if not hasattr(fcntl, "F_FULLFSYNC"):
            parser.error("F_FULLFSYNC is unavailable on this platform")
        measure(args.directory, lambda fd: fcntl.fcntl(fd, fcntl.F_FULLFSYNC))
    else:
        measure(args.directory, os.fsync)
