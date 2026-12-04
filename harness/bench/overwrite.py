#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Time buffered overwrites of a committed file, through fsync, on a mounted volume."""

import argparse
import fcntl
import json
import os
from pathlib import Path
import random
import statistics
import tempfile
import time


def measure(directory, sync=os.fsync):
    size = 8 << 20
    block = 4096
    offsets = [n * block for n in random.Random(415).sample(range(size // block), 256)]
    samples = {"sequential_MiB_s": [], "random_4KiB_MiB_s": []}
    with tempfile.TemporaryDirectory(dir=directory) as tmp:
        path = Path(tmp) / "data"
        original = random.Random(569).randbytes(size)
        with path.open("x+b", buffering=0) as f:
            fd = f.fileno()
            if f.write(original) != size:
                raise OSError("short initial write")
            sync(fd)
            for i in range(5):
                payload = original[i + 1:] + original[:i + 1]
                start = time.perf_counter()
                if os.pwrite(fd, payload, 0) != size:
                    raise OSError("short sequential overwrite")
                sync(fd)
                samples["sequential_MiB_s"].append(size / (1 << 20) / (time.perf_counter() - start))

                patch = bytes([i + 1]) * block
                start = time.perf_counter()
                for offset in offsets:
                    if os.pwrite(fd, patch, offset) != block:
                        raise OSError("short random overwrite")
                sync(fd)
                samples["random_4KiB_MiB_s"].append(len(offsets) * block / (1 << 20) /
                                                   (time.perf_counter() - start))
                expected = bytearray(payload)
                for offset in offsets:
                    expected[offset:offset + block] = patch
                if path.read_bytes() != expected:
                    raise ValueError("overwrite content differs after fsync")
    print(json.dumps({"samples": samples, "median": {k: statistics.median(v)
                                                      for k, v in samples.items()}}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory")
    parser.add_argument("--fullfsync", action="store_true", help="request a device cache flush on macOS")
    args = parser.parse_args()
    if args.fullfsync:
        if not hasattr(fcntl, "F_FULLFSYNC"):
            parser.error("F_FULLFSYNC is unavailable on this platform")
        measure(args.directory, lambda fd: fcntl.fcntl(fd, fcntl.F_FULLFSYNC))
    else:
        measure(args.directory)
