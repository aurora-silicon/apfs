#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Overwrite a committed APFS clone and sync it; verify the clone and its source."""
import argparse
import ctypes
import fcntl
import json
import os
from pathlib import Path
import random
import statistics
import sys
import tempfile
import time


def clone(src, dst):
    if sys.platform == "darwin":
        libc = ctypes.CDLL(None, use_errno=True)
        if libc.clonefile(os.fsencode(src), os.fsencode(dst), 0):
            raise OSError(ctypes.get_errno(), "clonefile")
    else:
        with src.open("rb") as a, dst.open("xb") as b:
            fcntl.ioctl(b.fileno(), 0x40049409, a.fileno())


def measure(root, sync=os.fsync):
    size = 8 << 20
    bs = 4096
    original = random.Random(839).randbytes(size)
    patch = original[::-1]
    offsets = [bs * i + 13 for i in random.Random(843).sample(range(size // bs - 1), 256)]
    samples = {"full_MiB_s": [], "partial_ms": []}
    with tempfile.TemporaryDirectory(dir=root) as directory:
        src, dst = (Path(directory) / name for name in ("src", "dst"))
        with src.open("xb", buffering=0) as f:
            assert f.write(original) == size
            sync(f.fileno())
        for iteration in range(6):
            for workload in ("full_MiB_s", "partial_ms"):
                clone(src, dst)
                expected = bytearray(original)
                with dst.open("r+b", buffering=0) as f:
                    fd = f.fileno()
                    sync(fd)
                    start = time.perf_counter()
                    if workload == "full_MiB_s":
                        assert os.pwrite(fd, patch, 0) == size
                    else:
                        for off in offsets:
                            assert os.pwrite(fd, b"changed", off) == 7
                    sync(fd)
                    elapsed = time.perf_counter() - start
                if workload == "full_MiB_s":
                    expected[:] = patch
                    value = size / (1 << 20) / elapsed
                else:
                    for off in offsets:
                        expected[off:off + 7] = b"changed"
                    value = elapsed * 1000
                if iteration:
                    samples[workload].append(value)
                assert src.read_bytes() == original and dst.read_bytes() == expected
                dst.unlink()
    print(json.dumps({"samples": samples, "median": {k: statistics.median(v) for k, v in samples.items()}}))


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
        measure(args.directory)
