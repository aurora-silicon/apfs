#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Time page-cache-cold reads of the synthetic decmpfs oracle files on Linux."""
import argparse
import ctypes
import mmap
import os
from pathlib import Path
import time
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "oracle"))
from compression import content


def measure(path, iterations):
    expected = content(path.name.endswith("inline"))
    result = 0
    page_size = os.sysconf("SC_PAGESIZE")
    residency = (ctypes.c_ubyte * ((len(expected) + page_size - 1) // page_size))()
    libc = ctypes.CDLL(None, use_errno=True)
    libc.mincore.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p]
    with path.open("rb", buffering=0) as file:
        # Warm the backing image's blocks. Evict only this file's decoded pages.
        assert file.read() == expected
        for _ in range(iterations):
            os.posix_fadvise(file.fileno(), 0, 0, os.POSIX_FADV_DONTNEED)
            with mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_COPY) as mapping:
                address = ctypes.addressof(ctypes.c_char.from_buffer(mapping))
                if libc.mincore(address, len(expected), residency) != 0:
                    raise OSError(ctypes.get_errno(), "mincore")
                assert not any(b & 1 for b in residency), "decoded pages still resident"
            begin = time.perf_counter_ns()
            received = os.pread(file.fileno(), len(expected), 0)
            result += time.perf_counter_ns() - begin
            assert received == expected, path
    return len(expected) * iterations * 1e9 / result / (1 << 20)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("mount", type=Path)
    p.add_argument("--iterations", type=int, default=100)
    p.add_argument("--include-zlib-fork", action="store_true")
    args = p.parse_args()
    names = ["zlib-inline", "lzvn-inline", "lzvn-fork"]
    if args.include_zlib_fork:
        names.append("zlib-fork")
    for name in names:
        rate = measure(args.mount / "kernel-roundtrip" / "compressed" / name, args.iterations)
        print(f"{name} {rate:.2f} MiB/s", flush=True)
