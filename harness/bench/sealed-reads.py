#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Benchmark verified sequential reads on an existing read-only sealed mount."""
import json
import os
from pathlib import Path
import statistics
import sys
import time


def run(mount, names):
    fds = []
    samples = []
    try:
        for name in names:
            path = Path(name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError(f"expected a volume-relative path, got {path}")
            fds.append(os.open(mount / path, os.O_RDONLY))
        expected = sum(os.fstat(fd).st_size for fd in fds)
        for _ in range(6):
            for fd in fds:
                os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
                os.lseek(fd, 0, os.SEEK_SET)
            count = 0
            start = time.perf_counter_ns()
            for fd in fds:
                while data := os.read(fd, 1 << 20):
                    count += len(data)
            samples.append(time.perf_counter_ns() - start)
            assert count == expected
    finally:
        for fd in fds:
            os.close(fd)
    samples = samples[1:]
    print(json.dumps({"bytes_per_pass": expected, "elapsed_ns": samples,
                      "median_MiB_per_second": expected * 1e9 / (1 << 20) / statistics.median(samples)}))


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] or
        ["usr/bin/parl", "usr/bin/vim", "usr/lib/dyld", "bin/ksh", "usr/share/dict/web2"])
