#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Time the metadata path from open through last unlink and final close.

Run on a mounted disposable image. Setup creates the empty files and fsyncs
the parent before each sample. Timing includes a second parent fsync after
all final closes. Both platforms run this file without external dependencies.
"""
import json
import os
import platform
from pathlib import Path
import statistics
import sys
import tempfile
import time

COUNT = 512
SAMPLES = 5


def run(parent):
    results = []
    with tempfile.TemporaryDirectory(dir=parent) as working:
        dirfd = os.open(working, os.O_RDONLY | os.O_DIRECTORY)
        try:
            names = [f"file{i}" for i in range(COUNT)]
            for _ in range(SAMPLES + 1):
                for name in names:
                    os.close(os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=dirfd))
                os.fsync(dirfd)
                start = time.perf_counter_ns()
                for name in names:
                    fd = os.open(name, os.O_RDONLY, dir_fd=dirfd)
                    try:
                        os.unlink(name, dir_fd=dirfd)
                    finally:
                        os.close(fd)
                os.fsync(dirfd)
                results.append(time.perf_counter_ns() - start)
        finally:
            os.close(dirfd)
    results = results[1:]
    return {"os": platform.platform(), "files_per_sample": COUNT,
            "sample_ns": results, "median_files_per_second": round(COUNT * 1e9 / statistics.median(results))}


if __name__ == "__main__":
    print(json.dumps(run(Path(sys.argv[1])), sort_keys=True))
