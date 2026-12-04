#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Time removal of empty directories and publication of the parent update."""
import os
from pathlib import Path
import sys
import tempfile
import time


def benchmark(mount):
    if not mount.is_mount():
        raise SystemExit("expected a disposable mounted volume")
    names = [f"dir-{i:04d}" for i in range(1000)]
    for trial in range(1, 6):
        with tempfile.TemporaryDirectory(dir=mount) as directory:
            parent = os.open(directory, os.O_DIRECTORY)
            try:
                for name in names:
                    os.mkdir(name, dir_fd=parent)
                os.fsync(parent)
                start = time.perf_counter_ns()
                for name in names:
                    os.rmdir(name, dir_fd=parent)
                os.fsync(parent)
                elapsed = time.perf_counter_ns() - start
                assert os.listdir(parent) == []
            finally:
                os.close(parent)
        print(f"rmdir+dir-fsync {sys.platform} pass={trial} directories={len(names)} ns={elapsed}")


if __name__ == "__main__":
    benchmark(Path(sys.argv[1]))
