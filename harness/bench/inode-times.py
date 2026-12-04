#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Set file timestamps through open descriptors and sync the metadata to disk."""
import argparse
from contextlib import ExitStack
import fcntl
import json
import os
from pathlib import Path
import statistics
import tempfile
import time


def measure(root, sync):
    samples = {"update_us_per_file": [], "update_and_sync_ms": []}
    with tempfile.TemporaryDirectory(dir=root) as tmp, ExitStack() as stack:
        files = [stack.enter_context((Path(tmp) / str(i)).open("x+b", buffering=0)).fileno()
                 for i in range(64)]
        for fd in files:
            sync(fd)
        for generation in range(7):
            stamps = [(2_200_000_000 + i) * 1_000_000_000 + generation + 1 for i in range(len(files))]
            start = time.perf_counter_ns()
            for fd, ns in zip(files, stamps):
                os.utime(fd, ns=(ns - 1, ns))
            set_done = time.perf_counter_ns()
            for fd in files:
                sync(fd)
            synced = time.perf_counter_ns()
            for fd, ns in zip(files, stamps):
                st = os.fstat(fd)
                assert (st.st_atime_ns, st.st_mtime_ns) == (ns - 1, ns)
            if generation >= 2:
                samples["update_us_per_file"].append((set_done - start) / (len(files) * 1000))
                samples["update_and_sync_ms"].append((synced - start) / 1_000_000)
    print(json.dumps({"samples": samples, "median": {k: statistics.median(v) for k, v in samples.items()}}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--fullfsync", action="store_true")
    args = parser.parse_args()
    if args.fullfsync and not hasattr(fcntl, "F_FULLFSYNC"):
        parser.error("F_FULLFSYNC is unavailable on this platform")
    measure(args.directory, (lambda fd: fcntl.fcntl(fd, fcntl.F_FULLFSYNC)) if args.fullfsync else os.fsync)
