#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Time making a great many files, which is what a checkout comes to.

Reported as the best of several passes, each into a fresh directory, so that
what is measured is the filesystem rather than whatever the last pass left in
its caches.
"""
import os
import shutil
import sys
import time


def pass_once(root, count, size):
    d = os.path.join(root, "benchdir")
    shutil.rmtree(d, ignore_errors=True)
    os.mkdir(d)
    os.sync()
    t = time.perf_counter()
    for i in range(count):
        fd = os.open(os.path.join(d, "f%d" % i), os.O_CREAT | os.O_WRONLY, 0o644)
        if size:
            os.write(fd, b"x" * size)
        os.close(fd)
    return time.perf_counter() - t


def interleaved(roots, count, passes, size):
    """Best of several passes, alternating between the filesystems.

    A pass on one and then a pass on the other measures whatever else the
    machine was doing in between as well. Alternating, and taking each side's
    best, measures the filesystems.
    """
    best = [None] * len(roots)
    for _ in range(passes):
        for i, root in enumerate(roots):
            t = pass_once(root, count, size)
            if best[i] is None or t < best[i]:
                best[i] = t
    return best


if __name__ == "__main__":
    if sys.argv[1] == "--both":
        a, b, count, passes, size = sys.argv[2:7]
        got = interleaved([a, b], int(count), int(passes), int(size))
        print(" ".join("%.4f" % t for t in got))
        sys.exit(0)
    root = sys.argv[1]
    count = int(sys.argv[2])
    passes = int(sys.argv[3]) if len(sys.argv) > 3 else 3
    size = int(sys.argv[4]) if len(sys.argv) > 4 else 0
    print("%.4f" % min(pass_once(root, count, size) for _ in range(passes)))
