#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Time putting bytes into files, on two filesystems at once.

Three shapes, because they cost different things: one large file written from
end to end, where what matters is how few and how large the requests are; the
same file written again over the top, where what matters is whether the blocks
are found rather than taken again; and many small files, where what matters is
the metadata around each one.

The two sides alternate pass by pass. Timing one and then the other measures
the machine drifting as much as it measures the filesystems.
"""
import os
import shutil
import sys
import time

CHUNK = 1 << 20


def fresh(root):
    d = os.path.join(root, "wbench")
    shutil.rmtree(d, ignore_errors=True)
    os.mkdir(d)
    os.sync()
    return d


def one_big(root, total, again):
    d = fresh(root)
    buf = b"\xa5" * CHUNK
    path = os.path.join(d, "big")
    if again:
        with open(path, "wb") as f:
            for _ in range(total // CHUNK):
                f.write(buf)
            f.flush()
            os.fsync(f.fileno())
        os.sync()
    t = time.perf_counter()
    with open(path, "r+b" if again else "wb") as f:
        for _ in range(total // CHUNK):
            f.write(buf)
        f.flush()
        os.fsync(f.fileno())
    return time.perf_counter() - t


def many_small(root, count, size, split=False):
    d = fresh(root)
    buf = b"z" * size
    t = time.perf_counter()
    for i in range(count):
        with open(os.path.join(d, "f%d" % i), "wb") as f:
            f.write(buf)
    mid = time.perf_counter()
    os.sync()
    end = time.perf_counter()
    if split:
        print("    writes %.4f  sync %.4f  (%s)" % (mid - t, end - mid, root),
              file=sys.stderr)
    return end - t


def main(argv):
    what, a, b, passes = argv[0], argv[1], argv[2], int(argv[3])
    rest = [int(x) for x in argv[4:]]
    best = [None, None]
    for _ in range(passes):
        for i, root in enumerate((a, b)):
            if what == "big":
                t = one_big(root, rest[0], False)
            elif what == "again":
                t = one_big(root, rest[0], True)
            else:
                t = many_small(root, rest[0], rest[1],
                               os.environ.get("SPLIT") == "1")
            if best[i] is None or t < best[i]:
                best[i] = t
    print(" ".join("%.4f" % t for t in best))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
