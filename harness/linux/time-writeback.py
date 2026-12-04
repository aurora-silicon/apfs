#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Race timestamp fsync across colliding inode hints and a writable mapping."""
from concurrent.futures import ThreadPoolExecutor
import mmap
import os
from pathlib import Path
import sys
from threading import Barrier

FILES = 100
WORKERS = 4
ROUNDS = 5
SIZE = 16384


def stamp(index, generation):
    return -2_208_988_800_000_000_000 + generation * 10_000 + index


def content(index, generation):
    return bytes([(index + generation) % 251]) * SIZE


def exercise(root):
    directory = root / "parallel-times"
    directory.mkdir()
    fds = []
    barrier = Barrier(WORKERS, timeout=60)
    try:
        for i in range(FILES):
            fd = os.open(directory / str(i), os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
            fds.append(fd)
            assert os.write(fd, content(i, 0)) == SIZE
            os.fsync(fd)

        def worker(lane):
            indexes = range(lane, FILES, WORKERS)
            # Keep a writable mapping across syncs so metadata-only peer
            # writeback must leave its page ordering to the ordinary path.
            with mmap.mmap(fds[lane], SIZE) as pages:
                for gen in range(1, ROUNDS + 1):
                    pages[:] = content(lane, gen)
                    # Complete the mapped stores before setting their final
                    # mtime. FUSE can deliver mmap writes as late as msync.
                    pages.flush()
                    for i in indexes:
                        if i >= WORKERS and i % 11 == 0:
                            assert os.pwrite(fds[i], content(i, gen), 0) == SIZE
                        ns = stamp(i, gen)
                        os.utime(fds[i], ns=(ns - 1, ns))
                    barrier.wait()
                    for i in reversed(indexes):
                        os.fsync(fds[i])
                    barrier.wait()

        with ThreadPoolExecutor(WORKERS) as pool:
            list(pool.map(worker, range(WORKERS)))
    finally:
        for fd in fds:
            os.close(fd)


def verify(root):
    for i in range(FILES):
        p = root / "parallel-times" / str(i)
        st = p.stat()
        ns = stamp(i, ROUNDS)
        assert (st.st_atime_ns, st.st_mtime_ns) == (ns - 1, ns), (i, st.st_atime_ns, st.st_mtime_ns)
        assert p.read_bytes() == content(i, ROUNDS if i < WORKERS or i % 11 == 0 else 0)


if __name__ == "__main__":
    {"write": exercise, "verify": verify}[sys.argv[1]](Path(sys.argv[2]))
