#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Full volumes and volume quotas, in the guest.

    enospc.py CASE DEV MNT [QUOTA]

Each test of a case fills a small volume until it refuses more, starting
from an empty volume, the way CASE says:

  data     one process writes a file (data-one); four write files at once
           (data-four)
  mmap     a process writes a sparse file through a shared mapping,
           msync()ing each page
  meta     empty files and directories, many to a directory
  xattr    large attributes on a few files
  quota    data, on a volume whose quota (QUOTA blocks, set by the host) is
           far below its container's space

The refusal must be ENOSPC (EDQUOT for a quota) from the call that asked
for the space, never a failure later: every byte a write() accepted must
survive an fsync and a remount, and so must every page an msync() accepted.
Data must fill at least FILLED of the space statfs said was free.
Then everything made is deleted, the free space must come back once the
space manager has caught up, and the same amount fits again. The host then
checks the image with apfsck and the apfuse CLI.
"""

import errno
import os
import shutil
import signal
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import apfstest as t  # noqa: E402
from apfstest import check  # noqa: E402

FULL = (errno.ENOSPC, errno.EDQUOT)
CHUNK = 256 << 10
FILLED = 0.8
# Blocks of free space a volume may keep after everything is deleted: the
# directories made meanwhile and what the space manager holds back.
SLACK = 64


def fill_file(path, limit=None):
    """Write pattern(path) in CHUNKs until a write fails with ENOSPC or
    EDQUOT, then fsync; how many bytes were accepted. A short write counts
    what it wrote."""
    accepted = 0
    with open(path, "wb", buffering=0) as f:
        while limit is None or accepted < limit:
            chunk = t.pattern(path, CHUNK, accepted)
            try:
                n = f.write(chunk)
            except OSError as e:
                check(e.errno in FULL, f"{path}: write: {e.strerror}")
                break
            accepted += n
            if n < len(chunk):
                break
        try:
            f.flush()
            os.fsync(f.fileno())
        except OSError as e:
            raise t.Fail(f"{path}: fsync after ENOSPC lost accepted data: {e.strerror}") from None
    return accepted


def check_file(path, accepted):
    with open(path, "rb") as f:
        got = f.read()
    want = t.pattern(path, -(-accepted // t.BLOCK) * t.BLOCK)[:accepted]
    check(got == want, f"{path}: {len(got)} bytes read back, {accepted} accepted"
          + ("" if len(got) != accepted else ", other contents"))


def empty(c):
    """Remove whatever is in the fill directory and wait for its space;
    the free blocks then."""
    for name in os.listdir(c.dir):
        path = os.path.join(c.dir, name)
        (shutil.rmtree if os.path.isdir(path) else os.unlink)(path)
    return t.reclaim(c.mnt, c.initial - SLACK)


def refill(c, before):
    """Delete everything, wait for the space, and fill it again."""
    got = empty(c)
    check(got >= before - SLACK, f"{before - got} of {before} free blocks did not come back")
    path = os.path.join(c.dir, "again")
    want = (before - SLACK) * t.BLOCK // 2
    check(fill_file(path, want) >= want, "half the space would not fit again")
    os.unlink(path)


class Case:
    def __init__(self, dev, mnt):
        self.dev, self.mnt = dev, mnt
        self.dir = os.path.join(mnt, "fill")
        os.mkdir(self.dir)
        self.initial = t.free_blocks(mnt)


def data_one(c):
    """One writer until the volume is full."""
    before = empty(c)
    path = os.path.join(c.dir, "single")
    accepted = fill_file(path)
    t.remount(c.dev, c.mnt)
    check_file(path, accepted)
    check(accepted >= before * t.BLOCK * FILLED,
          f"{accepted >> 20} MiB fit in {before * t.BLOCK >> 20} MiB free")
    refill(c, before)
    return f"{accepted >> 20} MiB accepted of {before * t.BLOCK >> 20} MiB free"


def data_four(c):
    """Four writers at once until the volume is full."""
    before = empty(c)
    accepted = writers(c, 4)
    check(accepted >= before * t.BLOCK * FILLED,
          f"{accepted >> 20} MiB fit in {before * t.BLOCK >> 20} MiB free")
    refill(c, before)
    return f"{accepted >> 20} MiB accepted of {before * t.BLOCK >> 20} MiB free"


def writers(c, count):
    """COUNT processes fill files at once; how many bytes were accepted,
    each file checked after a remount."""
    paths = [os.path.join(c.dir, f"w{i}") for i in range(count)]
    pids = []
    for path in paths:
        r, w = os.pipe()
        pid = os.fork()
        if pid == 0:
            os.close(r)
            try:
                os.write(w, str(fill_file(path)).encode())
                code = 0
            except BaseException as e:
                print(f"    {path}: {e}", flush=True)
                code = 1
            os._exit(code)
        os.close(w)
        pids.append((pid, r))
    accepted = []
    for pid, r in pids:
        out = os.read(r, 64)
        os.close(r)
        check(os.waitpid(pid, 0)[1] == 0, "a writer failed")
        accepted.append(int(out))
    t.remount(c.dev, c.mnt)
    for path, n in zip(paths, accepted):
        check_file(path, n)
    return sum(accepted)


def mmap_fill(c):
    """Pages written through a mapping, each msync()ed. A page the volume
    has no room for may be refused at the fault (SIGBUS) or by msync, but
    a page msync() accepted must be on the volume."""
    before = empty(c)
    path = os.path.join(c.dir, "mapped")
    size = 2 * before * t.BLOCK
    with open(path, "wb") as f:
        f.truncate(size)
    page = os.sysconf("SC_PAGE_SIZE")
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        fd = os.open(path, os.O_RDWR)
        with t.Mapping(fd, 0, size, write=True) as m:
            for at in range(0, size, page):
                m.write(at, t.pattern(path, page, at))
                try:
                    m.sync(at, page)
                except OSError as e:
                    os.write(w, f"{at} {e.errno}\n".encode())
                    os._exit(0)
                os.write(w, f"{at + page}\n".encode())
        os._exit(0)
    os.close(w)
    lines = b""
    while chunk := os.read(r, 65536):
        lines += chunk
    os.close(r)
    status = os.waitpid(pid, 0)[1]
    synced, said = 0, "the mapping ran to the end"
    for line in lines.decode().splitlines():
        parts = line.split()
        if len(parts) == 2:
            check(int(parts[1]) in FULL + (errno.EIO,), f"msync: {os.strerror(int(parts[1]))}")
            said = f"msync refused at {int(parts[0]) >> 20} MiB: {errno.errorcode[int(parts[1])]}"
        else:
            synced = int(parts[0])
    if os.WIFSIGNALED(status):
        check(os.WTERMSIG(status) == signal.SIGBUS, f"the writer died of signal {os.WTERMSIG(status)}")
        said = f"SIGBUS at {synced >> 20} MiB"
    check(synced < size, "a mapping twice the free space was all accepted")
    t.remount(c.dev, c.mnt)
    with open(path, "rb") as f:
        got = f.read(synced)
    check(got == t.pattern(path, synced), f"of {synced} bytes msync() accepted, some are not on the volume")
    refill(c, before)
    return said


def meta(c):
    """Empty files and directories until the catalog has no room to grow."""
    before = empty(c)
    made = []
    try:
        for i in range(10_000_000):
            sub = os.path.join(c.dir, f"d{i // 5000}")
            if i % 5000 == 0:
                os.mkdir(sub)
                made.append(sub)
            path = os.path.join(sub, f"entry-{i:07d}-with-a-name-long-enough-to-fill-nodes")
            os.close(os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644))
            made.append(path)
    except OSError as e:
        check(e.errno in FULL, f"creating entry {len(made)}: {e.strerror}")
    os.sync()
    t.remount(c.dev, c.mnt)
    missing = [p for p in made if not os.path.lexists(p)]
    check(not missing, f"{len(missing)} of {len(made)} entries made are gone, first {missing[:1]}")
    for path in reversed(made):
        (os.rmdir if os.path.isdir(path) else os.unlink)(path)
    refill(c, before)
    return f"{len(made)} entries made"


def xattr(c):
    """60,000-byte attributes on a few files until the volume is full."""
    before = empty(c)
    accepted = {}
    try:
        for i in range(100_000):
            path = os.path.join(c.dir, f"x{i // 100}")
            if i % 100 == 0:
                open(path, "wb").close()
            name = f"user.big{i % 100:02d}"
            value = t.pattern(f"{path}/{name}", 61440)[:60000]
            os.setxattr(path, name, value)
            accepted.setdefault(path, {})[name] = value
    except OSError as e:
        check(e.errno in FULL, f"setxattr {len(accepted)}: {e.strerror}")
    os.sync()
    t.remount(c.dev, c.mnt)
    for path, values in accepted.items():
        for name, value in values.items():
            check(os.getxattr(path, name) == value, f"{path} {name}: accepted but not kept")
    refill(c, before)
    return f"{sum(len(v) for v in accepted.values())} attributes accepted"


def quota(c, blocks):
    """A volume whose quota of BLOCKS is far below its container's free
    space: the refusal comes at the quota, as EDQUOT or ENOSPC, and statfs
    says no more is free than the quota leaves."""
    blocks = int(blocks)
    before = empty(c)
    check(before <= blocks, f"statfs says {before} blocks are free under a quota of {blocks}")
    path = os.path.join(c.dir, "q")
    accepted = fill_file(path)
    check(FILLED * blocks * t.BLOCK <= accepted <= blocks * t.BLOCK,
          f"{accepted >> 20} MiB accepted under a quota of {blocks * t.BLOCK >> 20} MiB")
    t.remount(c.dev, c.mnt)
    check_file(path, accepted)
    refill(c, before)
    return f"{accepted >> 20} MiB accepted under a quota of {blocks * t.BLOCK >> 20} MiB"


CASES = {"data": [("data-one", data_one), ("data-four", data_four)], "mmap": [("mmap", mmap_fill)],
         "meta": [("meta", meta)], "xattr": [("xattr", xattr)], "quota": [("quota", quota)]}


def main():
    case, dev, mnt, *args = sys.argv[1:]
    t.mount(dev, mnt)
    c = Case(dev, mnt)
    failed = t.run_tests([(f"enospc/{name}", lambda fn=fn: fn(c, *args)) for name, fn in CASES[case]])
    if os.path.ismount(mnt):
        expect = t.Expect()
        if not failed:
            expect.add("/fill", type="d", entries=0)
        expect.save()
        t.walk(mnt)
        t.umount(mnt)
    return 0


if __name__ == "__main__":
    sys.exit(main())
