#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Fault injection under a mounted volume, with device-mapper in the guest.

    fault.py populate DEV MNT
    fault.py run CASE DEV MNT BASE TARGETS

`populate` fills a fresh volume with a tree of small files, larger files and
attributes, and hands back what it wrote (OUT/base.json). `run` puts DEV
behind a device-mapper device, mounts that, and makes reads or writes fail
at chosen places, the way CASE says:

  data-read     reads of one file's blocks, found with FIEMAP
  meta-read     reads of a third of the catalog's nodes (TARGETS, from
                host.py targets), on a read-only mount
  mount-read    reads of the checkpoint descriptor area, then of the
                catalog's root, while mounting
  commit-write  writes to the checkpoint areas, the last of a commit
  tree-write    writes everywhere but the checkpoint areas
  flaky-write   every write for one second in two, during a workload that
                remounts whenever the volume refuses a write
  corrupt-read  one read in ten changed at random, on a read-only mount

A read that fails must fail with EIO or EUCLEAN, never return other data
(but under corrupt-read, where file data has no checksum to catch it) or
lose a name; no fsync may succeed while the writes it needs are failing;
and once the faults are gone a fresh mount must hold every file of BASE
and everything made durable before the faults, and take new writes.
"""

import errno
import hashlib
import json
import os
import random
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "lib"))
sys.path.insert(0, HERE)
import apfstest as t  # noqa: E402
from apfstest import check  # noqa: E402
import read_checks  # noqa: E402

READ_ERRORS = (errno.EIO, errno.EUCLEAN)
WRITE_ERRORS = (errno.EIO, errno.EUCLEAN, errno.EROFS, errno.ENOSPC)
BLOCK = 4096
SECTORS = BLOCK // 512
MiB = 1 << 20


def sha(data):
    return hashlib.sha256(data).hexdigest()


# -- the base volume

def populate(dev, mnt):
    t.mount(dev, mnt)
    rng = random.Random(9)
    base = {"files": {}, "xattrs": {}}
    for d in range(20):
        os.makedirs(os.path.join(mnt, f"tree/d{d:02d}"))
        for i in range(100):
            rel = f"tree/d{d:02d}/f{i:03d}"
            data = rng.randbytes(rng.randrange(50, 4000))
            with open(os.path.join(mnt, rel), "wb") as f:
                f.write(data)
            base["files"][rel] = sha(data)
    os.makedirs(os.path.join(mnt, "big"))
    for i, size in enumerate((256 << 10, MiB, 3 * MiB, 4 * MiB + 123, 8 * MiB)):
        rel = f"big/b{i}"
        data = rng.randbytes(size)
        with open(os.path.join(mnt, rel), "wb") as f:
            f.write(data)
        base["files"][rel] = sha(data)
    for rel in ("tree/d00/f000", "tree/d07/f050", "big/b1"):
        values = {"user.small": b"small", "user.streamed": rng.randbytes(20000)}
        for name, value in values.items():
            os.setxattr(os.path.join(mnt, rel), name, value)
        base["xattrs"][rel] = {n: sha(v) for n, v in values.items()}
    t.umount(mnt)
    os.makedirs(t.OUT, exist_ok=True)
    with open(os.path.join(t.OUT, "base.json"), "w") as f:
        json.dump(base, f)
    return 0


def survey(mnt, base, errors=(), skip=()):
    """Every file of BASE read back. Under ERRORS, a path may fail with one
    of them instead; anything else is a failure. Returns how many failed."""
    failed, bad = 0, []
    dirs = {}
    for rel in base["files"]:
        dirs.setdefault(os.path.dirname(rel), set()).add(os.path.basename(rel))
    for d, names in sorted(dirs.items()):
        try:
            got = set(os.listdir(os.path.join(mnt, d)))
            if not names <= got:
                bad.append(f"{d}: {len(names - got)} names missing from the listing")
        except OSError as e:
            if e.errno not in errors:
                bad.append(f"{d}: listing: {e.strerror}")
            failed += 1
    for rel, digest in sorted(base["files"].items()):
        if rel in skip:
            continue
        try:
            with open(os.path.join(mnt, rel), "rb") as f:
                if sha(f.read()) != digest:
                    bad.append(f"{rel}: other contents")
            for name, value in base["xattrs"].get(rel, {}).items():
                if sha(os.getxattr(os.path.join(mnt, rel), name)) != value:
                    bad.append(f"{rel}: {name}: another value")
        except OSError as e:
            if e.errno not in errors:
                bad.append(f"{rel}: {e.strerror}")
            failed += 1
    check(not bad, "; ".join(bad[:5]) + (f" and {len(bad) - 5} more" if len(bad) > 5 else ""))
    return failed


# -- device-mapper

def dmsetup(*args):
    subprocess.run(["dmsetup", *args], check=True, capture_output=True)


class Mapper:
    """DEV behind a device-mapper device whose table can change under a
    mounted volume: blocks are passed through, or given to a target that
    fails or changes I/O."""

    def __init__(self, dev, name="apfsfault"):
        self.dev, self.name = os.path.realpath(dev), name
        with open(f"/sys/class/block/{os.path.basename(self.dev)}/size") as f:
            self.sectors = int(f.read())
        dmsetup("create", name, "--noudevsync", "--table", self.table({}))
        dmsetup("mknodes", name)
        self.path = f"/dev/mapper/{name}"

    def table(self, faults, default="linear"):
        """FAULTS maps a block to a target, `error` or a flakey feature
        list; every other block gets DEFAULT."""
        def target(kind, start):
            if kind == "linear":
                return f"linear {self.dev} {start}"
            if kind == "error":
                return "error"
            return f"flakey {self.dev} {start} {kind}"
        lines, start, blocks = [], 0, self.sectors // SECTORS
        runs = []
        for block in sorted(faults):
            if runs and runs[-1][1] == block and runs[-1][2] == faults[block]:
                runs[-1][1] = block + 1
            else:
                runs.append([block, block + 1, faults[block]])
        for lo, hi, kind in runs:
            if lo * SECTORS > start:
                lines.append(f"{start} {lo * SECTORS - start} {target(default, start)}")
            lines.append(f"{lo * SECTORS} {(hi - lo) * SECTORS} {target(kind, lo * SECTORS)}")
            start = hi * SECTORS
        if start < self.sectors:
            lines.append(f"{start} {self.sectors - start} {target(default, start)}")
        return "\n".join(lines)

    def set(self, faults, default="linear"):
        """Load a new table without freezing the volume on it."""
        dmsetup("suspend", "--nolockfs", "--noudevsync", self.name)
        dmsetup("reload", self.name, "--table", self.table(faults, default))
        dmsetup("resume", "--noudevsync", self.name)

    def remove(self):
        dmsetup("remove", "--retry", "--noudevsync", self.name)


# flakey: up for 0 seconds and down for 1, so always down, with a feature;
# random_read_corrupt's probability is in billionths.
ERROR_WRITES = "0 1 1 error_writes"
FLAKY_WRITES = "1 1 1 error_writes"
CORRUPT_READS = "0 1 2 random_read_corrupt 100000000"


# -- the cases

def data_read(c):
    t.mount(c.mapper.path, c.mnt)
    victim = "big/b2"
    path = os.path.join(c.mnt, victim)
    with open(path, "rb") as f:
        try:
            extents = read_checks.fiemap(f.fileno())
        except OSError as e:
            if t.unsupported(e):
                raise t.Skip(f"FIEMAP: {e.strerror}") from None
            raise
    blocks = {b for _, phys, length, _ in extents for b in range(phys // BLOCK, -(-(phys + length) // BLOCK))}
    c.mapper.set({b: "error" for b in blocks})
    t.drop_caches()
    try:
        with open(path, "rb") as f:
            f.read()
        raise t.Fail(f"{victim} read although its {len(blocks)} blocks fail")
    except OSError as e:
        check(e.errno in READ_ERRORS, f"{victim}: {e.strerror}")
    survey(c.mnt, c.base, skip={victim})
    c.mapper.set({})
    t.drop_caches()
    survey(c.mnt, c.base)
    return f"{len(blocks)} blocks of {victim}"


def meta_read(c):
    rng = random.Random(1)
    nodes = rng.sample(c.targets["catalog"], max(1, len(c.targets["catalog"]) // 3))
    t.mount(c.mapper.path, c.mnt, rw=False)
    c.mapper.set({b: "error" for b in nodes})
    t.drop_caches()
    failed = survey(c.mnt, c.base, READ_ERRORS)
    c.mapper.set({})
    t.drop_caches()
    survey(c.mnt, c.base)
    t.umount(c.mnt)
    return f"{len(nodes)} of {len(c.targets['catalog'])} catalog nodes failing: {failed} paths failed"


def mount_read(c):
    said = []
    for what in ("desc", "root"):
        c.mapper.set({b: "error" for b in c.targets[what]})
        t.drop_caches()
        try:
            t.mount(c.mapper.path, c.mnt, rw=False)
        except OSError as e:
            said.append(f"{what}: {errno.errorcode[e.errno]}")
            continue
        # A mount that gets past a failing catalog root must fail cleanly
        # where it needs the root.
        check(what == "root", "mounted although no checkpoint superblock could be read")
        said.append(f"{what}: mounted, {survey(c.mnt, c.base, READ_ERRORS)} paths failed")
        t.umount(c.mnt)
    c.mapper.set({})
    t.drop_caches()
    t.mount(c.mapper.path, c.mnt, rw=False)
    survey(c.mnt, c.base)
    return "; ".join(said)


def failing_writes(c, faults, default="linear"):
    """Make a file durable, start failing writes, and require the next
    fsync to fail; afterwards the durable file must be intact and the one
    being written either absent or without garbage."""
    t.mount(c.mapper.path, c.mnt)
    os.makedirs(os.path.join(c.mnt, "new"))
    durable = t.pattern("new/durable", MiB)
    t.write_durably(os.path.join(c.mnt, "new/durable"), durable)
    c.mapper.set(faults, default)
    synced = True
    try:
        t.write_durably(os.path.join(c.mnt, "new/failed"), t.pattern("new/failed", MiB))
    except OSError as e:
        check(e.errno in WRITE_ERRORS, f"writing while writes fail: {e.strerror}")
        synced = False
    check(not synced, "fsync succeeded while the writes it needed failed")
    after_faults(c, {"new/durable": durable}, ["new/failed"])


def after_faults(c, durable, maybe):
    """With the faults gone: unmount, mount afresh, and check BASE, the
    files made DURABLE, the MAYBE files, and that new writes work."""
    c.mapper.set({})
    try:
        t.umount(c.mnt)
    except OSError as e:
        raise t.Fail(f"unmount after the faults: {e.strerror}") from None
    t.drop_caches()
    t.mount(c.mapper.path, c.mnt)
    survey(c.mnt, c.base)
    for rel, data in durable.items():
        with open(os.path.join(c.mnt, rel), "rb") as f:
            check(f.read() == data, f"{rel}, made durable before the faults, changed")
        c.expect.add("/" + rel, type="f", size=len(data), sha256=sha(data))
    for rel in maybe:
        try:
            with open(os.path.join(c.mnt, rel), "rb") as f:
                problem = t.no_garbage(rel, f.read())
            check(not problem, problem)
        except FileNotFoundError:
            pass
    t.write_durably(os.path.join(c.mnt, "after"), t.pattern("after", MiB))
    c.expect.add("/after", type="f", size=MiB, sha256=sha(t.pattern("after", MiB)))


def commit_write(c):
    failing_writes(c, {b: ERROR_WRITES for b in c.targets["desc"] + c.targets["data"]})


def tree_write(c):
    areas = c.targets["desc"] + c.targets["data"]
    failing_writes(c, {b: "linear" for b in areas}, default=ERROR_WRITES)


def flaky_write(c):
    """Writes fail one second in two for twenty seconds, or 3000 files, of
    making files durable. A volume may stop writing after a failure until it is mounted
    again, so each refusal is followed by a remount, itself retried while
    writes fail. Every file whose fsyncs succeeded must survive."""
    t.mount(c.mapper.path, c.mnt)
    os.makedirs(os.path.join(c.mnt, "flaky"))
    t.fsync_path(c.mnt)
    c.mapper.set({}, default=FLAKY_WRITES)
    rng = random.Random(3)
    durable, failed, remounts, deadline = {}, [], 0, time.monotonic() + 20
    while time.monotonic() < deadline and len(durable) + len(failed) < 3000:
        rel = f"flaky/f{len(durable) + len(failed)}"
        data = t.pattern(rel, rng.randrange(1, 16) * BLOCK)
        try:
            t.write_durably(os.path.join(c.mnt, rel), data)
            durable[rel] = data
            continue
        except OSError as e:
            check(e.errno in WRITE_ERRORS, f"{rel}: {e.strerror}")
            failed.append(rel)
        t.umount(c.mnt)
        for _ in range(40):
            try:
                t.mount(c.mapper.path, c.mnt)
                break
            except OSError as e:
                check(e.errno in WRITE_ERRORS + READ_ERRORS, f"remount: {e.strerror}")
                time.sleep(0.25)
        else:
            raise t.Fail("no remount succeeded in ten seconds")
        remounts += 1
    after_faults(c, durable, failed)
    return f"{len(durable)} files made durable, {len(failed)} refused, {remounts} remounts"


def corrupt_read(c):
    t.mount(c.mapper.path, c.mnt, rw=False)
    c.mapper.set({}, default=CORRUPT_READS)
    t.drop_caches()
    failed = 0
    for rel in sorted(c.base["files"]):
        try:
            with open(os.path.join(c.mnt, rel), "rb") as f:
                f.read()
            os.listxattr(os.path.join(c.mnt, rel))
        except OSError as e:
            check(e.errno in READ_ERRORS, f"{rel}: {e.strerror}")
            failed += 1
    c.mapper.set({})
    t.umount(c.mnt)
    t.drop_caches()
    t.mount(c.mapper.path, c.mnt, rw=False)
    survey(c.mnt, c.base)
    t.umount(c.mnt)
    return f"{failed} of {len(c.base['files'])} files failed to be read"


CASES = {"data-read": data_read, "meta-read": meta_read, "mount-read": mount_read,
         "commit-write": commit_write, "tree-write": tree_write, "flaky-write": flaky_write,
         "corrupt-read": corrupt_read}


class Case:
    def __init__(self, dev, mnt, base, targets):
        self.mnt = mnt
        with open(base) as f:
            self.base = json.load(f)
        with open(targets) as f:
            self.targets = json.load(f)
        self.mapper = Mapper(dev)
        self.expect = t.Expect()


def run(case, dev, mnt, base, targets):
    c = Case(dev, mnt, base, targets)
    for rel, digest in c.base["files"].items():
        c.expect.add("/" + rel, type="f", sha256=digest)

    def body():
        detail = CASES[case](c)
        if os.path.ismount(c.mnt):
            t.umount(c.mnt)
        return detail

    t.run_tests([(f"fault/{case}", body)])
    c.mapper.set({})
    if os.path.ismount(c.mnt):
        t.umount(c.mnt)
    c.mapper.remove()
    t.mount(dev, mnt)
    c.expect.save()
    t.walk(mnt)
    t.umount(mnt)
    return 0


def main():
    if sys.argv[1] == "populate":
        return populate(*sys.argv[2:])
    return run(*sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
