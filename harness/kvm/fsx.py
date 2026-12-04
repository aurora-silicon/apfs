#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Randomised file data checks against an in-memory model, after fsx.

    fsx.py suite DEV MNT --seeds FIRST-LAST --ops N --procs P
    fsx.py replay DEV MNT LOG

Each run draws operations from a seeded generator and applies them both to
a file on the mounted volume and to a bytearray that says what the file must
hold: write after lseek, pwrite, read, truncate up and down, punch, zero range (with and
without KEEP_SIZE), fallocate (likewise), mapped reads and writes, fsync,
fdatasync, close and reopen, dropped caches and, for a lone process, a
remount. Every read, mapping and size is held against the model, and so are
the bytes past the end of the file in its last page and the holes
SEEK_HOLE reports.

A fallocate mode the module refuses with EOPNOTSUPP on a probe file before
the runs is named in a SKIP line and never drawn; one refused later is a
failure. Every operation is logged with its arguments, and a failing
run leaves its log in OUT for `replay`, which applies exactly those
operations again (fsx-suite.sh --replay LOG).

`suite` runs one process per seed on a file of its own, remounting as it
goes; then P processes at once on files of their own; then P processes on
one shared file, each owning every P-th 64 KiB stripe of it. Each file is
compared with its model once more after a final remount, and the expected
contents are handed to the host for the apfuse CLI to confirm.
"""

import argparse
import hashlib
import json
import mmap
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import apfstest as t  # noqa: E402

PAGE = mmap.PAGESIZE
MAX_SIZE = 4 << 20
MAX_LEN = 256 << 10
STRIPE = 64 << 10
SEEK_DATA, SEEK_HOLE = 3, 4

# How often each operation is drawn. `remount` only runs for a lone process,
# and a shared file keeps its size, so neither size-changing operations nor
# appends past the end are drawn there.
WEIGHTS = {
    "write": 10, "pwrite": 10, "read": 14, "mapread": 7, "mapwrite": 7, "truncate": 7, "punch": 6,
    "zero": 4, "zero-keep": 3, "falloc": 3, "falloc-keep": 2, "fsync": 4, "fdatasync": 2,
    "reopen": 2, "dropcache": 2, "remount": 1, "check": 1,
}
SIZE_CHANGING = {"truncate", "falloc", "zero"}
FALLOC_MODES = {"punch": t.FALLOC_PUNCH_HOLE | t.FALLOC_KEEP_SIZE, "zero": t.FALLOC_ZERO_RANGE,
                "zero-keep": t.FALLOC_ZERO_RANGE | t.FALLOC_KEEP_SIZE, "falloc": 0,
                "falloc-keep": t.FALLOC_KEEP_SIZE}


def data_for(seed, n, length):
    """The bytes operation N writes: random, so a misplaced write never
    matches by accident, and the same on every replay."""
    return random.Random(seed * 1_000_003 + n).randbytes(length)


class Fsx:
    """One process's file and its model.

    `stripes` (index, count) restricts every operation to the stripes this
    process owns of a shared file; otherwise the whole file is its own."""

    def __init__(self, name, path, seed, unsupported, dev=None, mnt=None, stripes=None):
        self.name, self.path, self.seed = name, path, seed
        self.dev, self.mnt, self.stripes = dev, mnt, stripes
        self.unsupported = unsupported
        self.rng = random.Random(seed)
        self.model = bytearray()
        self.log = []
        self.fd = None

    def open(self, create=False):
        self.fd = os.open(self.path, os.O_RDWR | (os.O_CREAT | os.O_TRUNC if create else 0), 0o644)

    def close(self):
        os.close(self.fd)

    # -- drawing operations

    def offset(self, limit):
        """Somewhere below LIMIT, often near a 4 KiB block or a page edge."""
        if limit <= 0:
            return 0
        r = self.rng.random()
        if r < 0.3:
            edge = self.rng.choice((4096, PAGE))
            at = self.rng.randrange(0, max(1, limit // edge) + 1) * edge + self.rng.randint(-3, 3)
            return min(max(at, 0), limit - 1)
        return self.rng.randrange(0, limit)

    def length(self):
        r = self.rng.random()
        if r < 0.2:
            return self.rng.choice((4096, PAGE, 2 * PAGE, 3 * 4096))
        return max(1, int(2 ** self.rng.uniform(0, 18)))

    def draw(self):
        ops = [o for o in WEIGHTS if o not in self.unsupported]
        if self.stripes:
            ops = [o for o in ops if o not in SIZE_CHANGING and o != "remount"]
        elif self.dev is None:
            ops = [o for o in ops if o != "remount"]
        op = self.rng.choices(ops, [WEIGHTS[o] for o in ops])[0]
        size = len(self.model)
        if self.stripes:
            index, count = self.stripes
            stripe = self.rng.randrange(MAX_SIZE // STRIPE // count) * count + index
            off = stripe * STRIPE + self.rng.randrange(STRIPE)
            length = min(self.length(), (stripe + 1) * STRIPE - off)
        elif op in ("read", "mapread", "punch", "zero-keep", "falloc-keep"):
            off = self.offset(min(size + 4096, MAX_SIZE))
            length = min(self.length(), MAX_SIZE - off)
        else:
            off = self.offset(MAX_SIZE - 1)
            length = min(self.length(), MAX_SIZE - off)
        entry = {"n": len(self.log), "op": op, "off": off, "len": length}
        if op == "truncate":
            entry["size"] = self.rng.randrange(0, size + 1) if self.rng.random() < 0.5 \
                else self.rng.randrange(0, MAX_SIZE + 1)
        if op == "mapwrite":
            entry["msync"] = self.rng.random() < 0.5
        return entry

    # -- applying them

    def apply(self, e):
        op, off, length, model = e["op"], e["off"], e["len"], self.model
        size = len(model)
        if op in ("write", "pwrite"):
            data = data_for(self.seed, e["n"], length)
            if op == "write":
                os.lseek(self.fd, off, os.SEEK_SET)
                written = os.write(self.fd, data)
            else:
                written = os.pwrite(self.fd, data, off)
            t.check(written == length, f"{op} wrote {written} of {length}")
            self.put(off, data)
        elif op == "read":
            self.compare(os.pread(self.fd, length, off), off, length, "pread")
        elif op == "mapread":
            # From the page holding OFF, or the last page when OFF is past
            # the end, to the page holding the end of the range.
            if size:
                start = min(off, size - 1) // PAGE * PAGE
                end = max(min(off + length, size), start + 1)
                span = -(-end // PAGE) * PAGE - start
                with t.Mapping(self.fd, start, span) as m:
                    self.compare(m.read(0, end - start), start, end - start, "mapped read")
                    if start + span > size:
                        tail = m.read(size - start, start + span - size)
                        t.check(tail == bytes(len(tail)),
                                f"{len(tail) - tail.count(0)} non-zero bytes past the end at {size}")
        elif op == "mapwrite":
            end = off + length
            if end > size:
                os.ftruncate(self.fd, end)
                self.resize(end)
            start = off - off % PAGE
            data = data_for(self.seed, e["n"], length)
            with t.Mapping(self.fd, start, end - start, write=True) as m:
                m.write(off - start, data)
                if e["msync"]:
                    m.sync()
            self.put(off, data)
        elif op == "truncate":
            os.ftruncate(self.fd, e["size"])
            self.resize(e["size"])
        elif op in FALLOC_MODES:
            t.fallocate(self.fd, FALLOC_MODES[op], off, length)
            keep = op in ("punch", "zero-keep", "falloc-keep")
            end = min(off + length, size) if keep else off + length
            if end > len(model):
                self.resize(end)
            if op != "falloc" and op != "falloc-keep" and end > off:
                model[off:end] = bytes(end - off)
        elif op == "fsync":
            os.fsync(self.fd)
        elif op == "fdatasync":
            os.fdatasync(self.fd)
        elif op == "reopen":
            self.close()
            self.open()
        elif op == "dropcache":
            t.drop_caches()
        elif op == "remount":
            self.close()
            t.remount(self.dev, self.mnt)
            self.open()
        elif op == "check":
            self.check_whole()
        got = os.fstat(self.fd).st_size
        if not self.stripes:
            t.check(got == len(model), f"size {got}, model {len(model)}")

    def put(self, off, data):
        if off + len(data) > len(self.model):
            self.resize(off + len(data))
        self.model[off:off + len(data)] = data

    def resize(self, size):
        if size < len(self.model):
            del self.model[size:]
        else:
            self.model.extend(bytes(size - len(self.model)))

    def owned(self, off, length):
        """The ranges within [off, off+length) this process may check."""
        if not self.stripes:
            return [(off, off + length)]
        index, count = self.stripes
        out = []
        for stripe in range(off // STRIPE, -(-(off + length) // STRIPE)):
            if stripe % count == index:
                out.append((max(off, stripe * STRIPE), min(off + length, (stripe + 1) * STRIPE)))
        return out

    def compare(self, got, off, length, what):
        want = bytes(self.model[off:off + length])
        if not self.stripes:
            t.check(len(got) == len(want), f"{what} at {off}: {len(got)} bytes, model {len(want)}")
        for lo, hi in self.owned(off, length):
            a, b = got[lo - off:hi - off], want[lo - off:hi - off]
            if a != b:
                n = min(len(a), len(b))
                at = lo + next((i for i in range(n) if a[i] != b[i]), n)
                raise t.Fail(f"{what} [{off}, +{length}): first difference at {at}: "
                             f"read {got[at - off:at - off + 8].hex()} model "
                             f"{want[at - off:at - off + 8].hex()}; {self.touching(at)}")

    def touching(self, at):
        """The last operations that changed byte AT, for the failure report."""
        hits = [e for e in self.log if e["op"] in ("write", "pwrite", "mapwrite", "punch", "zero",
                                                   "zero-keep", "truncate")
                and (e["off"] <= at < e["off"] + e["len"] or e["op"] == "truncate")]
        return "last changed by " + ", ".join(f"#{e['n']} {e['op']}" for e in hits[-4:])

    def check_whole(self):
        size = os.fstat(self.fd).st_size
        self.compare(os.pread(self.fd, size + 1, 0), 0, size, "whole-file read")
        if self.stripes:
            return
        pos = 0
        while pos < size:
            hole = os.lseek(self.fd, pos, SEEK_HOLE)
            if hole >= size:
                break
            try:
                data = os.lseek(self.fd, hole, SEEK_DATA)
            except OSError:
                data = size
            t.check(self.model[hole:data] == bytes(data - hole),
                    f"SEEK_HOLE reports a hole at [{hole}, {data}) over data")
            pos = data

    # -- running

    def run(self, ops, header=None):
        """Apply ops (drawn when OPS is a count, or replayed when a list)."""
        self.open(create=not self.stripes)
        replay = isinstance(ops, list)
        count = len(ops) if replay else ops
        try:
            for i in range(count):
                e = ops[i] if replay else self.draw()
                self.log.append(e)
                self.apply(e)
            self.check_whole()
        except (t.Fail, OSError) as err:
            path = self.save_log(header)
            t.emit("FAIL", f"fsx/{self.name}", f"op #{len(self.log) - 1} "
                   f"{json.dumps(self.log[-1])}: {err}; replay with fsx-suite.sh --replay {path}")
            for e in self.log[-8:]:
                print(f"    {json.dumps(e)}")
            return False
        finally:
            self.close()
        mix = {}
        for e in self.log:
            mix[e["op"]] = mix.get(e["op"], 0) + 1
        t.emit("PASS", f"fsx/{self.name}", f"{count} ops, seed {self.seed}: "
               + " ".join(f"{k}={v}" for k, v in sorted(mix.items())))
        return True

    def save_log(self, header):
        os.makedirs(t.OUT, exist_ok=True)
        path = os.path.join(t.OUT, f"fsx-{self.name}.log")
        with open(path, "w") as f:
            f.write(json.dumps(header or {"name": self.name, "seed": self.seed,
                                          "path": os.path.relpath(self.path, self.mnt),
                                          "stripes": self.stripes,
                                          "unsupported": sorted(self.unsupported)}) + "\n")
            for e in self.log:
                f.write(json.dumps(e) + "\n")
        return os.path.basename(path)


def probe_fallocate(mnt):
    """The fallocate modes the module refuses, each named in a SKIP line."""
    path = os.path.join(mnt, "probe")
    refused = set()
    with open(path, "wb") as f:
        f.write(bytes(65536))
        for op, mode in FALLOC_MODES.items():
            try:
                t.fallocate(f.fileno(), mode, 4096, 4096)
            except OSError as err:
                if not t.unsupported(err):
                    raise
                refused.add(op)
                t.emit("SKIP", f"fsx/{op}", err.strerror)
    os.unlink(path)
    return refused


def in_children(jobs):
    """Run each job in a process of its own; whether each succeeded."""
    pids = []
    for job in jobs:
        pid = os.fork()
        if pid == 0:
            ok = False
            try:
                ok = job()
            finally:
                os._exit(0 if ok else 1)
        pids.append(pid)
    return [os.waitpid(pid, 0)[1] == 0 for pid in pids]


def run_and_save(f, ops):
    """Run in a child, leaving the final model where the parent finds it."""
    ok = f.run(ops)
    with open(f"/tmp/model-{f.name}", "wb") as out:
        out.write(f.model)
    return ok


def model_of(f):
    with open(f"/tmp/model-{f.name}", "rb") as m:
        return m.read()


def verify_after_remount(dev, mnt, files, expect):
    """Compare every file with its final model, after a remount."""
    t.remount(dev, mnt)
    bad = []
    for rel, want in files:
        with open(os.path.join(mnt, rel), "rb") as f:
            got = f.read()
        if got != want:
            bad.append(f"{rel}: {len(got)} bytes, model {len(want)}")
        expect.add("/" + rel, type="f", size=len(want), sha256=hashlib.sha256(want).hexdigest())
    t.emit("FAIL" if bad else "PASS", "fsx/remount-verify", f"{len(files)} files after a remount"
           + (": " + "; ".join(bad) if bad else ""))


def suite(a):
    dev, mnt = a.dev, a.mnt
    first, last = (int(x) for x in a.seeds.split("-"))
    t.mount(dev, mnt)
    # A file whose run failed has been reported, and is not compared again.
    files = []
    refused = probe_fallocate(mnt)
    for d in ("single", "distinct", "shared"):
        os.makedirs(os.path.join(mnt, d), exist_ok=True)

    for seed in range(first, last + 1):
        f = Fsx(f"single-{seed}", os.path.join(mnt, f"single/s{seed}"), seed, refused, dev, mnt)
        if f.run(a.ops):
            files.append((f"single/s{seed}", bytes(f.model)))

    # Concurrent processes, without remounts.
    distinct = [Fsx(f"distinct-{i}", os.path.join(mnt, f"distinct/p{i}"), last + 1 + i, refused,
                    mnt=mnt) for i in range(a.procs)]
    oks = in_children([lambda f=f: run_and_save(f, a.ops) for f in distinct])
    files += [(f"distinct/p{i}", model_of(f)) for i, (f, ok) in enumerate(zip(distinct, oks)) if ok]

    shared_path = os.path.join(mnt, "shared/file")
    with open(shared_path, "wb") as f:
        f.truncate(MAX_SIZE)
    shared = [Fsx(f"shared-{i}", shared_path, last + 1 + a.procs + i, refused, mnt=mnt,
                  stripes=(i, a.procs)) for i in range(a.procs)]
    for f in shared:
        f.model = bytearray(MAX_SIZE)
    if all(in_children([lambda f=f: run_and_save(f, a.ops) for f in shared])):
        whole = bytearray(MAX_SIZE)
        for i, f in enumerate(shared):
            model = model_of(f)
            for at in range(i * STRIPE, MAX_SIZE, a.procs * STRIPE):
                whole[at:at + STRIPE] = model[at:at + STRIPE]
        files.append(("shared/file", bytes(whole)))

    expect = t.Expect()
    verify_after_remount(dev, mnt, files, expect)
    expect.save()
    t.walk(mnt)
    t.umount(mnt)
    return 0


def replay(a):
    with open(a.log) as f:
        header = json.loads(f.readline())
        ops = [json.loads(line) for line in f]
    t.mount(a.dev, a.mnt)
    path = os.path.join(a.mnt, header["path"])
    os.makedirs(os.path.dirname(path), exist_ok=True)
    stripes = tuple(header["stripes"]) if header["stripes"] else None
    f = Fsx(header["name"], path, header["seed"], set(header["unsupported"]), a.dev, a.mnt, stripes)
    if stripes:
        with open(path, "wb") as out:
            out.truncate(MAX_SIZE)
        f.model = bytearray(MAX_SIZE)
    f.run(ops, header)
    t.umount(a.mnt)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("suite")
    p.add_argument("dev")
    p.add_argument("mnt")
    p.add_argument("--seeds", default="1-8")
    p.add_argument("--ops", type=int, default=10000)
    p.add_argument("--procs", type=int, default=4)
    p = sub.add_parser("replay")
    p.add_argument("dev")
    p.add_argument("mnt")
    p.add_argument("log")
    a = ap.parse_args()
    return suite(a) if a.cmd == "suite" else replay(a)


if __name__ == "__main__":
    sys.exit(main())
