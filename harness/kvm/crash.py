#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Crash consistency: a seeded workload, a guest killed at a random moment,
and what a fresh mount of the volume must then hold.

    crash.py workload DEV MNT JOURNAL SEED
    crash.py verify DEV MNT JOURNAL SEED

`workload` mounts the volume, makes four directories durable and then runs
operations drawn from SEED, without end, until crash-suite.sh kills the
guest: creating, writing, appending to, truncating, punching, renaming
between directories and unlinking files, and fsync (of a file and its
directory), fdatasync and sync. Each time one of those three returns, a
record of it goes to the JOURNAL device with O_DIRECT and O_DSYNC before the
workload goes on, so the journal says which of them surely finished.

`verify`, in a fresh guest on the killed image, draws the same operations
again up to the first durability operation the journal does not have (the
workload cannot have gone further), and checks the volume against them:

- every file the journal says was made durable, and not touched since, is
  there at its durable path with exactly its durable contents;
- a file touched since then holds, cell by cell, its durable contents or
  what an operation after that point could have left there;
- nothing a durable sync removed is back, no file is in two places, and
  nothing is on the volume that the workload did not make;
- no file holds bytes it was never given: file contents are 16-byte cells,
  (file id | operation << 32, cell index), so a cell names the file and the
  place it was written for, and a cell of zeros is accepted only where the
  file had a hole or an operation after the durable point made one.

Then it writes, syncs and removes a little more, remounts, and hands the
host what the apfuse CLI must find: the exact contents of every file whose
contents the journal fixes.
"""

import array
import hashlib
import mmap
import os
import random
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import apfstest as t  # noqa: E402

DIRS = ["d0", "d1", "d2", "d3"]
MAX_CELLS = 1 << 16
MAX_FILES = 40
RECORD = 4096
MAGIC = b"CRASHJ1 "
DURABLE = ("fsync", "fdatasync", "seal", "sync")
WEIGHTS = {"create": 8, "write": 25, "append": 10, "big": 2, "truncate": 5, "punch": 5,
           "rename": 5, "unlink": 4, "fsync": 10, "fdatasync": 4, "seal": 3, "sync": 2}


def cells(fid, seq, start, n):
    """The bytes operation SEQ writes to cells [start, start + n) of FID."""
    a = array.array("Q", bytes(16 * n))
    a[0::2] = array.array("Q", [fid | (seq << 32)]) * n
    a[1::2] = array.array("Q", range(start, start + n))
    return a.tobytes()


class Workload:
    """The operations a seed draws, which depend on nothing the volume
    says, so the workload and its verification draw the same ones."""

    def __init__(self, seed, punch):
        self.rng = random.Random(seed)
        self.punch = punch
        self.files = {}      # fid: [dir, cells, sealed]
        self.next_fid = 1

    def ops(self):
        i = 0
        while True:
            op = self.draw(i)
            if op:
                yield op
                i += 1

    def draw(self, i):
        rng = self.rng
        kinds = [k for k in WEIGHTS if k != "punch" or self.punch]
        kind = rng.choices(kinds, [WEIGHTS[k] for k in kinds])[0]
        # A sealed file is never changed again, only, at last, removed.
        open_files = [f for f, (_, _, sealed) in self.files.items() if not sealed]
        if kind == "sync":
            return {"i": i, "op": "sync"}
        if kind == "create" or not (list(self.files) if kind == "unlink" else open_files):
            if len(self.files) < MAX_FILES:
                fid, self.next_fid = self.next_fid, self.next_fid + 1
                self.files[fid] = [rng.choice(DIRS), 0, False]
                return {"i": i, "op": "create", "fid": fid, "dir": self.files[fid][0]}
            kind = "unlink"
        fid = rng.choice(list(self.files) if kind == "unlink" else open_files)
        entry = self.files[fid]
        op = {"i": i, "op": kind, "fid": fid}
        size = entry[1]
        if kind in ("write", "append", "big"):
            n = rng.randint(1, 4096) if kind != "big" else MAX_CELLS // 2
            start = size if kind == "append" else rng.randrange(0, min(size + 256, MAX_CELLS))
            n = min(n, MAX_CELLS - start)
            if n <= 0:
                return None
            op.update(start=start, n=n)
            entry[1] = max(size, start + n)
        elif kind == "truncate":
            op["size"] = rng.randrange(0, size + 1) if rng.random() < 0.6 else rng.randrange(0, MAX_CELLS)
            entry[1] = op["size"]
        elif kind == "punch":
            start = rng.randrange(0, max(size, 1))
            op.update(start=start, n=rng.randint(1, 2048))
        elif kind == "rename":
            op["dir"] = rng.choice([d for d in DIRS if d != entry[0]])
            entry[0] = op["dir"]
        elif kind == "unlink":
            del self.files[fid]
        elif kind == "seal":
            entry[2] = True
        return op


# -- the workload

class Journal:
    """Records written straight to a device, one block each."""

    def __init__(self, path):
        self.fd = os.open(path, os.O_RDWR | os.O_DIRECT | os.O_DSYNC)
        self.buf = mmap.mmap(-1, RECORD)
        self.n = 0
        self.capacity = os.lseek(self.fd, 0, os.SEEK_END) // RECORD

    def write(self, text):
        self.buf.seek(0)
        self.buf.write(MAGIC + text.encode() + b"\n")
        self.buf.write(bytes(RECORD - self.buf.tell()))
        os.pwrite(self.fd, self.buf, self.n * RECORD)
        self.n += 1


def read_journal(path):
    records = []
    with open(path, "rb") as f:
        while (block := f.read(RECORD)).startswith(MAGIC):
            records.append(block[len(MAGIC):].split(b"\n", 1)[0].decode())
    return records


def probe_punch(mnt):
    path = os.path.join(mnt, "probe")
    with open(path, "wb") as f:
        f.write(bytes(65536))
        try:
            t.fallocate(f.fileno(), t.FALLOC_PUNCH_HOLE | t.FALLOC_KEEP_SIZE, 4096, 4096)
            ok = True
        except OSError as e:
            if not t.unsupported(e):
                raise
            ok = False
    os.unlink(path)
    return ok


def workload(dev, mnt, journal, seed):
    t.mount(dev, mnt)
    log = Journal(journal)
    punch = probe_punch(mnt)
    for d in DIRS:
        os.mkdir(os.path.join(mnt, d))
        t.fsync_path(os.path.join(mnt, d))
    os.sync()
    log.write(f"start punch={int(punch)}")
    paths = {}
    print("WORKLOAD_START", flush=True)
    for op in Workload(int(seed), punch).ops():
        kind, fid = op["op"], op.get("fid")
        if kind == "create":
            paths[fid] = os.path.join(mnt, op["dir"], f"f{fid}")
            os.close(os.open(paths[fid], os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644))
        elif kind in ("write", "append", "big"):
            fd = os.open(paths[fid], os.O_WRONLY)
            os.pwrite(fd, cells(fid, op["i"], op["start"], op["n"]), op["start"] * 16)
            os.close(fd)
        elif kind == "truncate":
            os.truncate(paths[fid], op["size"] * 16)
        elif kind == "punch":
            fd = os.open(paths[fid], os.O_WRONLY)
            t.fallocate(fd, t.FALLOC_PUNCH_HOLE | t.FALLOC_KEEP_SIZE, op["start"] * 16, op["n"] * 16)
            os.close(fd)
        elif kind == "rename":
            new = os.path.join(mnt, op["dir"], f"f{fid}")
            os.rename(paths[fid], new)
            paths[fid] = new
        elif kind == "unlink":
            os.unlink(paths.pop(fid))
        elif kind in ("fsync", "seal", "fdatasync"):
            fd = os.open(paths[fid], os.O_RDONLY)
            (os.fdatasync if kind == "fdatasync" else os.fsync)(fd)
            os.close(fd)
            if kind != "fdatasync":
                t.fsync_path(os.path.dirname(paths[fid]))
        elif kind == "sync":
            os.sync()
        if kind in DURABLE:
            log.write(str(op["i"]))
            if log.n == log.capacity:
                # Nothing more can be journaled: wait for the kill.
                print("JOURNAL_FULL", flush=True)
                time.sleep(3600)
    return 0


# -- verification

class File:
    """What may be on the volume for one file id.

    `data` is the contents as of the last durable point, one operation
    number per cell (0 for zeros), or None before there is one; `data_since`
    the operations on the contents after it. `name` is the path the file
    surely has after the last durable point for its name (GONE once its
    removal is durable), and `name_since` the renames and unlinks after."""

    GONE = "gone"

    def __init__(self, fid, path, op):
        self.fid, self.path = fid, path
        self.cells = array.array("I")
        self.data, self.data_since = None, [op]
        self.name, self.name_since = None, [op]

    def apply(self, op):
        kind = op["op"]
        c = self.cells
        if kind in ("write", "append", "big"):
            end = op["start"] + op["n"]
            if end > len(c):
                c.extend(array.array("I", bytes(4 * (end - len(c)))))
            c[op["start"]:end] = array.array("I", [op["i"]]) * op["n"]
        elif kind == "truncate":
            if op["size"] < len(c):
                del c[op["size"]:]
            else:
                c.extend(array.array("I", bytes(4 * (op["size"] - len(c)))))
        elif kind == "punch":
            end = min(op["start"] + op["n"], len(c))
            if end > op["start"]:
                c[op["start"]:end] = array.array("I", bytes(4 * (end - op["start"])))
        if kind in ("rename", "unlink"):
            self.name_since.append(op)
        else:
            self.data_since.append(op)

    def durable(self, name=True):
        self.data, self.data_since = array.array("I", self.cells), []
        if name:
            self.name, self.name_since = self.path, []

    def paths(self):
        """Where the file may be found after the crash."""
        out = {self.name} if self.name not in (None, File.GONE) else set()
        out |= {o["path"] for o in self.name_since if o["op"] in ("rename", "create")}
        return out

    def may_be_absent(self):
        return self.name is None or any(o["op"] == "unlink" for o in self.name_since)

    def fixed(self):
        """Whether the journal fixes exactly what the file holds and where."""
        return self.data is not None and not self.data_since and self.name not in (None, File.GONE) \
            and not self.name_since

    def contents(self, seqs):
        hi = array.array("Q", ((self.fid | (s << 32)) if s else 0 for s in seqs))
        lo = array.array("Q", (x if s else 0 for x, s in enumerate(seqs)))
        out = array.array("Q", bytes(16 * len(seqs)))
        out[0::2], out[1::2] = hi, lo
        return out.tobytes()

    def check(self, data):
        """What is wrong with DATA as this file's contents, or None."""
        if len(data) % 16:
            return f"{len(data)} bytes, not a whole number of cells"
        n = len(data) // 16
        history = self.data_since
        sizes = {len(self.data)} if self.data is not None else {0}
        size = len(self.data) if self.data is not None else 0
        for op in history:
            if op["op"] in ("write", "append", "big"):
                size = max(size, op["start"] + op["n"])
            elif op["op"] == "truncate":
                size = op["size"]
            sizes.add(size)
        if n not in sizes:
            return f"{n} cells, which no operation since the durable point left"
        writes = [(o["start"], o["start"] + o["n"], o["i"]) for o in history
                  if o["op"] in ("write", "append", "big")]
        zeroing = [(o["start"], o["start"] + o["n"]) for o in history if o["op"] == "punch"]
        zeroing += [(o["size"], MAX_CELLS) for o in history if o["op"] == "truncate"]
        base = self.data
        a = array.array("Q", data)
        for x in range(n):
            hi, lo = a[2 * x], a[2 * x + 1]
            durable = base[x] if base is not None and x < len(base) else 0
            if hi == 0 and lo == 0:
                if base is None or durable == 0 or any(s <= x < e for s, e in zeroing):
                    continue
                return f"cell {x} is zeros, durable since operation {durable}"
            fid, seq = hi & 0xFFFFFFFF, hi >> 32
            if fid != self.fid or lo != x:
                return f"cell {x} holds cell {lo} of file {fid}: garbage"
            if seq == durable and base is not None:
                continue
            if not any(s <= x < e and seq == i for s, e, i in writes):
                return f"cell {x} was written by operation {seq}, which did not write it"
        return None


def simulate(seed, records):
    """The files after drawing operations up to the first durability
    operation the journal lacks, durable points taken from the journal."""
    punch = records[0] == "start punch=1"
    done = {int(r) for r in records[1:]}
    last = max(done, default=-1)
    files = {}
    for op in Workload(seed, punch).ops():
        kind, i = op["op"], op["i"]
        recorded = i in done
        if kind == "create":
            op["path"] = f"{op['dir']}/f{op['fid']}"
            files[op["fid"]] = File(op["fid"], op["path"], op)
        elif kind == "sync":
            if recorded:
                for f in files.values():
                    f.durable()
                    if f.path is None:
                        f.name = File.GONE
        else:
            f = files[op["fid"]]
            if kind == "rename":
                op["path"] = f"{op['dir']}/f{f.fid}"
                f.path = op["path"]
            elif kind == "unlink":
                f.path = None
            if kind in ("fsync", "seal", "fdatasync"):
                if recorded:
                    f.durable(name=kind != "fdatasync")
            else:
                f.apply(op)
        if kind in DURABLE and i > last:
            break
    return files, i


def scan(mnt):
    """Every file on the volume, by file id, and anything that is not one."""
    found, strange = {}, []
    for d in sorted(os.listdir(mnt)):
        if d not in DIRS:
            strange.append(d)
            continue
        for name in sorted(os.listdir(os.path.join(mnt, d))):
            if name.startswith("f") and name[1:].isdigit():
                found.setdefault(int(name[1:]), []).append(f"{d}/{name}")
            else:
                strange.append(f"{d}/{name}")
    return found, strange


def verify(dev, mnt, journal, seed):
    records = read_journal(journal)
    expect = t.Expect()

    def body():
        t.check(records, "the journal holds nothing")
        files, stop = simulate(int(seed), records)
        t.mount(dev, mnt)
        found, strange = scan(mnt)
        bad = [f"{s}: not made by the workload" for s in strange]
        must = exact = 0
        for fid, f in sorted(files.items()):
            where = found.pop(fid, [])
            if len(where) > 1:
                bad.append(f"f{fid} at {where}")
                continue
            if not where:
                if not f.may_be_absent() and f.name != File.GONE:
                    bad.append(f"f{fid}: missing, durable at {f.name}")
                continue
            if f.name == File.GONE:
                bad.append(f"f{fid}: back at {where[0]} after a durable removal")
                continue
            if where[0] not in f.paths():
                bad.append(f"f{fid} at {where[0]}, which is not among {sorted(f.paths())}")
            with open(os.path.join(mnt, where[0]), "rb") as fh:
                data = fh.read()
            problem = f.check(data)
            if problem:
                bad.append(f"f{fid} at {where[0]}: {problem}")
            must += not f.may_be_absent()
            if f.fixed():
                exact += 1
                if data != f.contents(f.data):
                    bad.append(f"f{fid}: not its durable contents")
                expect.add(f"/{where[0]}", type="f", size=len(data),
                           sha256=hashlib.sha256(f.contents(f.data)).hexdigest())
        bad += [f"f{fid}: never made, found at {w}" for fid, w in found.items()]
        if bad:
            raise t.Fail("; ".join(bad[:6]) + (f" and {len(bad) - 6} more" if len(bad) > 6 else ""))
        return (f"{len(records) - 1} durability records, stopped by op {stop}: "
                f"{len(files)} files, {must} that had to be there, {exact} exactly known")

    def after():
        """The recovered volume takes more writes, and keeps them."""
        post = os.path.join(mnt, "d0", "after")
        data = os.urandom(1 << 20)
        with open(post, "wb") as fh:
            fh.write(data)
            os.fsync(fh.fileno())
        os.sync()
        t.remount(dev, mnt)
        with open(post, "rb") as fh:
            t.check(fh.read() == data, "a file written after recovery")
        expect.add("/d0/after", type="f", size=len(data), sha256=hashlib.sha256(data).hexdigest())

    t.run_tests([(f"crash/verify-{seed}", body), (f"crash/after-{seed}", after)])
    expect.save()
    t.walk(mnt)
    t.umount(mnt)
    return 0


def main():
    cmd, dev, mnt, journal, seed = sys.argv[1:]
    return (workload if cmd == "workload" else verify)(dev, mnt, journal, seed)


if __name__ == "__main__":
    sys.exit(main())
