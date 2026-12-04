#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Write-path benchmarks, in the guest, and their summary, on the host.

    bench.py run DEV MNT LABEL     (guest) every workload once
    bench.py summary LOG...        (host) the median of each across runs

`run` times, on a fresh volume:

  create            empty files made in one directory, files/s
  create-fsync      4 KiB files made, written and fsync()ed, files/s
  seq-write         a 256 MiB file in 1 MiB writes, then fsync, MiB/s
  seq-read          the same file from cold caches after a remount, MiB/s
  rand-overwrite    4 KiB pwrite and fsync at random places of a 64 MiB
                    file, ops/s, with the latency of each pair
  fsync-append      4 KiB appended and fsync()ed, the latency of each
  untar             a generated tree of 5,000 files (40 MiB) extracted and
                    synced, files/s
  walk-cold         every entry of that tree stat()ed and its attributes
                    listed after a remount, entries/s; walk-warm again

and prints each result as `BENCH {json}`: label, test, value, unit, and
latency percentiles in milliseconds where there are any. `summary` reads
those lines from suite logs and prints, per label and test, the median of
the runs, then the same as one JSON object.
"""

import io
import json
import os
import random
import statistics
import sys
import tarfile
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib"))
import apfstest as t  # noqa: E402

MiB = 1 << 20


def emit(label, test, value, unit, latencies=None):
    row = {"label": label, "test": test, "value": round(value, 2), "unit": unit}
    if latencies:
        ms = sorted(x * 1000 for x in latencies)
        row.update({f"p{p}": round(ms[min(len(ms) - 1, len(ms) * p // 100)], 3) for p in (50, 90, 99)})
        row["max"] = round(ms[-1], 3)
    print("BENCH " + json.dumps(row), flush=True)


def timed(fn):
    start = time.perf_counter()
    fn()
    return time.perf_counter() - start


class Run:
    def __init__(self, dev, mnt, label):
        self.dev, self.mnt, self.label = dev, mnt, label

    def path(self, *parts):
        return os.path.join(self.mnt, *parts)

    def cold(self):
        t.remount(self.dev, self.mnt)

    def create(self, n=5000):
        os.mkdir(self.path("create"))
        names = [self.path("create", f"file-{i:05d}") for i in range(n)]
        took = timed(lambda: [os.close(os.open(p, os.O_CREAT | os.O_WRONLY, 0o644)) for p in names])
        emit(self.label, "create", n / took, "files/s")

    def create_fsync(self, n=500):
        os.mkdir(self.path("create-fsync"))
        block = os.urandom(4096)

        def work():
            for i in range(n):
                fd = os.open(self.path("create-fsync", f"file-{i:04d}"), os.O_CREAT | os.O_WRONLY, 0o644)
                os.write(fd, block)
                os.fsync(fd)
                os.close(fd)
        emit(self.label, "create-fsync", n / timed(work), "files/s")

    def sequential(self, mib=256):
        chunk = os.urandom(MiB)

        def write():
            with open(self.path("seq"), "wb", buffering=0) as f:
                for _ in range(mib):
                    f.write(chunk)
                f.flush()
                os.fsync(f.fileno())
        emit(self.label, "seq-write", mib / timed(write), "MiB/s")
        self.cold()
        buf = bytearray(MiB)

        def read():
            with open(self.path("seq"), "rb", buffering=0) as f:
                while f.readinto(buf):
                    pass
        emit(self.label, "seq-read", mib / timed(read), "MiB/s")
        os.unlink(self.path("seq"))

    def random_overwrite(self, mib=64, n=2000):
        rng = random.Random(5)
        with open(self.path("random"), "wb") as f:
            for _ in range(mib):
                f.write(os.urandom(MiB))
            f.flush()
            os.fsync(f.fileno())
        fd = os.open(self.path("random"), os.O_WRONLY)
        block = os.urandom(4096)
        latencies = []
        for _ in range(n):
            at = rng.randrange(mib * MiB // 4096) * 4096
            start = time.perf_counter()
            os.pwrite(fd, block, at)
            os.fsync(fd)
            latencies.append(time.perf_counter() - start)
        os.close(fd)
        emit(self.label, "rand-overwrite", n / sum(latencies), "ops/s", latencies)
        os.unlink(self.path("random"))

    def fsync_append(self, n=1000):
        fd = os.open(self.path("append"), os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o644)
        block = os.urandom(4096)
        latencies = []
        for _ in range(n):
            start = time.perf_counter()
            os.write(fd, block)
            os.fsync(fd)
            latencies.append(time.perf_counter() - start)
        os.close(fd)
        emit(self.label, "fsync-append", n / sum(latencies), "ops/s", latencies)

    def untar(self, dirs=50, files=100):
        rng = random.Random(6)
        tar = io.BytesIO()
        with tarfile.open(fileobj=tar, mode="w") as out:
            for d in range(dirs):
                for f in range(files):
                    data = rng.randbytes(rng.randrange(0, 16384))
                    info = tarfile.TarInfo(f"tree/d{d:02d}/f{f:03d}")
                    info.size = len(data)
                    out.addfile(info, io.BytesIO(data))
        os.mkdir(self.path("untar"))

        def work():
            tar.seek(0)
            with tarfile.open(fileobj=tar, mode="r") as archive:
                archive.extractall(self.path("untar"), filter="data")
            os.sync()
        emit(self.label, "untar", dirs * files / timed(work), "files/s")

    def walk(self):
        def survey():
            n = 0
            for dirpath, dirs, names in os.walk(self.path("untar")):
                for name in dirs + names:
                    p = os.path.join(dirpath, name)
                    os.lstat(p)
                    os.listxattr(p, follow_symlinks=False)
                    n += 1
            return n
        self.cold()
        start = time.perf_counter()
        n = survey()
        emit(self.label, "walk-cold", n / (time.perf_counter() - start), "entries/s")
        start = time.perf_counter()
        survey()
        emit(self.label, "walk-warm", n / (time.perf_counter() - start), "entries/s")


def run(dev, mnt, label):
    t.mount(dev, mnt)
    r = Run(dev, mnt, label)
    for work in (r.create, r.create_fsync, r.sequential, r.random_overwrite, r.fsync_append,
                 r.untar, r.walk):
        work()
    t.walk(mnt)
    t.umount(mnt)
    return 0


def summary(logs):
    runs = {}
    for log in logs:
        with open(log) as f:
            for line in f:
                if line.startswith("BENCH "):
                    row = json.loads(line[6:])
                    runs.setdefault((row["label"], row["test"]), []).append(row)
    out = {}
    for (label, test), rows in sorted(runs.items()):
        median = {k: statistics.median(r[k] for r in rows) for k in rows[0]
                  if k not in ("label", "test", "unit")}
        out.setdefault(label, {})[test] = {"unit": rows[0]["unit"], "runs": len(rows), **median}
        extra = " ".join(f"{k}={median[k]:g}ms" for k in ("p50", "p90", "p99", "max") if k in median)
        print(f"{label:8} {test:15} {median['value']:>10.1f} {rows[0]['unit']:10} "
              f"(median of {len(rows)}) {extra}")
    print(json.dumps(out, sort_keys=True))
    return 0


def main():
    if sys.argv[1] == "summary":
        return summary(sys.argv[2:])
    return run(*sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
