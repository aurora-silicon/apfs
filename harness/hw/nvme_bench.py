#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Read speed of a sealed System volume through each reader, on real hardware.

    nvme_bench.py KIT DEVICE SLOT WORKDIR [ROUNDS]

DEVICE is a read-only loop device over the container's partition. The
readers are the Rust-engine module (KIT/apfs.ko), the C module
(KIT/old-apfs.ko, when there is one) and FUSE (KIT/apfuse-mount); every
mount is read-only. Each workload runs on a mount of its own after the page
cache is dropped, and the rounds rotate the readers' order, so whatever
else the machine does weighs on all of them alike. The result is the median
of the rounds (default 3).

    tree        every entry listed, lstat()ed and its attributes listed, cold
    tree-warm   the same again on the same mount
    large       the largest files, up to 1 GiB in all, read in order, cold
    small       every file under usr/bin and usr/lib read whole, cold
    random-4k   4 KiB at 4,000 random places in the largest file, cold
"""
import os
import random
import statistics
import subprocess
import sys
import time


def drop_caches():
    os.sync()
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3\n")


class Reader:
    def __init__(self, name, kit, dev, slot, mnt):
        self.name, self.kit, self.dev, self.slot, self.mnt = name, kit, dev, slot, mnt
        self.proc = None

    def __enter__(self):
        opts = f"ro,volume={self.slot}"
        if self.name == "fuse":
            self.proc = subprocess.Popen([f"{self.kit}/apfuse-mount", self.dev, self.mnt, "-o",
                                          f"{opts},foreground,threads=4"],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(400):
                if os.path.ismount(self.mnt):
                    break
                if self.proc.poll() is not None:
                    raise OSError(f"apfuse-mount exited {self.proc.returncode}")
                time.sleep(0.05)
            else:
                raise OSError("apfuse-mount never mounted")
        else:
            subprocess.run(["mount", "-i", "-t", "apfs", "-o", f"{opts},nodev,nosuid,noexec",
                            self.dev, self.mnt], check=True, stderr=subprocess.DEVNULL)
        return self

    def __exit__(self, *exc):
        subprocess.run(["umount", self.mnt], check=True)
        if self.proc:
            self.proc.wait(timeout=60)


def load(module):
    subprocess.run(["rmmod", "apfs"], stderr=subprocess.DEVNULL)
    if module:
        subprocess.run(["insmod", module], check=True)


def tree(root):
    n = 0
    for dirpath, dirs, files in os.walk(root):
        for name in dirs + files:
            p = os.path.join(dirpath, name)
            os.lstat(p)
            try:
                os.listxattr(p, follow_symlinks=False)
            except OSError:
                pass
            n += 1
    return n


def read_all(paths):
    buf = bytearray(1 << 20)
    total = 0
    for p in paths:
        with open(p, "rb", buffering=0) as f:
            while n := f.readinto(buf):
                total += n
    return total


def plan(root):
    """The files each workload reads, chosen once, by path in the volume."""
    sizes = []
    small = []
    for dirpath, _, files in os.walk(root):
        rel = os.path.relpath(dirpath, root)
        for name in files:
            p = os.path.join(dirpath, name)
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not (st.st_mode & 0o170000 == 0o100000):
                continue
            sizes.append((st.st_size, os.path.join(rel, name)))
            if rel.split("/")[:2] in (["usr", "bin"], ["usr", "lib"]):
                small.append(os.path.join(rel, name))
    sizes.sort(reverse=True)
    large, total = [], 0
    for size, rel in sizes:
        if total + size > 1 << 30:
            continue
        large.append(rel)
        total += size
        if total > (1 << 30) - (1 << 20):
            break
    biggest = sizes[0][1]
    rng = random.Random(7)
    offsets = [rng.randrange(0, max(1, sizes[0][0] // 4096)) * 4096 for _ in range(4000)]
    return large, sorted(small), biggest, offsets


def main():
    kit, dev, slot, work = sys.argv[1:5]
    rounds = int(sys.argv[5]) if len(sys.argv) > 5 else 3
    mnt = os.path.join(work, "bench")
    os.makedirs(mnt, exist_ok=True)
    readers = [("rust", f"{kit}/apfs.ko")]
    if os.path.exists(f"{kit}/old-apfs.ko"):
        readers.append(("c", f"{kit}/old-apfs.ko"))
    readers.append(("fuse", None))

    # A reader that cannot mount the volume at all (the C module and a newer
    # sealed volume) is left out rather than failing the others.
    usable = []
    for name, module in readers:
        load(module)
        try:
            with Reader(name, kit, dev, slot, mnt):
                usable.append((name, module))
        except (OSError, subprocess.CalledProcessError) as e:
            print(f"BENCH {name} cannot mount the volume ({e}); left out")
    readers = usable
    if not readers or readers[0][0] != "rust":
        print("BENCH the Rust-engine module cannot mount the volume")
        return 1
    load(readers[0][1])
    with Reader("rust", kit, dev, slot, mnt):
        large, small, biggest, offsets = plan(mnt)
        large_bytes = sum(os.path.getsize(os.path.join(mnt, p)) for p in large)
        small_bytes = sum(os.path.getsize(os.path.join(mnt, p)) for p in small)

    def workloads(r):
        root = r.mnt
        yield "tree", lambda: tree(root), "entries/s"
        yield "large", lambda: read_all(os.path.join(root, p) for p in large) / (1 << 20), "MiB/s"
        yield "small", lambda: read_all(os.path.join(root, p) for p in small) / (1 << 20), "MiB/s"

        def scattered():
            fd = os.open(os.path.join(root, biggest), os.O_RDONLY)
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_RANDOM)
            for off in offsets:
                os.pread(fd, 4096, off)
            os.close(fd)
            return len(offsets)
        yield "random-4k", scattered, "reads/s"

    results = {}
    for rnd in range(rounds):
        order = readers[rnd % len(readers):] + readers[:rnd % len(readers)]
        for name, module in order:
            load(module)
            for work_name, fn, unit in workloads(Reader(name, kit, dev, slot, mnt)):
                drop_caches()
                with Reader(name, kit, dev, slot, mnt):
                    t = time.perf_counter()
                    amount = fn()
                    rate = amount / (time.perf_counter() - t)
                    results.setdefault((work_name, unit), {}).setdefault(name, []).append(rate)
                    if work_name == "tree":
                        t = time.perf_counter()
                        amount = fn()
                        rate = amount / (time.perf_counter() - t)
                        results.setdefault(("tree-warm", unit), {}).setdefault(name, []).append(rate)
    load(None)
    names = [n for n, _ in readers]
    print(f"BENCH System volume read, median of {rounds} rounds: large = {len(large)} files, "
          f"{large_bytes >> 20} MiB; small = {len(small)} files, {small_bytes >> 20} MiB")
    print(f"{'workload':<11}" + "".join(f"{n:>14}" for n in names) + "   unit"
          + "".join(f"{'rust/' + n:>10}" for n in names[1:]))
    for (work_name, unit), by in results.items():
        med = {n: statistics.median(by[n]) for n in names if n in by}
        print(f"{work_name:<11}" + "".join(f"{med.get(n, 0):>14.0f}" for n in names) + f"   {unit}"
              + "".join(f"{med['rust'] / med[n]:>10.2f}" for n in names[1:] if med.get(n)))


if __name__ == "__main__":
    sys.exit(main())
