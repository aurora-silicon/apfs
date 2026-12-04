#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Time developer workloads against a mounted volume.

These are what a checkout, a dependency install and a build reduce to:
thousands of small files, deep directories, and repeated stat and open. Run
identically on both sides so the numbers can be compared directly.
"""
import os
import subprocess
import sys
import time


REPEATS = int(os.environ.get("APFUSE_BENCH_REPEATS", "4"))


def run(cmd, cwd, repeats=None):
    """Time a command, reporting its steady state.

    Wall time and system time are both reported. Wall time is what a developer
    feels, but it also carries whatever the tool itself costs, and the tools
    are not the same build on the two systems. System time is the part the
    kernel and the filesystem are responsible for, which is what a filesystem
    can actually influence.

    The first pass populates whatever caches exist; the number worth comparing
    is the steady state, so the best of several passes is reported.
    """
    best_wall = float("inf")
    best_sys = float("inf")
    for _ in range(repeats if repeats is not None else REPEATS):
        before = os.times()
        t0 = time.perf_counter()
        subprocess.run(
            cmd, cwd=cwd, shell=True,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        wall = time.perf_counter() - t0
        after = os.times()
        # children_system: the kernel time the workload itself spent.
        sys_time = after.children_system - before.children_system
        if wall < best_wall:
            best_wall = wall
        best_sys = min(best_sys, sys_time)
    return best_wall, best_sys


# Two of the workloads are implemented here rather than shelled out, because
# the tools that would otherwise do them differ between the two systems and
# the comparison is meant to be about the filesystem.
SELF = os.path.abspath(__file__)

WORKLOADS = [
    ("find-all", "find . -type f"),
    ("walk-stat", f"python3 {SELF} --walk-stat ."),
    ("walk-read", f"python3 {SELF} --walk-read ."),
    ("du", "du -sk ."),
    ("grep-tree", "grep -rl needle-not-present ."),
    ("read-all", "find . -type f -print0 | xargs -0 cat"),
    ("ls-recursive", "ls -lR"),
    ("git-status", "git -C repo status --porcelain"),
    ("git-log", "git -C repo log --stat"),
    ("git-fsck", "git -C repo fsck --no-progress"),
]

def walk_stat(root):
    n = 0
    for dirpath, dirs, files in os.walk(root):
        for name in dirs + files:
            try:
                os.lstat(os.path.join(dirpath, name))
                n += 1
            except OSError:
                pass
    return n


def walk_read(root):
    total = 0
    for dirpath, _, files in os.walk(root):
        for name in files:
            try:
                with open(os.path.join(dirpath, name), "rb") as f:
                    while chunk := f.read(1 << 20):
                        total += len(chunk)
            except OSError:
                pass
    return total


if __name__ == "__main__" and "--walk-stat" in sys.argv:
    walk_stat(sys.argv[-1])
    sys.exit(0)
if __name__ == "__main__" and "--walk-read" in sys.argv:
    walk_read(sys.argv[-1])
    sys.exit(0)

def wanted(name, root):
    """Whether a workload can run against this tree."""
    return not name.startswith("git") or os.path.isdir(
        os.path.join(root, "repo", ".git")
    )


def compare(roots):
    """Time several trees against each other, alternating between them.

    Timing one tree through every workload and then the next measures the
    machine drifting as much as it measures the trees: on a laptop with a
    virtual machine on it the same tree has come out four times apart between
    one run and the next. Alternating puts whatever the machine is doing
    across both sides, and the best of several passes is what is reported, so
    a slow pass costs both equally or neither.
    """
    for name, cmd in WORKLOADS:
        best = {}
        for label, root in roots:
            if not wanted(name, root):
                break
            best[label] = (float("inf"), float("inf"))
        else:
            for _ in range(REPEATS):
                for label, root in roots:
                    wall, sys_time = run(cmd, root, repeats=1)
                    best[label] = (min(best[label][0], wall),
                                   min(best[label][1], sys_time))
            cols = "\t".join(f"{best[l][0]:.3f}\t{best[l][1]:.3f}"
                              for l, _ in roots)
            print(f"{name}\t{cols}", flush=True)


if __name__ == "__main__":
    if "=" in sys.argv[1]:
        compare([tuple(a.split("=", 1)) for a in sys.argv[1:]])
        sys.exit(0)
    root = sys.argv[1]
    only = sys.argv[2:] or None
    for name, cmd in WORKLOADS:
        if only and name not in only:
            continue
        if not wanted(name, root):
            continue
        wall, sys_time = run(cmd, root)
        print(f"{name}\t{wall:.3f}\t{sys_time:.3f}", flush=True)
