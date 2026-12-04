#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Time the write workloads a developer machine actually runs.

A checkout, a dependency install and a build are mostly file creation: many
small files, written once, in deep directories. These run identically on both
sides so the numbers can be compared directly.
"""
import os
import shutil
import subprocess
import sys
import time

REPEATS = int(os.environ.get("APFUSE_BENCH_REPEATS", "3"))


def timed(fn, root):
    """Run `fn` against a fresh directory, reporting its best pass."""
    best_wall, best_sys = float("inf"), float("inf")
    for i in range(REPEATS):
        work = os.path.join(root, f"bench{i}")
        shutil.rmtree(work, ignore_errors=True)
        os.makedirs(work, exist_ok=True)
        before = os.times()
        t0 = time.perf_counter()
        fn(work)
        wall = time.perf_counter() - t0
        after = os.times()
        used = (after.system - before.system) + (
            after.children_system - before.children_system
        )
        best_wall = min(best_wall, wall)
        best_sys = min(best_sys, used)
        shutil.rmtree(work, ignore_errors=True)
    return best_wall, best_sys


def create_many(work, count=2000):
    """What a checkout does: many small files, written once."""
    for i in range(count):
        d = os.path.join(work, f"d{i // 100}")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, f"f{i}"), "wb") as f:
            f.write(b"x" * 512)


def create_deep(work, count=500):
    """A node_modules shape: a few files at the bottom of long paths."""
    for i in range(count):
        d = os.path.join(work, f"p{i % 20}", "node_modules", f"m{i}", "lib")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "index.js"), "wb") as f:
            f.write(b"module.exports = {}\n")


def append_stream(work, mb=64):
    """A build artefact: one large file written sequentially."""
    chunk = b"z" * (1 << 16)
    with open(os.path.join(work, "big.bin"), "wb") as f:
        for _ in range((mb << 20) // len(chunk)):
            f.write(chunk)


def rewrite(work, count=300):
    """An editor saving over the same files."""
    names = [os.path.join(work, f"f{i}") for i in range(count)]
    for n in names:
        with open(n, "wb") as f:
            f.write(b"a" * 4096)
    for n in names:
        with open(n, "wb") as f:
            f.write(b"b" * 4096)


def remove_tree(work, count=1500):
    """Cleaning a build directory."""
    for i in range(count):
        with open(os.path.join(work, f"f{i}"), "wb") as f:
            f.write(b"x")
    t0 = time.perf_counter()
    for i in range(count):
        os.unlink(os.path.join(work, f"f{i}"))
    return time.perf_counter() - t0


def git_clone(work):
    """The real thing, when a repository is available to clone."""
    src = os.environ.get("APFUSE_BENCH_REPO")
    subprocess.run(
        ["git", "clone", "--quiet", "--no-hardlinks", src, os.path.join(work, "repo")],
        check=False,
    )


WORKLOADS = [
    ("create-many", create_many),
    ("create-deep", create_deep),
    ("append-64m", append_stream),
    ("rewrite", rewrite),
    ("remove-tree", remove_tree),
]

if __name__ == "__main__":
    root = sys.argv[1]
    only = sys.argv[2:] or None
    work = list(WORKLOADS)
    if os.environ.get("APFUSE_BENCH_REPO"):
        work.append(("git-clone", git_clone))
    for name, fn in work:
        if only and name not in only:
            continue
        wall, used = timed(fn, root)
        print(f"{name}\t{wall:.3f}\t{used:.3f}", flush=True)
