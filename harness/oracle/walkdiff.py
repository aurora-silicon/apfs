#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Compare two walks of the same volume, and say whether the difference is
the one that was asked for.

A change to a volume moves more than the thing it was about: making a file in
a directory changes that directory's child count and the time on it, and so
does removing one. Treating every changed line as a failure would make every
check fail, and treating none of them as one would let a driver quietly
rewrite a file's contents while adding a name somewhere else.

So the comparison is by path. A path that arrives or leaves has to be one that
was supposed to. A path that stays may differ in its link count and its times,
because those are what a change to a directory means; everything else about it
— what it is, its permissions, its owner, its length, the space it takes, what
is in it, and its extended attributes — has to be exactly what it was, unless
it was named as one the operations were about.
"""
import sys

# The columns walk.py writes, in order.
PATH, TYPE, MODE, UID, GID, NLINK, SIZE, MTIME, CTIME, BTIME, BLOCKS, \
    DIGEST, XATTRS = range(13)

# What a change elsewhere is allowed to move.
MAY_MOVE = {NLINK, MTIME, CTIME}


def load(path):
    rows = {}
    with open(path) as f:
        for line in f:
            line = line.rstrip("\n")
            if not line:
                continue
            fields = line.split("\t")
            rows[fields[PATH]] = fields
    return rows


def wanted(arg):
    return {p for p in arg.split("\n") if p}


def main():
    before = load(sys.argv[1])
    after = load(sys.argv[2])
    want_added = wanted(sys.argv[3] if len(sys.argv) > 3 else "")
    want_gone = wanted(sys.argv[4] if len(sys.argv) > 4 else "")
    # Paths the operations were meant to change rather than add or remove:
    # a chmod, a chown, a rename onto an existing name.
    want_changed = wanted(sys.argv[5] if len(sys.argv) > 5 else "")

    added = set(after) - set(before)
    gone = set(before) - set(after)
    bad = []

    for p in sorted(added - want_added):
        bad.append(f"appeared without being asked for: {p}")
    for p in sorted(want_added - added):
        bad.append(f"was made but macOS does not see it: {p}")
    for p in sorted(gone - want_gone):
        bad.append(f"disappeared: {p}")
    for p in sorted(want_gone - gone):
        bad.append(f"was removed but macOS still sees it: {p}")
    for p in sorted(want_changed - (set(before) & set(after))):
        bad.append(f"was changed but macOS does not see it at all: {p}")
    for p in sorted(want_changed & set(before) & set(after)):
        if before[p] == after[p]:
            bad.append(f"was changed and macOS sees no difference: {p}")

    for p in sorted((set(before) & set(after)) - want_changed):
        a, b = before[p], after[p]
        for i in range(min(len(a), len(b))):
            if i in MAY_MOVE or a[i] == b[i]:
                continue
            bad.append(f"changed and should not have: {p} "
                       f"column {i + 1}: {a[i]!r} -> {b[i]!r}")

    for line in bad[:12]:
        print(line)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
