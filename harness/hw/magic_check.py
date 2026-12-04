#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Whether files on a mounted encrypted volume decrypt to what they say they are.

    magic_check.py MNT

An encrypted volume's metadata is checksummed, so a wrong key for it fails
the mount; file data is not, and a wrong key or DUN for a file reads back as
noise without an error. Files whose names promise a format — property
lists, SQLite databases, XML — are read from their start and their first
bytes held against that format. The output is counts only: no name and no
contents leave the machine.
"""
import os
import sys

FORMATS = {
    ".plist": (b"bplist00", b"<?xml", b"\xef\xbb\xbf<?xml"),
    ".db": (b"SQLite format 3\0", b"8tsd"),
    ".sqlite": (b"SQLite format 3\0",),
    ".sqlite3": (b"SQLite format 3\0",),
    ".xml": (b"<?xml", b"\xef\xbb\xbf<?xml", b"bplist00"),
}


def main():
    root = sys.argv[1]
    seen = {}
    for dirpath, _, files in os.walk(root):
        for name in files:
            ext = os.path.splitext(name)[1].lower()
            if ext not in FORMATS:
                continue
            path = os.path.join(dirpath, name)
            try:
                if os.path.islink(path) or os.path.getsize(path) < 16:
                    continue
                with open(path, "rb") as f:
                    head = f.read(16)
            except OSError:
                kind = "unreadable"
            else:
                if any(head.startswith(m) for m in FORMATS[ext]):
                    kind = "ok"
                elif head == bytes(16):
                    kind = "zeros"
                else:
                    kind = "other"
            seen.setdefault(ext, {}).setdefault(kind, 0)
            seen[ext][kind] += 1
    total_ok = sum(v.get("ok", 0) for v in seen.values())
    total = sum(sum(v.values()) for v in seen.values())
    for ext, kinds in sorted(seen.items()):
        print(f"MAGIC {ext} " + " ".join(f"{k}={n}" for k, n in sorted(kinds.items())))
    print(f"MAGIC {total_ok} of {total} files with a known format read back as that format")
    return 0 if total == 0 or total_ok * 10 >= total * 9 else 1


if __name__ == "__main__":
    sys.exit(main())
