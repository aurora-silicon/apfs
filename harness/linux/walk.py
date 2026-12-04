#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Produce the same listing as `apfuse walk`, from a mounted Linux filesystem.

Diffing this against the macOS listing for the same image is the end-to-end
parity check: two kernels, two implementations, one volume.
"""
import ctypes
import hashlib
import os
import stat
import sys

_libc = ctypes.CDLL(None, use_errno=True)

TYPES = [
    (stat.S_ISDIR, "d"), (stat.S_ISREG, "f"), (stat.S_ISLNK, "l"),
    (stat.S_ISBLK, "b"), (stat.S_ISCHR, "c"), (stat.S_ISFIFO, "p"),
    (stat.S_ISSOCK, "s"),
]


def type_char(mode):
    for test, ch in TYPES:
        if test(mode):
            return ch
    return "?"


def xattr_field(path, follow):
    try:
        names = sorted(os.listxattr(path, follow_symlinks=follow))
    except OSError:
        return ""
    parts = []
    for n in names:
        try:
            v = os.getxattr(path, n, follow_symlinks=follow)
        except OSError:
            continue
        parts.append(f"{n}={len(v)}:{hashlib.sha256(v).hexdigest()}")
    return ",".join(parts)


def birthtime(path):
    """When the file was made, which Linux only tells through `statx`.

    `fuse_attr` has nowhere to carry it; the field arrives with `FUSE_STATX`
    at protocol 7.39, which this driver answers. macOS records a creation time
    in every inode, so this is a field that can be held against it.
    """
    buf = ctypes.create_string_buffer(256)
    statx = getattr(_libc, "statx", None)
    if statx is None:
        return "-"
    rc = statx(-100, os.fsencode(path), 0x100, 0x800, buf)
    if rc != 0:
        return "-"
    mask = int.from_bytes(buf.raw[0:4], sys.byteorder)
    if not mask & 0x800:
        return "-"
    return int.from_bytes(buf.raw[80:88], sys.byteorder, signed=True)


def blocks_of(st, ch):
    """How much space the file takes, which is a number macOS also reports.

    Left out of this comparison for a long time as each filesystem's own
    business — and a compressed file reporting none of it made `tar -S` write
    out zeros for a year's worth of binaries before anything noticed.
    """
    return 0 if ch == "d" else st.st_blocks


def walk(root, content=True):
    out = []
    stack = [("", root)]
    while stack:
        prefix, real = stack.pop()
        try:
            names = sorted(os.listdir(real))
        except OSError:
            continue
        for name in names:
            path = f"{prefix}/{name}"
            full = os.path.join(real, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            ch = type_char(st.st_mode)
            if ch == "f":
                if content:
                    h = hashlib.sha256()
                    try:
                        with open(full, "rb") as f:
                            while chunk := f.read(1 << 20):
                                h.update(chunk)
                        digest = h.hexdigest()
                    except OSError:
                        digest = "unreadable"
                else:
                    digest = "-"
                size = st.st_size
            elif ch == "l":
                target = os.readlink(full).encode()
                digest = hashlib.sha256(target).hexdigest()
                size = len(target)
            else:
                digest = "-"
                size = st.st_size if ch != "d" else 0
            row = (
                f"{path}\t{ch}\t{stat.S_IMODE(st.st_mode):04o}\t{st.st_uid}\t"
                f"{st.st_gid}\t{st.st_nlink}\t{size}\t{st.st_mtime_ns // 1_000_000_000}\t"
                f"{st.st_ctime_ns // 1_000_000_000}\t{birthtime(full)}\t{blocks_of(st, ch)}\t{digest}\t"
                f"{xattr_field(full, follow=(ch != 'l'))}"
            )
            out.append(row)
            if ch == "d":
                stack.append((path, full))
    return out


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    for line in walk(args[0], content="--no-content" not in sys.argv[1:]):
        print(line)
