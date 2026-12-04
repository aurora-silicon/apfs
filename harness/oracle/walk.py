#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Produce the same listing as `apfuse walk`, but through macOS's own VFS.

Run with the mounted test volume as the argument. Differences between this
output and the driver's are behavioural differences with the reference
implementation.
"""
import ctypes
import ctypes.util
import hashlib
import os
import stat
import struct
import sys

# macOS exposes xattrs through libc rather than Python's os.*xattr, which is
# Linux-only. XATTR_SHOWCOMPRESSION is needed so that the compression
# attributes macOS normally hides show up alongside everything else.
_libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
XATTR_NOFOLLOW = 0x0001
XATTR_SHOWCOMPRESSION = 0x0020

_libc.listxattr.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
_libc.listxattr.restype = ctypes.c_ssize_t
_libc.getxattr.argtypes = [
    ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p,
    ctypes.c_size_t, ctypes.c_uint32, ctypes.c_int,
]
_libc.getxattr.restype = ctypes.c_ssize_t


_libc.getattrlist.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.c_ulong]
_libc.getattrlist.restype = ctypes.c_int


def birth_seconds(path, st):
    if hasattr(st, "st_birthtime_ns"):
        return st.st_birthtime_ns // 1_000_000_000
    # Darwin's getattrlist packs the 64-bit timespec after the 4-byte
    # length. Older Python versions expose birth time only as a float.
    attrlist = struct.pack("=HHIIIII", 5, 0, 0x200, 0, 0, 0, 0)  # ATTR_CMN_CRTIME
    buf = ctypes.create_string_buffer(20)
    if _libc.getattrlist(os.fsencode(path), attrlist, buf, len(buf), 1) != 0:  # FSOPT_NOFOLLOW
        raise OSError(ctypes.get_errno(), "getattrlist", path)
    length, sec, _ = struct.unpack("=Iqq", buf.raw)
    if length != len(buf):
        raise ValueError("unexpected creation time attribute length")
    return sec


def listxattr(path, opts):
    raw = os.fsencode(path)
    n = _libc.listxattr(raw, None, 0, opts)
    if n <= 0:
        return []
    buf = ctypes.create_string_buffer(n)
    n = _libc.listxattr(raw, buf, n, opts)
    if n <= 0:
        return []
    return [x for x in buf.raw[:n].split(b"\0") if x]


def getxattr(path, name, opts):
    raw = os.fsencode(path)
    n = _libc.getxattr(raw, name, None, 0, 0, opts)
    if n < 0:
        return None
    buf = ctypes.create_string_buffer(max(n, 1))
    n = _libc.getxattr(raw, name, buf, n, 0, opts)
    if n < 0:
        return None
    return buf.raw[:n]

TYPE_CHARS = [
    (stat.S_ISDIR, "d"),
    (stat.S_ISREG, "f"),
    (stat.S_ISLNK, "l"),
    (stat.S_ISBLK, "b"),
    (stat.S_ISCHR, "c"),
    (stat.S_ISFIFO, "p"),
    (stat.S_ISSOCK, "s"),
]

# Nothing is skipped: the driver must account for every entry macOS shows,
# including the bookkeeping directories APFS creates on first mount.
SKIP_TOP = frozenset()


def type_char(mode):
    for test, ch in TYPE_CHARS:
        if test(mode):
            return ch
    return "?"


def digest_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


# Set for the raw comparison against the reader, cleared for a comparison
# against a Linux mount: macOS hides the compression attributes from callers
# and shows them to anything that asks to see them.
SHOW_COMPRESSION = True


def xattr_field(path, follow):
    opts = (XATTR_SHOWCOMPRESSION if SHOW_COMPRESSION else 0) | (
        0 if follow else XATTR_NOFOLLOW
    )
    parts = []
    for n in sorted(listxattr(path, opts)):
        v = getxattr(path, n, opts)
        if v is None:
            continue
        # Linux caps an extended attribute at 64 KiB and its getxattr fails
        # outright above that, so no filesystem there can present one. macOS
        # has no such limit; a resource fork holding a compressed binary is
        # routinely larger. Leaving those out compares what the two can both
        # be asked for.
        if len(v) > 65536:
            continue
        parts.append(f"{n.decode()}={len(v)}:{hashlib.sha256(v).hexdigest()}")
    return ",".join(parts)


def walk(root, with_xattrs=True, content=True):
    out = []
    stack = [("", root)]
    while stack:
        prefix, real = stack.pop()
        try:
            entries = sorted(os.listdir(real))
        except OSError:
            continue
        for name in entries:
            if prefix == "" and name in SKIP_TOP:
                continue
            path = f"{prefix}/{name}"
            full = os.path.join(real, name)
            try:
                st = os.lstat(full)
            except OSError:
                continue
            ch = type_char(st.st_mode)
            if ch == "f":
                try:
                    digest = digest_file(full) if content else "-"
                except OSError as e:
                    # Naming a file macOS cannot then open is the fault of
                    # whatever wrote it, not of this walk: say which one.
                    print(f"UNREADABLE\t{path}\t{e}", file=sys.stderr)
                    digest = "unreadable"
                size = st.st_size
            elif ch == "l":
                target = os.readlink(full).encode()
                digest = hashlib.sha256(target).hexdigest()
                size = len(target)
            else:
                digest = "-"
                size = st.st_size if ch != "d" else 0
            btime = birth_seconds(full, st)
            blocks = 0 if ch == "d" else st.st_blocks
            row = (
                f"{path}\t{ch}\t{stat.S_IMODE(st.st_mode):04o}\t{st.st_uid}\t"
                f"{st.st_gid}\t{st.st_nlink}\t{size}\t{st.st_mtime_ns // 1_000_000_000}\t"
                f"{st.st_ctime_ns // 1_000_000_000}\t{btime}\t{blocks}\t{digest}"
            )
            if with_xattrs:
                row += "\t" + xattr_field(full, follow=(ch != "l"))
            out.append(row)
            if ch == "d":
                stack.append((path, full))
    return out


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    content = "--no-content" not in sys.argv[1:]
    # A mount shows what a caller would see; the reader is compared against
    # what is actually on the volume. macOS hides the compression attributes
    # from the first and shows them to the second, and so does this.
    if "--as-mounted" in sys.argv[1:]:
        globals()["SHOW_COMPRESSION"] = False
    for line in walk(args[0], content=content):
        print(line)
