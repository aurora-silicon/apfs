#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Apply the same random operations to two filesystems and compare them.

A filesystem is right when it behaves like one, and the only way to be sure
about a long sequence of operations is to run it twice: once against the
driver under test and once against a filesystem that is known to work. Every
operation is applied to both, its result is compared, and the two trees are
diffed at the end.

The sequence is seeded, so a failure is reproducible from the seed alone.
"""
import ctypes
import errno
import hashlib
import os
import random
import shutil
import stat
import sys

_libc = ctypes.CDLL("libc.so.6", use_errno=True)
_libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int,
                            ctypes.c_longlong, ctypes.c_longlong]

FALLOC_KEEP_SIZE = 0x01
FALLOC_PUNCH_HOLE = 0x02
FALLOC_ZERO_RANGE = 0x10


def fallocate(fd, mode, offset, length):
    if _libc.fallocate(fd, mode, offset, length) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))


def understands(root, mode):
    """Whether the control filesystem does this mode at all.

    Only the control is asked. If the driver refuses something the control
    manages, that is the difference the run is here to find.
    """
    path = os.path.join(root, ".probe")
    try:
        with open(path, "wb") as f:
            f.write(b"x" * 8192)
            f.flush()
            fallocate(f.fileno(), mode, 0, 4096)
        return True
    except OSError:
        return False
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass

NAMES = [
    "a", "b", "file", "data.bin", "Mixed", "café", "café", "x" * 60,
    "with space", "dot.tar.gz", "UPPER", "lower",
]
CHUNKS = [b"", b"x", b"hello world\n", b"y" * 4095, b"z" * 4096, b"q" * 5000,
          bytes(range(256)) * 300]


class Both:
    """One operation applied to both trees, with the results compared."""

    def __init__(self, left, right):
        self.left, self.right = left, right
        self.mismatch = []
        self.log = []

    def run(self, name, fn, *args):
        out = []
        for root in (self.left, self.right):
            try:
                out.append(("ok", fn(root, *args)))
            except OSError as e:
                out.append(("err", e.errno))
        self.log.append((name, args, out[0], out[1]))
        if out[0] != out[1]:
            # Some refusals are the control's own limits rather than a
            # difference in behaviour: the two volumes are not the same size,
            # and a Linux filesystem caps an extended attribute at a block
            # where APFS spills it into a stream of its own.
            theirs = {errno.ENOSPC, errno.EFBIG, errno.E2BIG, errno.EDQUOT}
            if not any(r[0] == "err" and r[1] in theirs for r in out):
                self.mismatch.append((name, args, out[0], out[1]))
        return out[0]


def rel(rng, root, dirs):
    return os.path.join(root, rng.choice(dirs) if dirs else "")


def digest(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def walk(root):
    """A listing that captures everything two filesystems should agree on."""
    out = []
    for base, dirs, files in os.walk(root):
        dirs.sort()
        for name in sorted(dirs + files):
            path = os.path.join(base, name)
            st = os.lstat(path)
            # A symbolic link's permission bits mean nothing to either kernel,
            # and the two filesystems choose different ones: APFS gives 0755,
            # as macOS does, where Linux filesystems give 0777.
            mode = 0 if stat.S_ISLNK(st.st_mode) else stat.S_IMODE(st.st_mode)
            row = [
                os.path.relpath(path, root),
                stat.S_IFMT(st.st_mode),
                mode,
                st.st_nlink if not stat.S_ISDIR(st.st_mode) else 0,
                st.st_size if not stat.S_ISDIR(st.st_mode) else 0,
            ]
            if stat.S_ISREG(st.st_mode):
                row.append(digest(path))
                # Not st_blocks: how much a filesystem allocates for a given
                # file is its own decision, and the two make different ones.
                # macOS is the judge of that, in the write-parity harness.
            elif stat.S_ISLNK(st.st_mode):
                try:
                    row.append(os.readlink(path))
                except OSError as e:
                    row.append(f"readlink failed: {e.errno}")
            try:
                row.append(sorted(os.listxattr(path, follow_symlinks=False)))
            except OSError:
                row.append([])
            out.append(tuple(str(x) for x in row))
    return sorted(out)


def main():
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    count = int(sys.argv[4]) if len(sys.argv) > 4 else 400
    left, right = sys.argv[1], sys.argv[2]
    for root in (left, right):
        shutil.rmtree(root, ignore_errors=True)
        os.makedirs(root)

    rng = random.Random(seed)
    both = Both(left, right)
    dirs = [""]
    files = []

    choices = ["mkdir", "create", "write", "truncate", "unlink", "rmdir",
               "rename", "link", "symlink", "chmod", "setxattr", "rmxattr",
               "clone", "read", "mkfifo", "fallocate", "utime", "copyrange"]
    if understands(right, FALLOC_PUNCH_HOLE | FALLOC_KEEP_SIZE):
        choices.append("punch")
    if understands(right, FALLOC_ZERO_RANGE):
        choices.append("zerorange")

    for _ in range(count):
        op = rng.choice(choices)
        name = rng.choice(NAMES)
        where = rng.choice(dirs)
        path = os.path.join(where, name)

        if op == "mkdir":
            r = both.run(op, lambda root, p: os.mkdir(os.path.join(root, p)), path)
            if r[0] == "ok":
                dirs.append(path)
        elif op == "create":
            data = rng.choice(CHUNKS)

            def make(root, p, d):
                with open(os.path.join(root, p), "wb") as f:
                    f.write(d)
            r = both.run(op, make, path, data)
            if r[0] == "ok":
                files.append(path)
        elif op == "write" and files:
            target = rng.choice(files)
            at = rng.choice([0, 1, 4095, 4096, 8192, 100000])
            data = rng.choice(CHUNKS) or b"w"

            def put(root, p, off, d):
                with open(os.path.join(root, p), "r+b") as f:
                    f.seek(off)
                    f.write(d)
            both.run(op, put, target, at, data)
        elif op == "truncate" and files:
            target = rng.choice(files)
            size = rng.choice([0, 1, 100, 4096, 5000, 65536, 1 << 20])
            both.run(op, lambda root, p, n: os.truncate(os.path.join(root, p), n),
                     target, size)
        elif op == "unlink" and files:
            target = rng.choice(files)
            r = both.run(op, lambda root, p: os.unlink(os.path.join(root, p)), target)
            if r[0] == "ok":
                files = [f for f in files if f != target]
        elif op == "rmdir" and len(dirs) > 1:
            target = rng.choice(dirs[1:])
            r = both.run(op, lambda root, p: os.rmdir(os.path.join(root, p)), target)
            if r[0] == "ok":
                dirs = [d for d in dirs if d != target]
        elif op == "rename" and files:
            target = rng.choice(files)
            r = both.run(op, lambda root, a, b: os.rename(
                os.path.join(root, a), os.path.join(root, b)), target, path)
            if r[0] == "ok":
                files = [f for f in files if f != target] + [path]
        elif op == "link" and files:
            target = rng.choice(files)
            r = both.run(op, lambda root, a, b: os.link(
                os.path.join(root, a), os.path.join(root, b)), target, path)
            if r[0] == "ok":
                files.append(path)
        elif op == "symlink":
            both.run(op, lambda root, p, t: os.symlink(t, os.path.join(root, p)),
                     path, rng.choice(NAMES))
        elif op == "chmod" and files:
            target = rng.choice(files)
            mode = rng.choice([0o600, 0o644, 0o755, 0o400])
            both.run(op, lambda root, p, m: os.chmod(os.path.join(root, p), m),
                     target, mode)
        elif op == "setxattr" and files:
            target = rng.choice(files)
            attr = "user." + rng.choice(["a", "b", "long" * 20])
            # Kept within what a Linux filesystem will also take; the large
            # values APFS spills into a stream are covered by the write-parity
            # workload, where macOS is the judge.
            value = rng.choice([b"v", b"z" * 200, b"L" * 1000])
            both.run(op, lambda root, p, a, v: os.setxattr(
                os.path.join(root, p), a, v), target, attr, value)
        elif op == "rmxattr" and files:
            target = rng.choice(files)
            attr = "user." + rng.choice(["a", "b"])
            both.run(op, lambda root, p, a: os.removexattr(
                os.path.join(root, p), a), target, attr)
        elif op == "clone" and files:
            target = rng.choice(files)
            def copy(root, a, b):
                shutil.copyfile(os.path.join(root, a), os.path.join(root, b))
            r = both.run(op, copy, target, path)
            if r[0] == "ok":
                files.append(path)
        elif op == "mkfifo":
            # Its own name, because opening a fifo blocks until the other end
            # appears and every other operation here opens what it touches.
            both.run(op, lambda root, p: os.mkfifo(os.path.join(root, p)),
                     path + ".fifo")
        elif op == "fallocate" and files:
            target = rng.choice(files)
            size = rng.choice([4096, 10000, 65536])

            def grow(root, p, n):
                with open(os.path.join(root, p), "r+b") as f:
                    os.posix_fallocate(f.fileno(), 0, n)
            both.run(op, grow, target, size)
        elif op == "punch" and files:
            target = rng.choice(files)
            at = rng.choice([0, 100, 4096, 5000, 8192])
            span = rng.choice([1, 500, 4096, 9000, 65536])

            def hole(root, p, off, n):
                with open(os.path.join(root, p), "r+b") as f:
                    fallocate(f.fileno(), FALLOC_PUNCH_HOLE | FALLOC_KEEP_SIZE,
                              off, n)
            both.run(op, hole, target, at, span)
        elif op == "zerorange" and files:
            target = rng.choice(files)
            at = rng.choice([0, 100, 4096, 5000])
            span = rng.choice([1, 500, 4096, 9000])
            mode = FALLOC_ZERO_RANGE | rng.choice([0, FALLOC_KEEP_SIZE])

            def clear(root, p, off, n, m):
                with open(os.path.join(root, p), "r+b") as f:
                    fallocate(f.fileno(), m, off, n)
            both.run(op, clear, target, at, span, mode)
        elif op == "copyrange" and files:
            target = rng.choice(files)

            def copyrange(root, a, b):
                with open(os.path.join(root, a), "rb") as src:
                    with open(os.path.join(root, b), "wb") as dst:
                        n, at = 1, 0
                        while n:
                            n = os.copy_file_range(src.fileno(), dst.fileno(),
                                                   1 << 20, at, at)
                            at += n
            r = both.run(op, copyrange, target, path)
            if r[0] == "ok":
                files.append(path)
        elif op == "utime" and files:
            target = rng.choice(files)
            when = rng.choice([0, 1_000_000_000, 1_700_000_000])
            # The call is compared; the resulting timestamp is not. Which
            # operations touch mtime is a filesystem's own decision — a
            # preallocation or a shared copy moves it on one and not the
            # other — and macOS is the judge of ours, in the write-parity
            # workload.
            both.run(op, lambda root, p, t: os.utime(
                os.path.join(root, p), (t, t)), target, when)
        elif op == "read" and files:
            target = rng.choice(files)
            both.run(op, lambda root, p: len(
                open(os.path.join(root, p), "rb").read()), target)

    os.sync()
    problems = list(both.mismatch)
    fields = ["kind", "mode", "links", "size", "content", "xattrs"]
    a = {row[0]: row[1:] for row in walk(left)}
    b = {row[0]: row[1:] for row in walk(right)}
    for path in sorted(set(a) | set(b)):
        if path not in a:
            problems.append(("missing under test", path, b[path], None))
        elif path not in b:
            problems.append(("only under test", path, a[path], None))
        elif a[path] != b[path]:
            for name, x, y in zip(fields, a[path], b[path]):
                if x != y:
                    problems.append((f"{name} differs", path, x, y))

    if problems:
        print(f"DIFFERENTIAL FAIL  seed={seed} operations={count}")
        blamed = set()
        for p in problems[:20]:
            print("  ", p)
            if len(p) > 1 and isinstance(p[1], str):
                blamed.add(p[1])
        if os.environ.get("APFUSE_TRACE"):
            for path in sorted(blamed)[:3]:
                print(f"  --- everything that touched {path}")
                for entry in both.log:
                    if any(path == str(a) or str(a).startswith(path + "/")
                           or path.startswith(str(a) + "/") for a in entry[1]):
                        print("     ", entry)
        return 1
    print(f"DIFFERENTIAL OK  seed={seed} operations={count} "
          f"entries={len(a)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
