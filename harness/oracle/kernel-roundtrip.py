#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Write and verify the same test tree on a disposable Linux or macOS mount."""
import ctypes
import errno
import compression
import fcntl
import mmap
import os
from pathlib import Path
import stat
import struct
import subprocess
import tempfile
import time
import sys
import unicodedata

DATA = bytes(range(251)) * 93
PATCH = b"Linux kernel APFS" * 11
MARK = b"tail after a hole"
ATTR = "user.apfs_roundtrip"
MTIME = 1_700_000_000_123_456_789


def set_attr(path, value):
    if sys.platform == "darwin":
        subprocess.run(["/usr/bin/xattr", "-w", ATTR, value.decode("ascii"), path], check=True)
    else:
        os.setxattr(path, ATTR, value)


def get_attr(path):
    if sys.platform == "darwin":
        return subprocess.check_output(["/usr/bin/xattr", "-p", ATTR, path]).rstrip(b"\n")
    return os.getxattr(path, ATTR)


def benchmark(root):
    # Time file creation and one directory fsync inside each fresh directory.
    # Report every pass. The backing device and the machine matter.
    for trial in range(1, 6):
        with tempfile.TemporaryDirectory(dir=root) as directory:
            fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                begin = time.perf_counter_ns()
                for i in range(2000):
                    os.close(os.open(f"f{i}", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644, dir_fd=fd))
                os.fsync(fd)
                ns = time.perf_counter_ns() - begin
            finally:
                os.close(fd)
            print(f"create+dir-fsync {sys.platform} pass={trial} files=2000 ns={ns} files/s={2e12/ns:.0f}")


def long_names():
    return [(f"f{i:04d}", "x" * 250 + f"{i:05d}") for i in range(2000)]


def write_long_names(root):
    directory = root / "long-names"
    directory.mkdir()
    ids = []
    for short, _ in long_names():
        with (directory / short).open("xb") as f:
            ids.append(os.fstat(f.fileno()).st_ino)
    for short, long in long_names():
        (directory / short).rename(directory / long)
    (root / "expected-inodes").write_bytes(struct.pack(f"<{len(ids)}Q", *ids))


def verify_long_names(root):
    directory = root / "long-names"
    names = [long for _, long in long_names()]
    assert set(os.listdir(directory)) == set(names)
    actual = [(directory / name).lstat().st_ino for name in names]
    assert (root / "expected-inodes").read_bytes() == struct.pack(f"<{len(actual)}Q", *actual)


def benchmark_renames(root):
    # Grow each stored inode name and directory key to NAME_MAX. Setup,
    # restoring the original names, and verifying the listing are untimed.
    names = long_names()
    with tempfile.TemporaryDirectory(dir=root) as directory:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            for short, _ in names:
                os.close(os.open(short, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=fd))
            os.fsync(fd)
            for trial in range(6):
                begin = time.perf_counter_ns()
                for short, long in names:
                    os.rename(short, long, src_dir_fd=fd, dst_dir_fd=fd)
                os.fsync(fd)
                ns = time.perf_counter_ns() - begin
                assert set(os.listdir(directory)) == {long for _, long in names}
                if trial:
                    print(f"rename+dir-fsync {sys.platform} pass={trial} files=2000 ns={ns} files/s={2e12/ns:.0f}")
                for short, long in names:
                    os.rename(long, short, src_dir_fd=fd, dst_dir_fd=fd)
                os.fsync(fd)
        finally:
            os.close(fd)


def apple_clonefile():
    clonefile = ctypes.CDLL(None, use_errno=True).clonefile
    clonefile.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int]
    clonefile.restype = ctypes.c_int
    return clonefile


def benchmark_clones(root):
    clonefile = apple_clonefile() if sys.platform == "darwin" else None
    with tempfile.TemporaryDirectory(dir=root) as work:
        source = Path(work) / "source"
        with source.open("xb") as f:
            pattern = bytes(range(256)) * 4096
            for _ in range(8):
                f.write(pattern)
            f.flush()
            os.fsync(f.fileno())
        source_name = os.fsencode(source)
        with source.open("rb") as f:
            for trial in range(1, 6):
                with tempfile.TemporaryDirectory(dir=work) as directory:
                    fd = os.open(directory, os.O_DIRECTORY | os.O_RDONLY)
                    try:
                        begin = time.perf_counter_ns()
                        for i in range(1000):
                            name = f"clone{i}"
                            if clonefile:
                                if clonefile(source_name, os.fsencode(os.path.join(directory, name)), 0):
                                    raise OSError(ctypes.get_errno(), "clonefile")
                            else:
                                dest = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644, dir_fd=fd)
                                try:
                                    fcntl.ioctl(dest, 0x40049409, f.fileno())  # FICLONE
                                finally:
                                    os.close(dest)
                        os.fsync(fd)
                        ns = time.perf_counter_ns() - begin
                    finally:
                        os.close(fd)
                    print(f"clone+dir-fsync {sys.platform} pass={trial} clones=1000 bytes_each=8388608 ns={ns} clones/s={1e12/ns:.0f}")
                    sample = Path(directory) / "clone999"
                    assert sample.stat().st_size == source.stat().st_size
                    with sample.open("rb") as copy:
                        copy.seek(-256, os.SEEK_END)
                        assert copy.read() == bytes(range(256))


CLONE_DATA = bytes(range(251)) * 1024
CLONE_PATCH = b"kernel clone patch"


def seed_clones(root):
    source = root / "original"
    source.write_bytes(CLONE_DATA)
    clonefile = apple_clonefile()
    for name in ["apple-clone", "apple-split"]:
        if clonefile(os.fsencode(source), os.fsencode(root / name), 0):
            raise OSError(ctypes.get_errno(), "clonefile")
    with (root / "apple-split").open("r+b") as f:
        f.seek(4096 * 11)
        f.write(b"MAC!")


def mapped_block(path, at):
    # FIEMAP returns bytes, including offset within the containing extent.
    result = bytearray(struct.pack("=QQIIII", at, 1, 0, 0, 1, 0) + bytes(56))
    with path.open("rb") as f:
        fcntl.ioctl(f.fileno(), 0xC020660B, result)
    assert struct.unpack_from("=I", result, 20)[0] == 1, (path, at)
    logical, physical, size = struct.unpack_from("=QQQ", result, 32)
    flags = struct.unpack_from("=I", result, 72)[0]
    assert logical <= at < logical + size
    return physical + at - logical, bool(flags & 0x2000)


def shared_writeback_bytes(root):
    bs = os.statvfs(root).f_frsize
    original = (bytes(range(251)) * (24 * bs // 251 + 1))[:24 * bs]
    source = bytearray(original)
    alias = bytearray(original[2 * bs:8 * bs])
    source[bs:9 * bs] = b"S" * (8 * bs)
    alias[bs - 5:bs + 3] = b"modified"
    return bs, original, source, alias


def edit_shared_writeback(root):
    root.mkdir(exist_ok=True)
    bs, original, source, alias = shared_writeback_bytes(root)
    src = root / "fresh-source"
    with src.open("x+b", buffering=0) as a, (root / "fresh-range").open("x+b", buffering=0) as b:
        assert a.write(original) == len(original)
        # The VFS drains these dirty pages for the clone without requiring a
        # checkpoint. Both edges of the newly shared physical run stay private.
        fcntl.ioctl(b.fileno(), 0x4020940D, struct.pack("=qQQQ", a.fileno(), 2 * bs, 6 * bs, 0))
        assert os.pwrite(a.fileno(), source[bs:9 * bs], bs) == 8 * bs
        with mmap.mmap(b.fileno(), 0) as pages:
            pages[bs - 5:bs + 3] = b"modified"
            os.fsync(b.fileno())
        os.fsync(a.fileno())
    with src.open("rb") as a, (root / "failed-clone-write").open("x+b", buffering=0) as b:
        fcntl.ioctl(b.fileno(), 0x40049409, a.fileno())
        os.fsync(b.fileno())
        with mmap.mmap(-1, mmap.PAGESIZE) as buf:
            addr = ctypes.addressof(ctypes.c_char.from_buffer(buf))
            assert ctypes.CDLL(None).mprotect(ctypes.c_void_p(addr), ctypes.c_size_t(mmap.PAGESIZE), 0) == 0
            try:
                os.pwrite(b.fileno(), buf, bs)
            except OSError as exc:
                assert exc.errno == errno.EFAULT
            else:
                raise AssertionError("write from inaccessible page succeeded")
        os.fsync(b.fileno())
    source_phys, shared = mapped_block(src, bs)
    assert shared and mapped_block(root / "failed-clone-write", bs) == (source_phys, True)
    verify_shared_writeback(root)


def verify_shared_writeback(root):
    _, _, source, alias = shared_writeback_bytes(root)
    assert (root / "fresh-source").read_bytes() == source
    assert (root / "failed-clone-write").read_bytes() == source
    assert (root / "fresh-range").read_bytes() == alias


def edit_clones(root, fuse):
    src = root / "original"
    if not fuse:
        with src.open("rb") as source, (root / "linux-clone").open("xb", buffering=0) as dest:
            dest.write(b"old destination")
            set_attr(root / "linux-clone", b"destination attribute")
            fcntl.ioctl(dest.fileno(), 0x40049409, source.fileno())  # FICLONE
        first = mapped_block(src, 0)
        assert first[1] and mapped_block(root / "linux-clone", 0) == first
    if fuse:
        set_attr(root / "linux-clone", b"destination attribute")
    assert get_attr(root / "linux-clone") == b"destination attribute"
    with (root / "apple-clone").open("r+b") as f:
        f.seek(4091)
        f.write(CLONE_PATCH)
    with (root / "linux-clone").open("r+b") as f:
        f.truncate(4096 * 43 + 1)
    with src.open("r+b") as f:
        f.seek(8192 * 4 + 3)
        f.write(b"SRC")
    if not fuse:
        assert mapped_block(src, 32768)[0] != mapped_block(root / "linux-clone", 32768)[0]
        assert mapped_block(src, 16384) == mapped_block(root / "linux-clone", 16384)
    with src.open("rb") as source, (root / "range").open("x+b") as dest:
        dest.write(b"R" * 65536)
        dest.flush()
        if fuse:
            assert os.copy_file_range(source.fileno(), dest.fileno(), 16384, 8192, 4096) == 16384
        else:
            fcntl.ioctl(dest.fileno(), 0x4020940D,
                        struct.pack("=qQQQ", source.fileno(), 8192, 16384, 4096))
    with (root / "range").open("r+b") as f:
        if fuse:
            assert os.copy_file_range(f.fileno(), f.fileno(), 4096, 4096, 49152) == 4096
        else:
            fcntl.ioctl(f.fileno(), 0x4020940D, struct.pack("=qQQQ", f.fileno(), 4096, 4096, 49152))
    if not fuse:
        with (root / "large-sparse").open("x+b") as source, (root / "large-clone").open("x+b") as dest:
            source.seek(1 << 32)
            source.write(b"A")
            source.flush()
            fcntl.ioctl(dest.fileno(), 0x40049409, source.fileno())
    with (root / "large-clone").open("r+b") as dest:
        dest.seek(1 << 32)
        dest.write(b"B")
        dest.seek(4096)
        dest.write(b"C")



def verify_clones(root):
    original = bytearray(CLONE_DATA)
    original[8192 * 4 + 3:8192 * 4 + 6] = b"SRC"
    split = bytearray(CLONE_DATA)
    split[4096 * 11:4096 * 11 + 4] = b"MAC!"
    changed = bytearray(CLONE_DATA)
    changed[4091:4091 + len(CLONE_PATCH)] = CLONE_PATCH
    expected_range = bytearray(b"R" * 65536)
    expected_range[4096:20480] = original[8192:24576]
    expected_range[49152:53248] = expected_range[4096:8192]
    assert get_attr(root / "linux-clone") == b"destination attribute"
    for name, expected in [("original", original), ("apple-split", split),
                           ("apple-clone", changed), ("range", expected_range),
                           ("linux-clone", CLONE_DATA[:4096 * 43 + 1])]:
        assert (root / name).read_bytes() == expected, name
    for name, middle, tail in [("large-sparse", b"\x00", b"A"), ("large-clone", b"C", b"B")]:
        with (root / name).open("rb") as f:
            st = os.fstat(f.fileno())
            assert st.st_size == (1 << 32) + 1 and st.st_blocks <= 128, (name, st)
            f.seek(4096)
            assert f.read(1) == middle
            f.seek(1 << 32)
            assert f.read() == tail



FINDER_INFO = b"TEXTttxt" + bytes(24)


def device_pair(path, kind):
    st = path.lstat()
    assert stat.S_IFMT(st.st_mode) == kind
    if sys.platform == "darwin":
        return ((st.st_rdev >> 24) & 255, st.st_rdev & 0xffffff)
    return os.major(st.st_rdev), os.minor(st.st_rdev)


def seed(root):
    root.mkdir()
    seed_clones(root)
    compression.seed(root)
    (root / "payload").write_bytes(DATA)
    (root / "Café").write_bytes(b"Mac seed")
    set_attr(root / "payload", b"seed")
    subprocess.run(["/usr/bin/xattr", "-wx", "com.apple.FinderInfo", FINDER_INFO.hex(), root / "payload"], check=True)
    subprocess.run(["/sbin/mknod", root / "apple-char", "c", "42", "4660"], check=True)
    assert device_pair(root / "apple-char", stat.S_IFCHR) == (42, 4660)
    subprocess.run(["/sbin/mknod", root / "apple-wide", "c", "21", "1048576"], check=True)
    assert device_pair(root / "apple-wide", stat.S_IFCHR) == (21, 1048576)


def edit(root, sensitive, fuse=False):
    assert device_pair(root / "apple-char", stat.S_IFCHR) == (42, 4660)
    (root / "apple-char").rename(root / "renamed-char")
    os.mknod(root / "linux-block", stat.S_IFBLK | 0o600, os.makedev(17, 0x5432))
    for name, number, expected_errno in [
            ("zero-char", 0, errno.EOPNOTSUPP),
            ("wide-char", os.makedev(256, 1), errno.EOVERFLOW)]:
        try:
            os.mknod(root / name, stat.S_IFCHR | 0o600, number)
        except OSError as err:
            assert err.errno == expected_errno, err
        else:
            raise AssertionError(f"created unrepresentable device {name}")
        assert not (root / name).exists()
    # Removing this inode must examine its xattr without copying the whole
    # embedded record into an inode-sized buffer.
    held = root / "large-inline-attribute"
    with held.open("xb") as f:
        os.setxattr(f.fileno(), "user.inline", b"M" * 3000)
        held.unlink()
        assert os.getxattr(f.fileno(), "user.inline") == b"M" * 3000
    write_long_names(root)
    edit_clones(root, fuse)
    compression.edit(root)
    payload = root / "payload"
    assert payload.read_bytes() == DATA
    assert get_attr(payload) == b"seed"
    with payload.open("r+b") as f:
        f.seek(4089)
        f.write(PATCH)
        f.truncate(16391)
        f.seek(65536)
        f.write(MARK)
        f.flush()
        os.fsync(f.fileno())
    payload.chmod(0o640)
    set_attr(payload, b"changed by Linux")
    os.link(payload, root / "second-link")
    payload.rename(root / "renamed")
    os.symlink("renamed", root / "relative-link")
    os.utime(root / "renamed", ns=(MTIME, MTIME))
    (root / unicodedata.normalize("NFD", "Café")).rename(root / "accent")
    (root / "Case").write_bytes(b"upper")
    if sensitive:
        (root / "case").write_bytes(b"lower")
    else:
        with (root / "case").open("ab") as f:
            f.write(b" alias")
    entries = root / "entries"
    entries.mkdir()
    for i in range(512):
        (entries / f"record-{i:04d}").touch(exist_ok=False)
    for i in range(0, 512, 3):
        (entries / f"record-{i:04d}").unlink()
    for path in [entries, root]:
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def verify(root, sensitive):
    assert "apple-wide" in os.listdir(root)
    if sys.platform == "darwin":
        assert device_pair(root / "apple-wide", stat.S_IFCHR) == (21, 1048576)
    else:
        try:
            (root / "apple-wide").lstat()
        except OSError as err:
            assert err.errno == errno.EOVERFLOW, err
        else:
            raise AssertionError("unrepresentable Darwin device was given a Linux device number")
    assert device_pair(root / "renamed-char", stat.S_IFCHR) == (42, 4660)
    assert device_pair(root / "linux-block", stat.S_IFBLK) == (17, 0x5432)
    assert not (root / "zero-char").exists() and not (root / "wide-char").exists()
    if sys.platform == "darwin":
        finder = subprocess.check_output(["/usr/bin/xattr", "-px", "com.apple.FinderInfo", root / "renamed"])
        assert bytes.fromhex(finder.decode()) == FINDER_INFO
    verify_long_names(root)
    verify_clones(root)
    compression.verify(root)
    expected = bytearray(DATA[:16391])
    expected[4089:4089 + len(PATCH)] = PATCH
    expected.extend(bytes(65536 - len(expected)) + MARK)
    payload = root / "renamed"
    for name in ["renamed", "second-link", "relative-link"]:
        assert (root / name).read_bytes() == expected, name
    assert os.readlink(root / "relative-link") == "renamed"
    assert payload.samefile(root / "second-link") and payload.stat().st_nlink == 2
    assert stat.S_IMODE(payload.stat().st_mode) == 0o640, oct(payload.stat().st_mode)
    assert payload.stat().st_mtime_ns == MTIME, payload.stat().st_mtime_ns
    assert get_attr(payload) == b"changed by Linux"
    assert not (root / "payload").exists() and not (root / "Café").exists()
    assert (root / "accent").read_bytes() == b"Mac seed"
    if sensitive:
        assert (root / "Case").read_bytes() == b"upper"
        assert (root / "case").read_bytes() == b"lower"
    else:
        assert (root / "cASE").read_bytes() == b"upper alias"
    assert set(os.listdir(root / "entries")) == {f"record-{i:04d}" for i in range(512) if i % 3}


if __name__ == "__main__":
    action, mount, mode = sys.argv[1:]
    assert mode in ("sensitive", "folding")
    root = Path(mount) / "kernel-roundtrip"
    if action == "edit-shared-writeback":
        edit_shared_writeback(root)
    elif action == "verify-shared-writeback":
        verify_shared_writeback(root)
    elif action == "seed":
        seed(root)
    elif action == "benchmark":
        benchmark(root)
        benchmark_clones(root)
        benchmark_renames(root)
    elif action == "split":
        root.mkdir(exist_ok=True)
        write_long_names(root)
        verify_long_names(root)
    elif action == "verify-split":
        verify_long_names(root)
    elif action == "benchmark-renames":
        benchmark_renames(root)
    elif action in ("edit", "edit-fuse"):
        edit(root, mode == "sensitive", action == "edit-fuse")
        verify(root, mode == "sensitive")
    elif action == "verify":
        verify(root, mode == "sensitive")
    else:
        sys.exit("expected seed, edit or verify")
    print(f"{action} {mode} passed")
