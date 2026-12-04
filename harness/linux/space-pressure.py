# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Run on a disposable 32–128 MiB image, then verify after a read-only remount."""
import ctypes
import errno
import mmap
import os
from pathlib import Path
from multiprocessing import RawValue
import resource
import signal
import sys

MIB = 1 << 20
CANARY = bytes(range(256)) * 1024
OVERWRITE = b"w" * len(CANARY)


def write_sync(path, data):
    with path.open("xb", buffering=0) as f:
        assert f.write(data) == len(data)
        f.flush()
        os.fsync(f.fileno())


def fill(f, chunk, block_size):
    for size in (len(chunk), block_size):
        while True:
            try:
                n = f.write(chunk[:size])
            except OSError as e:
                if e.errno != errno.ENOSPC:
                    raise
                break
            assert n > 0
            if n < size:
                break


def verify(root):
    assert (root / "canary").read_bytes() == CANARY
    assert (root / "overwrite").read_bytes() == OVERWRITE
    assert (root / "after").read_bytes() == CANARY
    released = root / "releasable"
    if released.exists():
        bs = os.statvfs(root).f_frsize
        assert released.stat().st_blocks * 512 == MIB
        assert released.read_bytes() == b"r" * bs + bytes(2 * MIB) + b"r" * (MIB - bs)
    stride, stored, filler_bytes, *size = map(int, (root / "expected").read_text().split())
    sparse_bytes = size[0] if size else 4 * MIB  # Earlier returned images.
    assert (root / "sparse").stat().st_size == sparse_bytes
    assert 0 <= stored <= sparse_bytes // stride
    with (root / "sparse").open("rb") as sparse:
        for offset in range(0, sparse_bytes, MIB):
            want = bytearray(min(MIB, sparse_bytes - offset))
            end = min(len(want), max(0, stored * stride - offset))
            want[:end:stride] = bytes([42]) * len(range(0, end, stride))
            assert sparse.read(len(want)) == want
    assert (root / "filler").stat().st_size == filler_bytes
    with (root / "filler").open("rb") as f:
        while data := f.read(MIB):
            assert data == b"f" * len(data)


def exercise(mount, kernel, release_by_punch=False):
    stat = os.statvfs(mount)
    assert mount.is_mount() and 32 * MIB <= stat.f_blocks * stat.f_frsize <= 128 * MIB
    root = mount / "space-pressure"
    root.mkdir()
    write_sync(root / "canary", CANARY)
    write_sync(root / "overwrite", CANARY)
    write_sync(root / "releasable", b"r" * (3 * MIB))
    # Deferred releases can become reusable after the filler synced. Force a
    # refusal even when the preceding workload retired several MiB of data.
    sparse_bytes = (stat.f_blocks + 1) * stat.f_frsize
    stride = min(mmap.PAGESIZE, stat.f_frsize)
    with (root / "sparse").open("xb", buffering=0) as sparse:
        sparse.truncate(sparse_bytes)
        os.fsync(sparse.fileno())

    # A concurrent file can fill the device after an overwrite has been
    # accepted, before that overwrite has been written back.
    with (root / "filler").open("xb", buffering=0) as filler, (
        root / "overwrite"
    ).open("r+b", buffering=0) as victim:
        assert victim.write(OVERWRITE) == len(OVERWRITE)
        fill(filler, b"f" * MIB, stat.f_frsize)
        os.fsync(victim.fileno())
        os.fsync(filler.fileno())
        assert filler.tell() >= MIB
        fill(filler, b"f" * MIB, stat.f_frsize)
        os.fsync(filler.fileno())

        filler_bytes = filler.tell()
        space = os.fstatvfs(filler.fileno())
        assert 0 <= space.f_bavail < space.f_bfree

    stored = RawValue("I", 0)
    if kernel:
        # A writable fault in an unbacked range needs physical blocks. The
        # kernel can reject a fault only before it allows the store to run.
        child = os.fork()
        if child == 0:
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            with (root / "sparse").open("r+b") as f, mmap.mmap(f.fileno(), 0) as pages:
                for pos in range(0, len(pages), stride):
                    pages[pos] = 42
                    stored.value += 1
            os._exit(0)
        _, status = os.waitpid(child, 0)
        assert os.waitstatus_to_exitcode(status) == -signal.SIGBUS, status

    assert (root / "canary").read_bytes() == CANARY
    if release_by_punch:
        with (root / "releasable").open("r+b", buffering=0) as f:
            call = ctypes.CDLL(None, use_errno=True).fallocate
            call.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]
            if call(f.fileno(), 3, stat.f_frsize, 2 * MIB):
                raise OSError(ctypes.get_errno(), "punch at capacity")
            f.flush()
            os.fsync(f.fileno())
    else:
        (root / "releasable").unlink()
    write_sync(root / "after", CANARY)
    write_sync(root / "expected", f"{stride} {stored.value} {filler_bytes} {sparse_bytes}\n".encode())
    verify(root)


if __name__ == "__main__":
    mode, mount = sys.argv[1:]
    if mode == "verify":
        verify(Path(mount) / "space-pressure")
    elif mode in ("kernel", "fuse", "punch-kernel", "punch-fuse"):
        exercise(Path(mount), mode.endswith("kernel"), mode.startswith("punch-"))
    else:
        raise SystemExit(f"unknown space-pressure test mode {mode!r}")
