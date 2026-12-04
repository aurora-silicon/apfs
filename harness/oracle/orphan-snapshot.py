#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Capture a synced disposable image while unlinked files still have open fds."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

DATA = b"orphan data\n" * 8192
NEW = b"replacement file\n"
TAIL = b"after removal"


def sync_mount(root):
    if sys.platform == "darwin":
        subprocess.run(["/bin/sync"], check=True)
    else:
        subprocess.run(["sync", "-f", root], check=True)


def exercise(root, live, checkpoint, namespace):
    base = root / namespace
    base.mkdir()
    (base / "still-linked").write_bytes(b"two names")
    os.link(base / "still-linked", base / "survivor")
    (base / "still-linked").unlink()
    if namespace == "linux-orphan-test":
        # Apple left the surviving name tagged with its sibling id even at nlink=1.
        apple = root / "orphan-test"
        (apple / "survivor").rename(apple / "moved")
        os.link(apple / "moved", apple / "survivor")
        (apple / "moved").unlink()
        os.link(base / "survivor", base / "peer")
        (base / "peer").rename(base / "peer-renamed")
    (base / "replacement").write_bytes(NEW)
    with (base / "unlinked").open("x+b", buffering=0) as first, (base / "victim").open("x+b", buffering=0) as second:
        for f in (first, second):
            f.write(DATA)
            os.fsync(f.fileno())
        if namespace == "linux-orphan-test":
            os.setxattr(first.fileno(), "user.orphan-test", DATA[:16384])
            with (base / "clone").open("xb", buffering=0) as clone:
                copied = 0
                while copied < len(DATA):
                    n = os.copy_file_range(first.fileno(), clone.fileno(), len(DATA) - copied, copied, copied)
                    assert n > 0
                    copied += n
        os.link(base / "unlinked", base / "last-name")
        (base / "unlinked").unlink()
        assert os.fstat(first.fileno()).st_nlink == 1
        (base / "last-name").unlink()
        os.replace(base / "replacement", base / "victim")
        for f in (first, second):
            assert os.fstat(f.fileno()).st_nlink == 0
            f.write(TAIL)
            assert os.pread(f.fileno(), len(DATA) + len(TAIL), 0) == DATA + TAIL
            os.fsync(f.fileno())
        if namespace == "linux-orphan-test":
            assert os.getxattr(first.fileno(), "user.orphan-test") == DATA[:16384]
        assert (base / "victim").read_bytes() == NEW
        sync_mount(root)
        if sys.platform == "darwin":
            import fcntl
            fcntl.fcntl(first.fileno(), fcntl.F_FULLFSYNC)
        # Both files remain open and the test workload is quiescent throughout
        # the copy. Only the synthetic backing file enters this checkpoint.
        with live.open("rb") as src, checkpoint.open("xb") as dst:
            shutil.copyfileobj(src, dst)
            dst.flush()
            os.fsync(dst.fileno())
        print("held inodes", os.fstat(first.fileno()).st_ino, os.fstat(second.fileno()).st_ino)
    sync_mount(root)


def verify(root, namespace):
    base = root / namespace
    multiple = namespace == "linux-orphan-test"
    expected = ["clone", "peer-renamed", "survivor", "victim"] if multiple else ["survivor", "victim"]
    assert sorted(os.listdir(base)) == expected
    if multiple:
        assert (base / "clone").read_bytes() == DATA
        assert (base / "peer-renamed").samefile(base / "survivor")
    assert (base / "victim").read_bytes() == NEW
    assert (base / "survivor").read_bytes() == b"two names"
    assert (base / "survivor").stat().st_nlink == (2 if multiple else 1)


if __name__ == "__main__":
    action, mount, *args = sys.argv[1:]
    if action == "capture":
        live, checkpoint = map(Path, args[:2])
        namespace = args[2] if len(args) == 3 else "orphan-test"
        assert live.is_file() and not checkpoint.exists()
        exercise(Path(mount), live, checkpoint, namespace)
    elif action == "verify":
        namespace = args[0] if args else "orphan-test"
    else:
        sys.exit("expected capture or verify")
    verify(Path(mount), "orphan-test")
    if namespace != "orphan-test":
        verify(Path(mount), namespace)
