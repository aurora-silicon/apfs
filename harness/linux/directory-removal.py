#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise last-child removal, replacement and read failures on a disposable APFS image."""
import argparse
from contextlib import contextmanager
import errno
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import tempfile
import time
from uuid import uuid4


def expect_errno(code, operation, *args):
    try:
        operation(*args)
    except OSError as err:
        if err.errno != code:
            raise
    else:
        raise AssertionError(f"{operation.__name__} should return {errno.errorcode[code]}")


def seed(root):
    source = root / "source-dir"
    target = root / "target-dir"
    source.mkdir()
    (source / "kept").write_bytes(b"source child")
    target.mkdir()
    # Keep the first target drec well away from the parent's name records.
    for i in range(160):
        os.setxattr(target, f"user.order{i:03d}", b"x" * 200)
    for i in range(180):
        (target / f"child-{i:03d}").touch()


def refuse(root, code):
    expect_errno(code, os.rmdir, root / "target-dir")
    expect_errno(code, os.rename, root / "source-dir", root / "target-dir")


def finish(root):
    source, target = root / "source-dir", root / "target-dir"
    refuse(root, errno.ENOTEMPTY)
    assert (source / "kept").read_bytes() == b"source child"
    names = os.listdir(target)
    assert sorted(names) == [f"child-{i:03d}" for i in range(180)]
    for name in names:
        (target / name).unlink()
    inode = source.stat().st_ino
    source.rename(target)
    assert target.stat().st_ino == inode
    for name in ("ephemeral", "mixedCase"):
        child = root / name
        child.mkdir()
        (child / "leaf").touch()
        (child / "leaf").unlink()
        child.rmdir()


def verify(root):
    assert not (root / "source-dir").exists()
    assert not (root / "ephemeral").exists()
    assert not (root / "mixedCase").exists()
    assert os.listdir(root / "target-dir") == ["kept"]
    assert (root / "target-dir" / "kept").read_bytes() == b"source child"


@contextmanager
def mounted(device, root, writable, fuse):
    options = "rw" if writable else "ro"
    server = None
    try:
        if fuse:
            binary = os.environ.get("APFUSE_MOUNT", "apfuse-mount")
            server = subprocess.Popen([binary, device, root, "-o", f"{options},foreground,threads=2"])
            for _ in range(200):
                if root.is_mount():
                    break
                assert server.poll() is None
                time.sleep(.05)
            assert root.is_mount()
        else:
            if writable:
                options += ",experiment"
            subprocess.run(["mount", "-i", "-t", "apfs", "-o", options, device, root], check=True)
        yield
    finally:
        if root.is_mount():
            subprocess.run(["umount", root], check=True)
        if server is not None:
            if server.poll() is None and not root.is_mount():
                try:
                    server.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    server.terminate()
            assert server.wait() == 0


def fault(image, fuse=False):
    if not image.is_file():
        raise ValueError("expected a disposable regular image")
    leaf_range = runpy.run_path(str(Path(__file__).with_name("kmod-readdir-error.py")))["leaf_range"]
    name = "apfs-empty-" + uuid4().hex[:12]
    dev = "/dev/mapper/" + name
    loop = subprocess.check_output(["losetup", "--find", "--show", image], text=True).strip()
    sectors = image.stat().st_size // 512
    good = f"0 {sectors} linear {loop} 0"

    def run(*args):
        subprocess.run(args, check=True)

    def remap(table):
        run("dmsetup", "load", name, "--table", table)
        run("dmsetup", "suspend", "--nolockfs", "--noflush", name)
        run("dmsetup", "resume", name)
        run("blockdev", "--flushbufs", dev)

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        try:
            run("dmsetup", "create", name, "--table", good)
            try:
                run("blockdev", "--setra", "0", dev)
                # Use a separate read-only mount to locate the leaf. The
                # writable mount starts with an independent metadata cache.
                with mounted(dev, root, False, fuse):
                    target = root / "target-dir"
                    first = os.listdir(os.fsencode(target))[0]
                    start, count = leaf_range(image, target.stat().st_ino, first)
                end = start + count
                assert 0 < start < end < sectors
                with mounted(dev, root, True, fuse):
                    (root / "source-dir").stat()
                    target.stat()
                    remap(f"0 {start} linear {loop} 0\n{start} {count} error\n"
                          f"{end} {sectors-end} linear {loop} {end}")
                    try:
                        refuse(root, errno.EIO)
                    finally:
                        remap(good)
                    finish(root)
            finally:
                run("dmsetup", "remove", name)
            with mounted(loop, root, False, fuse):
                verify(root)
        finally:
            run("losetup", "-d", loop)


def cli(source):
    """Exercise the Rust writer directly, without VFS ancestry checks."""
    if not source.is_file():
        raise ValueError("expected a regular fixture image")
    binary = Path(__file__).resolve().parents[2] / "target/release/apfuse"
    with tempfile.TemporaryDirectory() as directory:
        image = Path(directory) / "test.img"
        shutil.copyfile(source, image)

        def edit(*args, error=None):
            result = subprocess.run([binary, *args, image], text=True, capture_output=True)
            if error is None:
                result.check_returncode()
            else:
                assert result.returncode != 0 and error in result.stderr, (args, result.stderr)

        def digest():
            with image.open("rb") as file:
                return hashlib.file_digest(file, "sha256").digest()

        for name in ("/tree", "/tree/branch", "/tree/branch/tip", "/other"):
            edit("mkdir", "755", name)
        edit("create", "644", "/tree/file")
        before = digest()
        for dest in ("/tree/new", "/tree/branch/tip/new"):
            edit("mv", "/tree", dest, error="subtree")
            assert digest() == before
        edit("mkdir", "755", "/tree/file/new", error="not a directory")
        assert digest() == before
        edit("mv", "/tree/branch", "/tree/file/new", error="not a directory")
        assert digest() == before
        edit("rm", "/tree", error="not empty")
        assert digest() == before
        edit("mv", "/tree/branch", "/other/branch")
        edit("rm", "/other/branch/tip")
        edit("rm", "/other/branch")


if __name__ == "__main__":
    actions = {"seed": seed, "finish": finish, "verify": verify, "fault": fault,
               "fuse-fault": lambda image: fault(image, fuse=True), "cli": cli}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=actions)
    parser.add_argument("path", type=Path)
    args = parser.parse_args()
    actions[args.action](args.path)
    print(f"PASS directory removal {args.action}")
