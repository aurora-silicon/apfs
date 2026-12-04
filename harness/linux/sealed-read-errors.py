#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Verify damaged reads are refused. All device-mapper targets and the source loop are read-only."""
import errno
import ctypes
import re
import fcntl
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
from uuid import uuid4

def run(*args):
    subprocess.run(args, check=True)

def main(image, slot, relative, cli):
    if not stat.S_ISREG(image.stat().st_mode):
        raise ValueError("expected a disposable regular image")
    if relative.is_absolute() or ".." in relative.parts:
        raise ValueError("expected a volume-relative path")
    name = "apfs-seal-test-" + uuid4().hex
    loop = subprocess.check_output(["losetup", "--read-only", "--find", "--show", image], text=True).strip()
    try:
        assert subprocess.check_output(["blockdev", "--getro", loop], text=True).strip() == "1"
        sectors = int(subprocess.check_output(["blockdev", "--getsz", loop]))
        with tempfile.TemporaryDirectory() as scratch:
            mount = Path(scratch)
            opts = f"ro,nodev,nosuid,noexec,volume={slot}"
            info = subprocess.check_output([cli, "info", loop], text=True)
            section = next(s for s in re.split(r"(?=^volume slot )", info, flags=re.M)
                           if s.startswith(f"volume slot {slot}:"))
            pin = re.search(r"^  seal sha256  ([0-9a-f]{64})$", section, re.M)[1]
            wrong = ("0" if pin[0] != "0" else "1") + pin[1:]
            pinned = opts + ",seal_sha256=" + pin
            run("mount", "-i", "-t", "apfs", "-o", pinned, loop, mount)
            try:
                # Exercise get_tree_bdev's existing-superblock path as well.
                with tempfile.TemporaryDirectory() as other:
                    libc = ctypes.CDLL(None, use_errno=True)
                    rc = libc.mount(os.fsencode(loop), os.fsencode(other), b"apfs", ctypes.c_ulong(1),
                                    f"volume={slot},seal_sha256={wrong}".encode())
                    if rc == 0:
                        run("umount", other)
                        raise AssertionError("incorrect seal pin accepted on reused mount")
                    assert ctypes.get_errno() == errno.EKEYREJECTED, ctypes.get_errno()
                    fuse = subprocess.run([cli.with_name("apfuse-mount"), loop, other, "-o",
                                           f"ro,volume={slot},foreground,seal_sha256={wrong}"],
                                          capture_output=True, timeout=10)
                    assert fuse.returncode and b"required seal" in fuse.stderr, fuse.stderr
                bs = os.statvfs(mount).f_bsize
                with (mount / relative).open("rb", buffering=0) as f:
                    data = os.pread(f.fileno(), bs, 0)
                    assert data and any(data)
                    header = struct.pack("=QQIIII", 0, bs, 0, 0, 1, 0)
                    result = bytearray(header + bytes(56))
                    fcntl.ioctl(f.fileno(), 0xC020660B, result)
                    assert struct.unpack_from("=I", result, 20)[0] == 1
                    logical, physical, length = struct.unpack_from("=QQQ", result, len(header))
                    assert logical == 0 and physical % 512 == 0 and length >= bs
            finally:
                run("umount", mount)
            cmd = [cli, "cat", f"--volume={slot}", "/" + str(relative)]
            assert subprocess.check_output(cmd + [loop]).startswith(data)
            start, blocks = physical // 512, bs // 512
            stop = start + blocks
            assert 0 < start < stop < sectors
            table = f"0 {start} linear {loop} 0\n{start} {blocks} zero\n{stop} {sectors-stop} linear {loop} {stop}"
            run("dmsetup", "create", name, "--readonly", "--table", table)
            target = "/dev/mapper/" + name
            try:
                run("mount", "-i", "-t", "apfs", "-o", opts, target, mount)
                try:
                    with (mount / relative).open("rb", buffering=0) as f:
                        try:
                            os.pread(f.fileno(), 1, 0)
                        except OSError as exc:
                            assert exc.errno in (errno.EIO, errno.EUCLEAN), exc
                        else:
                            raise AssertionError("kernel returned bytes from an invalid hash run")
                finally:
                    run("umount", mount)
                failed = subprocess.run(cmd + [target], capture_output=True)
                assert failed.returncode and not failed.stdout and b"hash" in failed.stderr, failed.stderr
            finally:
                run("dmsetup", "remove", name)
    finally:
        run("losetup", "-d", loop)
    print("Kernel and FUSE rejected the wrong root pin. Kernel and Rust reads rejected the substituted data block.")

if __name__ == "__main__":
    if sys.argv[1:2] != ["--private"]:
        os.execvp("unshare", ["unshare", "-m", "--propagation", "private", "--", sys.executable, __file__, "--private", *sys.argv[1:]])
    image, slot, relative, cli = sys.argv[2:]
    main(Path(image).resolve(), int(slot), Path(relative), Path(cli).resolve())
