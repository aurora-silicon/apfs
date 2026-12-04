#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise a disposable Apple container with First in slot 0 and Second in slot 2."""
import argparse
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "oracle"))
from treecheck import Image, fletcher64, omap_lookup


def run(*args, ok=True, data=None):
    result = subprocess.run(args, input=data, capture_output=True, timeout=40)
    if (result.returncode == 0) != ok:
        raise RuntimeError(f"{args}: {result.returncode} {result.stderr.decode()}")
    return result.stdout


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").digest()


def image_copy(source, dest):
    run("cp", "--reflink=auto", "--sparse=always", source, dest)


@contextmanager
def fuse(server, image, mount, options):
    child = subprocess.Popen([server, image, mount, "-o", "foreground," + options])
    try:
        for _ in range(100):
            if mount.is_mount():
                break
            assert child.poll() is None
            time.sleep(0.05)
        assert mount.is_mount()
        yield
    finally:
        if mount.is_mount():
            run("umount", mount)
        elif child.poll() is None:
            child.terminate()
        child.wait(timeout=10)
    assert child.returncode == 0


@contextmanager
def loop(image):
    dev = run("losetup", "--find", "--show", image).decode().strip()
    try:
        yield dev
    finally:
        run("losetup", "--detach", dev)


def edit_apsb(image, first, second, duplicate):
    # Resolve the live APSB with the independent test reader and reseal its block.
    fs = Image(image)
    try:
        xid = struct.unpack_from("<Q", fs.nx, 16)[0]
        omap = struct.unpack_from("<Q", fs.nx, 160)[0]
        tree = struct.unpack_from("<Q", fs.checked(omap), 48)[0]
        oid = struct.unpack_from("<Q", fs.nx, 184 + 2 * 8)[0]
        at = omap_lookup(fs, tree, oid, xid)
        block = bytearray(fs.checked(at))
        assert block[32:36] == b"APSB" and struct.unpack_from("<I", block, 36)[0] == 2
        if duplicate:
            old = uuid.UUID(second).bytes
            assert block.count(old) == 1
            i = block.index(old)
            block[i:i+16] = uuid.UUID(first).bytes
        else:
            struct.pack_into("<I", block, 36, 0)
        struct.pack_into("<Q", block, 0, fletcher64(block[8:]))
        with image.open("r+b") as f:
            f.seek(at * fs.bs)
            f.write(block)
    finally:
        fs.f.close()


def mount_test(tool, image, m, other, first, second):
    server = tool.with_name("apfuse-mount")
    bad = "00000000-0000-0000-0000-000000000001"
    with loop(image) as dev:
        before = digest(image)
        for opts in (f"vol=0,volume_uuid={second}", f"volume_uuid={bad}",
                     f"volume_uuid={first},volume_uuid={second}", "volume_uuid=abc"):
            run("mount", "-i", "-t", "apfs", "-o", "rw,experiment," + opts, dev, m, ok=False)
        assert digest(image) == before
    run(server, image, m, "-o", f"rw,volume=0,volume_uuid={second}", ok=False)
    assert digest(image) == before

    with fuse(server, image, m, f"rw,volume_uuid={second.upper()}"):
        assert (m / "identity").read_bytes() == b"Second\n"
        (m / "Case").write_bytes(b"upper")
        (m / "case").write_bytes(b"lower")
    with loop(image) as dev:
        try:
            # Reuse in both directions: slot -> UUID and UUID -> slot.
            for primary, alias in [("vol=2", f"volume_uuid={second}"),
                                   (f"volume_uuid={second}", "vol=2")]:
                run("mount", "-i", "-t", "apfs", "-o", "rw,experiment," + primary, dev, m)
                assert f"volume_uuid={second}" in run("findmnt", "-no", "FS-OPTIONS", "--target", m).decode()
                for wrong in ("rw,experiment", f"rw,experiment,volume_uuid={first}",
                              f"rw,experiment,volume=0,volume_uuid={second}"):
                    run("mount", "-i", "-t", "apfs", "-o", wrong, dev, other, ok=False)
                run("mount", "-i", "-o", f"remount,rw,experiment,volume_uuid={first}", m, ok=False)
                run("mount", "-i", "-t", "apfs", "-o", "rw,experiment," + alias, dev, other)
                assert (other / "identity").read_bytes() == b"Second\n"
                assert (other / "Case").read_bytes() == b"upper" and (other / "case").read_bytes() == b"lower"
                (other / "from-kernel").write_bytes(b"second only")
                run("umount", other)
                run("umount", m)
        finally:
            for point in (other, m):
                if point.is_mount():
                    run("umount", point)
    assert run(tool, "cat", f"--volume_uuid={second}", "/from-kernel", image) == b"second only"
    for marker in ("Case", "case", "from-kernel", "from-cli"):
        run(tool, "cat", f"--volume_uuid={first}", "/" + marker, image, ok=False)


def replacement_test(args, old_uuid, m):
    tool = args.cli
    path = args.output / "replacement.img"
    image_copy(args.replacement, path)
    info = run(tool, "scan", path).decode()
    ids = dict(re.findall(r'volume=(\d+)\s+uuid=([a-f0-9-]{36})', info))
    assert set(ids) == {"0", "1", "2"} and ids["2"] != old_uuid
    new = "--volume_uuid=" + ids["2"]
    stale = "--volume_uuid=" + old_uuid
    before = digest(path)
    run(tool, "create", stale, "0644", "/unexpected", path, ok=False)
    run(tool, "create", "--volume=2", stale, "0644", "/unexpected", path, ok=False)
    if args.mounts:
        run(tool.with_name("apfuse-mount"), path, m, "-o", "rw,volume=2,volume_uuid=" + old_uuid, ok=False)
        with loop(path) as dev:
            run("mount", "-i", "-t", "apfs", "-o", "rw,experiment,vol=2,volume_uuid=" + old_uuid, dev, m, ok=False)
    assert digest(path) == before
    assert run(tool, "cat", new, "--volume=2", "/identity", path) == b"Replacement\n"

    # This is the public fixture's password. The sibling volume is unencrypted.
    vault = "--volume_uuid=" + ids["1"]
    password = "--password=uuid-fixture-pass"
    run(tool, "create", vault, password, "0644", "/vault-marker", path)
    run(tool, "write", vault, password, "0", "/vault-marker", path, data=b"encrypted fixture")
    assert run(tool, "cat", vault, password, "/vault-marker", path) == b"encrypted fixture"
    run(tool, "cat", new, "/vault-marker", path, ok=False)
    if args.mounts:
        with fuse(tool.with_name("apfuse-mount"), path, m, "ro,password=uuid-fixture-pass,volume_uuid=" + ids["1"]):
            assert (m / "vault-marker").read_bytes() == b"encrypted fixture"
        with loop(path) as dev:
            run("mount", "-i", "-t", "apfs", "-o", "rw,experiment,volume_uuid=" + ids["2"], dev, m)
            try:
                assert (m / "identity").read_bytes() == b"Replacement\n"
                (m / "current-volume").write_bytes(b"replacement only")
            finally:
                run("umount", m)
    print("Reused slot rejected the stale UUID; the encrypted sibling matched its own UUID")


def test(args):
    tool = args.cli
    args.output.mkdir()
    image = args.output / "multi.img"
    image_copy(args.seed, image)
    scan = run(tool, "scan", image).decode()
    ids = dict(re.findall(r'volume=(\d+)\s+uuid=([a-f0-9-]{36})', scan))
    assert set(ids) == {"0", "2"}, scan
    first, second = ids["0"], ids["2"]
    guard = "--volume_uuid=" + second
    m, other = args.output / "mount", args.output / "alias"
    m.mkdir()
    other.mkdir()
    before = digest(image)
    for selectors in ([guard, "--volume=0"], [guard, "--volume=1"], [guard, guard],
                      ["--volume_uuid=" + str(uuid.UUID(int=0))], ["--volume_uuid=xyz"],
                      ["--volume_uuid=" + str(uuid.UUID(int=1))]):
        run(tool, "create", *selectors, "0644", "/unexpected", image, ok=False)
    for cmd in ("commit", "xart-map", "space"):
        for flag in (guard, "--volume=2"):
            run(tool, cmd, flag, image, ok=False)
    assert digest(image) == before
    assert run(tool, "cat", "/identity", image) == b"First\n"
    assert run(tool, "cat", guard, "--volume=2", "/identity", image) == b"Second\n"
    run(tool, "create", guard, "0644", "/from-cli", image)
    run(tool, "write", guard, "0", "/from-cli", image, data=b"second only")
    assert run(tool, "cat", "--volume=2", "/from-cli", image) == b"second only"
    run(tool, "cat", "--volume=0", "/from-cli", image, ok=False)
    assert b"from-cli" in run(tool, "walk", guard, "--no-content", image)
    assert b"volume 0:" not in run(tool, "dump", guard, image)
    if args.mounts:
        mount_test(tool, image, m, other, first, second)

    snap = args.output / "snapshot.img"
    image_copy(image, snap)
    run(tool, "snapshot", "create", guard, "uuid-check", snap)
    assert b"uuid-check" in run(tool, "snapshot", "list", guard, snap)
    assert b"uuid-check" not in run(tool, "snapshot", "list", "--volume_uuid=" + first, snap)
    assert run(tool, "cat", guard, "--snapshot=uuid-check", "/identity", snap) == b"Second\n"
    if args.mounts:
        with fuse(tool.with_name("apfuse-mount"), snap, m, f"ro,snapshot=uuid-check,volume_uuid={second}"):
            assert (m / "identity").read_bytes() == b"Second\n"
        with loop(snap) as dev:
            run("mount", "-i", "-t", "apfs", "-o", "ro,snapshot=uuid-check,volume_uuid=" + second, dev, m)
            try:
                assert (m / "identity").read_bytes() == b"Second\n"
                run("mount", "-i", "-t", "apfs", "-o", "ro,volume_uuid=" + second, dev, other, ok=False)
            finally:
                if other.is_mount():
                    run("umount", other)
                run("umount", m)

    for duplicate in (True, False):
        broken = args.output / ("duplicate.img" if duplicate else "wrong-slot.img")
        image_copy(args.seed, broken)
        edit_apsb(broken, first, second, duplicate)
        before = digest(broken)
        selector = first if duplicate else second
        run(tool, "create", "--volume_uuid=" + selector, "0644", "/unexpected", broken, ok=False)
        run(tool, "create", "--volume_uuid=" + selector, "--volume=" + ("0" if duplicate else "2"),
            "0644", "/unexpected", broken, ok=False)
        if not duplicate:
            run(tool, "scan", broken, ok=False)
            run(tool, "create", "--volume=2", "0644", "/unexpected", broken, ok=False)
        if args.mounts:
            run(tool.with_name("apfuse-mount"), broken, m, "-o", "rw,volume_uuid=" + selector, ok=False)
            with loop(broken) as dev:
                run("mount", "-i", "-t", "apfs", "-o", "rw,experiment,volume_uuid=" + selector, dev, m, ok=False)
                # An existing slot mount cannot hide an ambiguous UUID.
                run("mount", "-i", "-t", "apfs", "-o", "ro,vol=0", dev, m)
                try:
                    run("mount", "-i", "-t", "apfs", "-o", "ro,volume_uuid=" + first, dev, other, ok=False)
                    assert (m / "identity").read_bytes() == b"First\n"
                finally:
                    if other.is_mount():
                        run("umount", other)
                    run("umount", m)
        assert digest(broken) == before
    if args.replacement:
        replacement_test(args, second, m)
    print("Volume UUID selection, slot pins, sibling isolation and rejected-image digests passed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("seed", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--replacement", type=Path, help="Apple-recreated Second in slot 2, with encrypted Vault in slot 1")
    parser.add_argument("--mounts", action="store_true", help="also exercise FUSE and an already-loaded kernel module in a private namespace")
    test(parser.parse_args())
