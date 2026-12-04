#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise whole-image targeting with GPTs made by util-linux and raw APFS seeds."""
import argparse
import hashlib
import os
import re
from pathlib import Path
import shutil
import struct
import subprocess
import time
import zlib

MIB = 1 << 20
APFS_TYPE = "7c3457ef-0000-11aa-aa11-00306543ecac"


def run(*args, data=None, ok=True):
    result = subprocess.run(args, input=data, capture_output=True)
    if (result.returncode == 0) != ok:
        raise RuntimeError(f"{args}: exit {result.returncode}, {result.stderr.decode()}")
    return result


def region_hash(path, start, size):
    h = hashlib.sha256()
    with path.open("rb") as f:
        f.seek(start)
        while size:
            block = f.read(min(MIB, size))
            assert block
            h.update(block)
            size -= len(block)
    return h.digest()


def make_disk(path, bs, first, target, far=False):
    # Keep intervals outside all three partitions, including the backup GPT.
    a, b = first.stat().st_size, target.stat().st_size
    assert a % bs == b % bs == 0
    guard = ((MIB + a + MIB - 1) // MIB + 1) * MIB
    start = 20 << 40 if far else guard + 2 * MIB
    end = start + b
    with path.open("xb") as disk:
        disk.truncate(end + 2 * MIB)
    entries = [(MIB, a, APFS_TYPE), (guard, MIB, "L"), (start, b, APFS_TYPE)]
    spec = "label: gpt\nunit: sectors\n\n" + "".join(
        f"start={off // bs},size={size // bs},type={typ}\n" for off, size, typ in entries
    )
    run("sfdisk", "--sector-size", str(bs), path, data=spec.encode())
    with path.open("r+b") as disk:
        for offset, source in [(MIB, first), (start, target)]:
            disk.seek(offset)
            with source.open("rb") as f:
                shutil.copyfileobj(f, disk, MIB)
        disk.seek(guard)
        disk.write(b"APFS partition boundary test")
    return start, b


def copies(path, bs, edit):
    with path.open("r+b") as f:
        for primary, pos in [(True, bs), (False, path.stat().st_size - bs)]:
            f.seek(pos)
            header = bytearray(f.read(bs))
            off, count, stride = struct.unpack_from("<QII", header, 72)
            f.seek(off * bs)
            array = bytearray(f.read(count * stride))
            edit(primary, array)
            struct.pack_into("<I", header, 88, zlib.crc32(array))
            struct.pack_into("<I", header, 16, 0)
            struct.pack_into("<I", header, 16, zlib.crc32(header[:struct.unpack_from("<I", header, 12)[0]]))
            f.seek(off * bs)
            f.write(array)
            f.seek(pos)
            f.write(header)


def check_damage(tool, image, bs):
    # Save just the two metadata regions; leave the containers untouched.
    size = image.stat().st_size
    with image.open("rb") as disk:
        front = disk.read(MIB)
        disk.seek(-MIB, os.SEEK_END)
        back = disk.read(MIB)
    backup_array = struct.unpack_from("<Q", back, MIB - bs + 72)[0] * bs
    def restore():
        with image.open("r+b") as disk:
            disk.write(front)
            disk.seek(-MIB, os.SEEK_END)
            disk.write(back)

    def refuse(label, readable):
        digest = region_hash(image, 0, size)
        result = run(tool, "scan", image, ok=readable)
        if readable:
            assert result.stderr and b"partition=3 " in result.stdout
        run(tool, "info", "--partition=3", image, ok=readable)
        run(tool, "create", "--partition=3", "0644", "/unexpected", image, ok=False)
        assert digest == region_hash(image, 0, size), label
        restore()

    for off, label in [(bs + 16, "primary header CRC"), (backup_array + 60, "backup array CRC"),
                       (446 + 16 + 4, "hybrid MBR")]:
        with image.open("r+b") as disk:
            disk.seek(off)
            byte = disk.read(1)[0]
            disk.seek(off)
            disk.write(bytes([byte ^ 1]))
        refuse(label, True)

    # Retain valid CRCs while changing one mirror or breaking an invariant.
    def different(primary, table):
        if not primary:
            table[56] ^= 1
    def overlap(primary, table):
        table[128+32:128+48] = table[32:48]
    def duplicate(primary, table):
        table[128+16:128+32] = table[16:32]
    for edit in (different, overlap, duplicate):
        copies(image, bs, edit)
        refuse(edit.__name__, False)

    # A valid map can contain a partition shorter than its APFS container.
    def truncate_target(primary, table):
        end = struct.unpack_from("<Q", table, 2 * 128 + 40)[0]
        struct.pack_into("<Q", table, 2 * 128 + 40, end - 65536 // bs)
    copies(image, bs, truncate_target)
    refuse("truncated APFS partition", False)


def check_wide_entries(args):
    # A legal entry stride can exceed the parser's I/O buffer. Preserve
    # the three records, with their reserved extensions zero-filled.
    bs = 4096
    wide = args.output / "wide-entries.img"
    shutil.copyfile(args.output / "disk-4096.img", wide)
    stride = 128 * 1024
    array = bytearray(stride * 3)
    with wide.open("r+b") as f:
        f.seek(bs)
        primary = f.read(bs)
        f.seek(struct.unpack_from("<Q", primary, 72)[0] * bs)
        for i in range(3):
            array[i * stride:i * stride + 128] = f.read(128)
        last = wide.stat().st_size // bs - 1
        backup_array = last - len(array) // bs
        for lba, table in [(1, 2), (last, backup_array)]:
            f.seek(lba * bs)
            header = bytearray(f.read(bs))
            struct.pack_into("<QQ", header, 40, 2 + len(array) // bs, backup_array - 1)
            struct.pack_into("<QIII", header, 72, table, 3, stride, zlib.crc32(array))
            struct.pack_into("<I", header, 16, 0)
            struct.pack_into("<I", header, 16, zlib.crc32(header[:92]))
            f.seek(table * bs)
            f.write(array)
            f.seek(lba * bs)
            f.write(header)
    assert run(args.cli, "cat", "--partition=3", "/partition-marker", wide).stdout == b"third partition"


def check_mounts(args, path, bs):
    mount = args.output / f"mount-{bs}"
    mount.mkdir()
    server = args.cli.with_name("apfuse-mount")
    run(server, path, mount, "-o", "partiton=3", ok=False)
    with (args.output / f"fuse-{bs}.log").open("wb") as log:
        child = subprocess.Popen([server, path, mount, "-o", "foreground,rw,partition=3"], stderr=log)
        try:
            for _ in range(100):
                if mount.is_mount():
                    break
                assert child.poll() is None, "FUSE mount exited"
                time.sleep(0.05)
            assert mount.is_mount(), "FUSE mount timed out"
            assert (mount / "partition-marker").read_bytes() == b"third partition"
            run(args.cli, "create", "--partition=1", "0644", "/unexpected", path, ok=False)
            with (mount / "via-fuse").open("xb", buffering=0) as f:
                assert f.write(b"FUSE image partition") == 20
                f.flush()
                os.fsync(f.fileno())
        finally:
            if mount.is_mount():
                run("umount", mount)
            elif child.poll() is None:
                child.terminate()
            child.wait(timeout=10)
        assert child.returncode == 0
    assert run(args.cli, "cat", "--partition=3", "/via-fuse", path).stdout == b"FUSE image partition"

    loop = run("losetup", "--find", "--show", "--partscan", "--sector-size", str(bs), path).stdout.decode().strip()
    try:
        target = Path(loop + "p3")
        for _ in range(100):
            if target.is_block_device():
                break
            time.sleep(0.05)
        assert target.is_block_device()
        assert b"verified 3 kernel partition extents" in run(args.cli, "scan", "--check-allocation", loop).stdout
        run(args.cli, "commit", "--partition=3", loop, ok=False)
        digest = region_hash(path, 0, path.stat().st_size)
        run("mount", "-i", "-t", "apfs", "-o", "rw,experiment,vol=7,volume=0", target, mount, ok=False)
        assert digest == region_hash(path, 0, path.stat().st_size)
        run("mount", "-i", "-t", "apfs", "-o", "rw,experiment,vol=0", target, mount)
        assert (mount / "via-fuse").read_bytes() == b"FUSE image partition"
        (mount / "via-kernel").write_bytes(b"kernel partition node")
        run("umount", mount)
        # Drop just an unused kernel partition from this private loop device.
        # Both on-disk GPTs remain valid, but now disagree with Linux's view.
        run("udevadm", "settle", "--timeout=10")
        run("delpart", loop, "2")
        assert b"extents disagree" in run(args.cli, "scan", loop, ok=False).stderr
    finally:
        if mount.is_mount():
            run("umount", mount)
        run("losetup", "--detach", loop)
    assert run(args.cli, "cat", "--partition=3", "/via-kernel", path).stdout == b"kernel partition node"
    run(args.cli, "cat", "--partition=1", "/via-kernel", path, ok=False)


def exercise(args, bs):
    path = args.output / f"disk-{bs}.img"
    start, length = make_disk(path, bs, args.first, args.target)
    size = path.stat().st_size
    before = region_hash(path, 0, start), region_hash(path, start + length, size - start - length)
    scan = run(args.cli, "scan", "--check-allocation", path).stdout
    assert b"partition=1 " in scan and b"partition=3 " in scan and b"partition=2 " not in scan
    assert scan.count(b"allocation maps verified:") == 2
    slot = re.search(rb"^  volume=0 .*  (case-sensitive|case-insensitive)$", scan.split(b"partition=3 ", 1)[1], re.M)
    assert slot
    sensitive = slot[1] == b"case-sensitive"
    run(args.cli, "create", "--partition=3", "0644", "/GPT-Case", path)
    run(args.cli, "write", "--partition=3", "0", "/GPT-Case", path, data=b"upper")
    run(args.cli, "create", "--partition=3", "0644", "/gpt-case", path, ok=sensitive)
    if sensitive:
        run(args.cli, "write", "--partition=3", "0", "/gpt-case", path, data=b"lower")
    assert run(args.cli, "cat", "--partition=3", "/GPT-Case", path).stdout == b"upper"
    assert run(args.cli, "cat", "--partition=3", "/gpt-case", path).stdout == (b"lower" if sensitive else b"upper")
    run(args.cli, "create", "--partition=3", "0644", "/partition-marker", path)
    run(args.cli, "write", "--partition=3", "0", "/partition-marker", path, data=b"third partition")
    assert run(args.cli, "cat", "--partition=3", "/partition-marker", path).stdout == b"third partition"
    run(args.cli, "cat", "--partition=1", "/partition-marker", path, ok=False)
    assert before == (region_hash(path, 0, start), region_hash(path, start + length, size - start - length))
    digest = region_hash(path, 0, size)
    for flags in [[], ["--partition=0"], ["--partition=2"], ["--partition=4"], ["--partition"],
                  ["--partiton=3"], ["--partition=3", "--partition=1"],
                  ["--partition=3", "--volume=1", "--volume=0"]]:
        result = run(args.cli, "create", *flags, "0644", "/unexpected", path, ok=False)
        if not flags:
            assert b"explicit partition number" in result.stderr
    assert digest == region_hash(path, 0, size)
    with path.open("r+b") as image:
        image.seek(MIB + 32)
        assert image.read(4) == b"NXSB"
        image.seek(MIB + 32)
        image.write(bytes(4))
        image.flush()
        damaged = run(args.cli, "scan", "--check-allocation", path, ok=False)
        assert b"GPT declares APFS" in damaged.stderr and b"partition=3 " in damaged.stdout
        image.seek(MIB + 32)
        image.write(b"NXSB")
    own_uuid = re.search(rb"volume=0  uuid=([a-f0-9-]+)", scan.split(b"partition=3 ", 1)[1])[1].decode()
    sibling_uuid = re.search(rb"volume=0  uuid=([a-f0-9-]+)", scan.split(b"partition=1 ", 1)[1])[1].decode()
    assert run(args.cli, "cat", "--partition=3", "--volume_uuid=" + own_uuid, "/partition-marker", path).stdout == b"third partition"
    if own_uuid != sibling_uuid:
        run(args.cli, "create", "--partition=3", "--volume_uuid=" + sibling_uuid, "0644", "/unexpected", path, ok=False)
        assert digest == region_hash(path, 0, size)
    check_damage(args.cli, path, bs)
    assert digest == region_hash(path, 0, size)
    if args.mounts:
        check_mounts(args, path, bs)
        assert before == (region_hash(path, 0, start), region_hash(path, start + length, size - start - length))
    print(f"{bs}-byte GPT passed", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cli", type=Path)
    parser.add_argument("first", type=Path, help="raw APFS container")
    parser.add_argument("target", type=Path, help="second raw APFS container, with a writable volume in slot 0")
    parser.add_argument("output", type=Path, help="new output directory")
    parser.add_argument("--mounts", action="store_true", help="also test FUSE and kernel mounts; run in a private mount namespace with the module loaded")
    args = parser.parse_args()
    args.output.mkdir()
    plain = args.output / "plain.img"
    shutil.copyfile(args.first, plain)
    before = region_hash(plain, 0, plain.stat().st_size)
    for flag in ("--partition=9", "--partiton=9", "--volume"):
        run(args.cli, "create", flag, "0644", "/unexpected", plain, ok=False)
    assert before == region_hash(plain, 0, plain.stat().st_size)
    for bs in (512, 4096):
        exercise(args, bs)
    check_wide_entries(args)
    # Keep the working 512-byte backup and install a working 4 KiB primary
    # in the same image. Sector size cannot be inferred uniquely.
    ambiguous = args.output / "ambiguous.img"
    shutil.copyfile(args.output / "disk-512.img", ambiguous)
    with (args.output / "disk-4096.img").open("rb") as source, ambiguous.open("r+b") as dest:
        source.seek(4096)
        dest.seek(4096)
        dest.write(source.read(5 * 4096))
    before = region_hash(ambiguous, 0, ambiguous.stat().st_size)
    assert b"ambiguous GPT logical sector size" in run(args.cli, "scan", ambiguous, ok=False).stderr
    run(args.cli, "commit", "--partition=3", ambiguous, ok=False)
    assert before == region_hash(ambiguous, 0, ambiguous.stat().st_size)
    far = args.output / "far.img"
    make_disk(far, 4096, args.first, args.target, far=True)
    run(args.cli, "create", "--partition=3", "0644", "/far-marker", far)
    run(args.cli, "cat", "--partition=3", "/far-marker", far)
    run(args.cli, "cat", "--partition=1", "/far-marker", far, ok=False)
    print("20 TiB partition offset passed")
