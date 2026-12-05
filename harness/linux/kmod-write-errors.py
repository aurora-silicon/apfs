#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise failed checkpoint and file-data writes on private loop images."""
from contextlib import nullcontext
import ctypes
import errno
import fcntl
import mmap
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from uuid import uuid4


CLOCK_REALTIME_COARSE = getattr(time, "CLOCK_REALTIME_COARSE", 5)


def wait_coarse_clock_past(timestamp_ns):
    # APFS inode timestamps come from coarse realtime (current_time(inode));
    # wait for the kernel's coarse clock to advance past timestamp_ns so an
    # immediately following metadata mutation observes a distinct ctime.
    deadline = time.monotonic() + 0.1
    while time.clock_gettime_ns(CLOCK_REALTIME_COARSE) <= timestamp_ns:
        if time.monotonic() >= deadline:
            break
        time.sleep(0.001)


def run(*args):
    subprocess.run(args, check=True)


def replace_table(name, table):
    run("dmsetup", "load", name, "--table", table)
    run("dmsetup", "suspend", "--nolockfs", "--noflush", name)
    run("dmsetup", "resume", name)


def expect_eio(call, *args):
    try:
        call(*args)
    except OSError as exc:
        if exc.errno == errno.EIO:
            return
        raise
    raise AssertionError(f"{call.__name__} unexpectedly succeeded")


def flush_data(fd, size):
    # Wait for file data alone. fsync/msync also publish filesystem metadata.
    sync_range = ctypes.CDLL(None, use_errno=True).sync_file_range
    sync_range.argtypes = [ctypes.c_int, ctypes.c_int64, ctypes.c_int64, ctypes.c_uint]
    if sync_range(fd, 0, size, 7):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))


def stage_overwrite(stable, mode, data):
    with stable.open("r+b", buffering=0) as f:
        if mode == "truncate":
            f.truncate(8191)
            assert os.pread(f.fileno(), len(data), 0) == data[:8191]
            # apfs_zero_tail clears [8191, round_up(8191, bs)) in place on an
            # unshared block before the uncommitted truncate fails to publish.
            bs = os.statvfs(stable.parent).f_frsize
            tail_end = ((8191 + bs - 1) // bs) * bs
            return data[:8191] + bytes(tail_end - 8191) + data[tail_end:]
        elif mode == "batch-overwrite":
            offset = 37
            replacement = bytes([0xfe]) * (len(data) - offset - 11)
            if os.pwrite(f.fileno(), replacement, offset) != len(replacement):
                raise OSError("short multi-folio overwrite")
            flush_data(f.fileno(), len(data))
            expected = data[:offset] + replacement + data[-11:]
            assert os.pread(f.fileno(), len(data), 0) == expected
            return expected
        else:
            marker = b"changed across a block boundary"
            offset = 16381
            if mode == "mmap":
                with mmap.mmap(f.fileno(), len(data)) as pages:
                    # Keep the PTE across a completed generation, then dirty it again.
                    pages[offset:offset + len(marker)] = data[offset:offset + len(marker)]
                    f.flush()
                    os.fsync(f.fileno())
                    pages[offset:offset + len(marker)] = marker
                    flush_data(f.fileno(), len(data))
            else:
                if os.pwrite(f.fileno(), marker, offset) != len(marker):
                    raise OSError("short overwrite")
                flush_data(f.fileno(), len(data))
            assert os.pread(f.fileno(), len(marker), offset) == marker
            return data[:offset] + marker + data[offset + len(marker):]


def data_error_table(fd, loop, sectors, bs=4096, offset=0):
    # FIEMAP without FIEMAP_FLAG_SYNC leaves the new file's page dirty.
    header = struct.pack("=QQIIII", offset, bs, 0, 0, 1, 0)
    result = bytearray(header + bytes(56))
    fcntl.ioctl(fd, 0xC020660B, result)
    logical, physical, length = struct.unpack_from("=QQQ", result, len(header))
    assert struct.unpack_from("=I", result, 20)[0] == 1
    assert logical <= offset < logical + length and (physical + offset - logical) % 512 == 0
    start, count = (physical + offset - logical) // 512, bs // 512
    end = start + count
    assert 0 < start < end < sectors
    return (f"0 {start} linear {loop} 0\n{start} {count} error\n"
            f"{end} {sectors - end} linear {loop} {end}")


def clear_range(fd, offset, length, mode):
    falloc = ctypes.CDLL(None, use_errno=True).fallocate
    falloc.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int64, ctypes.c_int64]
    if falloc(fd, mode, offset, length):
        raise OSError(ctypes.get_errno(), "fallocate")


def container_map_fault(loop, sectors):
    # Only the block containing the committed container-map header becomes
    # unreadable. The omap B-tree root stays pinned in Container's OmapInner,
    # whereas the OmapPhys header is only held in BlockCache and is evicted by
    # the shrinker on drop_caches=2, so container_omap_put must re-read it at
    # publish time while the volume catalog and checkpoint ring stay accessible.
    sys.path.insert(0, str(Path(__file__).resolve().parent / ".." / "oracle"))
    from treecheck import Image
    # dm-linear writes through bio directly to loop without invalidating loop's
    # own buffered block-device page cache; flush it before reading the newest
    # checkpoint from loop.
    run("blockdev", "--flushbufs", loop)
    image = Image(loop)
    try:
        xid, = struct.unpack_from("<Q", image.nx, 16)
        header, = struct.unpack_from("<Q", image.nx, 160)
        block = image.checked(header)
        assert (struct.unpack_from("<I", block, 24)[0] & 0xFFFF) == 11
        count = image.bs // 512
        start, end = header * count, (header + 1) * count
        assert 0 < start < end < sectors
        return xid, (f"0 {start} linear {loop} 0\n{start} {count} error\n"
                     f"{end} {sectors-end} linear {loop} {end}")
    finally:
        image.f.close()


def exercise(name, loop, sectors, mount, mode):
    def clear(fd, offset, length):
        clear_range(fd, offset, length, 0x11 if mode.startswith("zero-") else 3)

    good = f"0 {sectors} linear {loop} 0"
    run("dmsetup", "create", name, "--table", good)
    try:
        run("mount", "-i", "-t", "apfs", "-o", "rw,experiment", f"/dev/mapper/{name}", mount)
        try:
            bs = os.statvfs(mount).f_frsize
            stable = mount / "stable"
            data = bytes(i % 251 for i in range(65536))
            if mode == "batch-overwrite":
                data = data * 48 + data[:123]
            stable.write_bytes(data)
            if mode == "hidden-punch-checkpoint":
                hidden = len(data) + 4 * bs
                with stable.open("r+b", buffering=0) as f:
                    clear_range(f.fileno(), hidden, 8 * bs, 0x11)
                    f.flush()
                    os.fsync(f.fileno())
                reserved = stable.stat().st_blocks
            with stable.open("rb") as f:
                f.flush()
                os.fsync(f.fileno())
            if mode in ("clone", "clone-checkpoint", "punch-checkpoint", "punch-edge", "punch-block", "zero-checkpoint", "zero-edge", "zero-block", "zero-destination"):
                with stable.open("rb") as source, (mount / "stable-clone").open("xb") as clone:
                    fcntl.ioctl(clone.fileno(), 0x40049409, source.fileno())
            if mode == "timestamp-batch":
                peer = mount / "time-peer"
                peer.touch()
                for path in (stable, peer):
                    os.utime(path, ns=(-1, -1))
                    with path.open("rb") as fd:
                        os.fsync(fd.fileno())
            if mode in ("acl-checkpoint", "acl-stream-write"):
                from posix_acl import ACCESS, DEFAULT, acl
                parent = mount / "acl-parent"
                parent.mkdir()
                os.setxattr(parent, DEFAULT, acl(600))
                initial_acl = acl(600 if mode == "acl-stream-write" else 1, owner=6, mask=4)
                os.setxattr(stable, ACCESS, initial_acl)
            if mode == "xattr-checkpoint":
                parent = mount / "attr-parent"
                parent.mkdir()
                fork = "com.apple.ResourceFork"
                key = "user.original"
                os.setxattr(parent, key, b"kept", os.XATTR_CREATE)
                os.setxattr(stable, fork, b"F" * 6000, os.XATTR_CREATE)
                before_dir = parent.stat().st_ctime_ns
                before_file = stable.stat()
            if mode == "compressed-xattr-checkpoint":
                target = mount / "kernel-roundtrip" / "compressed" / "zlib-fork-edit"
                fork = "com.apple.ResourceFork"
                original = target.read_bytes()
                compressed_stat = target.stat()
            dfd = os.open(mount, os.O_DIRECTORY)
            expected_stable = data
            try:
                os.fsync(dfd)
                if mode == "omap-predecessor":
                    original_xid, omap_table = container_map_fault(loop, sectors)
                    replace_table(name, omap_table)
                    run("blockdev", "--flushbufs", f"/dev/mapper/{name}")
                    Path("/proc/sys/vm/drop_caches").write_text("2\n")
                if mode == "xattr-checkpoint":
                    # Streamed xattr replacement isolates itself from prior open
                    # edits; start the batch with it so all three edits share
                    # one unpublished transaction.
                    wait_coarse_clock_past(max(before_dir, before_file.st_ctime_ns))
                    os.setxattr(stable, fork, b"A" * 14000, os.XATTR_REPLACE)
                    assert stable.stat().st_ctime_ns > before_file.st_ctime_ns
                    (parent / "child").touch()
                    os.removexattr(parent, key)
                if mode == "compressed-xattr-checkpoint":
                    os.setxattr(target, fork, b"application fork", os.XATTR_CREATE)
                    assert os.getxattr(target, fork) == b"application fork"
                    assert target.read_bytes() == original
                if mode == "acl-checkpoint":
                    # Streamed ACL replacement isolates itself from prior open
                    # edits; start the batch with it so all three edits share
                    # one unpublished transaction.
                    os.setxattr(parent, DEFAULT, acl(601))
                    stable.chmod(0o600)
                    (parent / "candidate").mkdir()
                    assert os.getxattr(parent / "candidate", DEFAULT) == acl(601)
                if mode == "timestamp-batch":
                    for path in (stable, peer):
                        os.utime(path, ns=(123456789, 123456789))
                if mode in ("overwrite", "batch-overwrite", "mmap", "truncate"):
                    expected_stable = stage_overwrite(stable, mode, data)
                elif mode in ("punch-checkpoint", "zero-checkpoint"):
                    with (mount / "stable-clone").open("r+b", buffering=0) as clone:
                        # Dirty an unaligned edge before changing the range,
                        # then fail the checkpoint publishing the new references.
                        off, length = 4093, 24583
                        assert os.pwrite(clone.fileno(), b"Y", off - 1) == 1
                        clear(clone.fileno(), off, length)
                        expected = data[:off-1] + b"Y" + bytes(length) + data[off+length:]
                        assert os.pread(clone.fileno(), len(data), 0) == expected
                elif mode == "hidden-punch-checkpoint":
                    with stable.open("r+b", buffering=0) as f:
                        clear_range(f.fileno(), hidden, 4 * bs, 3)
                    assert stable.stat().st_blocks == reserved - 4 * bs // 512
                elif mode == "clone-checkpoint":
                    stage_overwrite(mount / "stable-clone", "overwrite", data)
                pending_ctx = (
                    nullcontext()
                    if mode == "acl-stream-write"
                    else (mount / "pending").open("xb", buffering=0)
                )
                with pending_ctx as f:
                    if mode == "data":
                        f.write(b"x" * 4096)
                        bad = f"0 {sectors} flakey {loop} 0 0 1 1 error_writes"
                    elif mode == "batch-data":
                        payload = b"z" * (3 << 20)
                        if f.write(payload) != len(payload):
                            raise OSError("short multi-folio write")
                        bad = f"0 {sectors} flakey {loop} 0 0 1 1 error_writes"
                    elif mode in ("clone", "punch-edge", "punch-block", "zero-edge", "zero-block"):
                        with (mount / "stable-clone").open("rb") as clone:
                            bad = data_error_table(clone.fileno(), loop, sectors, bs)
                    elif mode in ("zero-destination", "acl-stream-write"):
                        bad = f"0 {sectors} flakey {loop} 0 0 1 1 error_writes"
                    elif mode == "omap-predecessor":
                        bad = omap_table
                    else:
                        bad = f"0 {sectors} error"
                    if mode != "omap-predecessor":
                        replace_table(name, bad)
                    try:
                        if mode == "clone":
                            # Fail the read of the shared block before replacing its reference.
                            with (mount / "stable-clone").open("r+b", buffering=0) as clone:
                                expect_eio(os.pwrite, clone.fileno(), b"X", 1)
                        elif mode in ("punch-edge", "punch-block", "zero-edge", "zero-block"):
                            with (mount / "stable-clone").open("r+b", buffering=0) as clone:
                                if mode.endswith("-edge"):
                                    expect_eio(clear, clone.fileno(), 1, 2 * bs)
                                else:
                                    # A full-block replacement or release needs no old payload read.
                                    clear(clone.fileno(), 0, bs)
                                    os.fsync(clone.fileno())
                        elif mode == "acl-stream-write":
                            # The kernel module reads file data directly, so
                            # streamed xattr blocks go straight to the device
                            # during set_acl. With no prior open edits, chmod
                            # reaches write_stream directly, fails synchronously
                            # with EIO, and breaks the mount.
                            expect_eio(os.chmod, stable, 0o600)
                        elif mode == "zero-destination":
                            # Reads succeed but the new COW block cannot be initialized.
                            with (mount / "stable-clone").open("r+b", buffering=0) as clone:
                                expect_eio(clear, clone.fileno(), bs, 2 * bs)
                        elif mode == "timestamp-batch":
                            with stable.open("rb") as target:
                                expect_eio(os.fsync, target.fileno())
                        else:
                            expect_eio(os.fsync, f.fileno() if mode in ("data", "batch-data") else dfd)
                    finally:
                        replace_table(name, good)
                    if mode == "clone":
                        # The source read failed before accepting bytes or
                        # replacing any extent. The mount can retry the copy.
                        clone_path = mount / "stable-clone"
                        assert clone_path.read_bytes() == data
                        with clone_path.open("r+b", buffering=0) as clone:
                            assert os.pwrite(clone.fileno(), b"X", 1) == 1
                            os.fsync(clone.fileno())
                        os.fsync(dfd)
                    elif mode in ("punch-edge", "punch-block", "zero-edge", "zero-block"):
                        if mode.endswith("-edge"):
                            clone_path = mount / "stable-clone"
                            assert clone_path.read_bytes() == data
                            with clone_path.open("r+b", buffering=0) as clone:
                                clear(clone.fileno(), 1, 2 * bs)
                                os.fsync(clone.fileno())
                        os.fsync(dfd)
                    elif mode in ("data", "batch-data"):
                        # Failed file-data writeback releases the held blocks
                        # without recording extents or breaking the mount.
                        os.fsync(dfd)
                    else:
                        # A failed metadata/stream write or publication still stops the mount.
                        expect_eio(os.fsync, dfd)
                        expect_eio(os.mkdir, mount / "after-error")
            finally:
                os.close(dfd)
        finally:
            run("umount", mount)
    finally:
        run("dmsetup", "remove", name)
    run("mount", "-i", "-t", "apfs", "-o", "ro", loop, mount)
    try:
        assert (mount / "stable").read_bytes() == expected_stable
        if mode == "omap-predecessor":
            assert container_map_fault(loop, sectors)[0] == original_xid
        if mode == "clone":
            assert (mount / "stable-clone").read_bytes() == data[:1] + b"X" + data[2:]
            assert (mount / "pending").read_bytes() == b""
        elif mode in ("punch-edge", "punch-block", "zero-edge", "zero-block"):
            off, length = (1, 2 * bs) if mode.endswith("-edge") else (0, bs)
            assert (mount / "stable-clone").read_bytes() == data[:off] + bytes(length) + data[off+length:]
            assert (mount / "pending").read_bytes() == b""
        elif mode in ("data", "batch-data"):
            assert (mount / "pending").read_bytes() == b""
            assert (mount / "pending").stat().st_blocks == 0
        else:
            assert not (mount / "pending").exists()
        if mode == "compressed-xattr-checkpoint":
            assert target.read_bytes() == original
            assert target.stat().st_blocks == compressed_stat.st_blocks
            assert target.stat().st_ctime_ns == compressed_stat.st_ctime_ns
            assert fork not in os.listxattr(target)
        if mode == "xattr-checkpoint":
            assert not (parent / "child").exists()
            assert os.getxattr(parent, key) == b"kept"
            assert os.getxattr(stable, fork) == b"F" * 6000
            assert parent.stat().st_ctime_ns == before_dir
            assert stable.stat().st_ctime_ns == before_file.st_ctime_ns
            assert stable.stat().st_blocks == before_file.st_blocks
        if mode == "hidden-punch-checkpoint":
            assert stable.stat().st_blocks == reserved
        if mode in ("zero-edge", "zero-block"):
            assert (mount / "stable-clone").stat().st_blocks == (mount / "stable").stat().st_blocks
        if mode in ("clone-checkpoint", "punch-checkpoint", "zero-checkpoint", "zero-destination"):
            assert (mount / "stable-clone").read_bytes() == data
        if mode in ("acl-checkpoint", "acl-stream-write"):
            assert stable.stat().st_mode & 0o777 == 0o640
            assert os.getxattr(stable, ACCESS) == initial_acl
            assert os.getxattr(parent, DEFAULT) == acl(600)
            assert not (parent / "candidate").exists()
        if mode == "timestamp-batch":
            for path in (mount / "stable", mount / "time-peer"):
                assert path.stat().st_mtime_ns == -1
        assert not (mount / "after-error").exists()
    finally:
        run("umount", mount)


def main():
    if sys.argv[1:] != ["--private"]:
        os.execvp("unshare", ["unshare", "--mount", "--propagation", "private", "--",
                              sys.executable, __file__, "--private"])
    if os.geteuid() or not Path("/sys/module/apfs").is_dir():
        sys.exit("Run as root with the APFS module loaded")
    scratch = Path(tempfile.mkdtemp(prefix="apfs-write-errors-"))
    mount = scratch / "mnt"
    mount.mkdir()
    try:
        modes = ("checkpoint", "xattr-checkpoint", "omap-predecessor", "acl-checkpoint", "acl-stream-write", "data", "batch-data", "clone", "clone-checkpoint", "punch-checkpoint", "hidden-punch-checkpoint", "punch-edge", "punch-block", "zero-edge", "zero-block", "zero-checkpoint", "zero-destination", "timestamp-batch", "overwrite", "batch-overwrite", "mmap", "truncate")
        compressed_fixture = os.environ.get("APFS_COMPRESSED_FIXTURE")
        if compressed_fixture:
            modes += ("compressed-xattr-checkpoint",)
        for mode in modes:
            image = scratch / f"{mode}.img"
            if mode == "compressed-xattr-checkpoint":
                shutil.copyfile(compressed_fixture, image)
            else:
                with image.open("xb") as f:
                    f.truncate(64 << 20)
                run(os.environ.get("MKAPFS", "mkapfs"), "-s", image)
            loop = subprocess.check_output(["losetup", "--find", "--show", image], text=True).strip()
            try:
                exercise(f"apfs-test-{uuid4().hex}", loop, image.stat().st_size // 512, mount, mode)
            finally:
                run("losetup", "-d", loop)
            print(f"{mode} write error and remount passed", flush=True)
    except BaseException:
        print(f"Retained images in {scratch}", file=sys.stderr)
        raise
    shutil.rmtree(scratch)


if __name__ == "__main__":
    main()
