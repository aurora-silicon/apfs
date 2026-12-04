#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise APFS publication in a disposable guest with an idle /dev/nbd0.

The backing store is a RAM copy of a regular image. Remounting from the
durable layer models power loss without writing to the supplied seed.
"""
import argparse
import errno
import fcntl
import gzip
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "oracle"))
from xid import fletcher64


def valid_nx(block):
    return (block[32:36] == b"NXSB" and struct.unpack_from("<I", block, 24)[0] & 0xffff == 1
            and struct.unpack_from("<Q", block)[0] == fletcher64(block[8:]))


DEVICE = "/dev/nbd0"
SET_SOCK, SET_BLKSIZE, SET_SIZE, DO_IT, CLEAR_SOCK = range(0xab00, 0xab05)
DISCONNECT, SET_FLAGS = 0xab08, 0xab0a
READ, WRITE, DISC, FLUSH = range(4)
FUA = 1 << 16
HEADER = struct.Struct(">II8sQI")
REPLY = struct.Struct(">II8s")


class Cache:
    def __init__(self, seed, fua, write_through):
        self.volatile = bytearray(seed)
        self.stable = bytearray(seed)
        self.fua = fua
        self.write_through = write_through
        self.block_size = struct.unpack_from("<I", seed, 36)[0]
        self.desc_blocks = struct.unpack_from("<I", seed, 104)[0]
        self.desc_base = struct.unpack_from("<Q", seed, 112)[0]
        self.dirty = False
        self.armed = False
        self.events = []
        self.fault = "none"
        self.error = None

    def xid(self):
        offsets = [(self.desc_base + i) * self.block_size for i in range(self.desc_blocks)]
        return max(struct.unpack_from("<Q", self.stable, i + 16)[0] for i in offsets
                   if valid_nx(self.stable[i:i + self.block_size]))

    def event(self, name):
        if self.armed:
            self.events.append(name)
            if self.fault == name:
                return errno.EIO
        return 0

    def completion(self, name):
        if self.armed and self.fault == name + "-ack":
            self.events.append(self.fault)
            return errno.EIO
        return 0

    def tear_commit(self, start, data):
        # Persist only one changed sector. Require a checksum-invalid hybrid
        # so this case cannot accidentally pass by writing a complete NX block.
        old = self.stable[start:start + len(data)]
        for i in range(0, len(data), 512):
            hybrid = bytearray(old)
            hybrid[i:i + 512] = data[i:i + 512]
            if hybrid != old and hybrid[32:36] == b"NXSB" and not valid_nx(hybrid):
                self.stable[start:start + len(data)] = hybrid
                self.volatile[start:start + len(data)] = hybrid
                self.events.append("torn-commit")
                return errno.EIO
        raise ValueError("seed does not exercise a torn checkpoint sector")

    def serve(self, sock):
        try:
            with sock.makefile("rb") as stream:
                while True:
                    header = stream.read(HEADER.size)
                    if not header:
                        return
                    magic, flags, cookie, start, size = HEADER.unpack(header)
                    cmd = flags & 0xffff
                    if magic != 0x25609513 or start + size > len(self.stable):
                        raise ValueError("invalid NBD request")
                    if cmd == DISC:
                        return
                    err, reply = 0, b""
                    if cmd == READ:
                        reply = self.volatile[start:start + size]
                    elif cmd == FLUSH:
                        after_nx = any(e.startswith("commit") for e in self.events)
                        name = "postflush" if after_nx else "preflush"
                        err = self.event(name)
                        if not err:
                            self.stable[:] = self.volatile
                            self.dirty = False
                            err = self.completion(name)
                    elif cmd == WRITE:
                        data = stream.read(size)
                        if len(data) != size:
                            raise EOFError("short NBD payload")
                        nx = (self.desc_base <= start // self.block_size < self.desc_base + self.desc_blocks
                              and data[32:36] == b"NXSB")
                        if nx and self.armed:
                            if self.dirty or (not self.write_through and "preflush" not in self.events):
                                raise AssertionError("published NX before its dependencies were durable")
                            err = self.event("commit-fua" if flags & FUA else "commit")
                        if nx and self.armed and self.fault == "torn-commit":
                            err = self.tear_commit(start, data)
                        if not err:
                            self.volatile[start:start + size] = data
                            if flags & FUA or self.write_through:
                                self.stable[start:start + size] = data
                                if nx:
                                    err = self.completion("commit-fua" if flags & FUA else "commit")
                            else:
                                self.dirty = True
                    else:
                        raise ValueError(f"unexpected NBD opcode {cmd}")
                    sock.sendall(REPLY.pack(0x67446698, err, cookie))
                    if reply:
                        sock.sendall(reply)
        except BaseException as exc:
            self.error = exc
            try:
                fcntl.ioctl(self.fd, CLEAR_SOCK)
            except OSError:
                pass
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def __enter__(self):
        self.fd = os.open(DEVICE, os.O_RDWR)
        self.client, self.server = socket.socketpair()
        try:
            # Acquire the socket before modifying any device parameters.
            if Path("/sys/block/nbd0/pid").exists() or Path("/sys/block/nbd0/size").read_text().strip() != "0":
                raise RuntimeError("test requires an unused nbd0 in the guest")
            fcntl.ioctl(self.fd, SET_SOCK, self.client.fileno())
        except BaseException:
            self.client.close()
            self.server.close()
            os.close(self.fd)
            raise
        self.io = threading.Thread(target=self.serve, args=(self.server,))
        self.kernel = threading.Thread(target=self.run_kernel)
        try:
            fcntl.ioctl(self.fd, SET_BLKSIZE, 512)
            fcntl.ioctl(self.fd, SET_SIZE, len(self.stable))
            fcntl.ioctl(self.fd, SET_FLAGS, 1 | (0 if self.write_through else 4) | (8 if self.fua else 0))
            self.io.start()
            self.kernel.start()
            for _ in range(500):
                if self.error:
                    raise self.error
                block = Path("/sys/block/nbd0")
                if ((block / "pid").exists()
                        and (block / "size").read_text().strip() == str(len(self.stable) // 512)
                        and (block / "queue/write_cache").read_text().strip() == ("write through" if self.write_through else "write back")
                        and (block / "queue/fua").read_text().strip() == str(int(self.fua))):
                    break
                time.sleep(.01)
            else:
                raise RuntimeError("NBD did not start with the requested capacity and FUA support")
        except BaseException:
            self.stop()
            raise
        return self

    def run_kernel(self):
        try:
            fcntl.ioctl(self.fd, DO_IT)
        except OSError as exc:
            if self.error is None:
                self.error = exc

    def stop(self):
        try:
            if self.kernel.is_alive():
                fcntl.ioctl(self.fd, DISCONNECT)
        finally:
            try:
                try:
                    self.client.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                for thread in (self.kernel, self.io):
                    if thread.ident is not None:
                        thread.join(10)
                    if thread.is_alive():
                        raise RuntimeError("NBD thread did not stop")
            finally:
                try:
                    fcntl.ioctl(self.fd, CLEAR_SOCK)
                finally:
                    self.client.close()
                    self.server.close()
                    os.close(self.fd)

    def __exit__(self, *_):
        self.stop()
        if self.error:
            raise self.error


def exercise(args, mount):
    size = 256 << 10
    before = bytes(range(256)) * (size // 256)
    after = before[:37] + b"x" * (size - 60) + before[-23:]
    with Cache(args.seed.read_bytes(), args.fua, args.write_through) as cache:
        subprocess.run(["mount", "-i", "-t", "apfs", "-o", "rw,experiment", DEVICE, mount], check=True)
        try:
            with (mount / "ordered").open("x+b", buffering=0) as f:
                if f.write(before) != size:
                    raise OSError("short initial write")
                f.flush()
                os.fsync(f.fileno())
                # Share the committed blocks with a clone so the overwrite
                # below must copy on write rather than updating unshared
                # extents in place before the checkpoint commits.
                with (mount / "ordered-clone").open("x+b", buffering=0) as clone:
                    fcntl.ioctl(clone.fileno(), 0x40049409, f.fileno())
                    os.fsync(clone.fileno())
                prior = cache.xid()
                if os.pwrite(f.fileno(), after, 0) != size:
                    raise OSError("short overwrite")
                cache.fault, cache.armed = args.fault, True
                try:
                    f.flush()
                    os.fsync(f.fileno())
                except OSError as e:
                    if e.errno != errno.EIO or args.fault == "none":
                        raise
                else:
                    if args.fault != "none":
                        raise AssertionError("fsync missed the injected cache error")
                events = list(cache.events)
                current = cache.xid()
                stable = bytes(cache.stable)
                cache.armed = False
                committed = args.fault == "none" or args.fault.endswith("-ack")
                if committed:
                    assert current > prior
                else:
                    assert current == prior
                commit = "commit-fua" if args.fua else "commit"
                order = [] if args.write_through else ["preflush"]
                order.append(commit)
                if not (args.fua or args.write_through):
                    order.append("postflush")
                if args.fault == "torn-commit":
                    order = order[:order.index(commit) + 1] + [args.fault]
                elif args.fault.endswith("-ack"):
                    order.append(args.fault)
                elif args.fault != "none":
                    order = order[:order.index(args.fault) + 1]
                assert events == order, (events, order)
                if args.fault != "none":
                    try:
                        (mount / "after-error").mkdir()
                    except OSError as e:
                        if e.errno != errno.EIO:
                            raise
                    else:
                        raise AssertionError("failed generation accepted another mutation")
                print(f"native_fua={args.fua} write_through={args.write_through} fault={args.fault} xid={prior}->{current} events={events}", flush=True)
        finally:
            subprocess.run(["umount", mount], check=True)

    # Drop the entire volatile layer and serve only the surviving bytes.
    with Cache(stable, args.fua, args.write_through):
        subprocess.run(["mount", "-i", "-t", "apfs", "-o", "ro", DEVICE, mount], check=True)
        try:
            expected = after if committed else before
            assert (mount / "ordered").read_bytes() == expected
            assert (mount / "ordered-clone").read_bytes() == before
        finally:
            subprocess.run(["umount", mount], check=True)
    if args.snapshot:
        with gzip.open(args.snapshot, "xb", compresslevel=1) as out:
            out.write(stable)
    print("APFS_CACHE_RECOVERY_OK", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("seed", type=Path, help="small regular APFS seed image in a disposable guest")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write-through", action="store_true", help="acknowledge writes only after persistence")
    mode.add_argument("--fua", action="store_true", help="advertise device-native FUA")
    parser.add_argument("--fault", choices=["none", "preflush", "commit", "commit-fua", "postflush", "commit-fua-ack", "postflush-ack", "commit-ack", "torn-commit"], default="none")
    parser.add_argument("--snapshot", type=Path)
    args = parser.parse_args()
    if args.write_through and args.fault in ("preflush", "postflush", "postflush-ack"):
        parser.error("flush faults require a volatile write cache")
    if args.fault == "commit-ack" and not args.write_through:
        parser.error("commit-ack requires --write-through; use commit-fua-ack for native FUA")
    if args.fault.startswith("commit-fua") and not args.fua:
        parser.error("commit-fua cases require --fua")
    if args.fua and args.fault in ("commit", "postflush", "postflush-ack"):
        parser.error("this failure requires a device without native FUA")
    if not stat.S_ISREG(args.seed.stat().st_mode) or not (0 < args.seed.stat().st_size <= 128 << 20):
        parser.error("expected a regular seed image up to 128 MiB")
    with tempfile.TemporaryDirectory() as m:
        exercise(args, Path(m))
