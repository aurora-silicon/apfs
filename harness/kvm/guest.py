#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Run a test inside a throwaway KVM guest that boots the host's own kernel.

The guest gets the APFS module, the test script and any extra files, plus a
set of disk images attached as virtio block devices. Nothing in the guest can
reach the host's disks: each image is passed explicitly, and an image marked
read-only is opened read-only by QEMU itself.

    harness/kvm/guest.py --module kmod/apfs.ko --disk seed=image.img \\
        --file harness/linux/xattr-conditions.py -- sh /test/run.sh

Inside the guest each disk appears at /dev/disk/NAME, the files under /test,
and the command runs with /test as its working directory. The script exits
with the command's status. Any kernel warning, BUG, oops, lockdep report or
KASAN report on the console fails the run even when the command succeeded.

With --kill-after the guest is killed that many seconds after it prints the
--kill-on line, the way a machine loses power: QEMU stops at once, and what
is in the image files is what the guest's writes had reached. The script
then exits 137 unless the kernel reported trouble before the kill.

The base image (shell, coreutils, util-linux, kmod and Python) is assembled
from the host's binaries and cached by content; each run appends a small
second archive with the module and test files.
"""

import argparse
import fcntl
import gzip
import hashlib
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

KERNEL_RELEASE = os.uname().release
DEFAULT_KERNEL = Path("/boot/vmlinuz-linux-aurora")
MODULES = Path("/lib/modules") / KERNEL_RELEASE
CACHE = Path(os.environ.get("APFS_KVM_CACHE", Path.home() / ".cache/apfs-kvm"))

PROGRAMS = """
    bash sh cat cp mv rm ln ls mkdir rmdir touch chmod chown stat sync dd cmp
    sha256sum head tail wc sort uniq tr cut grep sed find xargs sleep date env
    true false test printf echo seq du df truncate fallocate mknod readlink
    realpath basename dirname tee id uname yes od diff mount umount losetup
    blockdev insmod rmmod modprobe lsmod dmsetup python3 timeout setfattr
    getfattr getfacl setfacl dmesg tar rsync git perf mountpoint unshare chroot flock modinfo lsblk blkid mktemp awk
""".split()

GUEST_MODULES = ["kernel/drivers/virtio/virtio_mmio.ko", "kernel/drivers/block/loop.ko",
                 "kernel/drivers/md/dm-flakey.ko", "kernel/fs/fuse/fuse.ko",
                 "kernel/fs/overlayfs/overlay.ko"]

PYTHON_SKIP = {"site-packages", "test", "idlelib", "tkinter", "ensurepip",
               "__pycache__", "turtledemo", "pydoc_data", "lib2to3"}

# Lines that mean the kernel itself saw something wrong.
KERNEL_TROUBLE = re.compile(
    # A warning reads "WARNING: CPU: n PID: ..." before 7.3 and "WARNING:
    # file:line at function, CPU#n: task" since.
    r"(WARNING: CPU|WARNING: \S+:\d+ at |BUG: |Oops|Kernel panic|Call trace:|general protection|"
    r"possible circular locking|possible recursive locking|lockdep|KASAN|"
    r"UBSAN|kernel BUG|RCU stall|soft lockup|hung_task|refcount_t|list_add corruption|"
    r"apfs rust panic|Unable to handle kernel)"
)

INIT = r"""#!/bin/bash
export PATH=/usr/bin HOME=/root PYTHONDONTWRITEBYTECODE=1 LANG=C.UTF-8
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t devtmpfs dev /dev
ln -s /proc/self/fd /dev/fd
mount -t tmpfs tmp /tmp
mkdir -p /dev/shm && mount -t tmpfs shm /dev/shm
exec </dev/console >/dev/console 2>&1
for m in /modules/*.ko; do insmod "$m" || echo "GUEST_INSMOD_FAILED $m"; done
mkdir -p /dev/disk
for d in /sys/block/vd*; do
    [ -e "$d/serial" ] || continue
    ln -sf "/dev/${d##*/}" "/dev/disk/$(cat "$d/serial")"
done
for m in /test-modules/*.ko; do
    [ -e "$m" ] || continue
    insmod "$m" || { echo "GUEST_INSMOD_FAILED $m"; echo GUEST_EXIT 125; echo o > /proc/sysrq-trigger; }
done
cd /test
echo GUEST_START
timeout "$(cat /test/.timeout)" bash -c "$(cat /test/.command)"
status=$?
echo "GUEST_EXIT $status"
sync
echo o > /proc/sysrq-trigger
sleep 10
"""


def libraries(paths):
    """Every shared object the given executables load, by absolute path."""
    out = set()
    for path in paths:
        result = subprocess.run(["ldd", path], capture_output=True, text=True)
        for line in result.stdout.splitlines():
            m = re.search(r"(/\S+)", line.split("=>")[-1])
            if m and os.path.exists(m.group(1)):
                out.add(os.path.realpath(m.group(1)))
                out.add(m.group(1))
    return sorted(out)


class Archive:
    """A newc cpio archive built in memory."""

    def __init__(self):
        self.buf = io.BytesIO()
        self.ino = 1
        self.seen = set()

    def _entry(self, name, mode, data=b"", nlink=1):
        name = name.lstrip("/")
        if name in self.seen:
            return
        self.seen.add(name)
        encoded = name.encode() + b"\0"
        header = "070701" + "".join(
            f"{v:08X}" for v in (self.ino, mode, 0, 0, nlink, 0, len(data),
                                  0, 0, 0, 0, len(encoded), 0))
        self.ino += 1
        self.buf.write(header.encode() + encoded)
        self.buf.write(b"\0" * (-(110 + len(encoded)) % 4))
        self.buf.write(data)
        self.buf.write(b"\0" * (-len(data) % 4))

    def directory(self, name):
        parts = name.strip("/").split("/")
        for i in range(1, len(parts) + 1):
            self._entry("/".join(parts[:i]), stat.S_IFDIR | 0o755, nlink=2)

    def file(self, name, data, mode=0o644):
        self.directory(os.path.dirname(name.strip("/")) or ".")
        self._entry(name, stat.S_IFREG | mode, data)

    def symlink(self, name, target):
        self.directory(os.path.dirname(name.strip("/")) or ".")
        self._entry(name, stat.S_IFLNK | 0o777, target.encode())

    def host(self, path, dest=None):
        """Copy a host file, following symlinks so the guest sees real files."""
        dest = dest or path
        real = os.path.realpath(path)
        if os.path.isdir(real):
            self.directory(dest)
            return
        with open(real, "rb") as f:
            self.file(dest, f.read(), os.stat(real).st_mode & 0o777)

    def finish(self):
        self._entry("TRAILER!!!", 0)
        return self.buf.getvalue()


def base_archive():
    """The cached part: programs, their libraries, Python and guest drivers."""
    programs = [shutil.which(p) for p in PROGRAMS]
    missing = [p for p, w in zip(PROGRAMS, programs) if w is None]
    programs = [p for p in programs if p]
    pyver = f"python{sys.version_info.major}.{sys.version_info.minor}"
    pylib = Path("/usr/lib") / pyver
    drivers = [MODULES / m for m in GUEST_MODULES if (MODULES / m).exists()]
    key = hashlib.sha256()
    for p in sorted(programs) + [str(DEFAULT_KERNEL)] + [str(d) for d in drivers]:
        st = os.stat(p)
        key.update(f"{p}:{st.st_size}:{st.st_mtime_ns}\n".encode())
    key.update(INIT.encode())
    key.update(KERNEL_RELEASE.encode())
    path = CACHE / f"base-{key.hexdigest()[:16]}.cpio.gz"
    if path.exists():
        return path
    CACHE.mkdir(parents=True, exist_ok=True)
    a = Archive()
    for d in ("proc", "sys", "dev", "tmp", "root", "test", "modules", "test-modules", "mnt"):
        a.directory(d)
    a.symlink("bin", "usr/bin")
    a.symlink("sbin", "usr/bin")
    a.symlink("lib", "usr/lib")
    a.symlink("lib64", "usr/lib")
    a.directory("usr/bin")
    for p in programs:
        a.host(p, "usr/bin/" + os.path.basename(p))
    for lib in libraries(programs + [str(p) for p in pylib.glob("lib-dynload/*.so")]):
        # /lib is a symlink to usr/lib on the host and in the guest.
        a.host(lib, os.path.join(os.path.realpath(os.path.dirname(lib)), os.path.basename(lib)))
    for root, dirs, files in os.walk(pylib):
        dirs[:] = [d for d in dirs if d not in PYTHON_SKIP]
        for f in files:
            if f.endswith((".py", ".so")):
                full = os.path.join(root, f)
                a.host(full)
    for d in drivers:
        a.host(str(d), "modules/" + d.name)
    a.file("init", INIT.encode(), 0o755)
    a.file("etc/passwd", b"root:x:0:0:root:/root:/bin/bash\n")
    a.file("etc/group", b"root:x:0:\n")
    tmp = path.with_suffix(".tmp")
    with gzip.open(tmp, "wb", compresslevel=3) as f:
        f.write(a.finish())
    tmp.rename(path)
    if missing:
        print(f"guest: host programs not found: {' '.join(missing)}", file=sys.stderr)
    return path


def run_archive(modules, files, command, timeout):
    a = Archive()
    for m in modules:
        a.host(m, "test-modules/" + os.path.basename(m))
    for spec in files:
        src, _, dest = spec.partition(":")
        dest = dest or os.path.basename(src)
        if os.path.isdir(src):
            for root, dirs, names in os.walk(src):
                for n in names:
                    full = os.path.join(root, n)
                    a.host(full, "test/" + os.path.join(dest, os.path.relpath(full, src)))
        else:
            a.host(src, "test/" + dest)
    a.file("test/.command", command.encode())
    a.file("test/.timeout", str(timeout).encode())
    return gzip.compress(a.finish(), compresslevel=1)


def host_memory_gate(need_mib):
    """Wait until the host can spare the guest's memory.

    The host is somebody's desktop. A guest that pushes it into swap is not
    worth the test, so wait for room rather than start one anyway.
    """
    waited = 0
    while True:
        with open("/proc/meminfo") as f:
            info = dict(line.split(":", 1) for line in f)
        available = int(info["MemAvailable"].split()[0]) // 1024
        if available >= need_mib + 1024:
            return
        if waited % 60 == 0:
            print(f"guest: waiting for host memory ({available} MiB available, "
                  f"{need_mib + 1024} MiB wanted)", file=sys.stderr, flush=True)
        time.sleep(5)
        waited += 5


def mebibytes(spec):
    return int(spec[:-1]) * 1024 if spec.endswith("G") else int(spec.rstrip("M"))


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--kernel", default=str(DEFAULT_KERNEL))
    ap.add_argument("--module", action="append", default=[], help="module to insmod before the command")
    ap.add_argument("--disk", action="append", default=[],
                    help="NAME=IMAGE[:ro] attached as /dev/disk/NAME")
    ap.add_argument("--file", action="append", default=[], help="SRC[:DEST] copied under /test")
    ap.add_argument("--mem", default="1024M")
    ap.add_argument("--cpus", type=int, default=4)
    ap.add_argument("--timeout", type=int, default=600, help="seconds for the command")
    ap.add_argument("--log", help="write the full console log here")
    ap.add_argument("--allow-kernel-trouble", action="store_true")
    ap.add_argument("--tcg", action="store_true", help="emulate instead of using KVM")
    ap.add_argument("--kill-after", type=float, help="kill the guest this many seconds after --kill-on")
    ap.add_argument("--kill-on", default="GUEST_START", help="the console line that starts --kill-after")
    ap.add_argument("--cache", default="unsafe",
                    help="QEMU cache mode for the disks: unsafe ignores the guest's flushes")
    ap.add_argument("--remote", default=os.environ.get("APFS_GUEST_REMOTE") or None,
                    help="run on this ssh destination instead of a guest (see remote.py)")
    ap.add_argument("command", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    command = " ".join(args.command[1:] if args.command[:1] == ["--"] else args.command)
    if not command:
        ap.error("no command")
    if args.remote:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import remote
        return remote.run(args, command, KERNEL_TROUBLE)

    # One guest at a time: several test lanes share the host.
    CACHE.mkdir(parents=True, exist_ok=True)
    lock = open(CACHE / "guest.lock", "w")
    fcntl.flock(lock, fcntl.LOCK_EX)
    host_memory_gate(mebibytes(args.mem))
    base = base_archive()
    # The initrd goes beside the cache, not to /tmp: that is often a small
    # tmpfs that other work fills.
    with tempfile.TemporaryDirectory(prefix="apfs-kvm-", dir=CACHE) as tmp:
        initrd = Path(tmp) / "initrd.gz"
        with open(initrd, "wb") as out:
            out.write(base.read_bytes())
            out.write(run_archive(args.module, args.file, command, args.timeout))
        accel = ["-machine", "virt,accel=tcg,gic-version=3", "-cpu", "max"] if args.tcg else \
                ["-machine", "virt,accel=kvm,gic-version=3,highmem=off", "-cpu", "host"]
        qemu = ["qemu-system-aarch64", *accel, "-m", args.mem, "-smp", str(args.cpus),
                "-nographic", "-no-reboot", "-nic", "none", "-kernel", args.kernel,
                "-initrd", str(initrd),
                "-append", "console=ttyAMA0 panic=-1 oops=panic softlockup_panic=1 loglevel=5"]
        for i, spec in enumerate(args.disk):
            name, _, image = spec.partition("=")
            ro = image.endswith(":ro")
            image = image[:-3] if ro else image
            if not os.path.isfile(image):
                ap.error(f"disk image {image} is not a regular file")
            qemu += ["-drive", f"file={image},if=none,id=d{i},format=raw,cache={args.cache},discard=unmap,"
                               f"readonly={'on' if ro else 'off'}",
                     "-device", f"virtio-blk-device,drive=d{i},serial={name}"]
        start = time.monotonic()
        proc = subprocess.Popen(qemu, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        lines = []
        status = None
        trouble = []
        started = False
        killer = None
        try:
            deadline = start + args.timeout + 120
            for raw in proc.stdout:
                line = raw.decode(errors="replace").rstrip("\r\n")
                lines.append(line)
                if args.kill_after is not None and killer is None and line == args.kill_on:
                    killer = threading.Timer(args.kill_after, proc.kill)
                    killer.start()
                if line == "GUEST_START":
                    started = True
                    continue
                m = re.match(r"GUEST_EXIT (\d+)", line)
                if m:
                    status = int(m.group(1))
                    continue
                if KERNEL_TROUBLE.search(line):
                    trouble.append(line)
                if started and status is None:
                    print(line, flush=True)
                if time.monotonic() > deadline:
                    proc.kill()
                    break
        finally:
            proc.wait(timeout=60) if proc.poll() is None else None
            if killer:
                killer.cancel()
        if args.log:
            Path(args.log).write_text("\n".join(lines) + "\n")
        elapsed = time.monotonic() - start
        if trouble and not args.allow_kernel_trouble:
            print("guest: kernel reported trouble:", file=sys.stderr)
            for t in trouble[:20]:
                print("  " + t, file=sys.stderr)
            if not args.log:
                print("\n".join(lines[-80:]), file=sys.stderr)
            return 2 if status in (None, 0) else status
        if status is None and killer and proc.returncode == -9:
            print(f"guest: killed {args.kill_after:.2f}s after {args.kill_on}", file=sys.stderr)
            return 137
        if status is None:
            print("guest: the command never finished", file=sys.stderr)
            print("\n".join(lines[-60:]), file=sys.stderr)
            return 3
        print(f"guest: exit {status} in {elapsed:.1f}s", file=sys.stderr)
        return status


if __name__ == "__main__":
    sys.exit(main())
