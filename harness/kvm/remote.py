# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Run a guest.py test on a real machine instead of a KVM guest.

    APFS_GUEST_REMOTE=user@host harness/kvm/write-suite.sh kmod-host/apfs.ko

The suites stay as they are: guest.py hands the test here when --remote (or
APFS_GUEST_REMOTE) names an ssh destination. The machine has to run the
kernel the module was built for; the module must not be loaded there yet.

What the guest's init does, the remote shim does on the machine, as root,
in a mount namespace of its own: every image becomes a loop device (an image
marked read-only a read-only one) at /dev/disk/NAME, the test runs from
/test with the modules under /test-modules, and the machine's own disks are
never named. The namespace's root is an overlay over the machine's root, so
the test can make /mnt/... and /test without changing anything that stays:
when the test ends the namespace goes, its mounts go with it, the module is
unloaded and the loop devices detached. The kernel log of the run comes back
with the output, and a warning or oops in it fails the run as it would in
a guest.

The images go to the machine and come back sparse, compressed with zstd.
A run that needs a guest to lose power (--kill-after) cannot run here.

    APFS_REMOTE_TMP   where the images go on the machine     default: /tmp
    APFS_REMOTE_SUDO  a local command that runs its arguments as root on the
                      machine (for example one that feeds sudo a password)
                      default: ssh DEST sudo -n
"""

import os
import re
import select
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

SHIM = r"""#!/bin/bash
# guest.py --remote, on the machine: run as root with the run's directory.
set -u
D=$1
status=125
exec 9>/run/apfs-remote.lock
if ! flock -n 9; then
    echo "GUEST_REMOTE another remote run holds /run/apfs-remote.lock"
    echo "GUEST_EXIT 125"
    exit 0
fi
release=$(uname -r)
for m in "$D"/test-modules/*.ko; do
    [ -e "$m" ] || continue
    want=$(modinfo -F vermagic "$m" | cut -d' ' -f1)
    name=$(modinfo -F name "$m")
    if [ "$want" != "$release" ]; then
        echo "GUEST_REMOTE $name is built for $want; this machine runs $release"
        echo "GUEST_EXIT 125"
        exit 0
    fi
    if grep -q "^$name " /proc/modules; then
        echo "GUEST_REMOTE module $name is loaded already"
        echo "GUEST_EXIT 125"
        exit 0
    fi
done
for m in loop dm-flakey fuse; do modprobe -q "$m" 2>/dev/null || true; done
mark="apfs-remote-$(date +%s%N)"
end_mark="${mark}-end"
dmesg_pid=""
sed_pid=""
cleanup_kmsg() {
    [ -n "$dmesg_pid" ] && kill "$dmesg_pid" 2>/dev/null || true
    [ -n "$sed_pid" ] && kill "$sed_pid" 2>/dev/null || true
}
trap cleanup_kmsg EXIT
mkfifo "$D/kmsg.fifo"
dmesg -w > "$D/kmsg.fifo" 2> "$D/kmsg.err" &
dmesg_pid=$!
sed "/$end_mark/q" < "$D/kmsg.fifo" > "$D/kmsg.log" &
sed_pid=$!
echo "$mark" > /dev/kmsg

: > "$D/loops"
while read -r name mode; do
    ro=()
    [ "$mode" = ro ] && ro=(-r)
    dev=$(losetup -f --show "${ro[@]}" "$D/disks/$name") || { echo "GUEST_REMOTE losetup $name failed"; continue; }
    echo "$name $dev" >> "$D/loops"
done < "$D/disks.list"

unshare --mount --propagation private bash -s "$D" <<'INNER'
D=$1
R=$D/root
mkdir -p "$R" "$D/upper" "$D/work"
mount -t overlay overlay -o "lowerdir=/,upperdir=$D/upper,workdir=$D/work" "$R" || exit 125
for p in proc sys dev; do mount --rbind "/$p" "$R/$p" || exit 125; done
mount -t tmpfs tmp "$R/tmp" && mount -t tmpfs mnt "$R/mnt" && mount -t tmpfs disk "$R/dev/disk" || exit 125
while read -r name dev; do ln -s "$dev" "$R/dev/disk/$name"; done < "$D/loops"
mkdir -p "$R/test" "$R/test-modules"
mount --bind "$D/test" "$R/test" && mount --bind "$D/test-modules" "$R/test-modules" || exit 125
for m in "$R"/test-modules/*.ko; do
    [ -e "$m" ] || continue
    insmod "$m" || { echo "GUEST_INSMOD_FAILED $m"; exit 125; }
done
echo GUEST_START
exec chroot "$R" /usr/bin/env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin HOME=/root \
    PYTHONDONTWRITEBYTECODE=1 LANG=C.UTF-8 \
    bash -c 'cd /test && exec timeout "$(cat .timeout)" bash -c "$(cat .command)"'
INNER
status=$?

# The namespace is gone; whatever it still had mounted goes once released.
sync
for m in "$D"/test-modules/*.ko; do
    [ -e "$m" ] || continue
    name=$(modinfo -F name "$m")
    for _ in $(seq 60); do
        grep -q "^$name " /proc/modules || break
        rmmod "$name" 2>/dev/null && break
        sleep 1
    done
    if grep -q "^$name " /proc/modules; then
        echo "GUEST_REMOTE module $name would not unload"
        [ "$status" = 0 ] && status=1
    fi
done
while read -r name dev; do losetup -d "$dev" || echo "GUEST_REMOTE could not detach $dev ($name)"; done < "$D/loops"
rm -rf "$D/root" "$D/upper" "$D/work"
# What the test made as root goes back to whoever made the run's directory.
chown -R --reference="$D" "$D"
# Streamed kmsg avoids false overflow when long runs (fsx, flaky-write) wrap
# a small host ring buffer with routine messages like drop_caches.
echo "$end_mark" > /dev/kmsg || true
for _ in $(seq 50); do
    st=$(awk -F') ' '{print substr($2,1,1)}' "/proc/$sed_pid/stat" 2>/dev/null || true)
    [ -z "$st" ] || [ "$st" = Z ] && break
    sleep 0.1
done
kill "$dmesg_pid" "$sed_pid" 2>/dev/null || true
wait "$dmesg_pid" "$sed_pid" 2>/dev/null || true
dmesg_pid=""
sed_pid=""
if [ ! -s "$D/kmsg.err" ] && [ -f "$D/kmsg.log" ] && grep -q "$mark" "$D/kmsg.log" && grep -q "$end_mark" "$D/kmsg.log"; then
    sed -n "/$mark/,/$end_mark/p" "$D/kmsg.log" | tail -n +2 | sed '$d' | sed 's/^/GUEST_KMSG /'
elif dmesg | grep -q "$mark"; then
    dmesg | sed -n "/$mark/,\$p" | tail -n +2 | sed "/$end_mark/q" | sed "/$end_mark/d" | sed 's/^/GUEST_KMSG /'
else
    echo "GUEST_KMSG_LOST the kernel log overflowed during the run"
fi
rm -f "$D/kmsg.fifo" "$D/kmsg.log" "$D/kmsg.err"
echo "GUEST_EXIT $status"
"""


def ssh(dest, command, **kw):
    return subprocess.run(["ssh", "-o", "BatchMode=yes", dest, command], **kw)


def stage(args, command, tmp):
    """The run as a directory: test/, test-modules/, disks/NAME -> images."""
    root = Path(tmp) / "run"
    (root / "test").mkdir(parents=True)
    (root / "test-modules").mkdir()
    (root / "disks").mkdir()
    for m in args.module:
        shutil.copy(m, root / "test-modules" / os.path.basename(m))
    for spec in args.file:
        src, _, dest = spec.partition(":")
        dest = root / "test" / (dest or os.path.basename(src))
        dest.parent.mkdir(parents=True, exist_ok=True)
        if os.path.isdir(src):
            shutil.copytree(src, dest, dirs_exist_ok=True)
        else:
            shutil.copy(src, dest)
    (root / "test" / ".command").write_text(command)
    (root / "test" / ".timeout").write_text(str(args.timeout))
    disks = []
    for spec in args.disk:
        name, _, image = spec.partition("=")
        ro = image.endswith(":ro")
        image = image[:-3] if ro else image
        if not os.path.isfile(image):
            raise SystemExit(f"guest: disk image {image} is not a regular file")
        os.symlink(os.path.abspath(image), root / "disks" / name)
        disks.append((name, image, ro))
    (root / "disks.list").write_text("".join(f"{n} {'ro' if ro else 'rw'}\n" for n, _, ro in disks))
    (root / "shim.sh").write_text(SHIM)
    return root, disks


def run(args, command, trouble_re):
    dest = args.remote
    if args.kill_after is not None:
        print("guest: a remote machine cannot be made to lose power; run this in KVM", file=sys.stderr)
        return 77
    base = os.environ.get("APFS_REMOTE_TMP", "/tmp")
    sudo = shlex.split(os.environ.get("APFS_REMOTE_SUDO", "")) or ["ssh", "-o", "BatchMode=yes", dest, "sudo", "-n"]
    start = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="apfs-remote-") as tmp:
        root, disks = stage(args, command, tmp)
        made = ssh(dest, f"mktemp -d {shlex.quote(base)}/apfs-remote.XXXXXX", capture_output=True, text=True)
        if made.returncode != 0:
            print(f"guest: cannot make a directory on {dest}: {made.stderr.strip()}", file=sys.stderr)
            return 3
        rdir = made.stdout.strip()
        try:
            send = subprocess.Popen(f"tar -C {shlex.quote(str(root))} -chSf - . | zstd -q -1 -T0",
                                    shell=True, stdout=subprocess.PIPE)
            got = ssh(dest, f"zstd -q -dc | tar -C {shlex.quote(rdir)} -xSf -", stdin=send.stdout)
            send.stdout.close()
            if send.wait() != 0 or got.returncode != 0:
                print(f"guest: copying the run to {dest} failed", file=sys.stderr)
                return 3
            sent = time.monotonic()
            proc = subprocess.Popen(sudo + ["bash", f"{rdir}/shim.sh", rdir], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
            lines, trouble, status, started = [], [], None, False
            deadline = sent + args.timeout + 300
            fd = proc.stdout.fileno()
            buf = b""

            def handle_line(raw):
                nonlocal status, started
                line = raw.decode(errors="replace").rstrip("\r\n")
                lines.append(line)
                if line == "GUEST_START":
                    started = True
                    return
                m = re.match(r"GUEST_EXIT (\d+)", line)
                if m:
                    status = int(m.group(1))
                    return
                if line.startswith("GUEST_REMOTE") or line.startswith("GUEST_INSMOD_FAILED"):
                    print(line, file=sys.stderr, flush=True)
                if trouble_re.search(line) or line.startswith("GUEST_KMSG_LOST"):
                    trouble.append(line)
                if started and status is None and not line.startswith("GUEST_KMSG "):
                    print(line, flush=True)

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    proc.kill()
                    break
                ready, _, _ = select.select([fd], [], [], remaining)
                if not ready:
                    proc.kill()
                    break
                chunk = os.read(fd, 65536)
                if not chunk:
                    if buf:
                        handle_line(buf)
                        buf = b""
                    break
                buf += chunk
                while b"\n" in buf:
                    raw, buf = buf.split(b"\n", 1)
                    handle_line(raw)
            proc.stdout.close()
            proc.wait()
            for name, image, ro in disks:
                if ro:
                    continue
                parent, base_name = os.path.split(os.path.abspath(image))
                part = f".{base_name}.remote"
                back = subprocess.Popen(["ssh", "-o", "BatchMode=yes", dest,
                                         f"tar -C {shlex.quote(rdir)}/disks -cSf - {shlex.quote(name)} | zstd -q -1 -T0"],
                                        stdout=subprocess.PIPE)
                untar = subprocess.run(["bash", "-c", f"zstd -q -dc | tar -C {shlex.quote(parent)} -xSf - "
                                        f"--transform {shlex.quote(f's|^{name}$|{part}|')}"], stdin=back.stdout)
                back.stdout.close()
                if back.wait() != 0 or untar.returncode != 0:
                    print(f"guest: copying {name} back from {dest} failed", file=sys.stderr)
                    return 3
                os.replace(os.path.join(parent, part), image)
        finally:
            ssh(dest, f"rm -rf {shlex.quote(rdir)}")
    if args.log:
        Path(args.log).write_text("\n".join(lines) + "\n")
    elapsed = time.monotonic() - start
    if trouble and not args.allow_kernel_trouble:
        print(f"guest: the kernel on {dest} reported trouble:", file=sys.stderr)
        for t in trouble[:20]:
            print("  " + t, file=sys.stderr)
        return 2 if status in (None, 0) else status
    if status is None:
        print(f"guest: the command on {dest} never finished", file=sys.stderr)
        print("\n".join(lines[-60:]), file=sys.stderr)
        return 3
    print(f"guest: exit {status} in {elapsed:.1f}s on {dest}", file=sys.stderr)
    return status
