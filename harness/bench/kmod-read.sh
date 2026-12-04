#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Reading one large file, through the kernel module and through a native
# Linux filesystem holding the same bytes.
#
# The developer workloads are thousands of small files, where the cost is
# metadata. This is the other shape: one file, read from end to end and read
# at random, where the cost is how few and how large the requests are that the
# filesystem turns a read into.
#
# The two sides alternate pass by pass rather than one finishing before the
# other starts. Timing one and then the other measures the machine drifting as
# much as it measures the filesystems — the same tree has come out four times
# apart between one run and the next — and alternating puts whatever the
# machine is doing across both.
#
# The control is an ext4 image on a loop device, because the APFS image is
# one. Comparing against the guest's own root filesystem would put a
# filesystem on a disk against a filesystem on a file on a filesystem, and the
# extra layer is not the driver's doing.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=${1:-harness/corpus/bench.img}
REL=${IMG#"$ROOT"/}
TAG=$(basename "${IMG%.img}")
PASSES=${PASSES:-4}
export KMOD_ARGS=${KMOD_ARGS:-}

harness/linux/settle.sh "$IMG"

VM_TIMEOUT=12000 harness/linux/run.sh "
  set -e
  cd /mnt/share/kmod && make >/dev/null 2>&1
  rmmod apfs 2>/dev/null || true
  insmod ./apfs.ko ${KMOD_ARGS:-}
  cd /mnt/share
  mkdir -p /mnt/k
  cp -f '$REL' /var/tmp/read-$TAG.img
  LOOP=\$(losetup -f --show /var/tmp/read-$TAG.img)
  mount -t apfs -o ro \$LOOP /mnt/k

  BIG=\$(find /mnt/k -xdev -type f -printf '%s\t%p\n' 2>/dev/null | sort -rn | head -1 | cut -f2)
  SIZE=\$(stat -c %s \"\$BIG\")

  # The control: the same bytes on ext4, on a loop device of its own.
  IMGSIZE=\$(stat -c %s /var/tmp/read-$TAG.img)
  if [ ! -f /var/tmp/ctl-$TAG.img ]; then
      truncate -s \$IMGSIZE /var/tmp/ctl-$TAG.img
      mkfs.ext4 -q -F /var/tmp/ctl-$TAG.img
  fi
  mkdir -p /mnt/ctl
  CLOOP=\$(losetup -f --show /var/tmp/ctl-$TAG.img)
  mount -t ext4 \$CLOOP /mnt/ctl
  CTL=/mnt/ctl/big.bin
  [ -f \$CTL ] && [ \"\$(stat -c %s \$CTL)\" = \"\$SIZE\" ] || cp \"\$BIG\" \$CTL
  sync
  echo \"file \$BIG  \$SIZE bytes, $PASSES passes each, alternating\"

  python3 - \"\$BIG\" \$CTL \$SIZE $PASSES <<'PY'
import os, random, subprocess, sys, time

big, ctl, size, passes = sys.argv[1], sys.argv[2], int(sys.argv[3]), int(sys.argv[4])
sides = [('ext4', ctl), ('kmod', big)]


def drop():
    with open('/proc/sys/vm/drop_caches', 'w') as f:
        f.write('3')
        f.flush()
    os.sync()


def seq(path, cold):
    if cold:
        drop()
    t = time.perf_counter()
    subprocess.run(['dd', f'if={path}', 'of=/dev/null', 'bs=1M'],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return time.perf_counter() - t


def rnd(path, cold):
    rng = random.Random(12345)
    offs = [rng.randrange(0, max(1, size - 4096)) & ~4095 for _ in range(16384)]
    if cold:
        drop()
    fd = os.open(path, os.O_RDONLY)
    t = time.perf_counter()
    for o in offs:
        os.pread(fd, 4096, o)
    took = time.perf_counter() - t
    os.close(fd)
    return took


best = {}
for name, fn, cold in (('seq-cold', seq, True), ('seq-warm', seq, False),
                       ('random-cold', rnd, True), ('random-warm', rnd, False)):
    for label, path in sides:
        best[(name, label)] = float('inf')
    if not cold:                       # fill the cache for both first
        for _, path in sides:
            subprocess.run(['dd', f'if={path}', 'of=/dev/null', 'bs=1M'],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(passes):
        for label, path in sides:
            best[(name, label)] = min(best[(name, label)], fn(path, cold))

print(f'{\"workload\":<14}{\"ext4\":>10}{\"kmod\":>10}{\"ratio\":>10}')
for name in ('seq-cold', 'seq-warm', 'random-cold', 'random-warm'):
    e, k = best[(name, 'ext4')], best[(name, 'kmod')]
    print(f'{name:<14}{e:>10.3f}{k:>10.3f}{e / k:>9.2f}x')
e, k = best[('seq-cold', 'ext4')], best[('seq-cold', 'kmod')]
print(f'cold sequential: ext4 {size / e / 1e6:.0f} MB/s  kmod {size / k / 1e6:.0f} MB/s')
PY

  cd /; umount /mnt/k; losetup -d \$LOOP
  umount /mnt/ctl; losetup -d \$CLOOP
  rmmod apfs
"
