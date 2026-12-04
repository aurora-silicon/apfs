#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Mount damaged images with the kernel module and see whether the kernel
# survives it.
#
# The module reads structures written by whoever handed it the device. The
# only acceptable answers to a damaged one are a refused mount and an I/O
# error; a fault, a warning, or a hang is a bug, and in the kernel it is
# everyone's bug rather than just this filesystem's.
#
# Each round seals the checksum after doing the damage, so nothing here is
# caught for free: what has to hold is the bounds checking.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=${1:-harness/corpus/basic.img}
ROUNDS=${2:-60}
SEED=${3:-1}
REL=${IMG#"$ROOT"/}

harness/linux/settle.sh "$IMG"

VM_TIMEOUT=12000 harness/linux/run.sh "
  set -u
  cd /mnt/share/kmod && make >/dev/null 2>&1
  rmmod apfs 2>/dev/null || true
  insmod ./apfs.ko
  cd /mnt/share
  mkdir -p /mnt/k
  dmesg -C

  mounted=0; refused=0; broke=0
  for i in \$(seq $SEED $(($SEED + $ROUNDS - 1))); do
      python3 harness/linux/kmod-fuzz.py '/mnt/share/$REL' /var/tmp/fuzz.img \
          \$i \$(( (\$i % 8) + 1 )) > /var/tmp/fuzz-notes.txt 2>/dev/null || continue
      LOOP=\$(losetup -f --show /var/tmp/fuzz.img)
      if timeout 60 mount -t apfs -o ro \$LOOP /mnt/k 2>/dev/null; then
          mounted=\$((mounted + 1))
          # Everything a user would do: list it, stat it, read it.
          timeout 120 find /mnt/k -xdev >/dev/null 2>&1 || true
          timeout 120 sh -c 'find /mnt/k -xdev -type f -print0 |
              xargs -0 -r cat' >/dev/null 2>&1 || true
          timeout 120 sh -c 'find /mnt/k -xdev -print0 |
              xargs -0 -r getfattr -d -m - --absolute-names' >/dev/null 2>&1 || true
          timeout 120 ls -lR /mnt/k >/dev/null 2>&1 || true
          umount /mnt/k 2>/dev/null || { echo \"UNMOUNT STUCK round \$i\"; broke=1; }
      else
          refused=\$((refused + 1))
      fi
      losetup -d \$LOOP 2>/dev/null || true
  done

  echo \"rounds $ROUNDS  mounted \$mounted  refused \$refused\"
  # Anything the kernel complained about, which is the whole point.
  if dmesg | grep -qiE 'BUG:|Oops|kernel NULL|unable to handle|protection fault|stack segment|KASAN|call trace|rcu_sched detected|soft lockup|hung task'; then
      echo 'KERNEL COMPLAINED'
      dmesg | grep -iE -A 12 'BUG:|Oops|unable to handle|KASAN|call trace' | head -60
      exit 1
  fi
  [ \$broke -eq 0 ] || exit 1
  rmmod apfs
  echo FUZZ-CLEAN
"
