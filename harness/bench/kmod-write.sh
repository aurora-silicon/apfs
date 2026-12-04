#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Making things, through the kernel module and through a native Linux
# filesystem on the same kind of device.
#
# This is the workload the write bar is about: a checkout, a dependency
# install and a build are thousands of creates, and `docs/benchmarks.md` says
# the driver has to beat both macOS and ext4 at it. The FUSE driver cannot,
# because a create is six round trips; the point of a filesystem in the kernel
# is that it is none.
#
# Both sides sit on a loop device over an image of their own, so that the
# comparison is between two filesystems rather than between a filesystem on a
# disk and a filesystem on a file on a filesystem.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
SRC=${1:-harness/corpus/small.img}
COUNT=${COUNT:-2000}
PASSES=${PASSES:-3}
SIZE=${SIZE:-0}
REL=${SRC#"$ROOT"/}

harness/linux/settle.sh "$SRC"

VM_TIMEOUT=12000 harness/linux/run.sh "
  set -e
  cd /mnt/share/kmod && make >/dev/null 2>&1
  umount /mnt/k 2>/dev/null || true
  umount /mnt/ctl 2>/dev/null || true
  losetup -D 2>/dev/null || true
  rmmod apfs 2>/dev/null || true
  insmod ./apfs.ko
  cd /mnt/share
  mkdir -p /mnt/k /mnt/ctl
  SZ=\$(stat -c %s '$REL')
  # Named by size: a control kept from a run over a smaller image is a
  # control that runs out of inodes half way through this one.
  CTL=/var/tmp/wctl-\$SZ.img
  if [ ! -f \$CTL ]; then
      truncate -s \$SZ \$CTL
      mkfs.ext4 -q -F \$CTL
  fi
  cp -f '$REL' /var/tmp/wbench.img
  LOOP=\$(losetup -f --show /var/tmp/wbench.img)
  CLOOP=\$(losetup -f --show \$CTL)
  mount -t apfs -o rw,experiment \$LOOP /mnt/k
  mount -t ext4 \$CLOOP /mnt/ctl

  echo \"RESULT \$(python3 harness/bench/createmany.py --both /mnt/ctl /mnt/k \
       $COUNT $PASSES $SIZE)\"

  cd /; umount /mnt/k; umount /mnt/ctl
  losetup -d \$LOOP; losetup -d \$CLOOP; rmmod apfs
" | while read -r tag e k rest; do
    if [[ $tag == RESULT ]]; then
        printf 'create %s files of %s bytes\n' "$COUNT" "$SIZE"
        printf '  ext4  %8.4f s  %8.0f/s\n' "$e" "$(python3 -c "print($COUNT/$e)")"
        printf '  kmod  %8.4f s  %8.0f/s   %.2fx\n' "$k" \
            "$(python3 -c "print($COUNT/$k)")" "$(python3 -c "print($e/$k)")"
    else
        printf '%s %s %s %s\n' "$tag" "$e" "$k" "$rest"
    fi
done
