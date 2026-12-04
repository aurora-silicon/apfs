#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The kernel module against a native Linux filesystem holding the same tree.
#
# The four-way comparison in devtools.sh needs the host to mount the image
# through macOS, which takes a password and a minute. This is the inner loop:
# both sides in the guest, same tree, same workloads, quick enough to run
# between one change and the next.
#
# The control tree is built once and kept, so repeated runs measure the change
# rather than the copy.
set -euo pipefail

IMG=${1:?usage: kmod.sh <image>}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
IMG=$(cd "$(dirname "$IMG")" && pwd)/$(basename "$IMG")
REL=${IMG#"$ROOT"/}
TAG=$(basename "${IMG%.img}")

"$ROOT/harness/linux/settle.sh" "$IMG"

VM_TIMEOUT=6000 "$ROOT/harness/linux/run.sh" "
  set -e
  git config --system --add safe.directory '*' 2>/dev/null || true
  cd /mnt/share/kmod && make >/dev/null 2>&1
  rmmod apfs 2>/dev/null || true
  insmod ./apfs.ko
  cd /mnt/share
  mkdir -p /mnt/k
  cp -f '$REL' /var/tmp/bench-$TAG.img
  LOOP=\$(losetup -f --show /var/tmp/bench-$TAG.img)
  mount -t apfs -o ro \$LOOP /mnt/k

  # The control: the same tree on ext4, on a loop device of its own. Putting
  # it on the guest's root filesystem instead would compare a filesystem on a
  # disk against a filesystem on a file on a filesystem, and the extra layer
  # is not the driver's doing.
  IMGSIZE=\$(stat -c %s /var/tmp/bench-$TAG.img)
  if [ ! -f /var/tmp/ctl-$TAG.img ]; then
      truncate -s \$IMGSIZE /var/tmp/ctl-$TAG.img
      mkfs.ext4 -q -F /var/tmp/ctl-$TAG.img
  fi
  mkdir -p /mnt/ctl
  CLOOP=\$(losetup -f --show /var/tmp/ctl-$TAG.img)
  mount -t ext4 \$CLOOP /mnt/ctl
  if [ ! -d /mnt/ctl/tree ]; then
      mkdir -p /mnt/ctl/tree
      cp -a /mnt/k/. /mnt/ctl/tree/ 2>/dev/null || true
      sync
  fi

  APFUSE_BENCH_REPEATS=\${APFUSE_BENCH_REPEATS:-6} \
      python3 harness/bench/devtools.py ext4=/mnt/ctl/tree kmod=/mnt/k \
      > /var/tmp/both.txt
  cd /; umount /mnt/k; losetup -d \$LOOP
  umount /mnt/ctl; losetup -d \$CLOOP
  rmmod apfs

  printf '%-14s %8s %8s %8s %8s %9s %9s\n' \
      workload ext4-w ext4-s kmod-w kmod-s wall sys
  while IFS=\$'\t' read -r w ew es kw ks; do
      printf '%-14s %8s %8s %8s %8s %8.2fx %8.2fx\n' \"\$w\" \"\$ew\" \"\$es\" \"\$kw\" \"\$ks\" \
          \"\$(python3 -c \"print(\$ew/\$kw if \$kw>0 else 0)\")\" \
          \"\$(python3 -c \"print(\$es/\$ks if \$ks>0 else 0)\")\"
  done < /var/tmp/both.txt
"
