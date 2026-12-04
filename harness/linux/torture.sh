#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Real tools against a mounted volume: tar, rsync, git, make, fio — each
# checked rather than merely run — and then macOS asked whether what is left
# is still a filesystem.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
SIZE=${SIZE:-4096}
IMG=$ROOT/torture.img
REL=${IMG#"$ROOT"/}

rm -f "$IMG"
VOLNAME=torture bash harness/oracle/mkimage.sh "$IMG" "$SIZE" >/dev/null
trap 'rm -f "$IMG"' EXIT

OUT=$(harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 200); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  bash harness/linux/torture-in-vm.sh
  cd /; umount /mnt/apfs; wait
")
if grep -q '^BAD:' <<<"$OUT"; then
    echo "TORTURE FAIL"
    grep '^BAD:' <<<"$OUT"
    exit 1
fi

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "TORTURE FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -30
    exit 1
fi
echo "TORTURE OK  tar, rsync, git, make and fio all agree with what went in, fsck clean"
