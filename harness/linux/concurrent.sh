#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Several processes writing the same volume at once, each checking its own
# files, and macOS asked afterwards whether the result is still a filesystem.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
WORKERS=${WORKERS:-8}
ROUNDS=${ROUNDS:-200}
IMG=$ROOT/concurrent.img
REL=${IMG#"$ROOT"/}

rm -f "$IMG"
VOLNAME=concurrent bash harness/oracle/mkimage.sh "$IMG" 1024 >/dev/null
trap 'rm -f "$IMG"' EXIT

OUT=$(harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 200); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  WORKERS=$WORKERS ROUNDS=$ROUNDS bash harness/linux/concurrent-in-vm.sh
  cd /; umount /mnt/apfs; wait
")
if grep -q '^BAD:' <<<"$OUT"; then
    echo "CONCURRENT FAIL"
    grep '^BAD:' <<<"$OUT" | head -10
    exit 1
fi

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "CONCURRENT FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -30
    exit 1
fi
echo "CONCURRENT OK  $WORKERS workers x $ROUNDS operations, every file as its writer left it, fsck clean"
