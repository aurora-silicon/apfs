#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# A directory with tens of thousands of entries, and a file past four gigabytes.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=$ROOT/scale.img
REL=${IMG#"$ROOT"/}
COUNT=${1:-20000}

rm -f "$IMG"
VOLNAME=scale bash harness/oracle/mkimage.sh "$IMG" 12288 >/dev/null
trap 'rm -f "$IMG"' EXIT

RES=$(VM_TIMEOUT=12000 harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 200); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  bash harness/linux/scale-in-vm.sh /mnt/apfs $COUNT
  cd /; umount /mnt/apfs; wait
")
if grep -q '^BAD:' <<<"$RES"; then
    echo "SCALE FAIL"
    grep '^BAD:' <<<"$RES"
    exit 1
fi

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "SCALE FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -30
    exit 1
fi
echo "SCALE OK  $(grep '^SCALE COUNTS' <<<"$RES"), fsck clean"
