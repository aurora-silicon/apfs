#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# What happens when the volume fills up.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=$ROOT/fullup.img
REL=${IMG#"$ROOT"/}

rm -f "$IMG"
VOLNAME=fullup bash harness/oracle/mkimage.sh "$IMG" 512 >/dev/null
trap 'rm -f "$IMG"' EXIT

OUT=$(harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 200); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  bash harness/linux/fullup-in-vm.sh
  cd /; umount /mnt/apfs; wait
")
echo "$OUT" | grep '^filled with' || true
if grep -q '^BAD:' <<<"$OUT"; then
    echo "FULL UP FAIL"
    grep '^BAD:' <<<"$OUT"
    exit 1
fi

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "FULL UP FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -30
    exit 1
fi
echo "FULL UP OK  refused with ENOSPC, kept everything already written, worked again once room was made, fsck clean"
