#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Names and links the driver has to get right, and names it has to refuse
# without taking the mount with it.
#
# A hashed volume folds case and normal form, so the spelling a caller uses is
# not the spelling the entry is stored under. Anything that compares the two —
# which link an inode is named after, which entry a rename is moving — has to
# compare canonically, or an inode ends up named after an entry that is no
# longer there and a later link writes it back.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=$ROOT/names.img
REL=${IMG#"$ROOT"/}

rm -f "$IMG"
VOLNAME=names bash harness/oracle/mkimage.sh "$IMG" 64 >/dev/null
trap 'rm -f "$IMG"' EXIT

OUT=$(harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 100); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  sh harness/linux/name-cache-test.sh /mnt/apfs folding
  bash harness/linux/names-in-vm.sh
  cd /; umount /mnt/apfs; wait
")
if grep -q '^BAD:' <<<"$OUT"; then
    echo "NAMES FAIL"
    grep '^BAD:' <<<"$OUT"
    exit 1
fi

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "NAMES FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -20
    exit 1
fi
echo "NAMES OK  bad names refused, spellings resolved, links kept, fsck clean"
