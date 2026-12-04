#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The calls real programs make: shared mappings, appends, vectored and
# scattered transfers, sendfile.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=$ROOT/posix.img
REL=${IMG#"$ROOT"/}
OUT=${TMPDIR:-/tmp}/apfuse-posix
mkdir -p "$OUT"

rm -f "$IMG"
VOLNAME=posix bash harness/oracle/mkimage.sh "$IMG" 128 >/dev/null
trap 'rm -f "$IMG"' EXIT

RES=$(harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 200); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  bash harness/linux/posix-in-vm.sh /mnt/apfs
  python3 harness/linux/walk.py /mnt/apfs | LC_ALL=C sort > /tmp/linux.txt
  cd /; umount /mnt/apfs; wait
  cat /tmp/linux.txt
")
if grep -q '^BAD:' <<<"$RES"; then
    echo "POSIX FAIL"
    grep '^BAD:' <<<"$RES"
    exit 1
fi
grep -v '^BAD:' <<<"$RES" > "$OUT/linux.txt"

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "POSIX FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -30
    exit 1
fi

harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$OUT/macos.txt"
if ! diff -u "$OUT/linux.txt" "$OUT/macos.txt" > "$OUT/diff.txt"; then
    echo "POSIX PARITY FAIL"
    head -40 "$OUT/diff.txt"
    exit 1
fi
echo "POSIX OK  $(wc -l < "$OUT/macos.txt" | tr -d ' ') entries, mappings shared, appends kept apart, fsck clean"
