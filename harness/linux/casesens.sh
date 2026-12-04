#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Writing to a case-sensitive volume.
#
# Most volumes macOS makes fold case, so the spelling a caller uses is not the
# spelling the entry is stored under; a case-sensitive one does not fold, and a
# driver that folds anyway makes two files into one. Normal form is folded on
# both, which is the part that is easy to get backwards.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=$ROOT/casesens-rw.img
REL=${IMG#"$ROOT"/}
OUT=${TMPDIR:-/tmp}/apfuse-casesens
mkdir -p "$OUT"

rm -f "$IMG"
NEWFS_ARGS=-e VOLNAME=casesens bash harness/oracle/mkimage.sh "$IMG" 64 >/dev/null
trap 'rm -f "$IMG"' EXIT

RES=$(harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 200); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  sh harness/linux/name-cache-test.sh /mnt/apfs sensitive
  bash harness/linux/casesens-in-vm.sh
  python3 harness/linux/walk.py /mnt/apfs | LC_ALL=C sort > /tmp/linux.txt
  cd /; umount /mnt/apfs; wait
  cat /tmp/linux.txt
")
if grep -q '^BAD:' <<<"$RES"; then
    echo "CASE SENSITIVE FAIL"
    grep '^BAD:' <<<"$RES"
    exit 1
fi
grep -v '^BAD:' <<<"$RES" > "$OUT/linux.txt"

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "CASE SENSITIVE FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -30
    exit 1
fi

harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$OUT/macos.txt"
if ! diff -u "$OUT/linux.txt" "$OUT/macos.txt" > "$OUT/diff.txt"; then
    echo "CASE SENSITIVE PARITY FAIL"
    head -40 "$OUT/diff.txt"
    exit 1
fi
echo "CASE SENSITIVE OK  $(wc -l < "$OUT/macos.txt" | tr -d ' ') entries, spellings kept apart, normal form still folded, fsck clean"
