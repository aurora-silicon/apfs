#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Writing to files macOS compressed.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
CORPUS=${1:-harness/corpus/decmpfs.img}
IMG=$ROOT/decmpfs-rw.img
REL=${IMG#"$ROOT"/}

[[ -f $CORPUS ]] || { echo "no $CORPUS; make it with harness/oracle/mkdecmpfs.sh" >&2; exit 1; }
cp "$CORPUS" "$IMG"
harness/linux/settle.sh "$IMG"
trap 'rm -f "$IMG"' EXIT

OUT=$(harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 200); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  bash harness/linux/compressed-write-in-vm.sh
  python3 harness/linux/walk.py /mnt/apfs | LC_ALL=C sort > /tmp/linux.txt
  cd /; umount /mnt/apfs; wait
  cat /tmp/linux.txt
")
if grep -q '^BAD:' <<<"$OUT"; then
    echo "COMPRESSED WRITE FAIL"
    grep '^BAD:' <<<"$OUT"
    exit 1
fi

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "COMPRESSED WRITE FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -30
    exit 1
fi
OUTDIR=${TMPDIR:-/tmp}/apfuse-compressed
mkdir -p "$OUTDIR"
grep -v '^BAD:' <<<"$OUT" > "$OUTDIR/linux.txt"
harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$OUTDIR/macos.txt"
if ! diff -u "$OUTDIR/linux.txt" "$OUTDIR/macos.txt" > "$OUTDIR/diff.txt"; then
    echo "COMPRESSED WRITE PARITY FAIL"
    head -40 "$OUTDIR/diff.txt"
    exit 1
fi
echo "COMPRESSED WRITE OK  $(wc -l < "$OUTDIR/macos.txt" | tr -d ' ') entries, a write decompresses rather than discards, macOS agrees, fsck clean"
