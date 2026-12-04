#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Mount a snapshot on Linux through the driver and diff it against what macOS
# sees for the same snapshot.
set -euo pipefail
IMG=${1:?usage: snapshot-parity.sh <image> [name]}
NAME=${2:-frozen}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
REL=${IMG#"$ROOT"/}
OUT=${TMPDIR:-/tmp}/apfuse-snapshot-parity/$(basename "${IMG%.img}")
mkdir -p "$OUT"

"$ROOT/harness/linux/run.sh" "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs -o ro,snapshot=$NAME &
  for i in \$(seq 50); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  python3 harness/linux/walk.py /mnt/apfs | LC_ALL=C sort
  umount /mnt/apfs
  wait
" > "$OUT/linux.txt"

APFUSE_SNAPSHOT=$NAME "$ROOT/harness/oracle/macos-walk.sh" "$IMG" --as-mounted | LC_ALL=C sort > "$OUT/macos.txt"

if diff -u "$OUT/macos.txt" "$OUT/linux.txt" > "$OUT/diff.txt"; then
    echo "SNAPSHOT PARITY OK  $(basename "$IMG")  $(wc -l < "$OUT/macos.txt" | tr -d ' ') entries"
    exit 0
fi
echo "SNAPSHOT PARITY FAIL  $(basename "$IMG")"
head -40 "$OUT/diff.txt"
exit 1
