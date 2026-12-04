#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Mount an image on Linux through the driver and diff the result against what
# macOS sees for the same image. This is the end-to-end parity criterion.
set -euo pipefail
IMG=${1:?usage: parity.sh <image> [--no-content]}
shift || true
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
REL=${IMG#"$ROOT"/}
OUT=${TMPDIR:-/tmp}/apfuse-linux-parity/$(basename "${IMG%.img}")${APFUSE_VOLUME:+-v$APFUSE_VOLUME}
mkdir -p "$OUT"

export APFUSE_PASSWORD=${APFUSE_PASSWORD:-}
"$ROOT/harness/linux/run.sh" "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs -o ro,volume=${APFUSE_VOLUME:-0}${APFUSE_PASSWORD:+,password=\$APFUSE_PASSWORD} &
  for i in \$(seq 50); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  python3 harness/linux/walk.py /mnt/apfs $* | LC_ALL=C sort
  umount /mnt/apfs
  # The last checkpoint is written as the server exits.
  wait
" > "$OUT/linux.txt"

"$ROOT/harness/oracle/macos-walk.sh" "$IMG" --as-mounted $* | LC_ALL=C sort > "$OUT/macos.txt"

if diff -u "$OUT/macos.txt" "$OUT/linux.txt" > "$OUT/diff.txt"; then
    echo "LINUX PARITY OK  $(basename "$IMG")${APFUSE_VOLUME:+ volume $APFUSE_VOLUME}  $(wc -l < "$OUT/macos.txt" | tr -d ' ') entries"
    exit 0
fi
echo "LINUX PARITY FAIL  $(basename "$IMG")"
echo "  $OUT/diff.txt"
head -40 "$OUT/diff.txt"
exit 1
