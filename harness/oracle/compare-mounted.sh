#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Diff a device the driver reads directly against the same volume as macOS has
# it mounted. Used for volumes that are already attached, such as the simulator
# runtimes Xcode ships.
set -euo pipefail

DEV=${1:?usage: compare-mounted.sh <device> <mountpoint> [--no-content]}
MNT=${2:?usage: compare-mounted.sh <device> <mountpoint> [--no-content]}
shift 2
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${TMPDIR:-/tmp}/apfuse-mounted-$(basename "$DEV")
mkdir -p "$OUT"

CONTENT=1
for a in "$@"; do [[ $a == --no-content ]] && CONTENT=0; done

sudo python3 "$ROOT/harness/oracle/walk.py" "$MNT" $( ((CONTENT)) || echo --no-content ) \
    | LC_ALL=C sort > "$OUT/macos.txt"
sudo "$ROOT/target/release/apfuse" walk $( ((CONTENT)) || echo --no-content ) "$DEV" \
    | LC_ALL=C sort > "$OUT/apfuse.txt"

n=$(wc -l < "$OUT/macos.txt" | tr -d ' ')
if diff -u "$OUT/macos.txt" "$OUT/apfuse.txt" > "$OUT/diff.txt"; then
    echo "PARITY OK  $DEV  $n entries"
    exit 0
fi
d=$(grep -c '^[+-][^+-]' "$OUT/diff.txt" || true)
echo "PARITY FAIL  $DEV  $n entries, $d differing lines"
echo "  $OUT/diff.txt"
exit 1
