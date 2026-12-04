#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The kernel module against macOS, on the same image.
#
# Every column the FUSE driver is held to: the contents, the metadata, the
# creation time, the space taken, and the extended attributes.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=${1:?usage: kmod-parity.sh <image>}
IMG=$(cd "$(dirname "$IMG")" && pwd)/$(basename "$IMG")
REL=${IMG#"$ROOT"/}
OUT=${TMPDIR:-/tmp}/apfuse-kmod-parity/$(basename "${IMG%.img}")
mkdir -p "$OUT"
harness/linux/settle.sh "$IMG"

strip() { cat; }

VM_TIMEOUT=6000 harness/linux/run.sh "
  set -e
  cd /mnt/share/kmod && make >/dev/null 2>&1
  umount /mnt/k 2>/dev/null || true
  insmod ./apfs.ko 2>/dev/null || true
  LOOP=\$(losetup -f --show '/mnt/share/$REL')
  mkdir -p /mnt/k
  mount -t apfs -o ro \$LOOP /mnt/k
  python3 /mnt/share/harness/linux/walk.py /mnt/k 2>/dev/null | LC_ALL=C sort
  cd /; umount /mnt/k; losetup -d \$LOOP; rmmod apfs
" | grep -v '^$' | strip > "$OUT/kmod.txt"

harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort | strip > "$OUT/macos.txt"

if diff -u "$OUT/macos.txt" "$OUT/kmod.txt" > "$OUT/diff.txt"; then
    echo "KMOD PARITY OK  $(basename "$IMG")  $(wc -l < "$OUT/kmod.txt" | tr -d ' ') entries"
else
    echo "KMOD PARITY FAIL  $(basename "$IMG")"
    echo "  $OUT/diff.txt"
    head -20 "$OUT/diff.txt"
    exit 1
fi
