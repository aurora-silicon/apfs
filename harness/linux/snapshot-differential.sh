#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Change a volume at random, freeze it, change it a great deal more, and check
# that what was frozen is still exactly what was there — and that macOS agrees
# the result is a filesystem.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
SEEDS=${SEEDS:-"1 2 3"}
OPS=${OPS:-500}
IMG=$ROOT/snapdiff.img
REL=${IMG#"$ROOT"/}
NAME=mid

rm -f "$IMG"
VOLNAME=snapdiff bash harness/oracle/mkimage.sh "$IMG" 512 >/dev/null

# First half: build something worth freezing.
harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs /var/tmp/control
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 100); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  for seed in $SEEDS; do
    python3 harness/linux/differential.py /mnt/apfs/run\$seed /var/tmp/control/run\$seed \$seed $OPS
  done
  umount /mnt/apfs
  wait
"

FROZEN=$(mktemp); AFTER=$(mktemp)
trap 'rm -f "$FROZEN" "$AFTER"' EXIT
harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$FROZEN"
./target/release/apfuse snapshot create "$NAME" "$IMG" >/dev/null

# Second half: keep going, with different seeds, over the same tree.
harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs /var/tmp/control2
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 100); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  for seed in $SEEDS; do
    python3 harness/linux/differential.py /mnt/apfs/run\$seed /var/tmp/control2/run\$seed \$((seed + 500)) $OPS >/dev/null
  done
  umount /mnt/apfs
  wait
"

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "SNAPSHOT DIFFERENTIAL FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -20
    exit 1
fi

APFUSE_SNAPSHOT=$NAME harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$AFTER"
if ! diff -q "$FROZEN" "$AFTER" >/dev/null; then
    echo "SNAPSHOT DIFFERENTIAL CONTENT MISMATCH"
    diff -u "$FROZEN" "$AFTER" | head -40
    exit 1
fi

# What the live volume reads as, before and after the snapshot is let go: a
# deletion frees what the snapshot alone was holding and must touch nothing
# the volume still uses.
LIVE=$(mktemp); LIVE2=$(mktemp)
harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$LIVE"
./target/release/apfuse snapshot delete "$NAME" "$IMG" >/dev/null
harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$LIVE2"
if ! diff -q "$LIVE" "$LIVE2" >/dev/null; then
    echo "SNAPSHOT DELETE CHANGED THE LIVE VOLUME"
    diff -u "$LIVE" "$LIVE2" | head -40
    rm -f "$LIVE" "$LIVE2"
    exit 1
fi
rm -f "$LIVE" "$LIVE2"

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "SNAPSHOT DELETE FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -20
    exit 1
fi

echo "SNAPSHOT DIFFERENTIAL OK  $(wc -l < "$FROZEN" | tr -d ' ') frozen entries survived a second round of writes and the snapshot's own deletion, fsck clean"
rm -f "$IMG"
