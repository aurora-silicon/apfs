#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Kill the driver mid-write and see what the volume looks like afterwards.
#
# A checkpoint is either published or it is not: the blocks it names are
# written first, then flushed, then the superblock that makes them live. A
# mount killed at any point should leave a volume that macOS still reads and
# fsck_apfs still accepts, holding everything up to the last checkpoint that
# landed.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=$ROOT/crash.img
REL=${IMG#"$ROOT"/}
ROUNDS=${ROUNDS:-6}

rm -f "$IMG"
VOLNAME=crash bash harness/oracle/mkimage.sh "$IMG" 256 >/dev/null

for round in $(seq 1 "$ROUNDS"); do
    # Each round writes for a little longer before the kill, so the process is
    # interrupted at a different point in the checkpoint each time.
    delay=$(python3 -c "print(round(0.15 * $round, 3))")
    harness/linux/run.sh "
      set -e
      mkdir -p /mnt/apfs
      ./target-linux/release/apfuse-mount '$REL' /mnt/apfs 2>/dev/null &
      server=\$!
      for i in \$(seq 100); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
      (
        cd /mnt/apfs
        for i in \$(seq 1 4000); do
          mkdir -p d\$((i % 20))
          echo \"round $round file \$i\" > d\$((i % 20))/f\$i
        done
      ) >/dev/null 2>&1 &
      writer=\$!
      sleep $delay
      kill -9 \$server 2>/dev/null || true
      kill -9 \$writer 2>/dev/null || true
      sleep 0.2
      umount -l /mnt/apfs 2>/dev/null || true
      true
    " >/dev/null 2>&1 || true

    DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
    CHECK=$(sudo fsck_apfs -n "$DEV" 2>&1 || true)
    hdiutil detach "$DEV" >/dev/null 2>&1 || true
    if ! grep -q "The container .* appears to be OK" <<<"$CHECK"; then
        echo "CRASH ROUND $round: fsck refused what was left"
        grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -12
        exit 1
    fi
    files=$(./target/release/apfuse walk --no-content --no-xattrs "$IMG" 2>/dev/null | wc -l | tr -d ' ')
    echo "round $round: killed after ${delay}s, fsck clean, $files entries survive"
done
rm -f "$IMG"
echo "CRASH CONSISTENCY OK"
