#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The write workloads, run through macOS's APFS and through the driver on
# Linux against a freshly formatted image of the same size. A checkout, a
# dependency install and a build are mostly file creation, so this is the side
# of the benchmark that a source tree spends its time in.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SIZE_MB=${SIZE_MB:-2048}
IMG=$ROOT/bench-write.img
REL=${IMG#"$ROOT"/}
OUT=${TMPDIR:-/tmp}

rm -f "$IMG"
VOLNAME=benchwrite bash "$ROOT/harness/oracle/mkimage.sh" "$IMG" "$SIZE_MB" >/dev/null

echo "== macOS"
DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
cleanup() { hdiutil detach "$DEV" -force >/dev/null 2>&1 || true; }
trap cleanup EXIT
SLICE=$(diskutil apfs list -plist | python3 -c '
import plistlib, sys
store = sys.argv[1].removeprefix("/dev/")
d = plistlib.loads(sys.stdin.buffer.read())
for c in d.get("Containers", []):
    if any(p.get("DeviceIdentifier") == store for p in c.get("PhysicalStores", [])):
        print("/dev/" + c["Volumes"][0]["DeviceIdentifier"]); break
' "$DEV")
MNT=$(mktemp -d)
mount_apfs "$SLICE" "$MNT"
python3 "$ROOT/harness/bench/writes.py" "$MNT" | tee "$OUT/apfuse-write-macos.txt"
umount "$MNT"; rmdir "$MNT"
cleanup; trap - EXIT

echo "== linux, native filesystem"
"$ROOT/harness/linux/run.sh" "
  set -e
  mkdir -p /control
  rm -rf /control/*
  python3 harness/bench/writes.py /control
" | tee "$OUT/apfuse-write-ext4.txt"

echo "== linux + apfuse"
"$ROOT/harness/linux/run.sh" "
  set -e
  mkdir -p /mnt/apfs
  cp '$REL' /var/tmp/write.img
  ./target-linux/release/apfuse-mount /var/tmp/write.img /mnt/apfs &
  for i in \$(seq 100); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  python3 harness/bench/writes.py /mnt/apfs
  umount /mnt/apfs
  wait
" | tee "$OUT/apfuse-write-linux.txt"

echo
printf '%-14s %19s %19s %19s %9s %9s\n' \
    workload 'macos wall/sys' 'ext4 wall/sys' 'apfuse wall/sys' 'wall' 'sys'
join -t $'\t' "$OUT/apfuse-write-macos.txt" "$OUT/apfuse-write-ext4.txt" |
    join -t $'\t' - "$OUT/apfuse-write-linux.txt" |
while IFS=$'\t' read -r w mw ms ew es lw ls; do
    printf '%-14s %10s %8s %10s %8s %10s %8s %8.2fx %8.2fx\n' \
        "$w" "$mw" "$ms" "$ew" "$es" "$lw" "$ls" \
        "$(python3 -c "print($mw/$lw if $lw>0 else 0)")" \
        "$(python3 -c "print($ms/$ls if $ls>0 else 0)")"
done
rm -f "$IMG"
