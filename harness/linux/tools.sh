#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The tools people run, over a tree of files macOS compressed.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
CORPUS=${1:-harness/corpus/decmpfs.img}
SUB=${2:-bin}
BLOCKS=${3:-compare}
IMG=$ROOT/ctools-rw.img
REL=${IMG#"$ROOT"/}
OUT=${TMPDIR:-/tmp}/apfuse-ctools
mkdir -p "$OUT"

[[ -f $CORPUS ]] || { echo "no $CORPUS; make it with harness/oracle/mkdecmpfs.sh" >&2; exit 1; }
cp "$CORPUS" "$IMG"
harness/linux/settle.sh "$IMG"
trap 'rm -f "$IMG"' EXIT

RES=$(VM_TIMEOUT=6000 harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 200); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  bash harness/linux/tools-in-vm.sh /mnt/apfs '$SUB'
  python3 harness/linux/walk.py /mnt/apfs | LC_ALL=C sort > /tmp/linux.txt
  cd /; umount /mnt/apfs; wait
  cat /tmp/linux.txt
")
if grep -q '^BAD:' <<<"$RES"; then
    echo "TOOLS FAIL  $(basename "$CORPUS")/$SUB"
    grep '^BAD:' <<<"$RES"
    exit 1
fi
grep '^BLOCKS ' <<<"$RES" | LC_ALL=C sort > "$OUT/linux-blocks.txt"
grep -v '^BAD:' <<<"$RES" | grep -v '^BLOCKS ' > "$OUT/linux.txt"

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "TOOLS FSCK FAIL  $(basename "$CORPUS")/$SUB"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -30
    exit 1
fi

if [[ $BLOCKS == compare ]]; then
# What macOS reports for the same files. A compressed file's blocks are its
# compressed storage, not its empty data stream, and tools read that number.
MDEV=$(hdiutil attach -nomount -readonly -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
MSLICE=$(diskutil apfs list -plist 2>/dev/null | python3 -c '
import plistlib, sys
store = sys.argv[1].removeprefix("/dev/")
d = plistlib.loads(sys.stdin.buffer.read())
for c in d.get("Containers", []):
    if any(p.get("DeviceIdentifier") == store for p in c.get("PhysicalStores", [])):
        print("/dev/" + c["Volumes"][0]["DeviceIdentifier"]); break
' "$MDEV")
MMNT=$(mktemp -d)
mount_apfs -o rdonly "$MSLICE" "$MMNT" 2>/dev/null
for f in "$MMNT"/$SUB/*; do
    printf 'BLOCKS %s %s\n' "$(basename "$f")" "$(stat -f %b "$f")"
done | LC_ALL=C sort > "$OUT/macos-blocks.txt"
umount "$MMNT" 2>/dev/null || true; rmdir "$MMNT" 2>/dev/null || true
hdiutil detach "$MDEV" -force >/dev/null 2>&1 || true
if ! diff -u "$OUT/linux-blocks.txt" "$OUT/macos-blocks.txt" > "$OUT/blocks.diff"; then
    echo "TOOLS BLOCKS FAIL  what a compressed file says it takes up"
    head -20 "$OUT/blocks.diff"
    exit 1
fi

fi

harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$OUT/macos.txt"
if ! diff -u "$OUT/linux.txt" "$OUT/macos.txt" > "$OUT/diff.txt"; then
    echo "TOOLS PARITY FAIL  $(basename "$CORPUS")/$SUB"
    head -40 "$OUT/diff.txt"
    exit 1
fi
echo "TOOLS OK  $(basename "$CORPUS")/$SUB: cp, cp -a, cp --sparse, tar, tar -S, rsync, rsync -S, stat, find, du all agree, macOS agrees, fsck clean"
