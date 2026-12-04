#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The tools people run, over a tree of files macOS compressed, read through
# the kernel module.
#
# The same comparison the FUSE driver gets, minus the one step that writes:
# a compressed file keeps its length in its inode, its contents in an
# attribute, and nothing at all in its data stream, and every tool that
# assumes otherwise has been a separate bug. Rather than find them one at a
# time, this runs the tools and checks every byte and every block against
# what macOS reports for the same files.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
CORPUS=${1:-harness/corpus/decmpfs.img}
SUB=${2:-bin}
REL=${CORPUS#"$ROOT"/}
OUT=${TMPDIR:-/tmp}/apfuse-kmod-tools
mkdir -p "$OUT"

[[ -f $CORPUS ]] || { echo "no $CORPUS" >&2; exit 1; }
harness/linux/settle.sh "$CORPUS"

RES=$(VM_TIMEOUT=6000 harness/linux/run.sh "
  set -e
  cd /mnt/share/kmod && make >/dev/null 2>&1
  umount /mnt/k 2>/dev/null || true
  rmmod apfs 2>/dev/null || true
  insmod ./apfs.ko
  cd /mnt/share
  mkdir -p /mnt/k
  LOOP=\$(losetup -f --show '/mnt/share/$REL')
  mount -t apfs -o ro \$LOOP /mnt/k
  APFUSE_RO=1 bash harness/linux/tools-in-vm.sh /mnt/k '$SUB'
  cd /; umount /mnt/k; losetup -d \$LOOP; rmmod apfs
")
if grep -q '^BAD:' <<<"$RES"; then
    echo "KMOD TOOLS FAIL  $(basename "$CORPUS")/$SUB"
    grep '^BAD:' <<<"$RES"
    exit 1
fi
grep '^BLOCKS ' <<<"$RES" | LC_ALL=C sort > "$OUT/kmod-blocks.txt"

# What macOS reports for the same files. A compressed file's blocks are its
# compressed storage, not its empty data stream, and tools read that number.
MDEV=$(hdiutil attach -nomount -readonly -imagekey diskimage-class=CRawDiskImage "$CORPUS" 2>/dev/null | head -1 | awk '{print $1}')
trap 'hdiutil detach "$MDEV" -force >/dev/null 2>&1 || true' EXIT
SLICE=$(diskutil apfs list -plist | python3 -c '
import plistlib, sys
store = sys.argv[1].removeprefix("/dev/")
d = plistlib.loads(sys.stdin.buffer.read())
for c in d.get("Containers", []):
    if any(p.get("DeviceIdentifier") == store for p in c.get("PhysicalStores", [])):
        print("/dev/" + c["Volumes"][0]["DeviceIdentifier"]); break
' "$MDEV")
MNT=$(mktemp -d)
sudo mount_apfs -o rdonly "$SLICE" "$MNT"
for f in "$MNT/$SUB"/*; do
    echo "BLOCKS $(basename "$f") $(stat -f %b "$f")"
done | LC_ALL=C sort > "$OUT/macos-blocks.txt"
sudo umount "$MNT"; rmdir "$MNT"

if ! diff -u "$OUT/macos-blocks.txt" "$OUT/kmod-blocks.txt" > "$OUT/blocks.diff"; then
    echo "KMOD TOOLS BLOCKS FAIL  $(basename "$CORPUS")/$SUB"
    head -10 "$OUT/blocks.diff"
    exit 1
fi
echo "KMOD TOOLS OK  $(basename "$CORPUS")/$SUB  $(wc -l < "$OUT/kmod-blocks.txt" | tr -d ' ') files"
