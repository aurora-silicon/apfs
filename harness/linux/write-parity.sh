#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Write a volume from Linux, then have macOS judge it.
#
# The driver creates the whole tree through its own FUSE mount; macOS then
# checks the structure with fsck_apfs and reads the tree back. Anything the
# driver got wrong shows up either as a check failure or as a difference
# between what Linux wrote and what macOS sees.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=${1:-$ROOT/rw-parity.img}
SIZE_MB=${2:-96}
REL=${IMG#"$ROOT"/}
OUT=${TMPDIR:-/tmp}/apfuse-write-parity
mkdir -p "$OUT"

rm -f "$IMG"
# With a password, the volume is made encrypted and everything below its
# superblock goes through the cipher.
if [[ -n "${APFUSE_PASSWORD:-}" ]]; then
    export NEWFS_ARGS="-E -S $APFUSE_PASSWORD"
fi
VOLNAME=rwparity bash harness/oracle/mkimage.sh "$IMG" "$SIZE_MB" >/dev/null

export APFUSE_PASSWORD=${APFUSE_PASSWORD:-}
harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs${APFUSE_PASSWORD:+ -o password=\$APFUSE_PASSWORD} &
  for i in \$(seq 50); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  bash harness/linux/write-workload.sh /mnt/apfs
  python3 harness/linux/walk.py /mnt/apfs | LC_ALL=C sort
  umount /mnt/apfs
  # The last checkpoint is written as the server exits.
  wait
" > "$OUT/linux.txt"

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" | head -1 | awk '{print $1}')
trap 'hdiutil detach "$DEV" -force >/dev/null 2>&1 || true' EXIT
if [[ -n "${APFUSE_PASSWORD:-}" ]]; then
    SLICE=$(diskutil apfs list -plist | python3 -c '
import plistlib, sys
store = sys.argv[1].removeprefix("/dev/")
d = plistlib.loads(sys.stdin.buffer.read())
for c in d.get("Containers", []):
    if any(p.get("DeviceIdentifier") == store for p in c.get("PhysicalStores", [])):
        print("/dev/" + c["Volumes"][0]["DeviceIdentifier"]); break
' "$DEV")
    diskutil apfs unlockVolume "$SLICE" -passphrase "$APFUSE_PASSWORD" -nomount >/dev/null 2>&1 || true
    CHECK=$(sudo fsck_apfs -n "$SLICE" 2>&1 || true)
else
    CHECK=$(sudo fsck_apfs -n "$DEV" 2>&1 || true)
fi
hdiutil detach "$DEV" >/dev/null 2>&1
trap - EXIT
if ! grep -qE "The (container|volume) .* appears to be OK" <<<"$CHECK"; then
    echo "FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -20
    exit 1
fi
echo "fsck_apfs: clean"

harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$OUT/macos.txt"
if diff -u "$OUT/linux.txt" "$OUT/macos.txt" > "$OUT/diff.txt"; then
    echo "WRITE PARITY OK  $(wc -l < "$OUT/macos.txt" | tr -d ' ') entries"
    exit 0
fi
echo "WRITE PARITY FAIL"
echo "  $OUT/diff.txt"
head -40 "$OUT/diff.txt"
exit 1
