#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Diff what the driver sees against what macOS sees for the same image.
# A clean diff is the parity criterion.
set -euo pipefail

IMG=${1:?usage: compare.sh <image> [--no-xattrs]}
IMG=$(cd "$(dirname "$IMG")" && pwd)/$(basename "$IMG")
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT=${TMPDIR:-/tmp}/apfuse-compare-$$
mkdir -p "$OUT"

# Attach read-only: macOS writes to a container it can write to (it
# regenerates .fseventsd on mount), which would change the image under us.
DEV=$(hdiutil attach -nomount -readonly -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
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
sudo mount_apfs -o rdonly "$SLICE" "$MNT"
trap 'sudo umount "$MNT" 2>/dev/null || true; rmdir "$MNT" 2>/dev/null || true; cleanup' EXIT

# Root, so that directories macOS creates for itself are readable and the
# comparison covers the whole volume rather than the parts one user can see.
sudo python3 "$ROOT/harness/oracle/walk.py" "$MNT" | LC_ALL=C sort > "$OUT/macos.txt"
sudo umount "$MNT"; rmdir "$MNT"
trap cleanup EXIT
hdiutil detach "$DEV" >/dev/null 2>&1
trap - EXIT

"$ROOT/target/release/apfuse" walk "$IMG" 2>/dev/null | LC_ALL=C sort > "$OUT/apfuse.txt"

if diff -u "$OUT/macos.txt" "$OUT/apfuse.txt" > "$OUT/diff.txt"; then
    echo "PARITY OK  $(basename "$IMG")  $(wc -l < "$OUT/macos.txt" | tr -d ' ') entries"
    rm -rf "$OUT"
    exit 0
fi

echo "PARITY FAIL  $(basename "$IMG")"
echo "  macos=$OUT/macos.txt apfuse=$OUT/apfuse.txt diff=$OUT/diff.txt"
head -60 "$OUT/diff.txt"
exit 1
