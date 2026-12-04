#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Build a raw APFS image with macOS's own newfs_apfs and populate it.
# macOS is the reference implementation; every corpus image is produced here so
# that driver behaviour can be diffed against it.
set -euo pipefail

usage() { echo "usage: $0 <out.img> <size-mb> [populate-script]" >&2; exit 2; }
[[ $# -ge 2 ]] || usage

OUT=$1; SIZE_MB=$2; POPULATE=${3:-}
[[ -z "$POPULATE" ]] || POPULATE=$(cd "$(dirname "$POPULATE")" && pwd)/$(basename "$POPULATE")
OUT=$(cd "$(dirname "$OUT")" && pwd)/$(basename "$OUT")

rm -f "$OUT"
mkfile -n "${SIZE_MB}m" "$OUT" 2>/dev/null || dd if=/dev/zero of="$OUT" bs=1m count="$SIZE_MB" status=none

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$OUT" 2>/dev/null | head -1 | awk '{print $1}')
[[ -n "$DEV" ]] || { echo "attach failed" >&2; exit 1; }
cleanup() { hdiutil detach "$DEV" -force >/dev/null 2>&1 || true; }
trap cleanup EXIT

newfs_apfs ${NEWFS_ARGS:-} -v "${VOLNAME:-apfuse}" "$DEV" >/dev/null

if [[ -n "$POPULATE" ]]; then
    # newfs_apfs synthesises a separate disk for the volume; find it by asking
    # diskutil which volumes belong to this physical store.
    SLICE=$(diskutil apfs list -plist | python3 -c '
import plistlib, sys
store = sys.argv[1].removeprefix("/dev/")
d = plistlib.loads(sys.stdin.buffer.read())
for c in d.get("Containers", []):
    if any(p.get("DeviceIdentifier") == store for p in c.get("PhysicalStores", [])):
        vols = c.get("Volumes", [])
        if vols:
            print("/dev/" + vols[0]["DeviceIdentifier"])
        break
' "$DEV")
    [[ -n "$SLICE" ]] || { echo "no volume found on $DEV" >&2; exit 1; }
    # An encrypted volume will not mount until it is unlocked, and it is this
    # script that just chose the passphrase.
    if [[ -n "${APFUSE_PASSWORD:-}" ]]; then
        diskutil apfs unlockVolume "$SLICE" -passphrase "$APFUSE_PASSWORD" -nomount >/dev/null 2>&1 || true
    fi
    MNT=$(mktemp -d)
    mount_apfs "$SLICE" "$MNT"
    trap 'umount "$MNT" 2>/dev/null || true; rmdir "$MNT" 2>/dev/null || true; cleanup' EXIT
    ( cd "$MNT" && bash "$POPULATE" )
    # Let the transaction settle before tearing the volume down.
    sync
    umount "$MNT"
    rmdir "$MNT"
    trap cleanup EXIT
fi

# The guest's view of the share can still hold the entry this image replaced.
bash "$(dirname "$0")/../linux/settle.sh" "$OUT"

echo "$OUT"
