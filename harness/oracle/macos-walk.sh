#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Emit the macOS-side listing for an image, attaching it read-only.
set -euo pipefail
IMG=${1:?usage: macos-walk.sh <image> [--no-content]}
shift || true
# APFUSE_SNAPSHOT names a snapshot to walk instead of the live volume.
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DEV=$(hdiutil attach -nomount -readonly -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
cleanup() { hdiutil detach "$DEV" -force >/dev/null 2>&1 || true; }
trap cleanup EXIT
SLICE=$(diskutil apfs list -plist | python3 -c '
import plistlib, sys
store = sys.argv[1].removeprefix("/dev/")
d = plistlib.loads(sys.stdin.buffer.read())
for c in d.get("Containers", []):
    if any(p.get("DeviceIdentifier") == store for p in c.get("PhysicalStores", [])):
        vols = c.get("Volumes", [])
        i = int(sys.argv[2])
        if i < len(vols):
            print("/dev/" + vols[i]["DeviceIdentifier"])
        break
' "$DEV" "${APFUSE_VOLUME:-0}")
# An encrypted volume has to be unlocked before it will mount.
if [[ -n "${APFUSE_PASSWORD:-}" ]]; then
    diskutil apfs unlockVolume "$SLICE" -passphrase "$APFUSE_PASSWORD" -nomount >/dev/null 2>&1 || true
fi
MNT=$(mktemp -d)
sudo mount_apfs ${APFUSE_SNAPSHOT:+-s "$APFUSE_SNAPSHOT"} -o rdonly "$SLICE" "$MNT"
trap 'sudo umount "$MNT" 2>/dev/null || true; rmdir "$MNT" 2>/dev/null || true; cleanup' EXIT
sudo python3 "$ROOT/harness/oracle/walk.py" "$MNT" "$@"
