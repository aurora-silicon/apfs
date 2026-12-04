#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# A container holding two volumes, one encrypted and one not.
#
# This is the shape a real macOS disk has and the one a driver gets wrong most
# quietly: the keybag belongs to the container, so a driver that treats the
# cipher as the container's rather than the volume's puts the unencrypted
# volume's file data through it once the container is unlocked, and nothing
# checks file data.
set -euo pipefail
cd "$(dirname "$0")/../.."
IMG=${1:-harness/corpus/multi.img}
PASS=${APFUSE_PASSWORD:-hunter2hunter2}

rm -f "$IMG"
IMG=$(cd "$(dirname "$IMG")" && pwd)/$(basename "$IMG")
mkfile -n 1024m "$IMG" 2>/dev/null || dd if=/dev/zero of="$IMG" bs=1m count=1024 status=none

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
cleanup() { hdiutil detach "$DEV" -force >/dev/null 2>&1 || true; }
trap cleanup EXIT
newfs_apfs -v plainvol "$DEV" >/dev/null
CONT=$(diskutil apfs list -plist | python3 -c '
import plistlib, sys
store = sys.argv[1].removeprefix("/dev/")
d = plistlib.loads(sys.stdin.buffer.read())
for c in d.get("Containers", []):
    if any(p.get("DeviceIdentifier") == store for p in c.get("PhysicalStores", [])):
        print(c["ContainerReference"]); break
' "$DEV")
diskutil apfs addVolume "$CONT" APFS cryptvol -passphrase "$PASS" -nomount >/dev/null
diskutil apfs unlockVolume "${CONT}s2" -passphrase "$PASS" -nomount >/dev/null 2>&1 || true

for slice in "${CONT}s1" "${CONT}s2"; do
    MNT=$(mktemp -d)
    sudo mount_apfs "/dev/$slice" "$MNT"
    sudo mkdir -p "$MNT/tree/sub"
    echo "contents of $slice" | sudo tee "$MNT/tree/hello" >/dev/null
    sudo dd if=/dev/urandom of="$MNT/tree/sub/blob" bs=4096 count=40 status=none
    sudo cp /usr/share/dict/words "$MNT/tree/words" 2>/dev/null || true
    sync
    sudo umount "$MNT"; rmdir "$MNT"
done
echo "$IMG"
