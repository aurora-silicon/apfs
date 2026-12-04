#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Take a snapshot with our driver and let macOS say whether it is a snapshot.
#
# macOS will not create one on an ordinary volume — fs_snapshot_create needs an
# entitlement AMFI refuses to a self-signed binary, and apfs_systemsnapshot is
# refused too — so the driver is the writer here and fsck_apfs, diskutil and
# mount_apfs are the judges.
set -euo pipefail
cd "$(dirname "$0")/../.."
A=./target/release/apfuse
IMG=${1:-/tmp/snapshot.img}
NAME=${2:-frozen}

rm -f "$IMG"
VOLNAME=snapshot bash harness/oracle/mkimage.sh "$IMG" 64 >/dev/null

$A mkdir 0755 d "$IMG" >/dev/null
$A create 0644 d/kept "$IMG" >/dev/null
printf 'before the snapshot' | $A write 0 d/kept "$IMG" >/dev/null
$A mkdir 0700 d/sub "$IMG" >/dev/null
$A symlink ../kept d/sub/link "$IMG" >/dev/null
printf 'attr' | $A setxattr user.mark d/kept "$IMG" >/dev/null

BEFORE=$(mktemp); AFTER=$(mktemp)
trap 'rm -f "$BEFORE" "$AFTER"' EXIT
harness/oracle/macos-walk.sh "$IMG" | LC_ALL=C sort > "$BEFORE"

$A snapshot create "$NAME" "$IMG" >/dev/null
LISTED=$($A snapshot list "$IMG")
echo "-- driver lists: $LISTED" >&2

# The volume goes on changing underneath the snapshot: what the snapshot froze
# must survive all of it, including the blocks of a file that no longer exists.
$A rm d/sub/link "$IMG" >/dev/null
$A create 0644 d/added "$IMG" >/dev/null
head -c 40000 /dev/zero | tr '\0' 'N' | $A write 0 d/added "$IMG" >/dev/null
printf 'overwritten' | $A write 0 d/kept "$IMG" >/dev/null
$A rmxattr user.mark d/kept "$IMG" >/dev/null
$A mkdir 0755 d/later "$IMG" >/dev/null
$A mv d/added d/later/moved "$IMG" >/dev/null
$A truncate 5 d/later/moved "$IMG" >/dev/null
$A rm d/later/moved "$IMG" >/dev/null
$A rm d/later "$IMG" >/dev/null

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
FSCK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
SLICE=$(diskutil apfs list -plist | python3 -c '
import plistlib, sys
store = sys.argv[1].removeprefix("/dev/")
d = plistlib.loads(sys.stdin.buffer.read())
for c in d.get("Containers", []):
    if any(p.get("DeviceIdentifier") == store for p in c.get("PhysicalStores", [])):
        print("/dev/" + c["Volumes"][0]["DeviceIdentifier"]); break
' "$DEV")
# diskutil will only list snapshots of a volume that is mounted.
MNT=$(mktemp -d)
sudo mount_apfs -o rdonly "$SLICE" "$MNT"
SEEN=$(diskutil apfs listSnapshots "$MNT" 2>&1 || true)
sudo umount "$MNT"; rmdir "$MNT"
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true

if ! grep -q "The container .* appears to be OK" <<<"$FSCK"; then
    echo "SNAPSHOT FSCK FAIL" >&2
    grep -E "error|warning|corrupt" <<<"$FSCK" >&2 | head -10
    exit 1
fi
if ! grep -q "$NAME" <<<"$SEEN"; then
    echo "SNAPSHOT NOT LISTED BY macOS" >&2
    echo "$SEEN" >&2
    exit 1
fi

# The frozen volume must read back through macOS exactly as it stood.
APFUSE_SNAPSHOT=$NAME harness/oracle/macos-walk.sh "$IMG" | LC_ALL=C sort > "$AFTER"
if ! diff -u "$BEFORE" "$AFTER" >&2; then
    echo "SNAPSHOT CONTENT MISMATCH" >&2
    exit 1
fi
echo "SNAPSHOT OK  $(wc -l < "$AFTER" | tr -d ' ') entries  fsck clean, listed by diskutil, unchanged by ten writes after it"
