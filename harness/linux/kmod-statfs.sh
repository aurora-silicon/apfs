#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# What the module says a volume has left, against what macOS says.
#
# Free space in APFS belongs to the container, not to a volume: every volume
# in one shares the same blocks, which is why macOS reports the same figure
# for all of them. A driver that answers from a volume's own record of what it
# has allocated is ignoring the other volumes and the container's own
# structures, and `df` is the one number every tool checks before writing.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=${1:-harness/corpus/basic.img}
IMG=$(cd "$(dirname "$IMG")" && pwd)/$(basename "$IMG")
REL=${IMG#"$ROOT"/}

harness/linux/settle.sh "$IMG"

LINUX=$(VM_TIMEOUT=6000 harness/linux/run.sh "
  set -e
  cd /mnt/share/kmod && make >/dev/null 2>&1
  umount /mnt/k 2>/dev/null || true
  rmmod apfs 2>/dev/null || true
  insmod ./apfs.ko
  LOOP=\$(losetup -f --show '/mnt/share/$REL')
  mkdir -p /mnt/k
  mount -t apfs -o ro \$LOOP /mnt/k
  python3 -c \"
import os
s = os.statvfs('/mnt/k')
print(s.f_frsize, s.f_blocks, s.f_bfree)
\"
  cd /; umount /mnt/k; losetup -d \$LOOP; rmmod apfs
")

DEV=$(hdiutil attach -nomount -readonly -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
trap 'hdiutil detach "$DEV" -force >/dev/null 2>&1 || true' EXIT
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
MACOS=$(python3 -c "
import os
s = os.statvfs('$MNT')
print(s.f_frsize, s.f_blocks, s.f_bfree)
")
sudo umount "$MNT"; rmdir "$MNT"

read -r LFR LBL LFREE <<<"$LINUX"
read -r MFR MBL MFREE <<<"$MACOS"
LT=$((LFR * LBL)); LF=$((LFR * LFREE))
MT=$((MFR * MBL)); MF=$((MFR * MFREE))

# macOS holds a little back on a volume it has mounted; what matters is that
# the two agree about the container rather than agreeing to the byte.
DIFF=$(( LF > MF ? LF - MF : MF - LF ))
SLACK=$(( MT / 100 ))

printf 'total   macos %12d  kmod %12d\n' "$MT" "$LT"
printf 'free    macos %12d  kmod %12d  apart %d\n' "$MF" "$LF" "$DIFF"

if [[ $LT != "$MT" ]]; then
    echo "STATFS FAIL  $(basename "$IMG")  total size differs"
    exit 1
fi
if (( DIFF > SLACK )); then
    echo "STATFS FAIL  $(basename "$IMG")  free space differs by more than 1%"
    exit 1
fi
echo "STATFS OK  $(basename "$IMG")  $((MF / 1024))K free, within $((DIFF)) bytes"
