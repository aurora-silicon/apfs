#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Read and write both volumes of a container that holds an encrypted one and
# an unencrypted one.
#
# The keybag belongs to the container, so a driver that takes the cipher to be
# the container's rather than each volume's puts the plain volume's file data
# through it the moment the container is unlocked. Nothing checks file data, so
# nothing would say — except this.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
CORPUS=${1:-harness/corpus/multi.img}
PASS=${APFUSE_PASSWORD_FOR_MULTI:-hunter2hunter2}
IMG=$ROOT/multi-rw.img
REL=${IMG#"$ROOT"/}

[[ -f $CORPUS ]] || { echo "no $CORPUS; run harness/oracle/mkmulti.sh" >&2; exit 1; }
cp "$CORPUS" "$IMG"
harness/linux/settle.sh "$IMG"
trap 'rm -f "$IMG"' EXIT

# Reading: each volume, with the container locked where it can be.
APFUSE_VOLUME=0 harness/linux/parity.sh "$IMG" | tail -1
APFUSE_VOLUME=0 APFUSE_PASSWORD=$PASS harness/linux/parity.sh "$IMG" | tail -1
APFUSE_VOLUME=1 APFUSE_PASSWORD=$PASS harness/linux/parity.sh "$IMG" | tail -1

# Writing: to the plain volume, while the container is unlocked. Anything that
# ciphers it will differ from what macOS reads back.
LINUX=$(harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs -o volume=0,password=$PASS &
  for i in \$(seq 100); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  mkdir -p /mnt/apfs/written
  for i in \$(seq 1 30); do echo \"line \$i\" > /mnt/apfs/written/f\$i; done
  head -c 200000 /dev/urandom > /mnt/apfs/written/blob
  sha256sum /mnt/apfs/written/blob | cut -d' ' -f1
  umount /mnt/apfs; wait
" | tail -1)

MACOS=$(APFUSE_VOLUME=0 harness/oracle/macos-walk.sh "$IMG" --as-mounted | awk -F'\t' '$1 == "/written/blob" {print $12}')
if [[ "$LINUX" != "$MACOS" ]]; then
    echo "MULTI VOLUME FAIL: wrote $LINUX, macOS reads $MACOS"
    exit 1
fi

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CONT=$(diskutil apfs list -plist | python3 -c '
import plistlib, sys
store = sys.argv[1].removeprefix("/dev/")
d = plistlib.loads(sys.stdin.buffer.read())
for c in d.get("Containers", []):
    if any(p.get("DeviceIdentifier") == store for p in c.get("PhysicalStores", [])):
        print(c["ContainerReference"]); break
' "$DEV")
# fsck cannot check an encrypted volume it cannot open.
diskutil apfs unlockVolume "${CONT}s2" -passphrase "$PASS" -nomount >/dev/null 2>&1 || true
CHECK=$(sudo fsck_apfs -n "/dev/r${CONT}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if [[ $(grep -c "appears to be OK" <<<"$CHECK") -lt 3 ]]; then
    echo "MULTI VOLUME FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -20
    exit 1
fi
echo "MULTI VOLUME OK  both volumes read, the plain one written while unlocked, fsck clean on both"
