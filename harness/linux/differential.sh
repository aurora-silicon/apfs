#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Run the same random operations against the driver and against a filesystem
# that is known to work, then let macOS check what the driver left behind.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
SEEDS=${SEEDS:-"1 2 3"}
OPS=${OPS:-500}
IMG=$ROOT/differential.img
REL=${IMG#"$ROOT"/}

rm -f "$IMG"
# With a password the volume is encrypted, which puts the whole filesystem
# tree and every byte of file data through the cipher.
if [[ -n "${APFUSE_PASSWORD:-}" ]]; then
    export NEWFS_ARGS="-E -S $APFUSE_PASSWORD"
fi
VOLNAME=differential bash harness/oracle/mkimage.sh "$IMG" 512 >/dev/null

export APFUSE_PASSWORD=${APFUSE_PASSWORD:-}
harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs /var/tmp/control
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs${APFUSE_PASSWORD:+ -o password=\$APFUSE_PASSWORD} &
  for i in \$(seq 100); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  rc=0
  for seed in $SEEDS; do
    python3 harness/linux/differential.py /mnt/apfs/run\$seed /var/tmp/control/run\$seed \$seed $OPS || rc=1
  done
  umount /mnt/apfs
  wait
  exit \$rc
"

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" | head -1 | awk '{print $1}')
TARGET=$DEV
if [[ -n "${APFUSE_PASSWORD:-}" ]]; then
    TARGET=$(diskutil apfs list -plist | python3 -c '
import plistlib, sys
store = sys.argv[1].removeprefix("/dev/")
d = plistlib.loads(sys.stdin.buffer.read())
for c in d.get("Containers", []):
    if any(p.get("DeviceIdentifier") == store for p in c.get("PhysicalStores", [])):
        print("/dev/" + c["Volumes"][0]["DeviceIdentifier"]); break
' "$DEV")
    diskutil apfs unlockVolume "$TARGET" -passphrase "$APFUSE_PASSWORD" -nomount >/dev/null 2>&1 || true
fi
CHECK=$(sudo fsck_apfs -n "$TARGET" 2>&1 || true)
hdiutil detach "$DEV" >/dev/null 2>&1
if grep -qE "The (container|volume) .* appears to be OK" <<<"$CHECK"; then
    echo "fsck_apfs: clean"
    rm -f "$IMG"
    exit 0
fi
echo "FSCK FAIL"
grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -20
exit 1
