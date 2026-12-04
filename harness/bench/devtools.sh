#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Developer workloads, run four ways against the same tree: macOS's own APFS,
# a native Linux filesystem, this driver through FUSE, and this driver as a
# kernel module. These are metadata-heavy by nature — thousands of small
# files, deep trees, repeated stat and open — which is what a source checkout,
# a dependency install and a build all reduce to.
set -euo pipefail

IMG=${1:?usage: devtools.sh <image>}
IMG=$(cd "$(dirname "$IMG")" && pwd)/$(basename "$IMG")
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
REL=${IMG#"$ROOT"/}


echo "== macOS"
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
sudo python3 "$ROOT/harness/bench/devtools.py" "$MNT" | tee "${TMPDIR:-/tmp}/apfuse-dev-macos.txt"
sudo umount "$MNT"; rmdir "$MNT"
cleanup; trap - EXIT

# A control on a native Linux filesystem in the same virtual machine, holding
# the same tree. The gap between it and macOS is what virtualisation costs;
# the gap between it and the driver is what the driver costs.
echo "== linux, native filesystem"
"$ROOT/harness/linux/run.sh" "
  set -e
  git config --system --add safe.directory '*'
  mkdir -p /mnt/apfs /control
  cp '$REL' /var/tmp/image.img
  ./target-linux/release/apfuse-mount /var/tmp/image.img /mnt/apfs -o ro &
  for i in \$(seq 100); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  cp -a /mnt/apfs/. /control/
  umount /mnt/apfs
  sync
  python3 harness/bench/devtools.py /control
" | tee "${TMPDIR:-/tmp}/apfuse-dev-ext4.txt"

echo "== linux + apfuse"
# Copy the image into the container's own storage first: reading it back
# through the shared folder would measure the file sharing, not the driver.
"$ROOT/harness/linux/run.sh" "
  git config --system --add safe.directory '*'
  mkdir -p /mnt/apfs
  cp '$REL' /var/tmp/image.img
  ./target-linux/release/apfuse-mount /var/tmp/image.img /mnt/apfs -o ro &
  for i in \$(seq 100); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  python3 harness/bench/devtools.py /mnt/apfs
  umount /mnt/apfs
" | tee "${TMPDIR:-/tmp}/apfuse-dev-linux.txt"

echo "== linux + apfs kernel module"
"$ROOT/harness/linux/run.sh" "
  set -e
  git config --system --add safe.directory '*'
  cd /mnt/share/kmod && make >/dev/null 2>&1 && insmod ./apfs.ko 2>/dev/null || true
  cd /mnt/share
  mkdir -p /mnt/k
  cp '$REL' /var/tmp/image.img
  LOOP=\$(losetup -f --show /var/tmp/image.img)
  mount -t apfs -o ro \$LOOP /mnt/k
  python3 harness/bench/devtools.py /mnt/k
  cd /; umount /mnt/k; losetup -d \$LOOP; rmmod apfs
" | tee "${TMPDIR:-/tmp}/apfuse-dev-kmod.txt"

echo
# Wall time first, then the kernel time each side spent, which is the part a
# filesystem is responsible for.
printf '%-14s %19s %19s %19s %19s %11s %10s\n' \
    workload 'macos wall/sys' 'ext4 wall/sys' 'fuse wall/sys' 'kmod wall/sys' \
    'kmod:macos' 'kmod:ext4'
join -t $'\t' "${TMPDIR:-/tmp}/apfuse-dev-macos.txt" "${TMPDIR:-/tmp}/apfuse-dev-ext4.txt" |
    join -t $'\t' - "${TMPDIR:-/tmp}/apfuse-dev-linux.txt" |
    join -t $'\t' - "${TMPDIR:-/tmp}/apfuse-dev-kmod.txt" |
while IFS=$'\t' read -r w mw ms ew es lw ls kw ks; do
    printf '%-14s %10s %8s %10s %8s %10s %8s %10s %8s %10.2fx %9.2fx\n' \
        "$w" "$mw" "$ms" "$ew" "$es" "$lw" "$ls" "$kw" "$ks" \
        "$(python3 -c "print($mw/$kw if $kw>0 else 0)")" \
        "$(python3 -c "print($ew/$kw if $kw>0 else 0)")"
done
