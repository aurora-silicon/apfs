#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Can Linux live on an APFS volume? Unpack a root filesystem onto one through
# the driver, then chroot into it.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=${1:-$ROOT/rootfs.img}
REL=${IMG#"$ROOT"/}
[[ -f $IMG ]] || { echo "no $IMG; build one with NEWFS_ARGS=-e harness/oracle/mkimage.sh" >&2; exit 1; }
harness/linux/settle.sh "$IMG"

RES=$(VM_TIMEOUT=6000 harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 200); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  bash harness/linux/rootfs-in-vm.sh /mnt/apfs
  cd /; umount /mnt/apfs; wait
")
echo "$RES"
if grep -q '^BAD:' <<<"$RES"; then
    echo "ROOTFS FAIL"
    exit 1
fi
DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
grep -qE "The container .* appears to be OK" <<<"$CHECK" || { echo "ROOTFS FSCK FAIL"; grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -20; exit 1; }
echo "ROOTFS OK  a Linux root filesystem unpacked, its devices and permissions kept, chroot ran, fsck clean"
