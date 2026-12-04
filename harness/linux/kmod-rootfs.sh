#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Can Linux live on an APFS volume, through the kernel module?
#
# This is the question an Asahi install asks: not "can a tree be copied onto
# it" but "can Linux run from it" — device nodes, capabilities, access control
# lists, setuid bits, hard links, and a package manager that expects all of
# them to work. Same script as the FUSE driver is held to; different driver
# underneath.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
SRC=${1:-$ROOT/rootfs.img}
[[ -f $SRC ]] || { echo "no $SRC; build one with NEWFS_ARGS=-e harness/oracle/mkimage.sh" >&2; exit 1; }
IMG=$ROOT/kmod-rootfs.img
REL=${IMG#"$ROOT"/}
[[ -n ${KEEP:-} ]] || trap 'rm -f "$IMG"' EXIT

cp "$SRC" "$IMG"
harness/linux/settle.sh "$IMG"

RES=$(VM_TIMEOUT=12000 harness/linux/run.sh "
  set -e
  cd /mnt/share/kmod && { make >/tmp/build.log 2>&1 || { echo 'BAD: build failed'; tail -5 /tmp/build.log; exit 1; }; }
  umount /mnt/k 2>/dev/null || true
  losetup -D 2>/dev/null || true
  rmmod apfs 2>/dev/null || true
  insmod ./apfs.ko
  cd /mnt/share
  LOOP=\$(losetup -f --show '/mnt/share/$REL')
  mkdir -p /mnt/k
  mount -t apfs -o rw,experiment \$LOOP /mnt/k
  mountpoint -q /mnt/k || { echo 'BAD: would not mount'; exit 1; }
  bash harness/linux/rootfs-in-vm.sh /mnt/k
  cd /; umount /mnt/k; losetup -d \$LOOP; rmmod apfs
  dmesg | grep -iE 'apfs|BUG|WARNING' | tail -5 || true
")
echo "$RES"
if grep -q '^BAD:' <<<"$RES"; then
    echo "KMOD ROOTFS FAIL"
    exit 1
fi

if ! python3 harness/oracle/treecheck.py "$IMG"; then
    echo "KMOD ROOTFS FAIL  the tree is not a tree"
    exit 1
fi
DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if grep -qE "^warning:" <<<"$CHECK"; then
    echo "KMOD ROOTFS FAIL  fsck_apfs disagrees with a number the driver wrote"
    grep -E "^warning:" <<<"$CHECK" | head -6
    exit 1
fi
grep -qE "The container .* appears to be OK" <<<"$CHECK" || {
    echo "KMOD ROOTFS FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -20
    exit 1
}
echo "KMOD ROOTFS OK  a Linux root filesystem unpacked, its devices and permissions kept, chroot ran, fsck clean"
