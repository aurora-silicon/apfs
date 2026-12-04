#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Files that outlive their names.
#
# A name can go while something still holds the file open, and everything
# holding it has to go on reading and writing it. macOS moves such a file into
# the volume's private directory under a name made from its identifier, and
# takes it away when the last hold goes; a mount that ends before that leaves
# it there for the next one to sweep. This checks both halves, and that the
# volume macOS is handed afterwards has nothing stranded in it.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
IMG=$ROOT/openfiles.img
REL=${IMG#"$ROOT"/}

rm -f "$IMG"
VOLNAME=openfiles bash harness/oracle/mkimage.sh "$IMG" 64 >/dev/null
trap 'rm -f "$IMG"' EXIT

OUT=$(harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 100); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  bash harness/linux/openfiles-in-vm.sh
  cd /; umount /mnt/apfs; wait
")
if grep -q '^BAD:' <<<"$OUT"; then
    echo "OPEN FILES FAIL"
    grep '^BAD:' <<<"$OUT"
    exit 1
fi

# Nothing may be left in the private directory once every handle has gone.
LEFT=$(./target/release/apfuse dump "$IMG" 2>/dev/null | grep -c 'drec 3 ' || true)
if [[ $LEFT != 0 ]]; then
    echo "OPEN FILES FAIL: $LEFT file(s) stranded in the private directory"
    ./target/release/apfuse dump "$IMG" 2>/dev/null | grep 'drec 3 ' | head -5
    exit 1
fi

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "OPEN FILES FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -20
    exit 1
fi
echo "OPEN FILES OK  unlinked files stay readable, nothing left behind, fsck clean"
