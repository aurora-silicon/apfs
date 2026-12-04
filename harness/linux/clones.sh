#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Writing to a file macOS cloned.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
CORPUS=${1:-harness/corpus/clones.img}
IMG=$ROOT/clones-rw.img
REL=${IMG#"$ROOT"/}

[[ -f $CORPUS ]] || { echo "no $CORPUS; make it with harness/oracle/populate-clones.sh" >&2; exit 1; }
cp "$CORPUS" "$IMG"
trap 'rm -f "$IMG"' EXIT
harness/linux/settle.sh "$IMG"

OUT=$(harness/linux/run.sh "
  set -e
  mkdir -p /mnt/apfs
  ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
  for i in \$(seq 200); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
  mountpoint -q /mnt/apfs
  bash harness/linux/clones-in-vm.sh
  cd /; umount /mnt/apfs; wait
")
if grep -q '^BAD:' <<<"$OUT"; then
    echo "CLONES FAIL"
    grep '^BAD:' <<<"$OUT"
    exit 1
fi

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "CLONES FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -30
    exit 1
fi
echo "CLONES OK  a write through one clone leaves the others as they were, fsck clean"
