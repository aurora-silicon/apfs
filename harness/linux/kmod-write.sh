#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Write a checkpoint with the kernel module and let macOS judge it.
#
# The oracle runs the other way round here. macOS will not tell us what a
# correct checkpoint looks like, but it will tell us whether one is: fsck_apfs
# checks the structure, and then the volume is mounted and read back to see
# that everything that was there before still is.
#
# Nothing here writes to a corpus image. It works on a copy, so a run that
# produces a ruined volume ruins nothing that was not made for it.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
SRC=${1:-harness/corpus/basic.img}
# `none` asks for the opposite: that a writable mount which changes nothing
# writes nothing. A filesystem that publishes a checkpoint for being mounted
# rewrites a volume every time it is looked at.
OPS=${2:-none}
# Paths the operations are supposed to add and to take away, one per line.
# Anything else that arrives or leaves is a failure, and so is any change to
# something that stayed beyond what a change elsewhere is allowed to move.
EXPECT=${3:-}
REMOVED=${4:-}
# Files whose contents macOS has to agree about afterwards, one
# "<path> <sha256>" per line. A driver that writes a file macOS can see and
# cannot read is not writing files.
CONTENT=${5:-}
# Paths the operations change rather than add or remove: a chmod, a chown, a
# rename onto a name that was already there. macOS has to see each of them
# differently afterwards.
CHANGED=${6:-}
IMG=$ROOT/kmod-write.img
REL=${IMG#"$ROOT"/}
OUT=${TMPDIR:-/tmp}/apfuse-kmod-write
mkdir -p "$OUT"

cp "$SRC" "$IMG"
# KEEP leaves the written image behind, for looking at what went wrong.
[[ -n ${KEEP:-} ]] || trap 'rm -f "$IMG"' EXIT
harness/linux/settle.sh "$IMG"

# What the volume held before, so that a checkpoint that loses something says
# so rather than merely passing a structural check.
harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$OUT/before.txt"
XID_BEFORE=$(python3 harness/oracle/xid.py "$IMG")

VM_TIMEOUT=6000 harness/linux/run.sh "
  set -e
  cd /mnt/share/kmod && { make >/tmp/build.log 2>&1 || { echo 'BUILD FAILED'; grep -E 'error' /tmp/build.log | head -10; exit 1; }; }
  # A run that stopped part way leaves a mount behind, and a module that is
  # in use cannot be replaced by the one just built.
  umount /mnt/k 2>/dev/null || true
  losetup -D 2>/dev/null || true
  rmmod apfs 2>/dev/null || true
  insmod ./apfs.ko
  cd /mnt/share
  LOOP=\$(losetup -f --show '/mnt/share/$REL')
  mkdir -p /mnt/k
  mount -t apfs -o rw,experiment \$LOOP /mnt/k
  mountpoint -q /mnt/k
  [ '$OPS' = none ] || { $OPS; }
  sync
  cd /; umount /mnt/k; losetup -d \$LOOP; rmmod apfs
  dmesg | grep -i 'apfs:' | tail -5 || true
" | sed 's/^/  /'

XID_AFTER=$(python3 harness/oracle/xid.py "$IMG")
if [[ $OPS == none ]]; then
    if [[ $XID_AFTER != "$XID_BEFORE" ]]; then
        echo "KMOD WRITE FAIL  a mount that changed nothing wrote checkpoint $XID_AFTER"
        exit 1
    fi
elif [[ $XID_AFTER == "$XID_BEFORE" ]]; then
    echo "KMOD WRITE FAIL  nothing was published: still on checkpoint $XID_BEFORE"
    exit 1
fi

# The tree itself, before macOS is asked. A driver can write a tree that
# answers every lookup and is still not sorted, and then a directory listing
# quietly misses whatever was filed before where the separators say to start.
if ! python3 harness/oracle/treecheck.py "$IMG" > "$OUT/tree.txt" 2>&1; then
    echo "KMOD WRITE FAIL  the tree is not a tree"
    head -12 "$OUT/tree.txt"
    exit 1
fi

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
# A warning is not a failure to fsck, but it is one here: it means a number
# this driver writes does not say what macOS computes from the same volume.
if grep -qE "^warning:" <<<"$CHECK"; then
    echo "KMOD WRITE FAIL  fsck_apfs disagrees with a number the driver wrote"
    grep -E "^warning:" <<<"$CHECK" | head -6
    exit 1
fi
if ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
    echo "KMOD WRITE FSCK FAIL"
    grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -40
    exit 1
fi

harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$OUT/after.txt"
if ! python3 harness/oracle/walkdiff.py "$OUT/before.txt" "$OUT/after.txt" \
        "$EXPECT" "$REMOVED" "$CHANGED" > "$OUT/verdict.txt"; then
    echo "KMOD WRITE FAIL  macOS does not see what was asked for"
    cat "$OUT/verdict.txt"
    exit 1
fi
if [[ -n $CONTENT ]]; then
    while read -r path want; do
        [[ -n $path ]] || continue
        got=$(awk -F'\t' -v p="$path" '$1 == p {print $12}' "$OUT/after.txt")
        if [[ $got != "$want" ]]; then
            echo "KMOD WRITE FAIL  macOS reads $path as $got, not $want"
            exit 1
        fi
    done <<<"$CONTENT"
fi

if [[ $OPS == none ]]; then
    echo "KMOD WRITE OK  nothing changed, nothing written, still on checkpoint $XID_AFTER"
else
    echo "KMOD WRITE OK  checkpoint $XID_BEFORE -> $XID_AFTER, fsck clean, $(cat "$OUT/tree.txt"), $(wc -l < "$OUT/after.txt" | tr -d ' ') entries"
fi
