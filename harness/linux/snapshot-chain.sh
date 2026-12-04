#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# A chain of snapshots with real work between them, then taken apart in a
# given order — checking after every step that each snapshot still reads as it
# did when it was taken, that the live volume has not moved, and that macOS
# still calls the result a filesystem.
#
# Snapshots hold their extent counts as a chain: the oldest outright, each
# later one as what changed since the one before. Letting one go joins its link
# to the next, and this is what says the join was right.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
A=./target/release/apfuse
SEEDS=${SEEDS:-"1 2"}
OPS=${OPS:-400}
ORDER=${ORDER:-"v2 v1 v3"}
IMG=$ROOT/snapchain.img
REL=${IMG#"$ROOT"/}

rm -f "$IMG"
VOLNAME=snapchain bash harness/oracle/mkimage.sh "$IMG" 512 >/dev/null

WORK=$(mktemp -d)
trap 'rm -rf "$WORK"; rm -f "$IMG"' EXIT

round() {
    local tag=$1 base=$2
    harness/linux/run.sh "
      set -e
      mkdir -p /mnt/apfs /var/tmp/$tag
      ./target-linux/release/apfuse-mount '$REL' /mnt/apfs &
      for i in \$(seq 100); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
      mountpoint -q /mnt/apfs
      for seed in $SEEDS; do
        python3 harness/linux/differential.py /mnt/apfs/run\$seed /var/tmp/$tag/run\$seed \$((seed + $base)) $OPS >/dev/null
      done
      umount /mnt/apfs
      wait
    " >/dev/null
}

check() {
    local what=$1
    local dev
    dev=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
    local out
    out=$(sudo fsck_apfs -n "${dev/disk/rdisk}" 2>&1 || true)
    hdiutil detach "$dev" -force >/dev/null 2>&1 || true
    if ! grep -qE "The container .* appears to be OK" <<<"$out"; then
        echo "SNAPSHOT CHAIN FSCK FAIL after $what"
        grep -vE '^\*\* Checking|^   Checking' <<<"$out" | head -20
        exit 1
    fi
}

# Build the chain, keeping what each snapshot froze.
for n in 1 2 3; do
    round "chain$n" $((n * 100))
    "$A" snapshot create "v$n" "$IMG" >/dev/null
    APFUSE_SNAPSHOT=v$n harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$WORK/v$n"
    echo "  v$n froze $(wc -l < "$WORK/v$n" | tr -d ' ') entries"
done
round "chain-tail" 900
check "the chain was built"
harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$WORK/live"

left="v1 v2 v3"
for gone in $ORDER; do
    "$A" snapshot delete "$gone" "$IMG" >/dev/null
    left=$(echo "$left" | tr ' ' '\n' | grep -v "^$gone$" | tr '\n' ' ')
    check "deleting $gone"
    harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$WORK/live-now"
    if ! diff -q "$WORK/live" "$WORK/live-now" >/dev/null; then
        echo "DELETING $gone CHANGED THE LIVE VOLUME"
        diff -u "$WORK/live" "$WORK/live-now" | head -30
        exit 1
    fi
    for v in $left; do
        APFUSE_SNAPSHOT=$v harness/oracle/macos-walk.sh "$IMG" --as-mounted | LC_ALL=C sort > "$WORK/now"
        if ! diff -q "$WORK/$v" "$WORK/now" >/dev/null; then
            echo "DELETING $gone MOVED WHAT $v FROZE"
            diff -u "$WORK/$v" "$WORK/now" | head -30
            exit 1
        fi
    done
    echo "  let $gone go; $(echo $left | wc -w | tr -d ' ') snapshots still read as they were"
done
echo "SNAPSHOT CHAIN OK  three snapshots over $(wc -l < "$WORK/live" | tr -d ' ') entries, deleted as $ORDER, fsck clean throughout"
