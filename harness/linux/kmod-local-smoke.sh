#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Run as root with apfs.ko already loaded. All writes go to fresh image files.
set -euo pipefail
if [[ ${1:-} != --private ]]; then
    exec unshare --mount --propagation private -- "$0" --private
fi
test "$(id -u)" = 0
test -d /sys/module/apfs
harness=$(dirname "$(realpath "$0")")
scratch=$(mktemp -d)
mnt=$scratch/mnt
other=$scratch/other
mkdir "$mnt" "$other"
loop=
cleanup() {
    local rc=$?
    if mountpoint -q "$other"; then umount "$other" || rc=1; fi
    if mountpoint -q "$mnt"; then umount "$mnt" || rc=1; fi
    if [[ -n $loop ]]; then losetup -d "$loop" || rc=1; fi
    if (( rc == 0 )); then rm -r "$scratch"; else echo "Images retained in $scratch" >&2; fi
    exit "$rc"
}
trap cleanup EXIT
for mode in sensitive folding; do
    img=$scratch/$mode.img
    truncate -s 64M "$img"
    args=()
    if [[ $mode == sensitive ]]; then args=(-s); fi
    "${MKAPFS:-mkapfs}" "${args[@]}" "$img"
    loop=$(losetup --find --show "$img")
    mount -i -t apfs -o ro "$loop" "$mnt"
    if [[ -n ${APFUSE_CLI:-} ]]; then
        # Even a read-only kernel mount holds the block device. A CLI writer
        # must fail at open, before it can start a container transaction.
        if LC_ALL=C "$APFUSE_CLI" commit "$loop" 2>"$scratch/open.err"; then exit 1; fi
        grep -q 'Device or resource busy' "$scratch/open.err"
    fi
    if mount -i -t apfs -o ro,volume=1 "$loop" "$other"; then exit 1; fi
    if mount -i -o remount,rw "$mnt"; then exit 1; fi
    umount "$mnt"
    mount -i -t apfs -o rw,experiment "$loop" "$mnt"
    "$harness/name-cache-test.sh" "$mnt" "$mode"
    python3 "$harness/writeback-race.py" write "$mnt"
    for i in $(seq 40); do
        echo "$i" > "$mnt/round"
        sync "$mnt"
    done
    umount "$mnt"
    mount -i -t apfs -o ro "$loop" "$mnt"
    test "$(cat "$mnt/round")" = 40
    python3 "$harness/writeback-race.py" verify "$mnt"
    umount "$mnt"
    losetup -d "$loop"
    loop=
    echo "Passed $mode image"
done
