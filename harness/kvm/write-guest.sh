#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The guest half of write-suite.sh. The module under test is loaded already.
#
# Each line of ./manifest is NAME|WRITE|VERIFY. /dev/disk/NAME is mounted
# for writing and WRITE runs against the mount; the volume is unmounted and
# mounted read-only, VERIFY runs against that, and the volume is listed into
# out/NAME.walk for the host to hold against the apfuse CLI. In the steps, @
# stands for the mount point and ^ for the device; a WRITE that names the
# device mounts it itself. The listings go back to the host as a tar on
# /dev/disk/results.
set -u
failed=0
mnt=/mnt/w
mkdir -p "$mnt" out

step() {
    local cmd=${1//@/$mnt}
    eval "${cmd//^/$2}" || failed=1
}

while IFS='|' read -r name write verify; do
    [ -n "$name" ] || continue
    dev=/dev/disk/$name
    echo "--- $name"
    if [[ $write == *^* ]]; then
        step "$write" "$dev"
    elif ! mount -t apfs -o rw,experiment "$dev" "$mnt"; then
        echo "FAIL mount $name for writing"
        failed=1
        continue
    else
        step "$write" "$dev"
        if ! umount "$mnt"; then
            echo "FAIL unmount $name"
            failed=1
            continue
        fi
    fi
    if ! mount -t apfs -o ro "$dev" "$mnt"; then
        echo "FAIL mount $name read-only"
        failed=1
        continue
    fi
    [ "$verify" = - ] || step "$verify" "$dev"
    python3 read_checks.py walk "$mnt" "out/$name.walk" > /dev/null || failed=1
    umount "$mnt"
done < manifest

tar cf /dev/disk/results out
exit $failed
