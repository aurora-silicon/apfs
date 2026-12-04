#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# macOS creates a committed image with unlinked open inodes, or checks a Linux result.
set -euo pipefail
phase=${1:?create, check, recover, or bench}
dir=${2:?image directory}
root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$dir"
for mode in sensitive folding; do (
    mnt=$(mktemp -d)
    image=$dir/$mode.img
    opts=(-nomount -imagekey diskimage-class=CRawDiskImage)
    if [[ $phase == create ]]; then
        args=
        if [[ $mode == sensitive ]]; then args=-e; fi
        NEWFS_ARGS=$args VOLNAME="Orphans-$mode" bash "$root/harness/oracle/mkimage.sh" "$image" 64
    elif [[ $phase == check ]]; then
        opts+=(-readonly)
    elif [[ $phase != recover && $phase != bench ]]; then exit 2; fi
    dev=$(hdiutil attach "${opts[@]}" "$image" | awk 'NR==1 {dev=$1} END{print dev}')
    [[ $dev =~ ^/dev/disk[0-9]+$ ]]
    mounted=false
    cleanup() {
        if $mounted; then sudo umount "$mnt"; fi
        hdiutil detach "$dev" >/dev/null
        rmdir "$mnt"
    }
    trap cleanup EXIT
    slice=$(diskutil apfs list -plist | python3 -c '
import plistlib,sys
store=sys.argv[1].split("/")[-1]
c,=[c for c in plistlib.loads(sys.stdin.buffer.read())["Containers"]
    if store in [p["DeviceIdentifier"] for p in c["PhysicalStores"]]]
v,=c["Volumes"]
print("/dev/"+v["DeviceIdentifier"])' "$dev")
    check_volume() {
        sudo /sbin/fsck_apfs -n "/dev/r${dev#/dev/}" 2>&1 | tee "$dir/$mode-$1.fsck"
        grep -q 'appears to be OK' "$dir/$mode-$1.fsck"
        if grep -Eiq '^[[:space:]]*(warning|error):' "$dir/$mode-$1.fsck"; then return 1; fi
    }
    if [[ $phase == create ]]; then
        sudo /sbin/mount_apfs -o owners,nobrowse "$slice" "$mnt"
        mounted=true
        sudo python3 "$root/harness/oracle/orphan-snapshot.py" capture "$mnt" "$image" "$dir/$mode-checkpoint.img"
    else
        check_volume before
        mount_opts=rdonly,owners,nobrowse
        if [[ $phase != check ]]; then mount_opts=owners,nobrowse; fi
        sudo /sbin/mount_apfs -o "$mount_opts" "$slice" "$mnt"
        mounted=true
        sudo python3 "$root/harness/oracle/orphan-snapshot.py" verify "$mnt" "${3:-orphan-test}"
        if [[ $phase == bench ]]; then
            sudo python3 "$root/harness/bench/open-unlink.py" "$mnt"
        fi
        if [[ $phase != check ]]; then
            sudo umount "$mnt"
            mounted=false
            check_volume after
        fi
    fi
    echo "$phase $mode passed"
); done
