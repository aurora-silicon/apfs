#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
set -euo pipefail
for mode in sensitive folding; do (
    src=${1:?directory of Linux-written snapshot fixtures}/$mode.img.gz
    work=$(mktemp -d)
    gzip -dc "$src" > "$work/image"
    mkdir "$work/m"
    dev=$(hdiutil attach -nomount -readonly -imagekey diskimage-class=CRawDiskImage "$work/image" |
          awk 'NR==1 {dev=$1} END{print dev}')
    [[ $dev =~ ^/dev/disk[0-9]+$ ]]
    mounted=false
    cleanup(){
        if $mounted; then sudo umount "$work/m"; fi
        hdiutil detach "$dev" >/dev/null
        rm -rf "$work"
    }
    trap cleanup EXIT
    sudo /sbin/fsck_apfs -n "/dev/r${dev#/dev/}" 2>&1 | tee "$work/fsck"
    grep -q 'appears to be OK' "$work/fsck"
    if grep -Eiq '^[[:space:]]*(warning|error):' "$work/fsck"; then exit 1; fi
    slice=$(diskutil apfs list -plist | python3 -c '
import plistlib,sys
store=sys.argv[1].split("/")[-1]
c,=[c for c in plistlib.loads(sys.stdin.buffer.read())["Containers"]
    if store in [p["DeviceIdentifier"] for p in c["PhysicalStores"]]]
v,=c["Volumes"]
print("/dev/"+v["DeviceIdentifier"])' "$dev")
    for view in first second live; do
        opts=(-o rdonly,owners,nobrowse)
        if [[ $view != live ]]; then opts+=(-s "$view"); fi
        sudo /sbin/mount_apfs "${opts[@]}" "$slice" "$work/m"
        mounted=true
        case "$view" in
          first) [[ $(cat "$work/m/snapshot-views/original") == first && ! -e $work/m/snapshot-views/moved ]];;
          second) [[ $(cat "$work/m/snapshot-views/moved") == second && ! -e $work/m/snapshot-views/original ]];;
          live) [[ $(cat "$work/m/snapshot-views/moved") == latest ]];;
        esac
        sudo umount "$work/m"; mounted=false
    done
    echo "macOS verified both snapshots and the live $mode volume"
); done
