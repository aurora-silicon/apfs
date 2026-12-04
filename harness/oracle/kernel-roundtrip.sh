#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Create macOS-formatted input images or independently check Linux output.
set -euo pipefail
phase=${1:?create, check, check-metadata, check-zero, check-extents, check-acl, check-reservations, check-xattrs, check-directories, check-fixed, check-omap, benchmark-xattrs or benchmark-omap}
dir=${2:?image directory}
root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$dir"
case "$phase" in
    create|check) modes=(sensitive folding) ;;
    check-xattrs) modes=(kernel-xattrs-4096 kernel-xattrs-16384 fuse-xattrs-4096 fuse-xattrs-16384 kernel-compressed-xattrs fuse-compressed-xattrs kernel-capacity-xattrs fuse-capacity-xattrs) ;;
    check-reservations) modes=(kernel-reservations-4096 kernel-reservations-16384 fuse-reservations-4096 fuse-reservations-16384 kernel-compressed-refusal fuse-compressed-refusal) ;;
    check-zero) modes=(zero-4096 zero-16384) ;;
    check-metadata) modes=(raw sensitive folding catalog) ;;
    check-extents) modes=(xattr-seed kernel-extents-4096 kernel-extents-16384 fuse-extents-4096 fuse-extents-16384) ;;
    benchmark-xattrs|benchmark-omap) modes=(trial-1 trial-2 trial-3 trial-4) ;;
    check-omap) modes=(kernel-retired-4096 kernel-retired-16384 fuse-retired-4096 fuse-retired-16384 history oldest-first newest-first legacy-retired) ;;
    check-fixed) modes=(kernel-fixed-4096 kernel-fixed-16384 fuse-fixed-4096 fuse-fixed-16384) ;;
    check-directories) modes=(kernel-raw kernel-sensitive kernel-folding fuse-raw fuse-sensitive fuse-folding) ;;
    check-acl) modes=(acl-4096 acl-16384 acl-capacity-4096 acl-capacity-16384) ;;
    *) exit 2 ;;
esac
for mode in "${modes[@]}"; do (
    image=$dir/$mode.img
    scratch=
    if [[ $phase == benchmark-* ]]; then
        test -f "$dir/benchmark-seed.img"
        scratch=$(mktemp -d)
        image=$scratch/trial.img
        trap 'rm -f "$image"; rmdir "$scratch"' EXIT
        cp "$dir/benchmark-seed.img" "$image"
    fi
    if [[ $phase == create ]]; then
        test ! -e "$image"
        opts=
        if [[ $mode == sensitive ]]; then opts=-e; fi
        NEWFS_ARGS=$opts VOLNAME="Oracle-$mode" bash "$root/harness/oracle/mkimage.sh" "$image" 128
    fi
    attach=(-nomount -imagekey diskimage-class=CRawDiskImage)
    options=owners,nobrowse
    if [[ $phase != create && $phase != benchmark-* ]]; then attach+=(-readonly); options=rdonly,owners,nobrowse; fi
    dev=$(hdiutil attach "${attach[@]}" "$image" |
        awk 'NR == 1 { dev=$1 } END {print dev}')
    [[ $dev =~ ^/dev/disk[0-9]+$ ]]
    mnt=$(mktemp -d)
    mounted=false
    cleanup() {
        if $mounted; then sudo umount "$mnt"; fi
        hdiutil detach "$dev" >/dev/null
        rmdir "$mnt"
        if [[ -n $scratch ]]; then rm -f "$image"; rmdir "$scratch"; fi
    }
    trap cleanup EXIT
    log=$(mktemp)
    sudo /sbin/fsck_apfs -n "/dev/r${dev#/dev/}" 2>&1 | tee "$log"
    if grep -Eiq '^[[:space:]]*(warning|error):' "$log"; then
        rm -f "$log"
        echo "fsck_apfs reported a diagnostic for $mode" >&2
        exit 1
    fi
    rm -f "$log"
    slice=$(diskutil apfs list -plist | python3 -c '
import plistlib, sys
store = sys.argv[1].split("/")[-1]
c, = [c for c in plistlib.loads(sys.stdin.buffer.read())["Containers"]
      if store in [p["DeviceIdentifier"] for p in c["PhysicalStores"]]]
v, = c["Volumes"]
print("/dev/" + v["DeviceIdentifier"])' "$dev")
    sudo /sbin/mount_apfs -o "$options" "$slice" "$mnt"
    mounted=true
    if [[ $phase == benchmark-xattrs ]]; then
        sudo python3 "$root/harness/bench/xattr-replace.py" "$mnt"
        exit 0
    fi
    if [[ $phase == benchmark-omap ]]; then
        sudo python3 "$root/harness/linux/fixed-node-growth.py" retire "$mnt"
        sudo python3 "$root/harness/linux/fixed-node-growth.py" verify-retired "$mnt"
        exit 0
    fi
    if [[ $phase == check-omap ]]; then
        count=3200
        case "$mode" in history|oldest-first|newest-first) count=320 ;; esac
        sudo python3 "$root/harness/linux/fixed-node-growth.py" verify-retired "$mnt" --count "$count"
        if [[ $mode == history ]]; then
            for view in before after; do
                sudo umount "$mnt"; mounted=false
                sudo /sbin/mount_apfs -s "$view" -o "$options" "$slice" "$mnt"; mounted=true
                action=verify-retired
                if [[ $view == before ]]; then action=verify; fi
                sudo python3 "$root/harness/linux/fixed-node-growth.py" "$action" "$mnt" --count "$count"
            done
        else
            python3 "$root/harness/oracle/fixed-tables.py" --unique-versions "$image"
        fi
        exit 0
    fi
    if [[ $phase == check-fixed ]]; then
        python3 "$root/harness/oracle/fixed-tables.py" --expect-split "$image"
        sudo python3 "$root/harness/linux/fixed-node-growth.py" verify "$mnt"
        exit 0
    fi
    if [[ $phase == check-directories ]]; then
        sudo python3 "$root/harness/linux/directory-removal.py" verify "$mnt"
        exit 0
    fi
    if [[ $phase == check-acl ]]; then
        action=verify-storage
        if [[ $mode == acl-capacity-* ]]; then action=verify-pressure; fi
        sudo python3 "$root/harness/linux/posix_acl.py" "$action" "$mnt"
        exit 0
    fi
    if [[ $phase == check-extents ]]; then
        if [[ $mode == xattr-seed ]]; then
            binary=$(mktemp)
            trap 'rm -f "$binary"; cleanup' EXIT
            cc -O2 "$root/harness/bench/xattr-lookup.c" -o "$binary"
            for pass in {1..12}; do
                for operation in size value; do
                    printf 'macOS %s %s ' "$operation" "$pass"
                    "$binary" "$mnt/victim" "$operation"
                done
            done
        else
            sudo python3 "$root/harness/linux/extent-release.py" verify "$mnt"
        fi
        exit 0
    fi
    if [[ $phase == check-xattrs ]]; then
        action=verify
        case "$mode" in
            *-compressed-xattrs) action=verify-compressed ;;
            *-capacity-xattrs) action=verify-capacity ;;
        esac
        sudo python3 "$root/harness/linux/xattr-conditions.py" "$action" "$mnt"
        exit 0
    fi
    if [[ $phase == check-reservations ]]; then
        action=verify
        if [[ $mode == *-compressed-refusal ]]; then action=verify-compressed; fi
        sudo python3 "$root/harness/linux/reservation-release.py" "$action" "$mnt"
        exit 0
    fi
    if [[ $phase == check-zero ]]; then
        sudo python3 "$root/harness/linux/zero-range.py" verify "$mnt"
        exit 0
    fi
    if [[ $phase == check-metadata ]]; then
        if [[ $mode == catalog ]]; then
            sudo python3 "$root/harness/linux/catalog-ids.py" verify "$mnt"
        else
            sudo python3 "$root/harness/linux/name-layout.py" verify "$mode" "$mnt"
            sudo python3 "$root/harness/linux/long-names.py" verify "$mode" "$mnt"
            sudo python3 "$root/harness/linux/symlink-targets.py" verify "$mnt"
            sudo python3 "$root/harness/linux/xattr-streams.py" verify-replaced "$mnt"
        fi
        exit 0
    fi
    action=verify
    if [[ $phase == create ]]; then action=seed; fi
    sudo env FSCMP="${FSCMP:-fscmp}" python3 "$root/harness/oracle/kernel-roundtrip.py" "$action" "$mnt" "$mode"
    if [[ $phase == create && $mode == sensitive ]]; then
        sudo python3 "$root/harness/oracle/kernel-roundtrip.py" benchmark "$mnt" "$mode"
        sudo python3 "$root/harness/bench/rmdir.py" "$mnt"
    fi
); done
