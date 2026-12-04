#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Build the independent Linux APFS tools the harness checks images with:
# apfsprogs' mkapfs and apfsck, pinned, with harness/kvm/apfsprogs.patch.
#
# The patch makes apfsck read blocks with pread when a 4 KiB block does not
# start on a page boundary (16 KiB-page hosts), reserves free-queue and
# object-map table entries in pairs as Apple's 4 KiB and 16 KiB nodes do, and
# holds directory entry names as long as macOS makes them (255 UTF-16 code
# units, up to 765 bytes) rather than refusing those over 255 bytes.
#
# Prints the directory holding mkapfs and apfsck.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
COMMIT=b9c4cb404f88ffab6c4f260bbab29a8fb4784907
DIR=${APFS_KVM_CACHE:-$HOME/.cache/apfs-kvm}/apfsprogs-${COMMIT:0:12}-$(sha256sum "$HERE/apfsprogs.patch" | cut -c1-8)
if [ ! -x "$DIR/apfsck/apfsck" ] || [ ! -x "$DIR/mkapfs/mkapfs" ]; then
    rm -rf "$DIR.tmp"
    git clone -q https://github.com/linux-apfs/apfsprogs.git "$DIR.tmp"
    git -C "$DIR.tmp" checkout -q "$COMMIT"
    git -C "$DIR.tmp" apply "$HERE/apfsprogs.patch"
    for tool in mkapfs apfsck; do
        nice -n 19 make -s -C "$DIR.tmp/$tool" -j4 >/dev/null
    done
    rm -rf "$DIR"
    mv "$DIR.tmp" "$DIR"
fi
echo "$DIR"
