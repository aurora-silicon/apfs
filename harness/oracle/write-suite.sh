#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Exercise every write operation, then let macOS judge the result: fsck_apfs
# checks the structure and mount_apfs checks that the bytes read back.
set -euo pipefail
cd "$(dirname "$0")/../.."
A=./target/release/apfuse
IMG=${1:-/tmp/suite.img}

rm -f "$IMG"
VOLNAME=suite bash harness/oracle/mkimage.sh "$IMG" 64 >/dev/null

run() { echo "+ $*" >&2; "$@" >/dev/null; }

run $A mkdir 0755 d "$IMG"
run $A create 0644 d/small "$IMG"
printf 'hello world' | $A write 0 d/small "$IMG" >/dev/null

# Sequential append should leave one extent.
run $A create 0644 d/seq "$IMG"
for i in 0 1 2 3; do
    head -c 4096 /dev/zero | tr '\0' "$(printf '\\x%02x' $((65+i)))" \
        | $A write $((i*4096)) d/seq "$IMG" >/dev/null
done

# Overwrite in the middle of a run.
head -c 4096 /dev/zero | tr '\0' 'Z' | $A write 4096 d/seq "$IMG" >/dev/null

# Unaligned write across a block boundary.
run $A create 0644 d/edge "$IMG"
head -c 8192 /dev/zero | tr '\0' 'Q' | $A write 100 d/edge "$IMG" >/dev/null

# Sparse: write far past the end.
run $A create 0644 d/sparse "$IMG"
printf 'tail' | $A write 1048576 d/sparse "$IMG" >/dev/null

# Offsets past four gigabytes, where every length in the extent records stops
# fitting in thirty-two bits.
run $A create 0644 d/vast "$IMG"
for off in 4294967296 8589934592 68719476736 1099511627776; do
    printf 'marker at %s' "$off" | $A write "$off" d/vast "$IMG" >/dev/null
done
run $A truncate 2199023255552 d/vast "$IMG"

# Truncate down, then back up.
run $A truncate 100 d/seq "$IMG"
run $A truncate 20000 d/seq "$IMG"

# Names.
run $A symlink ../d/small d/link "$IMG"
run $A ln d/small d/small2 "$IMG"
run $A mv d/edge d/edge2 "$IMG"
run $A mkdir 0700 d/sub "$IMG"
run $A mv d/edge2 d/sub/edge "$IMG"

# Attributes.
printf 'attrvalue' | $A setxattr user.test d/small "$IMG" >/dev/null
head -c 8000 /dev/zero | tr '\0' 'X' | $A setxattr user.big d/small "$IMG" >/dev/null
run $A chmod 0600 d/small "$IMG"

# Removals.
run $A create 0644 d/doomed "$IMG"
printf 'bye' | $A write 0 d/doomed "$IMG" >/dev/null
run $A rm d/doomed "$IMG"
run $A rmxattr user.big d/small "$IMG"

echo "$IMG"
