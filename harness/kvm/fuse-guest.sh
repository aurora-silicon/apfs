#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The guest half of fuse-suite.sh: the volume on /dev/disk/fuse is written
# through apfuse-mount, the FUSE frontend of the same engine the module runs,
# with write_checks.py's workloads, then mounted again read-only through it
# and checked, and listed into out/fuse.walk for the host.
set -u
failed=0
mnt=/mnt/fuse
dev=/dev/disk/fuse
mkdir -p "$mnt" out

# Not clone, which FUSE has no request for, nor names, whose respelling a
# FUSE server never sees: to the kernel, a name that differs only in case
# resolves to the same inode, and renaming a file onto itself does nothing.
WORKLOADS="basic fallocate mmap openfiles"

fuse() {
    ./apfuse-mount "$dev" "$mnt" -o "$1" &
    for _ in $(seq 100); do
        mountpoint -q "$mnt" && return 0
        sleep 0.1
    done
    echo "FAIL apfuse-mount -o $1 did not mount"
    return 1
}

unfuse() {
    umount "$mnt" || { echo "FAIL unmount"; failed=1; }
    wait
}

fuse rw || exit 1
for w in $WORKLOADS; do
    python3 write_checks.py "$w" write "$mnt" || failed=1
done
python3 write_checks.py fsx write "$mnt" 3000 || failed=1
unfuse

fuse ro || exit 1
for w in $WORKLOADS fsx; do
    python3 write_checks.py "$w" verify "$mnt" || failed=1
done
python3 read_checks.py walk "$mnt" out/fuse.walk > /dev/null || failed=1
unfuse
tar cf /dev/disk/results out
exit $failed
