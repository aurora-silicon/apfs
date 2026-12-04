#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The guest half of encrypted-suite.sh. The module under test is loaded
# already; the disks are /dev/disk/mixed, the fixture, and /dev/disk/filled,
# the copy encrypted-populate.sh filled. expected/DISK-SLOT is the apfuse
# CLI's listing of each volume, and mount.apfs the module's mount helper.
set -u
failed=0
mnt=/mnt/apfs
pass=uuid-fixture-pass
mkdir -p "$mnt" out

check() {
    python3 read_checks.py "$@" || failed=1
}

for disk in mixed filled; do
    check unlock "/dev/disk/$disk" volume=1 "$pass" "vault-marker:encrypted fixture"
done

# Every volume through mount.apfs, which hands the passphrase to the kernel
# as a file descriptor; the plain volumes beside the vault ignore it.
printf %s "$pass" > passphrase
for disk in mixed filled; do
    for slot in 0 1 2; do
        label=$disk-$slot
        if ! ./mount.apfs "/dev/disk/$disk" "$mnt" -o "ro,volume=$slot" \
                --passphrase-fd 3 3< passphrase; then
            echo "FAIL mount $label"
            failed=1
            continue
        fi
        check walk "$mnt" "out/$label.walk"
        check compare "expected/$label" "out/$label.walk"
        if [ "$slot" = 1 ]; then
            check contents "$mnt"
            check parallel "$mnt"
        fi
        if [ "$label" = filled-1 ]; then
            check ranges "$mnt/fv/sparse.bin" 0-65536 10485760-10551296
        fi
        umount "$mnt"
    done
done

# Nothing of the mounts is left behind: the module goes, keys and all.
rmmod apfs || failed=1
exit $failed
