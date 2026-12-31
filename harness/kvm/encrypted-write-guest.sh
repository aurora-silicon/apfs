#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The guest half of encrypted-write-suite.sh. The module under test is
# loaded already. /dev/disk/vault is a copy of the encrypted fixture, whose
# FileVault volume, in slot 1, is protected by a passphrase alone.
#
# The vault is mounted for writing through mount.apfs and every workload
# below writes it; then it is mounted read-only and each one checks what it
# wrote was kept, and the volume is listed into out/vault.walk for the host
# to hold against the apfuse CLI, which decrypts on its own. Last, the
# snapshot one workload took is mounted and has to hold what it froze.
set -u
failed=0
mnt=/mnt/vault
dev=/dev/disk/vault
pass=uuid-fixture-pass
mkdir -p "$mnt" out
printf %s "$pass" > passphrase

WORKLOADS="basic fallocate clone mmap dirty openfiles names"

vault() {
    ./mount.apfs "$dev" "$mnt" -o "$1,volume=1" --passphrase-fd 3 3< passphrase
}

if ! vault rw,experiment; then
    echo "FAIL mount the vault for writing"
    exit 1
fi
for w in $WORKLOADS; do
    case $w in
    names) python3 write_checks.py names write "$mnt" folding || failed=1 ;;
    *) python3 write_checks.py "$w" write "$mnt" || failed=1 ;;
    esac
done
python3 write_checks.py fsx write "$mnt" 3000 || failed=1
python3 write_checks.py snapshot write "$mnt" || failed=1
umount "$mnt" || { echo "FAIL unmount the vault"; failed=1; }

# Read back cold: the module goes and comes back, so nothing is cached.
rmmod apfs && insmod /test-modules/apfs.ko || { echo "FAIL reload the module"; exit 1; }
if ! vault ro; then
    echo "FAIL mount the vault read-only"
    exit 1
fi
for w in $WORKLOADS fsx snapshot; do
    case $w in
    dirty) ;;
    names) python3 write_checks.py names verify "$mnt" folding || failed=1 ;;
    *) python3 write_checks.py "$w" verify "$mnt" || failed=1 ;;
    esac
done
python3 read_checks.py walk "$mnt" out/vault.walk > /dev/null || failed=1
umount "$mnt"

if vault ro,snapshot=frozen; then
    python3 write_checks.py snapshot frozen "$mnt" || failed=1
    umount "$mnt"
else
    echo "FAIL mount the snapshot of the vault"
    failed=1
fi
if ./mount.apfs "$dev" "$mnt" -o ro,volume=1,snapshot=frozen \
        --passphrase-fd 3 3< <(printf wrong) 2> /dev/null; then
    echo "FAIL the snapshot of the vault mounted with the wrong passphrase"
    umount "$mnt"
    failed=1
else
    echo "PASS the snapshot of the vault refuses the wrong passphrase"
fi
tar cf /dev/disk/results out
exit $failed
