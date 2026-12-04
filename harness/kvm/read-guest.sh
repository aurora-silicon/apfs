#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The guest half of read-suite.sh. The module under test is loaded already;
# old-apfs.ko is the C module it replaced.
#
# Each line of ./manifest is LABEL DISK OPTIONS CHECKS: a mount of
# /dev/disk/DISK with OPTIONS (- for none) and the checks that apply to it.
# `walk` lists the volume the way harness/linux/walk.py does, compares it
# with expected/LABEL when the apfuse CLI could list it on the host, and
# lists every file's data layout; `old` repeats both through the C module
# and compares them; `bench` reads the volume through both modules for
# speed; `sealed` reads the files sealed-reference names, and `sealed:PATH`
# expects PATH to have been changed. The rest are read_checks.py's own.
# ./mount-rules holds DISK RULE... lines for its mount check.
set -u
failed=0
mnt=/mnt/apfs
mkdir -p "$mnt" out

check() {
    python3 read_checks.py "$@" || failed=1
}

same() {
    if cmp -s "$1" "$2"; then
        echo "PASS same $3"
    else
        echo "FAIL same $3"
        diff "$1" "$2" | head -20
        failed=1
    fi
}

mounted() {
    local opts=$2
    [ "$opts" = - ] && opts=
    if ! mount -t apfs -o "ro${opts:+,$opts}" "/dev/disk/$1" "$mnt"; then
        echo "FAIL mount $1 $opts"
        failed=1
        return 1
    fi
}

load() {
    rmmod apfs
    insmod "$1"
}

has() {
    [[ ,$1, == *,$2,* ]]
}

while read -r label disk opts checks; do
    mounted "$disk" "$opts" || continue
    for c in ${checks//,/ }; do
        case $c in
        walk)
            check walk "$mnt" "out/$label.walk"
            [ -e "expected/$label" ] &&
                check compare "expected/$label" "out/$label.walk"
            check layout "$mnt" "out/$label.layout"
            ;;
        names:*) check names "$mnt" "${c#names:}" ;;
        readdir) check readdir "$mnt/big" 3000 ;;
        sparse) check sparse "$mnt/sparse.bin" ;;
        contents) check contents "$mnt" ;;
        parallel) check parallel "$mnt" ;;
        compressed) check compressed "$mnt/kernel-roundtrip/compressed" ;;
        sealed) check sealed "$mnt" sealed-reference ;;
        sealed:*) check sealed "$mnt" sealed-reference "${c#sealed:}" ;;
        esac
    done
    umount "$mnt"
done < manifest

while read -r disk rules; do
    check mount "/dev/disk/$disk" $rules
done < mount-rules

load old-apfs.ko
while read -r label disk opts checks; do
    has "$checks" old || continue
    mounted "$disk" "$opts" || continue
    check walk "$mnt" "out/$label.old.walk"
    check layout "$mnt" "out/$label.old.layout"
    umount "$mnt"
    same "out/$label.old.walk" "out/$label.walk" "$label: module and C module"
    same "out/$label.old.layout" "out/$label.layout" "$label: layout, module and C module"
done < manifest

# Rounds alternate between the modules, so that whatever else the host is
# doing weighs on both alike.
while read -r label disk opts checks; do
    has "$checks" bench || continue
    for round in 1 2 3; do
        for module in old-apfs.ko /test-modules/apfs.ko; do
            load "$module"
            check bench "/dev/disk/$disk" "$label $(basename "$module" .ko)"
        done
    done
done < manifest

exit $failed
