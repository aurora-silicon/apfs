#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Namespace and metadata semantics in a KVM guest (namespace.py).
#
#   harness/kvm/namespace-suite.sh MODULE
#
# The tests run on three volumes, one for each way APFS compares names:
# case-insensitive (ci), case-sensitive but normalisation-insensitive (cs)
# and byte-exact (bx). Each image is then checked with apfsck, and the
# apfuse CLI must list it as the module did and hold what the tests expect.
#
# Then a file open after its last name is gone, across a crash: a guest is
# killed while it holds the file, a fresh guest mounts the image, and the
# file must have been reaped, its space returned and its inode gone.
. "$(dirname "$0")/lib/suite.sh"
suite_init namespace "${1:-}"
FILES=(--file "$KVM/namespace.py:namespace.py" --file "$KVM/read_checks.py:read_checks.py")

body() {
    new_image ci 1024 >/dev/null
    new_image cs 512 -s >/dev/null
    new_image bx 512 -s -z >/dev/null
    guest "$RUN/out" --disk "ci=$IMAGES/ci.img" --disk "cs=$IMAGES/cs.img" \
        --disk "bx=$IMAGES/bx.img" "${FILES[@]}" --timeout 1800 -- \
        'for k in ci cs bx; do python3 namespace.py run /dev/disk/$k /mnt/$k $k; done'
    for k in ci cs bx; do
        check_image "ns-$k" "$IMAGES/$k.img" --walk "$RUN/out/walk-$k" \
            --expect "$RUN/out/expect-$k.jsonl"
    done

    local orphan free ino
    orphan=$(new_image orphan 512)
    guest "$RUN/orphan" --disk "orphan=$orphan" "${FILES[@]}" --timeout 120 \
        --kill-after 0.5 --kill-on ORPHAN_READY -- \
        python3 namespace.py orphan-prepare /dev/disk/orphan /mnt/orphan
    free=$(sed -n 's/^ORPHAN_FREE //p' "$RUN/console-$GUESTS.log")
    ino=$(sed -n 's/^ORPHAN_INO //p' "$RUN/console-$GUESTS.log")
    [ -n "$free" ] && [ -n "$ino" ] || { echo "FAIL ns/orphan-prepare the guest said nothing"; return; }
    python3 "$LIB/host.py" fsck orphan "$orphan" --crashed
    guest "$RUN/orphan" --disk "orphan=$orphan" "${FILES[@]}" --timeout 300 -- \
        python3 namespace.py orphan-check /dev/disk/orphan /mnt/orphan "$free"
    check_image orphan "$orphan"
    if "$APFUSE" dump "$orphan" | grep -q "^  inode $ino "; then
        echo "FAIL ns/orphan-reaped inode $ino is still on the volume"
    else
        echo "PASS ns/orphan-reaped inode $ino is not on the volume"
    fi
}
suite_run body
