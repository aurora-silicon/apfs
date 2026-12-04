#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Full volumes and volume quotas in KVM guests (enospc.py).
#
#   harness/kvm/enospc-suite.sh MODULE [CASE...]
#
# Each case runs in a guest of its own on a small fresh volume and fills it
# with data from four writers at once, with pages written through a
# mapping, with empty files and directories, or with large attributes; the
# quota case fills a 128 MiB container's volume given a 16 MiB quota (set
# by host.py quota). Accepted data must survive, deleted space must come
# back and fit again, and the image must pass apfsck and read back through
# the apfuse CLI as the module listed it.
#
# With no CASE, every case runs: data mmap meta xattr quota.
. "$(dirname "$0")/lib/suite.sh"
suite_init enospc "${1:-}"
shift
CASES=${*:-data mmap meta xattr quota}
QUOTA_BLOCKS=4096

body() {
    local case image args
    for case in $CASES; do
        args=()
        case $case in
        meta) image=$(new_image "$case" 16) ;;
        quota)
            image=$(new_image "$case" 128)
            python3 "$LIB/host.py" quota "$image" "$QUOTA_BLOCKS"
            args=("$QUOTA_BLOCKS")
            ;;
        *) image=$(new_image "$case" 32) ;;
        esac
        guest "$RUN/$case" --disk "apfs=$image" --file "$KVM/enospc.py:enospc.py" --timeout 900 -- \
            python3 enospc.py "$case" /dev/disk/apfs /mnt/apfs "${args[@]}"
        check_image "enospc-$case" "$image" --walk "$RUN/$case/walk" --expect "$RUN/$case/expect.jsonl"
        rm -f "$image"
    done
}
suite_run body
