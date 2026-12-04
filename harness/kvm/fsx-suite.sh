#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Randomised file data integrity, fsx-style, in a KVM guest (fsx.py).
#
#   harness/kvm/fsx-suite.sh MODULE [--seeds FIRST-LAST] [--ops N] [--procs P]
#   harness/kvm/fsx-suite.sh MODULE --replay LOG
#
# One process per seed on a file of its own with remounts, then P processes
# on files of their own, then P on one shared file; every file is compared
# with its model after a last remount, the image is checked with apfsck and
# the apfuse CLI reads every file back to the contents the models expect.
# A failing run leaves its operation log under the results directory, and
# --replay applies that log again on a fresh volume.
#
# Defaults: seeds 1-8, 10000 operations each, 4 processes.
. "$(dirname "$0")/lib/suite.sh"
suite_init fsx "${1:-}"
shift
SEEDS=1-8 OPS=10000 PROCS=4 REPLAY=
while [ $# -gt 0 ]; do
    case $1 in
    --seeds) SEEDS=$2 ;;
    --ops) OPS=$2 ;;
    --procs) PROCS=$2 ;;
    --replay) REPLAY=$(realpath "$2") ;;
    *) echo "fsx-suite: unknown option $1" >&2; exit 2 ;;
    esac
    shift 2
done

body() {
    local image
    image=$(new_image fsx 1024)
    if [ -n "$REPLAY" ]; then
        guest "$RUN/out" --disk "apfs=$image" --file "$KVM/fsx.py:fsx.py" \
            --file "$REPLAY:replay.log" --timeout 1800 -- \
            python3 fsx.py replay /dev/disk/apfs /mnt/apfs replay.log
        check_image fsx "$image"
        return
    fi
    guest "$RUN/out" --disk "apfs=$image" --file "$KVM/fsx.py:fsx.py" --timeout 3600 -- \
        python3 fsx.py suite /dev/disk/apfs /mnt/apfs --seeds "$SEEDS" --ops "$OPS" \
        --procs "$PROCS"
    check_image fsx "$image" --walk "$RUN/out/walk" --expect "$RUN/out/expect.jsonl"
}
suite_run body
