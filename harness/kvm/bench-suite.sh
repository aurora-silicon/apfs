#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Write-path benchmarks in KVM guests (bench.py). Not pass/fail: the numbers
# are for comparing modules, and only the image checks after each run can
# fail.
#
#   harness/kvm/bench-suite.sh MODULE [--runs N]
#
#   APFS_BENCH_TMPFS  where the tmpfs-backed images go   default: /dev/shm
#
# Each run times every workload on a fresh 2 GiB sparse volume, once with
# the image on the host's disk and once in tmpfs, and the summary is the
# median of the runs (default 3), printed as a table and as JSON, and kept
# in bench.txt beside the results. The disks use QEMU's writeback cache, so
# a guest's flush reaches the host's disk: on the disk-backed image an
# fsync costs what the disk takes, on the tmpfs-backed one only what the
# module and the guest's block layer take.
. "$(dirname "$0")/lib/suite.sh"
suite_init bench "${1:-}"
shift
RUNS=3
while [ $# -gt 0 ]; do
    case $1 in
    --runs) RUNS=$2 ;;
    *) echo "bench-suite: unknown option $1" >&2; exit 2 ;;
    esac
    shift 2
done
SHM=$(mktemp -d "${APFS_BENCH_TMPFS:-/dev/shm}/apfs-kvm-bench.XXXXXX")
trap 'rm -rf "$SHM"; [ -n "${APFS_KVM_KEEP:-}" ] || rm -rf "$IMAGES"' EXIT

body() {
    local run backing image
    for run in $(seq 1 "$RUNS"); do
        for backing in disk tmpfs; do
            if [ $backing = disk ]; then
                image=$(new_image "bench-$run" 2048)
            else
                image=$(IMAGES=$SHM new_image "bench-$run" 2048)
            fi
            guest "$RUN/$backing-$run" --disk "apfs=$image" --cache writeback \
                --file "$KVM/bench.py:bench.py" --timeout 1800 -- \
                python3 bench.py run /dev/disk/apfs /mnt/apfs "$backing"
            check_image "bench-$backing-$run" "$image" --walk "$RUN/$backing-$run/walk"
            rm -f "$image"
        done
    done
}
status=0
suite_run body || status=$?
python3 "$KVM/bench.py" summary "$RUN/results.txt" | tee "$RUN/bench.txt"
exit $status
