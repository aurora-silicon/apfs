#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Fault injection with device-mapper inside KVM guests (fault.py).
#
#   harness/kvm/fault-suite.sh MODULE [CASE...]
#
# A volume is filled once; each case then runs in a guest of its own on a
# copy of it, with the volume's device behind a device-mapper table that
# fails or changes reads or writes at chosen blocks: one file's data, the
# catalog's nodes (found by host.py targets), the checkpoint areas, all but
# the checkpoint areas, every write one second in two, and one byte of
# every read. A kernel warning or oops fails the case. Each copy must then
# pass apfsck, and the apfuse CLI must list it as the module did and find
# the files made durable before the faults.
#
# With no CASE, every case runs: data-read meta-read mount-read
# commit-write tree-write flaky-write corrupt-read.
. "$(dirname "$0")/lib/suite.sh"
suite_init fault "${1:-}"
shift
CASES=${*:-data-read meta-read mount-read commit-write tree-write flaky-write corrupt-read}
FILES=(--file "$KVM/fault.py:fault.py" --file "$KVM/read_checks.py:read_checks.py")

body() {
    local base case image
    base=$(new_image base 512)
    guest "$RUN/base" --disk "apfs=$base" "${FILES[@]}" -- \
        python3 fault.py populate /dev/disk/apfs /mnt/apfs
    python3 "$LIB/host.py" targets "$base" > "$RUN/targets.json"
    for case in $CASES; do
        image=$(snapshot "$base" "$case")
        guest "$RUN/$case" --disk "apfs=$image" "${FILES[@]}" \
            --file "$RUN/base/base.json:base.json" --file "$RUN/targets.json:targets.json" -- \
            python3 fault.py run "$case" /dev/disk/apfs /mnt/apfs base.json targets.json
        check_image "fault-$case" "$image" --walk "$RUN/$case/walk" --expect "$RUN/$case/expect.jsonl"
        rm -f "$image"
    done
}
suite_run body
