#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Crash consistency in KVM guests (crash.py).
#
#   harness/kvm/crash-suite.sh MODULE [--trials N] [--seed S] [--max-delay SECONDS]
#
# Each trial runs a seeded workload on a copy of a fresh volume and kills the
# guest at a moment drawn from the same seed, up to --max-delay seconds into
# the workload: the guest stops dead, keeping only what its writes reached.
# The killed image must pass `apfsck -uw` as it is (-c would only say what
# is known, that it was not unmounted); a fresh guest then mounts it and
# checks it against the workload's journal of what it made durable, writes
# a little more and unmounts. The image must then pass `apfsck -cuw`, and
# the apfuse CLI must list it as the module did and find every file the
# journal fixes with exactly its contents.
#
# Trial T uses seed S*1000+T, so `--seed S --trials N` reproduces a run and
# a failing trial names its seed. Defaults: 30 trials, seed 1, 8 seconds.
. "$(dirname "$0")/lib/suite.sh"
suite_init crash "${1:-}"
shift
TRIALS=30 SEED=1 MAX_DELAY=8
while [ $# -gt 0 ]; do
    case $1 in
    --trials) TRIALS=$2 ;;
    --seed) SEED=$2 ;;
    --max-delay) MAX_DELAY=$2 ;;
    *) echo "crash-suite: unknown option $1" >&2; exit 2 ;;
    esac
    shift 2
done

body() {
    local base trial seed delay image journal out
    base=$(new_image base 512)
    for trial in $(seq 1 "$TRIALS"); do
        seed=$((SEED * 1000 + trial))
        delay=$(python3 -c "import random; print(f'{random.Random($seed).uniform(0.2, $MAX_DELAY):.2f}')")
        image=$(snapshot "$base" "trial-$trial")
        journal=$IMAGES/journal-$trial.img
        out=$RUN/trial-$trial
        truncate -s 64M "$journal"
        echo "trial $trial: seed $seed, killed ${delay}s into the workload"
        guest "$out" --disk "apfs=$image" --disk "journal=$journal" \
            --file "$KVM/crash.py:crash.py" --timeout 600 \
            --kill-after "$delay" --kill-on WORKLOAD_START -- \
            python3 crash.py workload /dev/disk/apfs /mnt/apfs /dev/disk/journal "$seed"
        python3 "$LIB/host.py" fsck "crash-$trial" "$image" --crashed
        guest "$out" --disk "apfs=$image" --disk "journal=$journal:ro" \
            --file "$KVM/crash.py:crash.py" --timeout 600 -- \
            python3 crash.py verify /dev/disk/apfs /mnt/apfs /dev/disk/journal "$seed"
        check_image "crash-$trial" "$image" --walk "$out/walk" --expect "$out/expect.jsonl"
        rm -f "$image" "$journal"
    done
}
suite_run body
