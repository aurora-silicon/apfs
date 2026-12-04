#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Run every workload through both implementations and print the ratio.
#
#   run.sh <device> <mountpoint> [--cold] [--iterations N]
#
# Warm runs compare CPU cost with everything cached. Cold runs purge the page
# cache first and point the driver at the raw device, so neither side is served
# from memory.
set -euo pipefail

DEV=${1:?usage: run.sh <device> <mountpoint> [--cold]}
MNT=${2:?usage: run.sh <device> <mountpoint> [--cold]}
shift 2
COLD=0; ITERS=1
while [[ $# -gt 0 ]]; do
    case $1 in
        --cold) COLD=1 ;;
        --iterations) ITERS=$2; shift ;;
    esac
    shift
done

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
APFUSE=$ROOT/target/release/apfuse

printf '%-12s %14s %14s %10s\n' workload macos apfuse ratio
for w in walk lookup readdir readseq readrandom readall; do
    case $w in
        lookup|readdir) n=$((ITERS * 200)) ;;
        readrandom)     n=$((ITERS * 2000)) ;;
        *)              n=$ITERS ;;
    esac

    ((COLD)) && sudo purge
    m=$(sudo "$ROOT/harness/bench/native_bench" "$MNT" "$w" "$n" 2>/dev/null | cut -f6)

    # `purge` empties the unified buffer cache, which backs both the mounted
    # volume and reads of the device, so neither side keeps an advantage.
    ((COLD)) && sudo purge
    a=$(sudo "$APFUSE" bench "--iterations=$n" "$w" "$DEV" 2>/dev/null | cut -f6)

    if [[ -n $m && -n $a && $m != 0 ]]; then
        printf '%-12s %14s %14s %9.2fx\n' "$w" "$m" "$a" \
            "$(python3 -c "print($a/$m)")"
    else
        printf '%-12s %14s %14s %10s\n' "$w" "${m:-?}" "${a:-?}" -
    fi
done
