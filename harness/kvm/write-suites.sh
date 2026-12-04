#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Every write suite against one module, one after another, with their
# default settings, then the summary line of each.
#
#   harness/kvm/write-suites.sh MODULE [--bench]
#
# --bench adds the benchmark suite. The exit status is 1 if any suite
# failed. Each suite keeps its results under ~/.cache/apfs-kvm/SUITE/run.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
MODULE=${1:?usage: $0 MODULE [--bench]}
SUITES="fsx namespace crash fault enospc"
[ "${2:-}" = --bench ] && SUITES="$SUITES bench"
failed=0
for suite in $SUITES; do
    "$HERE/$suite-suite.sh" "$MODULE" || failed=1
done
for suite in $SUITES; do
    grep -h '^SUMMARY' "${APFS_KVM_CACHE:-$HOME/.cache/apfs-kvm}/$suite/run/results.txt"
done
exit $failed
