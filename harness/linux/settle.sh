#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Wait until the guest can see a file the host just replaced.
#
# The share is cached in the guest, so the entry for an image that was removed
# and written again can still be the old one for as long as the cache holds it.
# Mounting then fails to open a file that is plainly there.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
pgrep -f "apfusevm --disk" >/dev/null 2>&1 || exit 0
for f in "$@"; do
    REL=${f#"$ROOT"/}
    "$ROOT/harness/vm/vm.sh" run \
        "for i in \$(seq 100); do [ -s '$REL' ] && exit 0; sleep 0.1; done; exit 1" \
        >/dev/null 2>&1 || echo "settle: the guest still cannot see $REL" >&2
done
