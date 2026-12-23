#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Writing an encrypted volume through the kernel module, in a KVM guest,
# judged by the apfuse CLI, whose software decryption is the reference.
#
#   harness/kvm/encrypted-write-suite.sh [MODULE]
#
# A copy of the macOS-made encrypted fixture of read-suite.sh (a FileVault
# volume protected by a passphrase alone, between two plain ones) is written
# by write_checks.py's workloads through mount.apfs, then read back by the
# module from a cold start, along with a snapshot taken on the way
# (encrypted-write-guest.sh). On the host, the CLI's listing of the vault,
# with the passphrase, has to agree with the module's line for line, the CLI
# has to find every derived value and the allocation maps right, and the
# plain volumes beside the vault have to be exactly as they were.
#
#   APFS_FIXTURES        where the Apple-made fixtures are
#   APFUSE               the CLI               default: target/release/apfuse
#   APFS_ENCRYPTED_WORK  images and results    default: ~/.cache/apfs-kvm/encrypted-write
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
MODULE=${1:-$ROOT/kmod/apfs.ko}
FIXTURES=${APFS_FIXTURES:?where the Apple-made fixtures are}
APFUSE=${APFUSE:-$ROOT/target/release/apfuse}
WORK=${APFS_ENCRYPTED_WORK:-$HOME/.cache/apfs-kvm/encrypted-write}
PASSWORD=uuid-fixture-pass
MIXED=$FIXTURES/apfs-hidden-reservations-XIedpbDp/encrypted-mixed.img
VAULT=$WORK/vault.img
RUN=$WORK/run

rm -rf "$RUN"
mkdir -p "$WORK" "$RUN"
cp --sparse=always "$MIXED" "$VAULT"
for slot in 0 2; do
    "$APFUSE" walk --volume="$slot" "$VAULT" | LC_ALL=C sort > "$RUN/before-$slot"
done
cc -O2 -Wall -Wextra -Werror -o "$RUN/mount.apfs" "$ROOT/kmod/mount.apfs.c"
truncate -s 64M "$RUN/results.img"

failed=0
python3 "$HERE/guest.py" --module "$MODULE" \
    --disk "vault=$VAULT" --disk "results=$RUN/results.img" --timeout 1200 \
    --file "$HERE/encrypted-write-guest.sh:encrypted-write-guest.sh" \
    --file "$HERE/write_checks.py:write_checks.py" \
    --file "$HERE/read_checks.py:read_checks.py" \
    --file "$ROOT/harness/linux/walk.py:walk.py" \
    --file "$RUN/mount.apfs:mount.apfs" \
    --log "$RUN/console.log" -- bash encrypted-write-guest.sh |
    tee "$RUN/results.txt" || failed=1
tar xf "$RUN/results.img" -C "$RUN"

"$APFUSE" walk --volume=1 --password="$PASSWORD" "$VAULT" | LC_ALL=C sort > "$RUN/vault.cli"
python3 "$HERE/read_checks.py" compare "$RUN/vault.cli" "$RUN/out/vault.walk" || failed=1
if "$APFUSE" verify --password="$PASSWORD" "$VAULT" > "$RUN/verify" 2>&1 &&
   "$APFUSE" space --check-allocation "$VAULT" > "$RUN/space" 2>&1; then
    echo "PASS apfuse verify and allocation of the vault"
else
    echo "FAIL apfuse verify or allocation: $(tail -c 400 "$RUN/verify" "$RUN/space")"
    failed=1
fi
for slot in 0 2; do
    "$APFUSE" walk --volume="$slot" "$VAULT" | LC_ALL=C sort > "$RUN/after-$slot"
    if cmp -s "$RUN/before-$slot" "$RUN/after-$slot"; then
        echo "PASS volume $slot beside the vault is as it was"
    else
        echo "FAIL volume $slot beside the vault changed"
        failed=1
    fi
done
exit $failed
