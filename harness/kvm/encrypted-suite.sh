#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The read-only module on encrypted volumes, against the userspace engine, in
# a KVM guest.
#
#   harness/kvm/encrypted-suite.sh [MODULE]
#
# The fixture is the macOS-made container read-suite.sh calls `encrypted`: a
# FileVault volume, protected by a passphrase alone, in slot 1 between two
# plain ones. A copy of it that encrypted-populate.sh fills adds what the
# small vault lacks. Each volume of both is mounted through mount.apfs with
# the passphrase, and its listing, file contents included, must agree with
# the apfuse CLI's, whose software decryption is the reference here; the
# vault's files are also read every way read_checks.py reads files. The
# mount syscall checks the refusals and that unmounting forgets the key.
#
#   APFS_FIXTURES        where the Apple-made fixtures are
#   APFUSE               the CLI               default: target/release/apfuse
#   APFS_ENCRYPTED_WORK  images and results    default: ~/.cache/apfs-kvm/encrypted
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
MODULE=${1:-$ROOT/kmod/apfs.ko}
FIXTURES=${APFS_FIXTURES:?where the Apple-made fixtures are}
APFUSE=${APFUSE:-$ROOT/target/release/apfuse}
WORK=${APFS_ENCRYPTED_WORK:-$HOME/.cache/apfs-kvm/encrypted}
PASSWORD=uuid-fixture-pass
MIXED=$FIXTURES/apfs-hidden-reservations-XIedpbDp/encrypted-mixed.img
FILLED=$WORK/encrypted-filled.img
RUN=$WORK/run

mkdir -p "$WORK"
rm -rf "$RUN"
mkdir -p "$RUN/expected"
if [ ! -e "$FILLED" ]; then
    cp --sparse=always "$MIXED" "$FILLED.new"
    bash "$HERE/encrypted-populate.sh" "$APFUSE" "$FILLED.new" >/dev/null
    mv "$FILLED.new" "$FILLED"
fi
for disk in mixed filled; do
    image=$MIXED
    [ "$disk" = filled ] && image=$FILLED
    for slot in 0 1 2; do
        "$APFUSE" walk --volume="$slot" --password="$PASSWORD" "$image" |
            LC_ALL=C sort > "$RUN/expected/$disk-$slot"
    done
done
cc -O2 -Wall -Wextra -Werror -o "$RUN/mount.apfs" "$ROOT/kmod/mount.apfs.c"

python3 "$HERE/guest.py" --module "$MODULE" \
    --disk "mixed=$MIXED:ro" --disk "filled=$FILLED:ro" --timeout 900 \
    --file "$HERE/encrypted-guest.sh:encrypted-guest.sh" \
    --file "$HERE/read_checks.py:read_checks.py" \
    --file "$ROOT/harness/linux/walk.py:walk.py" \
    --file "$RUN/mount.apfs:mount.apfs" --file "$RUN/expected:expected" \
    --log "$RUN/console.log" -- bash encrypted-guest.sh |
    tee "$RUN/results.txt"
