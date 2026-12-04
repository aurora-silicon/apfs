#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Writing through the FUSE frontend, apfuse-mount, in a KVM guest, judged by
# the same tools as the module's write suite: apfsprogs' apfsck -cuw, the
# apfuse CLI's re-read and checks, and the kernel module reading the image
# back as the independent reader.
#
#   harness/kvm/fuse-suite.sh [MODULE]
#
# MODULE is the kernel module that reads the image back afterwards.
#
#   APFUSE_MOUNT  the FUSE server, built for the guest   default: target/release/apfuse-mount
#   APFUSE        the CLI                                default: target/release/apfuse
#   APFS_FUSE_WORK  images and results                   default: ~/.cache/apfs-kvm/fuse
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
MODULE=${1:-$ROOT/kmod/apfs.ko}
MOUNT=${APFUSE_MOUNT:-$ROOT/target/release/apfuse-mount}
APFUSE=${APFUSE:-$ROOT/target/release/apfuse}
WORK=${APFS_FUSE_WORK:-$HOME/.cache/apfs-kvm/fuse}
TOOLS=$("$HERE/tools.sh")
IMG=$WORK/fuse.img
RUN=$WORK/run

rm -rf "$RUN" "$IMG"
mkdir -p "$WORK" "$RUN"
truncate -s 512M "$IMG"
"$TOOLS/mkapfs/mkapfs" -L fuse "$IMG" > /dev/null
truncate -s 64M "$RUN/results.img"

failed=0
python3 "$HERE/guest.py" --disk "fuse=$IMG" --disk "results=$RUN/results.img" --timeout 1200 \
    --file "$HERE/fuse-guest.sh:fuse-guest.sh" --file "$MOUNT:apfuse-mount" \
    --file "$HERE/write_checks.py:write_checks.py" --file "$HERE/read_checks.py:read_checks.py" \
    --file "$ROOT/harness/linux/walk.py:walk.py" \
    --log "$RUN/console.log" -- bash fuse-guest.sh | tee "$RUN/results.txt" || failed=1
tar xf "$RUN/results.img" -C "$RUN"

"$APFUSE" walk "$IMG" | LC_ALL=C sort > "$RUN/fuse.cli"
python3 "$HERE/read_checks.py" compare "$RUN/fuse.cli" "$RUN/out/fuse.walk" || failed=1
if "$TOOLS/apfsck/apfsck" -cuw "$IMG" > "$RUN/fsck" 2>&1; then
    echo "PASS apfsck -cuw"
else
    echo "FAIL apfsck -cuw: $(head -c 300 "$RUN/fsck")"
    failed=1
fi
if "$APFUSE" verify "$IMG" > "$RUN/verify" 2>&1 &&
   "$APFUSE" space --check-allocation "$IMG" > "$RUN/space" 2>&1; then
    echo "PASS apfuse verify and allocation"
else
    echo "FAIL apfuse verify or allocation: $(tail -c 300 "$RUN/verify" "$RUN/space")"
    failed=1
fi
# The kernel module, a reader that shares nothing with the FUSE server's
# process, lists what it wrote the same way.
cat > "$RUN/kmod-read.sh" <<'GUEST'
mkdir -p /mnt/k out
mount -t apfs -o ro /dev/disk/fuse /mnt/k || exit 1
python3 read_checks.py walk /mnt/k out/kmod.walk > /dev/null || exit 1
umount /mnt/k
tar cf /dev/disk/results out
GUEST
python3 "$HERE/guest.py" --module "$MODULE" --disk "fuse=$IMG:ro" --disk "results=$RUN/results.img" \
    --file "$HERE/read_checks.py:read_checks.py" --file "$ROOT/harness/linux/walk.py:walk.py" \
    --file "$RUN/kmod-read.sh:kmod-read.sh" --log "$RUN/console-kmod.log" -- bash kmod-read.sh || failed=1
tar xf "$RUN/results.img" -C "$RUN"
python3 "$HERE/read_checks.py" compare "$RUN/fuse.cli" "$RUN/out/kmod.walk" || failed=1
exit $failed
