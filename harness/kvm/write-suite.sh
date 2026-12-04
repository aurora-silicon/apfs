#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Writing through the kernel module, in KVM guests, judged by tools that are
# not the module: apfsprogs' apfsck, and the apfuse CLI reading the images
# back with the userspace engine.
#
#   harness/kvm/write-suite.sh [MODULE]
#
# Every test gets a volume of its own, made with mkapfs: case-insensitive
# (mkapfs's default) or case-sensitive (-s), both normalisation-insensitive.
# write-guest.sh writes each one and checks it as it goes, then mounts it
# again read-only and checks it was kept. Then, on the host, every image has
# to pass `apfsck -cuw` (-c: block zero was updated at a clean unmount), the
# CLI's listing of it has to match the guest's line for line, and the CLI
# recomputes every derived value and verifies the allocation maps.
#
# A second pair of guests kills a workload mid-way: the first is reset while
# it writes, the image has to pass apfsck as it was left, and the second
# mounts it, which sweeps up the files left open, and finds everything an
# fsync made durable.
#
#   APFUSE            the CLI                 default: target/release/apfuse
#   APFS_WRITE_WORK   images and results      default: ~/.cache/apfs-kvm/write
#   APFS_WRITE_ONLY   run only the tests whose names match this pattern
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
MODULE=${1:-$ROOT/kmod/apfs.ko}
APFUSE=${APFUSE:-$ROOT/target/release/apfuse}
WORK=${APFS_WRITE_WORK:-$HOME/.cache/apfs-kvm/write}
ONLY=${APFS_WRITE_ONLY:-}
TOOLS=$("$HERE/tools.sh")
LINUX=$ROOT/harness/linux

# NAME|FLAVOUR|MIB|FSCK|WRITE|VERIFY, as write-guest.sh takes the last two.
TESTS="
basic|folding|512|-cuw|python3 write_checks.py basic write @|python3 write_checks.py basic verify @
names-folding|folding|256|-cuw|python3 write_checks.py names write @ folding|python3 write_checks.py names verify @ folding
names-sensitive|sensitive|256|-cuw|python3 write_checks.py names write @ sensitive|python3 write_checks.py names verify @ sensitive
long-names|folding|256|-cuw|python3 long-names.py write folding @|python3 long-names.py verify folding @
symlinks|sensitive|256|-cuw|python3 symlink-targets.py write @|python3 symlink-targets.py verify @
xattrs|folding|256|-cuw|python3 xattr-conditions.py write @|python3 xattr-conditions.py verify @
acl|folding|256|-cuw|python3 posix_acl.py seed @|python3 posix_acl.py verify @
acl-pressure|folding|64|-cuw|python3 posix_acl.py pressure @|python3 posix_acl.py verify-pressure @
extents|folding|512|-cuw|mount -t apfs -o rw,experiment ^ @ && python3 extent-release.py seed @ && umount @ && mount -t apfs -o rw,experiment ^ @ && python3 extent-release.py release @ && umount @|python3 extent-release.py verify @
space|folding|64|-cuw|python3 space-pressure.py kernel @|python3 space-pressure.py verify @
space-punch|folding|64|-cuw|python3 space-pressure.py punch-kernel @|python3 space-pressure.py verify @
openfiles|folding|256|-cuw|python3 write_checks.py openfiles write @|python3 write_checks.py openfiles verify @
fallocate|folding|512|-cuw|python3 write_checks.py fallocate write @|python3 write_checks.py fallocate verify @
clone|folding|512|-cuw|python3 write_checks.py clone write @|python3 write_checks.py clone verify @
dirty|folding|256|-cuw|python3 write_checks.py dirty write @|-
mmap|folding|256|-cuw|python3 write_checks.py mmap write @|python3 write_checks.py mmap verify @
fsx|folding|256|-cuw|python3 write_checks.py fsx write @ 4000|python3 write_checks.py fsx verify @
concurrent|folding|1024|-cuw|python3 write_checks.py concurrent write @|python3 write_checks.py concurrent verify @
torture|folding|2048|-cuw|python3 write_checks.py torture write @|python3 write_checks.py torture verify @
errors|folding|256|-uw|python3 write_checks.py errors write ^|-
"

IMAGES=$WORK/images
RUN=$WORK/run
rm -rf "$RUN" "$IMAGES"
mkdir -p "$IMAGES" "$RUN"
disks=()
declare -A fsck
while IFS='|' read -r name flavour mib flags write verify; do
    [ -n "$name" ] || continue
    [[ -z $ONLY || $name =~ $ONLY ]] || continue
    truncate -s "${mib}M" "$IMAGES/$name.img"
    "$TOOLS/mkapfs/mkapfs" $([ "$flavour" = sensitive ] && echo -s) -L "$name" \
        "$IMAGES/$name.img" > /dev/null
    disks+=(--disk "$name=$IMAGES/$name.img")
    fsck[$name]=$flags
    echo "$name|$write|$verify" >> "$RUN/manifest"
done <<< "$TESTS"

files=(--file "$HERE/write-guest.sh:write-guest.sh" --file "$HERE/write_checks.py:write_checks.py"
       --file "$HERE/read_checks.py:read_checks.py" --file "$LINUX/walk.py:walk.py"
       --file "$RUN/manifest:manifest")
for f in long-names.py symlink-targets.py xattr-conditions.py xattr_value.py posix_acl.py \
         extent-release.py space-pressure.py; do
    files+=(--file "$LINUX/$f:$f")
done

failed=0
truncate -s 64M "$RUN/results.img"
python3 "$HERE/guest.py" --module "$MODULE" "${disks[@]}" --disk "results=$RUN/results.img" \
    "${files[@]}" --mem 2G --timeout 3000 --log "$RUN/console.log" -- bash write-guest.sh |
    tee "$RUN/results.txt" || failed=1
tar xf "$RUN/results.img" -C "$RUN"

for name in "${!fsck[@]}"; do
    img=$IMAGES/$name.img
    "$APFUSE" walk "$img" | LC_ALL=C sort > "$RUN/out/$name.cli"
    python3 "$HERE/read_checks.py" compare "$RUN/out/$name.cli" "$RUN/out/$name.walk" || failed=1
    if "$TOOLS/apfsck/apfsck" ${fsck[$name]} "$img" > "$RUN/$name.fsck" 2>&1; then
        echo "PASS apfsck ${fsck[$name]} $name"
    else
        echo "FAIL apfsck ${fsck[$name]} $name: $(head -c 300 "$RUN/$name.fsck")"
        failed=1
    fi
    if "$APFUSE" verify "$img" > "$RUN/$name.verify" 2>&1 &&
       "$APFUSE" space --check-allocation "$img" > "$RUN/$name.space" 2>&1; then
        echo "PASS apfuse verify and allocation $name"
    else
        echo "FAIL apfuse verify or allocation $name: $(tail -c 300 "$RUN/$name.verify" "$RUN/$name.space")"
        failed=1
    fi
done
exit $failed
