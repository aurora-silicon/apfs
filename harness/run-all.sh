#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Everything, in one go, with a line per check.
#
# Anything that is not run regularly stops being true: `compare.sh` had drifted
# for want of being in a list like this one. A check that cannot run — no
# corpus image, no virtual machine — says so and does not count as a pass.
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

pass=0 fail=0 skip=0
run() {
    local name=$1; shift
    local out
    if ! out=$("$@" 2>&1); then
        printf '  FAIL  %s\n' "$name"
        printf '%s\n' "$out" | grep -iE 'FAIL|BAD:|error' | head -5 | sed 's/^/        /'
        fail=$((fail + 1))
        return
    fi
    printf '  ok    %-28s %s\n' "$name" "$(printf '%s' "$out" | tail -1 | cut -c1-96)"
    pass=$((pass + 1))
}
note() { printf '  --    %-28s %s\n' "$1" "$2"; skip=$((skip + 1)); }

echo "== building"
cargo build --release -q -p apfuse-cli || exit 1
harness/linux/build.sh >/dev/null 2>&1 || { echo "  cannot build for Linux"; exit 1; }

echo "== the crate's own tests"
run "unit and hostile" cargo test --workspace --quiet

echo "== the reader against macOS, on what is written on the volume"
for img in basic small unicode written clones decmpfs compress prealloc casesens multi; do
    [[ -f harness/corpus/$img.img ]] || { note "$img" "no corpus image"; continue; }
    run "compare $img" bash harness/oracle/compare.sh "harness/corpus/$img.img"
done

echo "== a Linux mount against macOS, on what a caller sees"
for img in harness/corpus/*.img; do
    name=$(basename "$img" .img)
    # The encrypted corpus is made with a known passphrase by
    # harness/oracle/mkencrypted.sh; without it nothing below the volume
    # superblock reads.
    if [[ $name == encrypted ]]; then
        run "parity $name" env APFUSE_PASSWORD="${APFUSE_PASSWORD:-hunter2}"             harness/linux/parity.sh "$img"
    else
        run "parity $name" harness/linux/parity.sh "$img"
    fi
done

echo "== what macOS does that nothing else does"
run "names and links" harness/linux/names.sh
run "case-sensitive volume" harness/linux/casesens.sh
run "open unlinked files" harness/linux/openfiles.sh
run "clones" harness/linux/clones.sh
run "compressed files" harness/linux/compressed-write.sh
run "tools over compressed" harness/linux/tools.sh harness/corpus/decmpfs.img bin
run "tools over clones" harness/linux/tools.sh harness/corpus/clones.img clones skip
run "two volumes, one keybag" harness/linux/multi-volume.sh
run "snapshots, taken apart" harness/linux/snapshot-chain.sh
run "snapshots under writes" harness/linux/snapshot-differential.sh

echo "== what Linux does that macOS is asked to agree with"
run "write parity" harness/linux/write-parity.sh
run "write parity, encrypted" env APFUSE_PASSWORD=hunter2 harness/linux/write-parity.sh
run "fallocate and lseek" harness/linux/fallocate.sh
run "mappings and copies" harness/linux/posix.sh
run "differential" harness/linux/differential.sh
run "differential, encrypted" env APFUSE_PASSWORD=hunter2 harness/linux/differential.sh

echo "== what happens when things go wrong"
run "a full volume" harness/linux/fullup.sh
run "killed mid-write" harness/linux/crash.sh

echo "== being a Linux filesystem, not just reading one"
if [[ -f rootfs.img ]]; then
    run "a Linux root filesystem" harness/linux/rootfs.sh
else
    note "a Linux root filesystem" "no rootfs.img; NEWFS_ARGS=-e harness/oracle/mkimage.sh rootfs.img 3072"
fi

echo "== the kernel module against macOS, on the same images"
for img in harness/corpus/*.img; do
    name=$(basename "$img" .img)
    # Nothing below the volume superblock of an encrypted volume reads
    # without the key, which the module does not do yet.
    [[ $name == encrypted ]] && { note "kmod parity $name" "encrypted"; continue; }
    run "kmod parity $name" harness/linux/kmod-parity.sh "$img"
done
run "kmod free space" harness/linux/kmod-statfs.sh harness/corpus/basic.img
run "kmod tools over compressed" harness/linux/kmod-tools.sh harness/corpus/decmpfs.img bin
run "kmod against damaged images" harness/linux/kmod-fuzz.sh harness/corpus/basic.img 60
# Every write the module can do, judged by fsck_apfs, by an independent
# reading of the tree, and by macOS reading the volume back. One line here,
# fifty-one checks behind it.
run "kmod writes" harness/linux/kmod-write-suite.sh
run "kmod caught mid-change" harness/linux/kmod-crash.sh harness/corpus/basic.img
run "kmod as a Linux root" harness/linux/kmod-rootfs.sh

echo "== at size"
run "real tools, real tree" harness/linux/torture.sh
run "many writers at once" harness/linux/concurrent.sh
run "many entries, long files" harness/linux/scale.sh

echo
printf '%d passed, %d failed, %d not run\n' "$pass" "$fail" "$skip"
[[ $fail -eq 0 ]]
