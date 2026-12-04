#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Edit copies of the macOS fixtures. The default backend is the loaded kmod.
set -euo pipefail
if [[ ${1:-} != --private ]]; then
    exec unshare --mount --propagation private -- "$0" --private "$@"
fi
shift
backend=kernel
if [[ ${1:-} == --fuse ]]; then backend=fuse; shift; fi
in=$(realpath "${1:?directory with sensitive.img.gz and folding.img.gz}")
out=${2:?new output directory}
test "$(id -u)" = 0
root=$(cd "$(dirname "$0")/../.." && pwd)
cli=${APFUSE_CLI:-"$root/target/release/apfuse"}
server=${APFUSE_MOUNT:-"$root/target/release/apfuse-mount"}
if [[ $backend == kernel ]]; then
    test -d /sys/module/apfs
else
    test -x "$cli" && test -x "$server"
fi
mkdir "$out"
out=$(realpath "$out")
mnt="$out/mnt"
mkdir "$mnt"
workload="$root/harness/oracle/kernel-roundtrip.py"
loop=
pid=
cleanup() {
    local rc=$?
    if mountpoint -q "$mnt"; then umount "$mnt" || rc=1; fi
    if [[ -n $pid ]]; then wait "$pid" || rc=1; fi
    if [[ -n $loop ]]; then losetup -d "$loop" || rc=1; fi
    exit "$rc"
}
trap cleanup EXIT
fuse_mount() {
    "$server" "$image" "$mnt" -o "foreground,threads=2,$1" >> "$out/$mode.log" 2>&1 &
    pid=$!
    for ((i=0; i<200; i++)); do
        mountpoint -q "$mnt" && return 0
        kill -0 "$pid" || return 1
        sleep .05
    done
    return 1
}
for mode in sensitive folding; do
    image="$out/$mode.img"
    gzip -dc "$in/$mode.img.gz" > "$image"
    if [[ $backend == kernel ]]; then
        loop=$(losetup --find --show "$image")
        mount -i -t apfs -o rw,experiment "$loop" "$mnt"
        if [[ $mode == sensitive ]]; then
            python3 "$workload" benchmark "$mnt" "$mode"
            python3 "$root/harness/bench/rmdir.py" "$mnt"
        fi
        python3 "$workload" edit "$mnt" "$mode"
        umount "$mnt"
        mount -i -t apfs -o ro "$loop" "$mnt"
    else
        dir=/kernel-roundtrip
        "$cli" clone "$dir/original" "$dir/linux-clone" "$image"
        "$cli" create 0644 "$dir/large-sparse" "$image"
        printf A | "$cli" write 4294967296 "$dir/large-sparse" "$image"
        "$cli" clone "$dir/large-sparse" "$dir/large-clone" "$image"
        fuse_mount rw
        python3 "$workload" edit-fuse "$mnt" "$mode"
        umount "$mnt"
        wait "$pid"; pid=
        fuse_mount ro
    fi
    python3 "$workload" verify "$mnt" "$mode"
    umount "$mnt"
    if [[ -n $pid ]]; then wait "$pid"; pid=; fi
    if [[ -n $loop ]]; then losetup -d "$loop"; loop=; fi
    gzip -1c "$image" > "$out/$mode.img.gz"
done
rmdir "$mnt"
