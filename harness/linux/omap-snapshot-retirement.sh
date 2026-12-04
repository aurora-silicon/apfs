#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Verify retained catalog versions and their removal in both snapshot deletion orders.
set -euo pipefail
if [[ $# != 2 || ! -f $1 ]]; then
    echo "usage: $0 SEED_IMAGE NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
if [[ ${APFS_PRIVATE_MOUNT:-0} != 1 ]]; then
    exec unshare --mount --propagation private env APFS_PRIVATE_MOUNT=1 bash "$0" "$@"
fi
root=$(cd "$(dirname "$0")/../.." && pwd)
seed=$(realpath "$1")
out=$(realpath -m "$2")
mkdir "$out"
mnt="$out/mnt"
mkdir "$mnt"
cli=${APFUSE_CLI:-$root/target/release/apfuse}
server=${APFUSE_MOUNT:-$root/target/release/apfuse-mount}
image="$out/history.img"
cp --sparse=always --reflink=auto "$seed" "$image"
pid=
cleanup() {
    if mountpoint -q "$mnt"; then umount "$mnt"; fi
    if [[ -n $pid ]]; then wait "$pid" || true; fi
}
trap cleanup EXIT
workload() {
    "$server" "$image" "$mnt" -o "foreground,threads=2,$1" >> "$out/mount.log" 2>&1 &
    pid=$!
    for _ in {1..120}; do
        mountpoint -q "$mnt" && break
        kill -0 "$pid"
        sleep .05
    done
    mountpoint -q "$mnt"
    python3 "$root/harness/linux/fixed-node-growth.py" "$2" "$mnt" --count 320
    umount "$mnt"
    wait "$pid"
    pid=
}

workload rw seed
"$cli" snapshot create before "$image"
workload rw retire
"$cli" snapshot create after "$image"
workload ro,snapshot=before verify
workload ro,snapshot=after verify-retired
for order in oldest newest; do
    image="$out/$order-first.img"
    cp --sparse=always --reflink=auto "$out/history.img" "$image"
    if [[ $order == oldest ]]; then
        "$cli" snapshot delete before "$image"
        workload ro,snapshot=after verify-retired
        "$cli" snapshot delete after "$image"
    else
        "$cli" snapshot delete after "$image"
        workload ro,snapshot=before verify
        "$cli" snapshot delete before "$image"
    fi
    workload ro verify-retired
    python3 "$root/harness/oracle/fixed-tables.py" --unique-versions "$image"
done
