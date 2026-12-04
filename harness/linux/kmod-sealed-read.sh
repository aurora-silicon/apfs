#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The source may be a container partition or an image; the loop device itself
# enforces read-only access for both drivers. The module must already be loaded.
set -euo pipefail
if [[ ${1:-} != --private ]]; then exec unshare -m --propagation private "$0" --private "$@"; fi
shift
input=$(realpath "${1:?container image or partition}")
vol=${2:?volume slot}
shift 2
[[ $vol =~ ^[0-9]+$ && $# -gt 0 && -d /sys/module/apfs ]]
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
mkdir "$work"/{native,fuse}
dev=$(losetup --read-only --find --show "$input")
pid=
cleanup() {
    if mountpoint -q "$work/fuse"; then umount "$work/fuse"; fi
    if [[ -n $pid ]]; then wait "$pid" || true; fi
    if mountpoint -q "$work/native"; then umount "$work/native"; fi
    losetup -d "$dev"
    rmdir "$work"/{native,fuse} "$work"
}
trap cleanup EXIT
[[ $(blockdev --getro "$dev") == 1 ]]
opts="ro,volume=$vol"
if [[ -n ${APFS_SNAPSHOT:-} ]]; then opts+=",snapshot=$APFS_SNAPSHOT"; fi
if [[ -n ${APFS_SEAL_SHA256:-} ]]; then opts+=",seal_sha256=$APFS_SEAL_SHA256"; fi
mount -i -t apfs -o "$opts,nodev,nosuid,noexec" "$dev" "$work/native"
"${APFUSE_MOUNT:-$root/target/release/apfuse-mount}" "$dev" "$work/fuse" -o "$opts,foreground,threads=4" &
pid=$!
for i in $(seq 100); do mountpoint -q "$work/fuse" && break; kill -0 "$pid"; sleep .05; done
mountpoint -q "$work/fuse"
python3 "$root/harness/linux/sealed-read.py" "$work/native" "$work/fuse" "$@"
