#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Create two generations on fresh image copies and check the native and FUSE views.
set -euo pipefail
if [[ ${1:-} != --private ]]; then exec unshare -m --propagation private "$0" --private "$@"; fi
shift
src=$(realpath "${1:?directory of compressed APFS images}")
out=$(realpath -m "${2:?new results directory}")
mkdir "$out"
mkdir "$out/m" "$out/other"
root=$(cd "$(dirname "$0")/../.." && pwd)
cli=${APFUSE_CLI:-$root/target/release/apfuse}
fuse=${APFUSE_MOUNT:-$root/target/release/apfuse-mount}
loop=
pid=
cleanup() {
    for m in "$out/other" "$out/m"; do if mountpoint -q "$m"; then umount "$m"; fi; done
    if [[ -n $pid ]]; then wait "$pid"; pid=; fi
    if [[ -n $loop ]]; then losetup -d "$loop"; loop=; fi
}
trap cleanup EXIT
verify() {
    local point=$1 which=$2
    case "$which" in
      first) [[ $(cat "$point/snapshot-views/original") == first && ! -e $point/snapshot-views/moved ]];;
      second) [[ $(cat "$point/snapshot-views/moved") == second && ! -e $point/snapshot-views/original ]];;
      live) [[ $(cat "$point/snapshot-views/moved") == latest && ! -e $point/snapshot-views/original ]];;
    esac
}
for mode in sensitive folding; do
    img="$out/$mode.img"
    gzip -dc "$src/$mode.img.gz" > "$img"
    "$cli" mkdir 0755 /snapshot-views "$img"
    "$cli" create 0644 /snapshot-views/original "$img"
    printf first | "$cli" write 0 /snapshot-views/original "$img"
    "$cli" snapshot create first "$img"
    "$cli" mv /snapshot-views/original /snapshot-views/moved "$img"
    printf second | "$cli" write 0 /snapshot-views/moved "$img"
    "$cli" snapshot create second "$img"
    printf latest | "$cli" write 0 /snapshot-views/moved "$img"
    [[ $("$cli" cat --snapshot=first /snapshot-views/original "$img") == first ]]
    [[ $("$cli" cat --snapshot=second /snapshot-views/moved "$img") == second ]]
    before=$(sha256sum "$img")
    loop=$(losetup -f --show "$img")
    for view in first second live; do
        opts=ro
        if [[ $view != live ]]; then opts="snapshot=$view"; fi
        mount -i -t apfs -o "$opts" "$loop" "$out/m"
        verify "$out/m" "$view"
        mount -i -t apfs -o "$opts" "$loop" "$out/other"
        verify "$out/other" "$view"
        umount "$out/other"
        if [[ $view != live ]] && mount -i -t apfs -o ro "$loop" "$out/other" 2>/dev/null; then exit 1; fi
        umount "$out/m"
        "$fuse" "$img" "$out/m" -o "foreground,threads=2,$opts" >>"$out/$mode.fuse.log" 2>&1 &
        pid=$!
        for i in $(seq 100); do mountpoint -q "$out/m" && break; kill -0 "$pid"; sleep .05; done
        mountpoint -q "$out/m"
        verify "$out/m" "$view"
        umount "$out/m"; wait "$pid"; pid=
    done
    if mount -i -t apfs -o ro,snapshot=missing "$loop" "$out/m" 2>/dev/null; then exit 1; fi
    cleanup
    [[ $(sha256sum "$img") == "$before" ]]
    gzip -1c "$img" > "$out/$mode.img.gz"
    echo "$mode kernel and FUSE snapshots passed"
done
