#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Run in a private mount namespace as root. The only writable targets are
# newly created regular-file copies of the macOS orphan fixtures.
set -euo pipefail
backend=${1:?kmod or fuse}
seed=${2:?directory containing compressed Apple checkpoint images}
out=${3:?new result directory}
root=$(cd "$(dirname "$0")/../.." && pwd)
cli=${APFS_CLI:-$root/target/debug/apfuse}
fuse=${APFS_FUSE:-$root/target/debug/apfuse-mount}
[[ $backend == kmod || $backend == fuse ]]
mkdir "$out"
mnt=$out/mnt
mkdir "$mnt"
pid=
cleanup() {
    if mountpoint -q "$mnt"; then umount "$mnt"; fi
    if [[ -n $pid ]]; then wait "$pid"; pid=; fi
}
trap cleanup EXIT
mount_image() {
    local flags=$1 img=$2
    if [[ $backend == kmod ]]; then
        if [[ ,$flags, == *,rw,* ]]; then flags+=,experiment; fi
        mount -i -t apfs -o "loop,$flags" "$img" "$mnt"
    else
        "$fuse" "$img" "$mnt" -o "foreground,threads=4,$flags" >>"$out/fuse.log" 2>&1 &
        pid=$!
        for ((i=0; i<100; i++)); do
            if mountpoint -q "$mnt"; then return; fi
            kill -0 "$pid" || { cat "$out/fuse.log"; return 1; }
            sleep 0.1
        done
        mountpoint -q "$mnt"
    fi
}
check_private() {
    PYTHONDONTWRITEBYTECODE=1 python3 "$root/harness/oracle/block-totals.py" "$3" "$1"
    python3 - "$1" "$2" <<'PY'
import re, sys
from pathlib import Path
s = Path(sys.argv[1]).read_text()
expected = int(sys.argv[2])
markers = re.findall(r'^  drec 3 .*name="0x([0-9a-f]+)-dead" -> (\d+) type=8$', s, re.M)
assert len(markers) == expected, markers
assert re.search(rf'^  inode 3 .* n={expected} ', s, re.M)
for digits, oid in markers:
    assert int(digits, 16) == int(oid)
    assert re.search(rf'^  inode {oid} .* n=0 .*dstream\(size=98317 ', s, re.M)
PY
}
for mode in sensitive folding; do
    img=$out/$mode.img
    held=$out/$mode-held.img
    gzip -dc "$seed/$mode.img.gz" >"$img"
    before=$(sha256sum "$img")
    mount_image ro "$img"
    python3 "$root/harness/oracle/orphan-snapshot.py" verify "$mnt"
    cleanup
    [[ $(sha256sum "$img") == "$before" ]]
    "$cli" dump "$img" >"$out/$mode-apple.txt"
    check_private "$out/$mode-apple.txt" 2 "$img"
    id=$("$cli" scan "$img" | sed -n 's/^  volume=0  uuid=\([^ ]*\).*/\1/p')
    missing=00000000-0000-0000-0000-000000000001
    [[ -n $id && $id != "$missing" ]]
    if mount_image "rw,volume_uuid=$missing" "$img" >"$out/$mode-refused.log" 2>&1; then
        echo "wrong UUID admitted for writable orphan recovery" >&2
        exit 1
    fi
    if [[ -n $pid ]]; then wait "$pid" || true; pid=; fi
    [[ $(sha256sum "$img") == "$before" ]]
    mount_image "rw,volume_uuid=$id" "$img"
    python3 "$root/harness/oracle/orphan-snapshot.py" capture "$mnt" "$img" "$held" linux-orphan-test
    # FUSE FORGET can follow the final close asynchronously. Require the
    # private entries to be gone while this mount is still serving requests.
    for ((i=0; i<30; i++)); do
        sync -f "$mnt"
        cp --reflink=auto --sparse=always "$img" "$out/$mode-close-checkpoint.img"
        "$cli" dump "$out/$mode-close-checkpoint.img" >"$out/$mode-before-unmount.txt"
        if ! grep -q '^  drec 3 ' "$out/$mode-before-unmount.txt"; then break; fi
        sleep 0.1
    done
    check_private "$out/$mode-before-unmount.txt" 0 "$out/$mode-close-checkpoint.img"
    cleanup
    "$cli" dump "$img" >"$out/$mode-closed.txt"
    check_private "$out/$mode-closed.txt" 0 "$img"
    "$cli" dump "$held" >"$out/$mode-held.txt"
    check_private "$out/$mode-held.txt" 2 "$held"
    gzip -1c "$held" >"$out/$mode-held.img.gz"
    mount_image rw "$held"
    python3 "$root/harness/oracle/orphan-snapshot.py" verify "$mnt" linux-orphan-test
    cleanup
    "$cli" dump "$held" >"$out/$mode-recovered.txt"
    check_private "$out/$mode-recovered.txt" 0 "$held"
    before=$(sha256sum "$held")
    gzip -1c "$held" >"$out/$mode-held.img.gz"
    mount_image rw "$held"
    cleanup
    [[ $(sha256sum "$held") == "$before" ]]
    echo "$backend $mode passed"
done
