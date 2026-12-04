#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Put the hardware kit on a Mac running Linux: nvme-row.sh and what it needs.
#
#   harness/hw/kit.sh DEST MODULE [OLD_MODULE]
#
# DEST is an ssh destination; the kit goes to ~/apfs-hw-kit there (APFS_KIT_DIR
# to change it). MODULE is apfs.ko built for the kernel DEST runs
# (harness/kvm/build-module.sh with APFS_KBUILD_KDIR pointing at a tree for
# it), OLD_MODULE the C module built the same way, to compare with. The CLI
# and FUSE binaries must be static aarch64 builds (docs/kmod.md says how).
# On DEST, as root: ~/apfs-hw-kit/run.sh, which writes ~/apfs-hw-kit/out.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
DEST=${1:?usage: kit.sh DEST MODULE [OLD_MODULE]}
MODULE=${2:?usage: kit.sh DEST MODULE [OLD_MODULE]}
OLD=${3:-}
DIR=${APFS_KIT_DIR:-apfs-hw-kit}
for b in apfuse apfuse-mount; do
    file -L "$ROOT/target/release/$b" | grep -q "ARM aarch64.*statically linked" ||
        { echo "kit: target/release/$b is not a static aarch64 build" >&2; exit 1; }
done
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
cp "$MODULE" "$STAGE/apfs.ko"
[ -z "$OLD" ] || cp "$OLD" "$STAGE/old-apfs.ko"
cp "$ROOT/target/release/apfuse" "$ROOT/target/release/apfuse-mount" "$HERE/nvme-row.sh" \
   "$HERE/nvme_bench.py" "$HERE/magic_check.py" "$ROOT/harness/kvm/read_checks.py" "$ROOT/harness/linux/walk.py" "$STAGE/"
cat > "$STAGE/run.sh" <<'RUN'
#!/bin/bash
# As root: the read-only NVMe row. Results in out/ beside this script.
exec bash "$(dirname "$(readlink -f "$0")")/nvme-row.sh" "$(dirname "$(readlink -f "$0")")" "$@"
RUN
chmod +x "$STAGE/run.sh" "$STAGE/nvme-row.sh"
(cd "$STAGE" && sha256sum -- * > SHA256SUMS)
ssh "$DEST" "rm -rf ~/$DIR.new && mkdir -p ~/$DIR.new"
rsync -a "$STAGE/" "$DEST:$DIR.new/"
ssh "$DEST" "cd ~/$DIR.new && sha256sum -c --quiet SHA256SUMS && rm -rf ~/$DIR && mv ~/$DIR.new ~/$DIR"
echo "kit on $DEST:~/$DIR ($(sha256sum "$STAGE/apfs.ko" | cut -c1-12) apfs.ko for $(modinfo -F vermagic "$STAGE/apfs.ko" | cut -d' ' -f1))"
