#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Build kmod/apfs.ko on another machine and copy it back.
#
# Building the module on a loaded desktop is slow, mostly for the engine's
# cargo build. Another machine with a build tree for the kernel the guest
# boots, and the clang that kernel was built with, does both in seconds. The
# tree there may be prepared for cross builds (host fixdep and modpost).
#
#   APFS_KBUILD_HOST  ssh destination          (required)
#   APFS_KBUILD_KDIR  kernel build tree there  default: ~/apfs-kbuild/kernel
#   APFS_KBUILD_LLVM  clang and lld there      default: ~/apfs-kbuild/llvm/bin
#   APFS_KBUILD_DIR   work directory there     default: ~/apfs-kbuild/apfs-linux-rs
#   APFS_KBUILD_OUT   where the module lands   default: kmod/apfs.ko
#
# A tree made with `make modules_prepare` from a distribution kernel's source
# and config has no Module.symvers: modpost then cannot check the module's
# imports, which harness/hw/kit.sh leaves to the running kernel's exports.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HOST=${APFS_KBUILD_HOST:?set APFS_KBUILD_HOST to the ssh destination of the build machine}
KDIR=${APFS_KBUILD_KDIR:-'~/apfs-kbuild/kernel'}
LLVM=${APFS_KBUILD_LLVM:-'~/apfs-kbuild/llvm/bin'}
DIR=${APFS_KBUILD_DIR:-'~/apfs-kbuild/apfs-linux-rs'}
OUT=${APFS_KBUILD_OUT:-$ROOT/kmod/apfs.ko}

ssh "$HOST" "mkdir -p $DIR"
rsync -a --delete --exclude target --exclude '*.o' --exclude '*.ko' \
    --exclude '.*.cmd' --exclude 'libapfs_kmod.a' \
    "$ROOT/Cargo.toml" "$ROOT/Cargo.lock" "$ROOT/rust-toolchain.toml" \
    "$ROOT/crates" "$ROOT/kmod" "$HOST:$DIR/"
# BTF for the module would need pahole there; the module does not use it.
ssh "$HOST" "PATH=$LLVM:\$PATH make -s -C $DIR/kmod KDIR=$KDIR ARCH=arm64 LLVM=1 \
    CONFIG_DEBUG_INFO_BTF_MODULES= \$(test -e $KDIR/Module.symvers || echo KBUILD_MODPOST_WARN=1) modules"
mkdir -p "$(dirname "$OUT")"
rsync -a "$HOST:$DIR/kmod/apfs.ko" "$OUT"
echo "$OUT"
