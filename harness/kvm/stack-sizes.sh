#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Print the largest stack frames of the Rust engine built for the kernel.
#
#   harness/kvm/stack-sizes.sh [count]
#
# Two builds, both for the kernel's target with the module's code-generation
# flags and LLVM's .stack_sizes section:
#   module  the apfs-kmod static library, fat LTO, as it links into apfs.ko;
#           it holds only what the module's entry points reach.
#   engine  apfuse-fs, -core, -compress and -crypto on their own, without
#           LTO, so that every engine function appears, before inlining
#           across crates adds callees' frames to their callers'.
# Each goes to its own target directory, leaving the module's build alone.
# Needs llvm-readelf and llvm-cxxfilt.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
COUNT=${1:-20}
DIR=${APFS_STACK_TARGET_DIR:-$ROOT/target/stack-sizes}
LIBS=aarch64-unknown-none-softfloat/release

# Quiet unless the build fails.
build() {
    local name=$1
    shift
    mkdir -p "$DIR"
    (cd "$ROOT/crates/apfs-kmod" &&
        RUSTC_BOOTSTRAP=1 nice -n 19 cargo build --release -j4 \
            --target-dir "$DIR/$name" \
            --config 'build.rustflags=["-Zemit-stack-sizes"]' "$@") \
        >"$DIR/$name.log" 2>&1 || { cat "$DIR/$name.log" >&2; exit 1; }
}

top() {
    echo "== $1"
    shift
    for lib in "$@"; do
        llvm-readelf --stack-sizes "$lib" 2>/dev/null |
            awk '$1 ~ /^[0-9]+$/ && NF == 2 { print $1, $2 }'
    done | sort -k1,1nr | sed -n "1,${COUNT}p" | while read -r size symbol; do
        printf '%7d  %s\n' "$size" "$(llvm-cxxfilt "$symbol")"
    done
}

build module
build engine --config profile.release.lto=false \
    -p apfuse-fs -p apfuse-core -p apfuse-compress -p apfuse-crypto

top module "$DIR/module/$LIBS/libapfs_kmod.a"
top engine "$DIR"/engine/$LIBS/libapfuse_{fs,core,compress,crypto}.rlib
