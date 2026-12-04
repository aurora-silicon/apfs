#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Build the Linux binaries, keeping their artefacts out of the host target
# directory.
#
# The virtual machine is used when it is running: it builds natively and needs
# no container runtime. A container is the fallback.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)

if pgrep -f "apfusevm --disk" >/dev/null 2>&1; then
    exec "$ROOT/harness/vm/vm.sh" run \
        "export PATH=\$HOME/.cargo/bin:\$PATH CARGO_TARGET_DIR=/mnt/share/target-linux \
                CARGO_HOME=/root/.cargo; cargo build --release $*"
fi

exec docker run --rm --platform linux/arm64 \
    -v "$ROOT:/src" -w /src \
    -e CARGO_TARGET_DIR=/src/target-linux \
    -e CARGO_HOME=/src/target-linux/cargo \
    rust:1-slim-trixie \
    cargo build --release "$@"
