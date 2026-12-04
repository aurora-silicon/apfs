#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Run a command on Linux with the repository available and FUSE usable.
#
# The virtual machine is preferred: it has the host's cores and memory, so
# timings there reflect the hardware rather than a container runtime. A
# container is used when the machine is not running, which is enough for
# correctness work.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)

if pgrep -f "apfusevm --disk" >/dev/null 2>&1; then
    exec "$ROOT/harness/vm/vm.sh" run "export APFUSE_PASSWORD='${APFUSE_PASSWORD:-}' APFUSE_OPTS='${APFUSE_OPTS:-}'
$*"
fi

exec docker run --rm --platform linux/arm64 \
    -e APFUSE_PASSWORD \
    -e APFUSE_OPTS \
    --device /dev/fuse --cap-add SYS_ADMIN --security-opt apparmor=unconfined \
    -v "$ROOT:/src" -w /src \
    apfuse-harness \
    bash -c "$*"
