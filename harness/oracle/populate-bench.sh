#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# A volume shaped like a source tree plus some large files, which is what the
# read and metadata workloads are meant to represent.
set -euo pipefail
dd if=/dev/urandom of=big.bin bs=1m count=1024 status=none
dd if=/dev/urandom of=medium.bin bs=1m count=64 status=none
mkdir -p tree
python3 - <<'PY'
import os, random
random.seed(11)
# ~20k small files over a few thousand directories: the shape a build tree has.
for i in range(2000):
    d = f"tree/{i//64:03d}/{i%64:03d}"
    os.makedirs(d, exist_ok=True)
    for j in range(10):
        with open(f"{d}/f{j}.c", "wb") as f:
            f.write(os.urandom(random.randint(200, 8000)))
PY
sync
