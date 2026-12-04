#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
set -euo pipefail
# A decmpfs-compressed file: its uncompressed size is recorded out of band,
# which is the only way to tell which trailing inode field holds it.
mkdir -p src
dd if=/dev/zero of=src/zeros8m bs=1m count=8 status=none
python3 - <<'PY'
import os
with open('src/text16m','wb') as f:
    f.write(b'The quick brown fox jumps over the lazy dog. '*400000)
PY
ditto --hfsCompression src compressed
ls -l compressed
# A plain file of a distinctive size for contrast.
dd if=/dev/urandom of=plain_1234567 bs=1 count=1234567 status=none
sync
