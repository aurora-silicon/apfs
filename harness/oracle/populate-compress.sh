#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Payloads at the sizes the compressed forms turn on, kept uncompressed.
#
# macOS will not compress a file on request any more: `ditto --hfsCompression`
# is accepted and does nothing, and there is no afsctool. What this corpus is
# for is the sizes — either side of the 64 KiB piece boundary, and the
# incompressible cases — read as ordinary files. For files that really are
# compressed, `mkdecmpfs.sh` copies macOS's own, which carry their compression
# across a copy.
set -euo pipefail
mkdir -p src
# Highly compressible, poorly compressible, and incompressible payloads, at
# sizes either side of the 64 KiB chunk boundary the resource-fork forms use.
python3 - <<'PY'
import os, random
random.seed(7)
words = [b"the", b"quick", b"brown", b"fox", b"jumps", b"over", b"lazy", b"dog"]
def text(n):
    out = bytearray()
    while len(out) < n:
        out += random.choice(words) + b" "
    return bytes(out[:n])
cases = {
    "zeros_1k":      bytes(1024),
    "zeros_64k":     bytes(65536),
    "zeros_65k":     bytes(66560),
    "zeros_1m":      bytes(1 << 20),
    "text_100":      text(100),
    "text_4k":       text(4096),
    "text_64k":      text(65536),
    "text_70k":      text(71680),
    "text_1m":       text(1 << 20),
    "text_5m":       text(5 << 20),
    "random_4k":     os.urandom(4096),
    "random_64k":    os.urandom(65536),
    "random_1m":     os.urandom(1 << 20),
    "empty":         b"",
    "onebyte":       b"x",
}
for name, data in cases.items():
    with open(f"src/{name}", "wb") as f:
        f.write(data)
PY
# Asked for anyway, so that a macOS which starts honouring it again is caught
# by the parity run rather than by nobody.
ditto --hfsCompression src compressed
sync
