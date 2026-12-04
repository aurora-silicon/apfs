#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# One file per code point that normalisation or case folding transforms, so the
# hash of each name reveals exactly which mapping macOS applied.
set -euo pipefail
mkdir -p sweep && cd sweep
python3 - <<'PY'
import unicodedata, sys, os
made = 0
skipped = 0
for cp in range(0x20, 0x110000):
    if 0xD800 <= cp <= 0xDFFF:
        continue
    c = chr(cp)
    if c in ('/', ':', '\0'):
        continue
    interesting = (
        unicodedata.normalize('NFD', c) != c
        or c.casefold() != c
        or c.lower() != c
        or unicodedata.combining(c) != 0
    )
    if not interesting:
        continue
    try:
        open(f"{cp:06x}_{c}", "w").close()
        made += 1
    except OSError:
        skipped += 1
print(f"made={made} skipped={skipped}", file=sys.stderr)
PY
sync
