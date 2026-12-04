#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Multi-code-point names: canonical ordering of combining marks, Hangul
# composition, and folds that change combining class.
set -euo pipefail
mkdir -p seq && cd seq
python3 - <<'PY'
import unicodedata, random, sys
random.seed(20260908)
bases = [chr(c) for c in (0x41,0x61,0x1E9E,0xDF,0x391,0x3C2,0x130,0x131,0x4B0,0xAC00,0x1100,0x110B,
                          0x5D0,0x627,0x915,0xE01,0x1F00,0x212B,0xC5,0x1E60,0x1E9B,0xFB01,0x1F1E6)]
marks = [chr(c) for c in (0x300,0x301,0x302,0x303,0x307,0x308,0x323,0x327,0x328,0x334,0x345,
                          0x591,0x5B0,0x64B,0x93C,0xE38,0x3099,0x309A,0x1DC0,0x20D0,0xFE20)]
jamo  = [chr(c) for c in list(range(0x1100,0x1113)) + list(range(0x1161,0x1176)) + list(range(0x11A8,0x11C3))]
made = 0
for i in range(6000):
    n = random.randint(2, 5)
    parts = []
    for _ in range(n):
        r = random.random()
        parts.append(random.choice(marks) if r < 0.5 else
                     random.choice(jamo) if r < 0.65 else
                     random.choice(bases))
    name = f"{i:05d}_" + "".join(parts)
    try:
        open(name, "w").close()
        made += 1
    except OSError:
        pass
print("made", made, file=sys.stderr)
PY
sync
