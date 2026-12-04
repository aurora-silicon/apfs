#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Names chosen to separate simple lowercasing from full case folding, and to
# exercise normalisation forms that differ between Unicode versions.
set -euo pipefail
mkdir -p u && cd u
python3 - <<'PY'
import os
names = [
    "ascii", "ASCII", "AsCiI",
    "ß",                      # LATIN SMALL LETTER SHARP S
    "ẞ",                      # LATIN CAPITAL LETTER SHARP S
    "İ", "ı",            # dotted capital I, dotless small i
    "Σ", "σ", "ς",  # Sigma, sigma, final sigma
    "ﬁ", "ﬃ",            # fi and ffi ligatures
    "Å", "Å", "Å", # A-ring, angstrom sign, A + combining ring
    "é", "é",           # e-acute composed and decomposed
    "և",                      # armenian ech-yiwn ligature
    "ΐ", "ῗ",            # greek with multiple marks
    "Ꭰ", "ꭰ",            # Cherokee upper and lower (Unicode 8)
    "Аб",                # cyrillic
    "가", "가",      # hangul syllable and its jamo
    "豈",                      # CJK compatibility ideograph
    "\U0001f34e",                  # apple emoji
    "\U0001f469‍\U0001f4bb",  # ZWJ sequence
    "Ω",                      # ohm sign (canonical to omega)
    "Ǆ", "ǅ", "ǆ",  # DZ caron: upper, title, lower
    "µ", "μ",            # micro sign vs greek mu
    "Ṡ", "ẛ",            # S with dot above, long s with dot
    "ͅ",                      # combining ypogegrammeni
    "straße", "STRASSE", "strasse",
    "i̇",                # i + combining dot above
    "Ⅰ", "ⅰ",            # roman numeral one upper/lower
    "Ａ", "ａ",            # fullwidth A / a
    "Ǳ", "ǲ", "ǳ",  # DZ
    "Æ", "æ",
    "Ĳ", "ĳ",            # IJ ligature
]
for i, n in enumerate(names):
    try:
        open(f"{i:03d}-{n}", "w").close()
    except OSError as e:
        print("skip", i, repr(n), e)
PY
sync
