#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Files macOS has cloned with clonefile(2), which share a data stream rather
# than merely sharing blocks: one `private_id`, one extent map, and a
# `DSTREAM_ID` record counting the inodes that read it. Writing through one of
# them has to leave the other reading what it read.
set -euo pipefail
mkdir -p clones
python3 -c "
import os
for name, n in (('small', 5000), ('medium', 200000), ('big', 3000000)):
    with open('clones/' + name, 'wb') as f:
        f.write(bytes((i * 7 + len(name)) % 251 for i in range(min(n, 4096))) * (n // 4096 + 1))
        f.truncate(n)
"
for f in small medium big; do
    cp -c "clones/$f" "clones/$f.clone"
    cp -c "clones/$f" "clones/$f.clone2"
done
# A clone of a clone, and one that is then partly overwritten by macOS itself.
cp -c clones/medium.clone clones/medium.grandchild
printf 'macOS wrote this' | dd of=clones/big.clone2 bs=1 seek=1000 conv=notrunc status=none
sync
