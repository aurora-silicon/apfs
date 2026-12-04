#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Exercise the record types a driver must understand. Run with CWD on the
# mounted test volume.
set -euo pipefail

mkdir -p dir/nested/deeper empty
echo "hello apfs" > file.txt
printf 'x%.0s' {1..100000} > medium.bin
dd if=/dev/urandom of=large.bin bs=1m count=8 status=none

# Sparse: a hole followed by data.
dd if=/dev/urandom of=sparse.bin bs=1 count=4096 seek=10485760 status=none

# Symlinks, both short (inline) and long.
ln -s file.txt link-short
ln -s "$(printf 'a%.0s' {1..300})" link-long

# Hard links produce sibling records and a private-directory entry.
ln file.txt hardlink-a
ln file.txt dir/hardlink-b

# Extended attributes: inline and stream-backed.
xattr -w user.small "inline value" file.txt
python3 -c "import sys; sys.stdout.write('y'*8192)" > /tmp/apfuse-big-xattr
xattr -w -f user.big "$(cat /tmp/apfuse-big-xattr)" file.txt 2>/dev/null || \
  xattr -w user.big "$(cat /tmp/apfuse-big-xattr)" file.txt
rm -f /tmp/apfuse-big-xattr

# Resource fork lands in com.apple.ResourceFork.
printf 'resource data' > file.txt/..namedfork/rsrc 2>/dev/null || true

# Finder info.
xattr -w com.apple.FinderInfo "$(python3 -c "print('0'*64)")" dir 2>/dev/null || true

# Unicode: composed vs decomposed, and case variants.
mkdir -p "$(printf 'caf\xc3\xa9')"
touch "$(printf 'cafe\xcc\x81-decomposed')"
touch UPPER lower MiXeD
touch "space name" "tab	name" "emoji-🍎"

# Clones share extents until written.
cp -c large.bin clone.bin 2>/dev/null || cp large.bin clone.bin
printf 'modified' | dd of=clone.bin bs=1 seek=0 conv=notrunc status=none

# Compression: the decmpfs path.
mkdir -p compressed
cp /System/Library/Kernels/kernel compressed/kernel 2>/dev/null || \
  dd if=/dev/zero of=compressed/zeros bs=1m count=4 status=none

# Devices and FIFOs need root; skip silently if unavailable.
mkfifo fifo 2>/dev/null || true

# Directory with many entries to force a multi-level tree.
mkdir -p many
for i in $(seq 1 2000); do : > "many/f$i"; done

# Permissions and flags.
chmod 0751 dir
chflags uchg file.txt 2>/dev/null || true
chflags nouchg file.txt 2>/dev/null || true

sync
