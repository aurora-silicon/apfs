#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Everything a filesystem is asked to do, done through the mount under test.
set -euo pipefail
cd "${1:?usage: write-workload.sh <mountpoint>}"

mkdir -p tree/a/b/c
echo "small file" > tree/a/small.txt
printf 'unaligned' > tree/a/odd
head -c 300000 /dev/urandom > tree/a/b/big.bin
head -c 4096 /dev/zero | tr '\0' 'A' > tree/a/b/exact.bin

# Append in pieces, which should coalesce into one run.
: > tree/a/append.bin
for i in 1 2 3 4 5 6 7 8; do
    head -c 8192 /dev/zero | tr '\0' "$i" >> tree/a/append.bin
done

# Overwrite the middle of a file.
head -c 16384 /dev/zero | tr '\0' 'X' > tree/a/over.bin
printf 'MIDDLE' | dd of=tree/a/over.bin bs=1 seek=8000 conv=notrunc status=none

# Sparse.
truncate -s 1048576 tree/a/sparse.bin
printf 'end' | dd of=tree/a/sparse.bin bs=1 seek=1048573 conv=notrunc status=none

# Truncate down and back up.
head -c 65536 /dev/zero | tr '\0' 'T' > tree/a/shrink.bin
truncate -s 1000 tree/a/shrink.bin
truncate -s 70000 tree/a/shrink.bin

# Names.
ln -s ../small.txt tree/a/b/link
ln tree/a/small.txt tree/a/hard.txt
mv tree/a/b/c tree/a/moved
mv tree/a/odd tree/a/moved/odd

# Attributes.
chmod 0640 tree/a/small.txt
python3 -c "
import os
os.setxattr('tree/a/small.txt', 'user.short', b'value')
os.setxattr('tree/a/small.txt', 'user.long', b'L' * 9000)"
touch -d '2001-02-03 04:05:06' tree/a/small.txt
# A file kept only for its timestamps, so that macOS checks them.
echo stamped > tree/a/stamped
touch -d '1999-12-31 23:58:57' tree/a/stamped

# Many small files, the shape a source tree has.
mkdir -p tree/many
for i in $(seq 1 200); do echo "file $i" > "tree/many/f$i"; done
for i in $(seq 1 100); do rm "tree/many/f$i"; done

# Devices and pipes, which have no data of their own.
mkfifo tree/a/pipe
mknod tree/a/chardev c 1 3 2>/dev/null || true
mknod tree/a/blockdev b 7 0 2>/dev/null || true

# Preallocation.
: > tree/a/preallocated
python3 -c "
import os
f = open('tree/a/preallocated', 'r+b')
os.posix_fallocate(f.fileno(), 0, 200000)
f.close()"

# Removals.
echo doomed > tree/doomed
rm tree/doomed
mkdir tree/emptydir
rmdir tree/emptydir
python3 -c "import os; os.removexattr('tree/a/small.txt', 'user.short')"
sync

# Names that macOS treats as one: the default format folds case and ignores
# normal form, so these must not become two entries.
mkdir -p tree/names
echo one > tree/names/Mixed.txt
echo two > tree/names/lower
mv tree/names/lower tree/names/MIXED2.TXT
python3 - <<'PY'
import os
# Composed and decomposed spellings of the same name.
composed = "café.txt"
open(os.path.join("tree/names", composed), "w").write("composed\n")
decomposed = "café.txt"
try:
    st = os.stat(os.path.join("tree/names", decomposed))
    open("tree/names/normalisation-is-one-name", "w").write(str(st.st_size) + "\n")
except FileNotFoundError:
    open("tree/names/normalisation-made-two", "w").write("\n")
PY
# Overwriting through a differently cased name must replace, not duplicate.
echo three > tree/names/mixed.txt
rm tree/names/mixed2.txt
sync

# Copying a file should share its blocks rather than duplicate them, which is
# what APFS does and what copy_file_range asks for.
head -c 262144 /dev/urandom > tree/a/source.bin
cp tree/a/source.bin tree/a/clone.bin
printf 'DIVERGE' | dd of=tree/a/clone.bin bs=1 seek=8192 conv=notrunc status=none
cp tree/a/source.bin tree/a/clone-untouched.bin
# Appending after a clone makes one file extent span two extent references,
# which is a shape only this produces.
head -c 40960 /dev/urandom >> tree/a/clone-untouched.bin
sync
