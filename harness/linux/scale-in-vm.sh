#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The Linux half of scale.sh: a directory with far more entries than a node
# holds, and a file far longer than a thirty-two bit offset reaches.
set -u
M=${1:-/mnt/apfs}
COUNT=${2:-20000}
python3 - "$M" "$COUNT" <<'PY'
import hashlib, os, sys

M, count = sys.argv[1], int(sys.argv[2])
bad = []

# One directory, many entries: every level of the tree above a leaf gets used,
# and readdir has to walk it without repeating or skipping an entry.
d = os.path.join(M, "many")
os.makedirs(d, exist_ok=True)
names = ["f%06d%s" % (i, "-" + "x" * (i % 40)) for i in range(count)]
for i, n in enumerate(names):
    with open(os.path.join(d, n), "wb") as f:
        f.write(b"%d\n" % i)
listed = os.listdir(d)
if len(listed) != count:
    bad.append("listed %d of %d entries" % (len(listed), count))
if sorted(listed) != sorted(names):
    bad.append("the listing is not the set of names written")
# Every entry has to be findable by name, not only by listing.
for n in names[::997]:
    if not os.path.exists(os.path.join(d, n)):
        bad.append("%s was listed but cannot be looked up" % n)

# Half of them go; the rest have to stay findable.
for n in names[::2]:
    os.unlink(os.path.join(d, n))
left = os.listdir(d)
if len(left) != count - len(names[::2]):
    bad.append("after removing half, %d entries remain" % len(left))
for n in names[1::2][::499]:
    if not os.path.exists(os.path.join(d, n)):
        bad.append("%s went with the entries that were removed" % n)

# A file longer than four gigabytes, written where it is cheap to.
p = os.path.join(M, "huge.bin")
SIZE = 6 << 30
marks = [0, 1 << 30, (4 << 30) - 4096, 4 << 30, (4 << 30) + 12345, SIZE - 8192]
with open(p, "wb") as f:
    f.truncate(SIZE)
    for at in marks:
        f.seek(at)
        f.write(b"%016x-mark" % at)
    f.flush()
    os.fsync(f.fileno())
if os.path.getsize(p) != SIZE:
    bad.append("the long file is %d bytes, not %d" % (os.path.getsize(p), SIZE))
with open(p, "rb") as f:
    for at in marks:
        f.seek(at)
        got = f.read(21)
        if got != b"%016x-mark" % at:
            bad.append("at %d the long file reads %r" % (at, got))
    # And the holes between the marks are still holes.
    f.seek((2 << 30) + 500)
    if f.read(4096) != b"\0" * 4096:
        bad.append("a hole in the long file is not zeros")

# A dense file big enough to need many runs, checked by digest.
p = os.path.join(M, "dense.bin")
chunk = bytes(range(256)) * 4096  # 1 MiB
want = hashlib.sha256()
with open(p, "wb") as f:
    for _ in range(768):
        f.write(chunk)
        want.update(chunk)
    f.flush()
    os.fsync(f.fileno())
got = hashlib.sha256()
with open(p, "rb") as f:
    while block := f.read(1 << 20):
        got.update(block)
if got.hexdigest() != want.hexdigest():
    bad.append("the dense file does not read back as it was written")

os.sync()
for b in bad:
    print("BAD:", b)
print("SCALE COUNTS %d entries left, %d byte file" % (len(left), SIZE))
PY
exit 0
