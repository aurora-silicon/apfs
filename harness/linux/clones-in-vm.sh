#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Writing to a file macOS cloned must leave its siblings alone.
#
# clonefile(2) gives two inodes one data stream, counted by a DSTREAM_ID
# record. The extent map is shared as well as the blocks, so a driver that
# edits it in place through one inode changes what the other reads — and
# freeing an extent through one takes the other's blocks with it.
set -u
M=/mnt/apfs/clones
python3 - "$M" <<'PY'
import hashlib, os, sys
M = sys.argv[1]
bad = []
def h(p):
    return hashlib.sha256(open(p, 'rb').read()).hexdigest()

names = sorted(os.listdir(M))
before = {n: h(os.path.join(M, n)) for n in names}

# Overwrite the middle of one clone of each size.
for base in ('small', 'medium', 'big'):
    p = os.path.join(M, base + '.clone')
    with open(p, 'r+b') as f:
        f.seek(2000)
        f.write(b'CHANGED THROUGH THE MOUNT')
        f.flush()
        os.fsync(f.fileno())

# Truncate another to nothing.
for base in ('small', 'medium', 'big'):
    p = os.path.join(M, base + '.clone2')
    with open(p, 'r+b') as f:
        f.truncate(0)

# The originals, and the grandchild, must be exactly as they were.
for n in names:
    p = os.path.join(M, n)
    if n.endswith('.clone') or n.endswith('.clone2'):
        continue
    got = h(p)
    if got != before[n]:
        bad.append('%s changed when a clone of it was written' % n)

# And what was written must have gone where it was asked to.
for base in ('small', 'medium', 'big'):
    p = os.path.join(M, base + '.clone')
    data = open(p, 'rb').read()
    if data[2000:2025] != b'CHANGED THROUGH THE MOUNT':
        bad.append('%s.clone did not take the write' % base)
    if data[:2000] != open(os.path.join(M, base), 'rb').read()[:2000]:
        bad.append('%s.clone lost the bytes before the write' % base)
    if os.path.getsize(os.path.join(M, base + '.clone2')) != 0:
        bad.append('%s.clone2 was not truncated' % base)

# Now delete the originals; the clones must survive with their contents.
kept = {}
for base in ('small', 'medium', 'big'):
    kept[base] = h(os.path.join(M, base + '.clone'))
    os.unlink(os.path.join(M, base))
for base in ('small', 'medium', 'big'):
    if h(os.path.join(M, base + '.clone')) != kept[base]:
        bad.append('%s.clone changed when the file it was cloned from went' % base)

# Asking for more room than the volume holds, against a clone: the copy the
# driver makes of the shared extent map is real work, and a refusal after it
# must still be a refusal rather than the end of the batch.
import ctypes
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int,
                           ctypes.c_longlong, ctypes.c_longlong]
p = os.path.join(M, 'big.clone')
kept_bytes = open(p, 'rb').read()
with open(p, 'r+b') as f:
    if libc.fallocate(f.fileno(), 0, 0, 1 << 40) == 0:
        bad.append('a terabyte was accepted on a volume this size')
    elif ctypes.get_errno() != 28:
        bad.append('refused with %d, not ENOSPC' % ctypes.get_errno())
if open(p, 'rb').read()[:len(kept_bytes)] != kept_bytes:
    bad.append('big.clone lost its contents to a refused reservation')
with open(os.path.join(M, 'still-writing'), 'wb') as f:
    f.write(b'the mount still works')
if open(os.path.join(M, 'still-writing'), 'rb').read() != b'the mount still works':
    bad.append('the mount stopped taking writes after a refusal')

for b in bad:
    print('BAD:', b)
PY
exit 0
