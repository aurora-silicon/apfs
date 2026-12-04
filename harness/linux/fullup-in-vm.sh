#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Fill the volume, and check that the driver says so rather than losing data.
#
# A filesystem that runs out of room has to refuse the write that would have
# gone past the end, keep everything already written, and go on working once
# room is made. Getting this wrong is how a daily driver eats a file.
set -u
M=/mnt/apfs
mkdir -p "$M/fill" || { echo "BAD: could not make a working directory"; exit 0; }

python3 - "$M" <<'PY'
import errno, hashlib, os, sys
M = sys.argv[1]
bad = []

# Known-good files first: these must survive everything below.
keep = {}
for i in range(20):
    p = os.path.join(M, 'fill', 'keep%02d' % i)
    data = os.urandom(20000)
    open(p, 'wb').write(data)
    keep[p] = hashlib.sha256(data).hexdigest()

# Now fill it, one megabyte at a time, until the driver refuses.
n = 0
err = None
chunk = os.urandom(1 << 20)
while True:
    p = os.path.join(M, 'fill', 'blob%05d' % n)
    try:
        with open(p, 'wb') as f:
            f.write(chunk)
            f.flush()
            os.fsync(f.fileno())
    except OSError as e:
        err = e
        try:
            os.unlink(p)
        except OSError:
            pass
        break
    n += 1
    if n > 20000:
        bad.append('the volume never filled up')
        break
if err is None:
    bad.append('filling the volume raised nothing')
elif err.errno != errno.ENOSPC:
    bad.append('a full volume gave %s, not ENOSPC' % errno.errorcode.get(err.errno, err.errno))
print('filled with %d MiB before %s' % (n, err))

# Everything written before the volume filled must still be there and right.
for p, want in keep.items():
    try:
        got = hashlib.sha256(open(p, 'rb').read()).hexdigest()
    except OSError as e:
        bad.append('%s could not be read after the volume filled: %s' % (p, e))
        continue
    if got != want:
        bad.append('%s changed while the volume filled' % p)

# statfs has to agree that there is nothing left.
st = os.statvfs(M)
if st.f_bavail * st.f_frsize > 64 << 20:
    bad.append('statfs still claims %d MiB free' % (st.f_bavail * st.f_frsize >> 20))

# Making room has to make the volume usable again.
for i in range(min(n, 40)):
    os.unlink(os.path.join(M, 'fill', 'blob%05d' % i))
p = os.path.join(M, 'fill', 'after')
data = os.urandom(100000)
try:
    open(p, 'wb').write(data)
except OSError as e:
    bad.append('a write after making room failed: %s' % e)
else:
    if hashlib.sha256(open(p, 'rb').read()).hexdigest() != hashlib.sha256(data).hexdigest():
        bad.append('a file written after making room reads back wrong')

for b in bad:
    print('BAD:', b)
PY
exit 0
