#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# A file whose last name goes while something still holds it open has to stay
# readable through that handle, and has to be gone once the handle is.
set -u
cd /mnt/apfs
python3 - <<'PY'
import os, tempfile
fails = []

# The classic temporary file: created, unlinked at once, used through the fd.
fd, path = tempfile.mkstemp(dir='/mnt/apfs')
os.write(fd, b'before unlink ')
os.unlink(path)
if os.path.exists(path):
    fails.append('BAD: the name survived the unlink')
os.write(fd, b'and after')
os.lseek(fd, 0, 0)
got = os.read(fd, 64)
if got != b'before unlink and after':
    fails.append('BAD: an unlinked open file read back as %r' % got)
os.fsync(fd)
os.close(fd)
if os.path.exists(path):
    fails.append('BAD: the name came back')

# Larger, so it holds real extents, and read after the close of one of two
# handles.
p = '/mnt/apfs/big'
fd = os.open(p, os.O_CREAT | os.O_RDWR, 0o644)
os.write(fd, b'x' * 300000)
second = os.open(p, os.O_RDONLY)
os.unlink(p)
if len(os.pread(second, 300000, 0)) != 300000:
    fails.append('BAD: a second handle lost the contents')
os.close(fd)
if len(os.pread(second, 300000, 0)) != 300000:
    fails.append('BAD: closing one handle took the file away from the other')
os.close(second)

# A directory is never parked: rmdir of an empty one takes it at once.
os.mkdir('/mnt/apfs/adir')
os.rmdir('/mnt/apfs/adir')
if os.path.exists('/mnt/apfs/adir'):
    fails.append('BAD: an empty directory survived rmdir')

# One with links left is not parked either.
open('/mnt/apfs/one', 'wb').write(b'linked')
os.link('/mnt/apfs/one', '/mnt/apfs/two')
h = os.open('/mnt/apfs/one', os.O_RDONLY)
os.unlink('/mnt/apfs/one')
if os.read(h, 16) != b'linked':
    fails.append('BAD: a file with a name left stopped reading')
os.close(h)
if not os.path.exists('/mnt/apfs/two'):
    fails.append('BAD: unlinking one name took the other')

for f in fails:
    print(f)
PY
exit 0
