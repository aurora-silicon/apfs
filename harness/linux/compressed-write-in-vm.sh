#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Writing to a file macOS compressed.
#
# Such a file keeps its bytes in an attribute with an empty data stream. A
# driver that writes into that stream leaves a file reading as zeros up to the
# write, with every byte of the original gone. macOS decompresses on the first
# write; so must this.
set -u
M=/mnt/apfs
python3 - "$M" <<'PY'
import hashlib, os, sys
M = sys.argv[1]
bad = []
def h(b): return hashlib.sha256(b).hexdigest()

names = [n for n in sorted(os.listdir(os.path.join(M, 'bin')))]
before = {}
for n in names:
    p = os.path.join(M, 'bin', n)
    before[n] = open(p, 'rb').read()

# Append to one: everything before the append must still be there.
p = os.path.join(M, 'bin', names[0])
n0 = len(before[names[0]])
with open(p, 'ab') as f:
    f.write(b'APPENDED')
after = open(p, 'rb').read()
if after[:n0] != before[names[0]]:
    bad.append('%s lost its contents when appended to' % names[0])
if after[n0:] != b'APPENDED':
    bad.append('%s did not take the append' % names[0])

# Overwrite in the middle of another.
p = os.path.join(M, 'bin', names[1])
orig = before[names[1]]
with open(p, 'r+b') as f:
    f.seek(1000)
    f.write(b'OVERWRITTEN')
after = open(p, 'rb').read()
if len(after) != len(orig):
    bad.append('%s changed length when written in the middle' % names[1])
if after[:1000] != orig[:1000] or after[1011:] != orig[1011:]:
    bad.append('%s lost bytes around a middle write' % names[1])
if after[1000:1011] != b'OVERWRITTEN':
    bad.append('%s did not take the middle write' % names[1])

# Truncate a third to nothing: it must actually be empty afterwards.
p = os.path.join(M, 'bin', names[2])
with open(p, 'r+b') as f:
    f.truncate(0)
if os.path.getsize(p) != 0:
    bad.append('%s was not truncated' % names[2])
if open(p, 'rb').read() != b'':
    bad.append('%s still reads its old contents after truncation' % names[2])

# And truncate a fourth to half its length.
p = os.path.join(M, 'bin', names[3])
orig = before[names[3]]
half = len(orig) // 2
with open(p, 'r+b') as f:
    f.truncate(half)
after = open(p, 'rb').read()
if after != orig[:half]:
    bad.append('%s is not the first half of what it was' % names[3])

# Changing only an inode's own fields must not change what the file is: a
# reply to chmod carries a length, the kernel believes it for as long as it
# caches attributes, and a compressed file's length is not its data stream's.
p = os.path.join(M, 'bin', names[4])
orig = before[names[4]]
os.chmod(p, 0o640)
if os.path.getsize(p) != len(orig):
    bad.append('%s reports %d bytes after a chmod, not %d'
               % (names[4], os.path.getsize(p), len(orig)))
if open(p, 'rb').read() != orig:
    bad.append('%s reads differently after a chmod' % names[4])
os.utime(p, (1700000000, 1700000000))
if os.path.getsize(p) != len(orig) or open(p, 'rb').read() != orig:
    bad.append('%s changed when its times were set' % names[4])
os.link(p, p + '.link')
if os.path.getsize(p + '.link') != len(orig):
    bad.append('a link to %s reports the wrong length' % names[4])
os.unlink(p + '.link')

# Asking for more room than the volume holds must be refused without taking
# the mount, or the work before it, with it — including on a file that has to
# be expanded before it can be written to at all.
import ctypes
libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int,
                           ctypes.c_longlong, ctypes.c_longlong]
p = os.path.join(M, 'bin', names[5])
orig = before[names[5]]
with open(p, 'r+b') as f:
    if libc.fallocate(f.fileno(), 0, 0, 1 << 40) == 0:
        bad.append('a terabyte was accepted on a volume this size')
    elif ctypes.get_errno() != 28:
        bad.append('refused with %d, not ENOSPC' % ctypes.get_errno())
if open(p, 'rb').read()[:len(orig)] != orig:
    bad.append('%s lost its contents to a refused reservation' % names[5])
with open(os.path.join(M, 'still-writing'), 'wb') as f:
    f.write(b'the mount still works')
if open(os.path.join(M, 'still-writing'), 'rb').read() != b'the mount still works':
    bad.append('the mount stopped taking writes after a refusal')

# Sharing blocks into a compressed file has to expand it first, exactly as a
# write does: leaving the attribute in place would give the file two answers
# about what it holds, and macOS would go on reading the older one.
src = os.path.join(M, 'bin', names[6])
dst = os.path.join(M, 'bin', names[7])
want = before[names[6]]
with open(src, 'rb') as a, open(dst, 'r+b') as b:
    n, at = 1, 0
    while n and at < len(want):
        n = os.copy_file_range(a.fileno(), b.fileno(), 1 << 20, at, at)
        at += n
    b.truncate(at)
if open(dst, 'rb').read() != want:
    bad.append('%s is not what was copied into it' % names[7])

# A refusal that got as far as changing records must leave readers looking at
# the records, not at the view they had before it.
p = os.path.join(M, 'bin', names[8])
orig = before[names[8]]
os.stat(p)
with open(p, 'r+b') as f:
    if libc.fallocate(f.fileno(), 0, 0, 1 << 40) == 0:
        bad.append('a terabyte was accepted for %s' % names[8])
if open(p, 'rb').read()[:len(orig)] != orig:
    bad.append('%s reads wrongly after a refusal that expanded it' % names[8])

# What cp actually does. coreutils looks at st_blocks, sees far fewer than the
# length implies, and asks where the data starts; a driver that answers "there
# is none" gets a correctly sized file of zeros written out, with no error
# anywhere. So the copy is made with the real tool and compared byte for byte.
p = os.path.join(M, 'bin', names[-1])
orig = before[names[-1]]
copy = '/var/tmp/copied-by-cp'
if os.path.exists(copy):
    os.unlink(copy)
rc = os.system("cp '%s' '%s'" % (p, copy))
if rc != 0:
    bad.append('cp of %s exited %d' % (names[-1], rc))
elif open(copy, 'rb').read() != orig:
    got = os.path.getsize(copy)
    bad.append('cp of %s produced %d bytes that are not its contents'
               % (names[-1], got))
os.unlink(copy)

# And what cp asks before it copies.
fd = os.open(p, os.O_RDONLY)
try:
    if os.lseek(fd, 0, os.SEEK_DATA) != 0:
        bad.append('%s says its data does not start at nothing' % names[-1])
    if os.lseek(fd, 0, os.SEEK_HOLE) != len(orig):
        bad.append('%s says it has a hole in it' % names[-1])
except OSError as e:
    bad.append('seeking in %s failed with %d' % (names[-1], e.errno))
finally:
    os.close(fd)

# The two attributes a compressed file keeps its contents in are macOS's own
# business, and macOS shows none of it: neither name is listed, both read as
# no such attribute, and removing one says the same. Writing one is answered
# by decompressing the file first, so the attribute stops being where the
# contents are before the caller's bytes go on.
listed = os.listxattr(p)
for attr in ('com.apple.ResourceFork', 'com.apple.decmpfs'):
    if attr in listed:
        bad.append('%s is listed on a compressed file' % attr)
    try:
        os.getxattr(p, attr)
        bad.append('%s could be read from a compressed file' % attr)
    except OSError as e:
        if e.errno != 61:
            bad.append('reading %s failed with %d, not ENODATA' % (attr, e.errno))
    try:
        os.removexattr(p, attr)
        bad.append('%s could be removed from a compressed file' % attr)
    except OSError as e:
        if e.errno != 61:
            bad.append('removing %s failed with %d, not ENODATA' % (attr, e.errno))
if open(p, 'rb').read() != orig:
    bad.append('%s changed while its attributes were being asked about' % names[-1])

# And the write, which macOS answers by decompressing.
q = os.path.join(M, 'bin', names[-2])
kept = before[names[-2]]
os.setxattr(q, 'com.apple.decmpfs', b'not a header any more')
if open(q, 'rb').read() != kept:
    bad.append('%s lost its contents when its decmpfs attribute was set' % names[-2])
if os.getxattr(q, 'com.apple.decmpfs') != b'not a header any more':
    bad.append('%s did not take the attribute it was given' % names[-2])

# Removing one takes its attributes with it, and the resource fork's blocks
# with those: a fork large enough to have spilled into a stream of its own is
# space fsck_apfs will notice going missing.
gone = names[9:10]
for n in gone:
    os.unlink(os.path.join(M, 'bin', n))
    if os.path.exists(os.path.join(M, 'bin', n)):
        bad.append('%s is still there after being removed' % n)

# The ones nothing touched must be untouched.
used = set(names[:10]) | {names[-1], names[-2]}
for n in names:
    if n in used or n in gone:
        continue
    if open(os.path.join(M, 'bin', n), 'rb').read() != before[n]:
        bad.append('%s changed without being written' % n)

for b in bad:
    print('BAD:', b)
PY
exit 0
