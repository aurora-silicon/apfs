#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# fallocate(2) in every mode the driver claims to support.
#
# The kernel promises the caller that the space is there, so a hole is not an
# answer: a later write into the range has to succeed. Punching has no fallback
# in userspace at all, so a file system that refuses it breaks the programs
# that use it. And a file whose stream reaches past its end — which is what
# KEEP_SIZE leaves — must not show those blocks when the length grows over
# them.
set -eu
M=${1:-/mnt/apfs}
python3 - "$M" <<'PY'
import ctypes, os, sys

M = sys.argv[1]
bad = []

libc = ctypes.CDLL("libc.so.6", use_errno=True)
libc.fallocate.argtypes = [ctypes.c_int, ctypes.c_int,
                           ctypes.c_longlong, ctypes.c_longlong]

KEEP_SIZE = 0x01
PUNCH_HOLE = 0x02
ZERO_RANGE = 0x10

def falloc(fd, mode, off, length):
    if libc.fallocate(fd, mode, off, length) != 0:
        e = ctypes.get_errno()
        raise OSError(e, os.strerror(e))

def check(cond, what):
    if not cond:
        bad.append(what)

def blocks(path):
    return os.stat(path).st_blocks * 512

d = os.path.join(M, "falloc")
os.makedirs(d, exist_ok=True)
MB = 1 << 20

# 1. Plain: the length grows and the room is really there.
p = os.path.join(d, "plain")
with open(p, "wb") as f:
    falloc(f.fileno(), 0, 0, MB)
check(os.path.getsize(p) == MB, "plain: length is not what was asked for")
check(blocks(p) >= MB, "plain: no blocks behind the length")
check(open(p, "rb").read() == b"\0" * MB, "plain: reserved space is not zeros")
with open(p, "r+b") as f:
    f.seek(MB - 10)
    f.write(b"0123456789")
check(open(p, "rb").read()[-10:] == b"0123456789", "plain: write into the range was lost")

# 2. KEEP_SIZE reserves initialized blocks without changing the visible size.
p = os.path.join(d, "keepsize")
with open(p, "wb") as f:
    f.write(b"x" * 100)
    f.flush()
    falloc(f.fileno(), KEEP_SIZE, 0, MB)
check(os.path.getsize(p) == 100, "keepsize: length moved")
check(blocks(p) >= MB, "keepsize: reservation disappeared after close")
with open(p, "r+b") as f:
    f.truncate(MB)
got = open(p, "rb").read()
check(got[:100] == b"x" * 100, "keepsize: the file's own bytes went")
check(got[100:] == b"\0" * (MB - 100), "keepsize: growing over the range showed something")

# 3. Past the end: only the range asked for is backed, the gap stays a hole.
p = os.path.join(d, "sparse")
with open(p, "wb") as f:
    falloc(f.fileno(), 0, MB, 4096)
check(os.path.getsize(p) == MB + 4096, "sparse: wrong length")
check(blocks(p) < MB, "sparse: the gap was filled in rather than left a hole")
check(open(p, "rb").read() == b"\0" * (MB + 4096), "sparse: not all zeros")

# 4. Punching whole blocks.
pat = bytes((i * 7 + 3) & 0xFF for i in range(MB))
p = os.path.join(d, "punched")
with open(p, "wb") as f:
    f.write(pat)
    f.flush()
    os.fsync(f.fileno())
full = blocks(p)
with open(p, "r+b") as f:
    falloc(f.fileno(), PUNCH_HOLE | KEEP_SIZE, 256 << 10, 256 << 10)
got = open(p, "rb").read()
check(len(got) == MB, "punched: length changed")
check(got[: 256 << 10] == pat[: 256 << 10], "punched: bytes before the hole changed")
check(got[256 << 10 : 512 << 10] == b"\0" * (256 << 10), "punched: hole does not read as zeros")
check(got[512 << 10 :] == pat[512 << 10 :], "punched: bytes after the hole changed")
check(blocks(p) < full, "punched: no space was given back")

# 5. Punching inside blocks: the edges are cleared where they lie.
p = os.path.join(d, "punched-edges")
with open(p, "wb") as f:
    f.write(pat)
    f.flush()
with open(p, "r+b") as f:
    falloc(f.fileno(), PUNCH_HOLE | KEEP_SIZE, 1000, 9000)
got = open(p, "rb").read()
check(got[:1000] == pat[:1000], "edges: bytes before changed")
check(got[1000:10000] == b"\0" * 9000, "edges: range not cleared")
check(got[10000:] == pat[10000:], "edges: bytes after changed")

# 6. Punching entirely inside one block.
p = os.path.join(d, "punched-tiny")
with open(p, "wb") as f:
    f.write(pat[:8192])
with open(p, "r+b") as f:
    falloc(f.fileno(), PUNCH_HOLE | KEEP_SIZE, 100, 50)
got = open(p, "rb").read()
check(got[:100] + got[150:] == pat[:100] + pat[150:8192], "tiny: wrong bytes changed")
check(got[100:150] == b"\0" * 50, "tiny: range not cleared")

# 7. Zeroing keeps the room, so a write into it still works.
p = os.path.join(d, "zeroed")
with open(p, "wb") as f:
    f.write(pat)
with open(p, "r+b") as f:
    falloc(f.fileno(), ZERO_RANGE | KEEP_SIZE, 128 << 10, 2048)
got = open(p, "rb").read()
check(len(got) == MB, "zeroed: length changed")
check(got[128 << 10 : (128 << 10) + 2048] == b"\0" * 2048, "zeroed: range not cleared")
check(got[(128 << 10) + 2048 :] == pat[(128 << 10) + 2048 :], "zeroed: too much cleared")

# 8. Zeroing past the end without KEEP_SIZE lengthens the file.
p = os.path.join(d, "zeroed-grown")
with open(p, "wb") as f:
    f.write(b"y" * 4096)
with open(p, "r+b") as f:
    falloc(f.fileno(), ZERO_RANGE, 8192, 4096)
check(os.path.getsize(p) == 12288, "grown: length did not follow the range")
got = open(p, "rb").read()
check(got == b"y" * 4096 + b"\0" * 8192, "grown: contents wrong")

# 9. Writing back into a hole that was punched.
p = os.path.join(d, "refilled")
with open(p, "wb") as f:
    f.write(pat)
with open(p, "r+b") as f:
    falloc(f.fileno(), PUNCH_HOLE | KEEP_SIZE, 0, 512 << 10)
    f.seek(4096)
    f.write(b"back")
got = open(p, "rb").read()
check(got[4096:4100] == b"back", "refilled: the write was lost")
check(got[:4096] == b"\0" * 4096, "refilled: hole before the write is not zeros")
check(got[4100 : 512 << 10] == b"\0" * ((512 << 10) - 4100), "refilled: hole after the write is not zeros")
check(got[512 << 10 :] == pat[512 << 10 :], "refilled: the rest of the file changed")

# 10. What the driver does not do, it must say so about rather than pretend.
p = os.path.join(d, "unsupported")
with open(p, "wb") as f:
    f.write(b"z" * 65536)
    try:
        falloc(f.fileno(), 0x08, 0, 4096)  # COLLAPSE_RANGE
        bad.append("unsupported: collapse range was accepted")
    except OSError as e:
        check(e.errno in (95, 22), "unsupported: wrong errno for collapse range")

# 11. Reserving past the end of an empty file: a hole before the range, and a
#     length that stays at nothing.
p = os.path.join(d, "beyond")
with open(p, "wb") as f:
    falloc(f.fileno(), KEEP_SIZE, MB, 4096)
check(os.path.getsize(p) == 0, "beyond: the length moved")
check(blocks(p) >= 4096, "beyond: the requested block was not reserved")
with open(p, "r+b") as f:
    f.truncate(MB + 4096)
check(open(p, "rb").read() == b"\0" * (MB + 4096),
      "beyond: growing over the range showed something")

# 12. Asking for more than the volume holds must be refused, and the mount has
#     to go on working: the refusal cannot take the writes before it with it.
p = os.path.join(d, "toobig")
with open(p, "wb") as f:
    f.write(b"before" * 100)
    f.flush()
    os.fsync(f.fileno())
    allocated = os.fstat(f.fileno()).st_blocks
    for mode in (0, KEEP_SIZE, ZERO_RANGE, ZERO_RANGE | KEEP_SIZE):
        try:
            falloc(f.fileno(), mode, 0, 1 << 40)
            bad.append("toobig: a terabyte was accepted on a volume this size")
        except OSError as e:
            check(e.errno == 28, "toobig: refused with %d, not ENOSPC" % e.errno)
        check(os.fstat(f.fileno()).st_blocks == allocated, "toobig: refusal consumed data blocks")
with open(p, "rb") as f:
    check(f.read(601) == b"before" * 100 and os.fstat(f.fileno()).st_size == 600,
          "toobig: refusal modified the file")
with open(os.path.join(d, "after"), "wb") as f:
    f.write(b"the mount still works")
check(open(os.path.join(d, "after"), "rb").read() == b"the mount still works",
      "toobig: the mount stopped taking writes")

# 13. Where the holes are, as cp, tar and rsync ask.
def where(path, off, whence):
    fd = os.open(path, os.O_RDONLY)
    try:
        return os.lseek(fd, off, whence)
    except OSError as e:
        return e.errno
    finally:
        os.close(fd)

D, H = os.SEEK_DATA, os.SEEK_HOLE
cases = [
    ("plain", 0, D, 0),
    ("plain", 0, H, MB),
    ("sparse", 0, D, MB),
    ("sparse", 0, H, 0),
    ("sparse", MB, H, MB + 4096),
    ("punched", 0, H, 256 << 10),
    ("punched", 256 << 10, D, 512 << 10),
    ("punched", 512 << 10, H, MB),
    ("refilled", 0, D, 4096),
    ("refilled", 4096, H, 8192),
    ("refilled", 8192, D, 512 << 10),
]
for name, off, whence, want in cases:
    got = where(os.path.join(d, name), off, whence)
    check(got == want, "lseek: %s at %d whence %d gave %r, wanted %d"
          % (name, off, whence, got, want))
# Past the end there is nothing to find, either way.
check(where(os.path.join(d, "plain"), MB, D) == 6, "lseek: data past the end was found")
check(where(os.path.join(d, "plain"), MB, H) == 6, "lseek: hole past the end was found")

# 14. And the tools that act on what those answers say. cp, tar and rsync all
#     have modes that skip a file's holes rather than read them; a driver that
#     reports the holes wrongly makes them write out something else.
import subprocess, tempfile, shutil

if bad:
    for b in bad:
        print("BAD:", b)
    sys.exit(1)
work = tempfile.mkdtemp(prefix="apfs-fallocate-")
want = {}
for name in sorted(os.listdir(d)):
    p = os.path.join(d, name)
    if os.path.isfile(p):
        want[name] = open(p, "rb").read()

def same(where, how):
    for name, body in want.items():
        got_path = os.path.join(where, name)
        if not os.path.exists(got_path):
            check(False, "%s: %s did not arrive" % (how, name))
            continue
        got = open(got_path, "rb").read()
        if got != body:
            check(False, "%s: %s is %d bytes and not what it was (%d)"
                  % (how, name, len(got), len(body)))

os.makedirs(work + "/sparse-cp", exist_ok=True)
subprocess.run("cp --sparse=always %s/* %s/sparse-cp/" % (d, work), shell=True, check=True)
same(work + "/sparse-cp", "cp --sparse=always")

subprocess.run("tar -Scf %s/s.tar -C %s falloc" % (work, M), shell=True, check=True)
os.makedirs(work + "/untarred", exist_ok=True)
subprocess.run("tar xf %s/s.tar -C %s/untarred" % (work, work), shell=True, check=True)
same(work + "/untarred/falloc", "tar -S")

os.makedirs(work + "/rsynced", exist_ok=True)
subprocess.run("rsync -aS %s/ %s/rsynced/" % (d, work), shell=True, check=True)
same(work + "/rsynced", "rsync -S")
shutil.rmtree(work)

fd = os.open(M, os.O_DIRECTORY)
try:
    os.fsync(fd)
finally:
    os.close(fd)
for b in bad:
    print("BAD:", b)
PY
exit 0
