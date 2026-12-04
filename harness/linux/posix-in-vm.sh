#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The Linux half of posix.sh: the calls programs actually reach for.
set -u
M=${1:-/mnt/apfs}
python3 - "$M" <<'PY'
import hashlib, mmap, os, signal, socket, sys

M = sys.argv[1]
bad = []
d = os.path.join(M, "posix")
os.makedirs(d, exist_ok=True)


def check(cond, what):
    if not cond:
        bad.append(what)


# 1. A shared mapping is the file: what is written through it is in the file,
#    and what is written to the file is in the mapping.
p = os.path.join(d, "shared")
with open(p, "wb") as f:
    f.write(b"." * 65536)
with open(p, "r+b") as f:
    m = mmap.mmap(f.fileno(), 65536)
    m[0:5] = b"first"
    m[40960:40965] = b"later"
    m.flush()
    check(open(p, "rb").read()[:5] == b"first", "mmap: a shared write is not in the file")
    check(open(p, "rb").read()[40960:40965] == b"later",
          "mmap: a shared write further in is not in the file")
    # And the other way: a write through the descriptor shows in the mapping.
    os.pwrite(f.fileno(), b"THIRD", 8192)
    check(m[8192:8197] == b"THIRD", "mmap: a write is not visible in the mapping")
    m.close()
with open(p, "rb") as f:
    check(f.read()[:5] == b"first", "mmap: the write did not survive unmapping")

# 2. Two mappings of one file are one file.
with open(p, "r+b") as a, open(p, "r+b") as b:
    ma = mmap.mmap(a.fileno(), 65536)
    mb = mmap.mmap(b.fileno(), 65536)
    ma[100:104] = b"both"
    ma.flush()
    check(mb[100:104] == b"both", "mmap: two mappings do not see each other")
    ma.close()
    mb.close()

# 3. A private mapping keeps its changes to itself.
p = os.path.join(d, "private")
with open(p, "wb") as f:
    f.write(b"o" * 8192)
with open(p, "r+b") as f:
    m = mmap.mmap(f.fileno(), 8192, flags=mmap.MAP_PRIVATE)
    m[0:4] = b"mine"
    m.close()
check(open(p, "rb").read()[:4] == b"oooo", "mmap: a private write reached the file")

# 4. A hole reads as zeros through a mapping, and can be written through one.
p = os.path.join(d, "holey")
with open(p, "wb") as f:
    f.truncate(1 << 20)
    f.seek((1 << 20) - 4)
    f.write(b"end!")
with open(p, "r+b") as f:
    m = mmap.mmap(f.fileno(), 1 << 20)
    check(m[4096:8192] == b"\0" * 4096, "mmap: a hole does not read as zeros")
    m[65536:65541] = b"solid"
    m.flush()
    m.close()
got = open(p, "rb").read()
check(got[65536:65541] == b"solid", "mmap: a write into a hole was lost")
check(got[4096:8192] == b"\0" * 4096, "mmap: writing into a hole disturbed the rest")
check(got[-4:] == b"end!", "mmap: the tail of the file changed")

# 5. Reading past the end of a mapping's file is a bus error, not data.
p = os.path.join(d, "shrinker")
with open(p, "wb") as f:
    f.write(b"z" * 65536)
pid = os.fork()
if pid == 0:
    try:
        f = open(p, "r+b")
        m = mmap.mmap(f.fileno(), 65536)
        os.truncate(p, 4096)
        _ = m[60000]
    except Exception:
        os._exit(3)
    os._exit(0)
_, status = os.waitpid(pid, 0)
check(os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGBUS
      or os.WIFEXITED(status) and os.WEXITSTATUS(status) == 3,
      "mmap: reading past a truncated file gave data rather than a fault")

# 6. Appending from two descriptors at once lands both lots of bytes.
p = os.path.join(d, "appended")
open(p, "wb").close()
fds = [os.open(p, os.O_WRONLY | os.O_APPEND) for _ in range(2)]
for i in range(200):
    os.write(fds[i % 2], b"%03d\n" % i)
for fd in fds:
    os.close(fd)
lines = open(p, "rb").read().split(b"\n")[:-1]
check(len(lines) == 200, "append: %d lines of 200" % len(lines))
check(sorted(lines) == sorted(b"%03d" % i for i in range(200)),
      "append: writes overwrote each other")

# 7. Scattered reads and writes.
p = os.path.join(d, "vectored")
fd = os.open(p, os.O_RDWR | os.O_CREAT, 0o644)
os.writev(fd, [b"one", b"two", b"three"])
os.pwrite(fd, b"XY", 1)
bufs = [bytearray(3), bytearray(8)]
os.lseek(fd, 0, os.SEEK_SET)
os.readv(fd, bufs)
check(bytes(bufs[0]) == b"oXY", "readv: got %r" % bytes(bufs[0]))
check(bytes(bufs[1]) == b"twothree", "readv: got %r" % bytes(bufs[1]))
os.close(fd)

# 8. sendfile, which is how a server hands a file to a socket.
p = os.path.join(d, "sent")
body = bytes(range(256)) * 2000
with open(p, "wb") as f:
    f.write(body)
a, b = socket.socketpair()
a.setblocking(True)
fd = os.open(p, os.O_RDONLY)
sent, at = 0, 0
got = bytearray()
while at < len(body):
    n = os.sendfile(a.fileno(), fd, at, 1 << 16)
    if n == 0:
        break
    at += n
    while len(got) < at:
        got += b.recv(1 << 16)
os.close(fd)
a.close()
b.close()
check(bytes(got) == body, "sendfile: %d of %d bytes, and not the same ones"
      % (len(got), len(body)))

# 9. copy_file_range, which is what cp reaches for. Sharing blocks is an
#    optimisation; when it cannot be done — inside one file, across an
#    unaligned offset — the bytes still have to arrive.
def copy_whole(src, dst):
    with open(src, "rb") as a, open(dst, "wb") as b:
        at, n = 0, 1
        while n:
            n = os.copy_file_range(a.fileno(), b.fileno(), 1 << 20, at, at)
            at += n
    return at

pat = bytes((i * 11 + 5) & 0xFF for i in range(1 << 20))
p = os.path.join(d, "copied")
with open(p, "wb") as f:
    f.write(pat)
q = os.path.join(d, "copy")
copy_whole(p, q)
check(open(q, "rb").read() == pat, "copy_file_range: the copy is not the original")

# Unaligned, and shorter than a block.
r = os.path.join(d, "copy-odd")
with open(p, "rb") as a, open(r, "wb") as b:
    got = os.copy_file_range(a.fileno(), b.fileno(), 1000, 4097, 0)
check(got == 1000, "copy_file_range: unaligned copy moved %r bytes" % got)
check(open(r, "rb").read() == pat[4097:5097], "copy_file_range: unaligned copy is wrong")

# Within one file: legal, and the bytes must move.
s = os.path.join(d, "self-copy")
with open(s, "wb") as f:
    f.write(pat[: 64 << 10])
with open(s, "r+b") as f:
    moved = os.copy_file_range(f.fileno(), f.fileno(), 4096, 0, 32 << 10)
check(moved == 4096, "copy_file_range: a copy within one file moved %r bytes" % moved)
got = open(s, "rb").read()
check(got[32 << 10 : (32 << 10) + 4096] == pat[:4096],
      "copy_file_range: a copy within one file put the wrong bytes there")

os.sync()
for x in bad:
    print("BAD:", x)
PY
exit 0
