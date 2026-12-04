#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Real tools against the mount, each checked rather than merely run.
# Anything wrong prints a line beginning BAD:.
set -u
M=/mnt/apfs
SRC=/var/tmp/torture-src
say() { echo "BAD: $*"; }

# A source tree to work from, made once outside the mount so comparisons are
# against something the driver never touched.
if [[ ! -d $SRC ]]; then
    mkdir -p "$SRC"
    python3 - "$SRC" <<'PY'
import os, random, sys
root = sys.argv[1]
random.seed(20260908)
words = open('/usr/share/dict/words').read().split() if os.path.exists('/usr/share/dict/words') else ['alpha','beta','gamma']
for d in range(24):
    p = os.path.join(root, 'dir%02d' % d, 'sub%d' % (d % 3))
    os.makedirs(p, exist_ok=True)
    for f in range(40):
        name = os.path.join(p, 'f%03d.txt' % f)
        n = random.choice([0, 1, 100, 4095, 4096, 4097, 65536, 200000])
        with open(name, 'wb') as fh:
            fh.write(bytes(random.getrandbits(8) for _ in range(min(n, 4096))) * (max(n, 1) // 4096 + 1))
            fh.truncate(n)
# A few big ones, and a deep path.
with open(os.path.join(root, 'big.bin'), 'wb') as fh:
    fh.write(os.urandom(8 << 20))
deep = root
for i in range(30):
    deep = os.path.join(deep, 'd%d' % i)
os.makedirs(deep, exist_ok=True)
open(os.path.join(deep, 'bottom'), 'w').write('deep\n')
PY
    ( cd "$SRC" && find . -type f -print0 | sort -z | xargs -0 sha256sum > /var/tmp/torture-src.sums )
fi

rm -rf "$M/work"; mkdir -p "$M/work" || { say "could not make a working directory"; exit 0; }

# --- tar: extract, compare, repack ------------------------------------------
tar -C "$SRC" -cf /var/tmp/t.tar . 2>/dev/null || say "tar could not read the source"
tar -C "$M/work" -xf /var/tmp/t.tar || say "tar extract failed"
diff -r "$SRC" "$M/work" >/dev/null 2>&1 || say "the extracted tree differs from the source"
( cd "$M/work" && find . -type f -print0 | sort -z | xargs -0 sha256sum ) > /var/tmp/t.sums 2>/dev/null
diff -q /var/tmp/torture-src.sums /var/tmp/t.sums >/dev/null || say "checksums differ after extraction"

# --- rsync: mirror twice; the second pass must have nothing to do ------------
rsync -a --delete "$SRC/" "$M/mirror/" || say "rsync failed"
OUT=$(rsync -ai --delete "$SRC/" "$M/mirror/" | grep -v '^$' | head -5)
[[ -z "$OUT" ]] || say "a second rsync still had work: $(echo "$OUT" | head -1)"
diff -r "$SRC" "$M/mirror" >/dev/null 2>&1 || say "the mirror differs from the source"

# --- git: a repository built, branched, checked out and checked -------------
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@t GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@t
git init -q "$M/repo" 2>/dev/null || say "git init failed"
cp -a "$SRC/." "$M/repo/" 2>/dev/null
git -C "$M/repo" add -A 2>/dev/null || say "git add failed"
git -C "$M/repo" commit -qm first 2>/dev/null || say "git commit failed"
git -C "$M/repo" checkout -qb other 2>/dev/null
find "$M/repo" -name 'f00*.txt' -delete
echo changed > "$M/repo/newfile"
git -C "$M/repo" add -A && git -C "$M/repo" commit -qm second 2>/dev/null || say "second commit failed"
git -C "$M/repo" checkout -q master 2>/dev/null || git -C "$M/repo" checkout -q main 2>/dev/null || say "checkout back failed"
S=$(git -C "$M/repo" status --porcelain | head -3)
[[ -z "$S" ]] || say "the checked-out tree is dirty: $(echo "$S" | head -1)"
git -C "$M/repo" fsck --no-progress >/dev/null 2>&1 || say "git fsck found a problem"
git -C "$M/repo" gc -q 2>/dev/null || say "git gc failed"
git -C "$M/repo" fsck --no-progress >/dev/null 2>&1 || say "git fsck found a problem after gc"

# --- gcc and make: mmap, O_TRUNC, rename ------------------------------------
mkdir -p "$M/build"
python3 - "$M/build" <<'PY'
import sys, os
d = sys.argv[1]
for i in range(60):
    open(os.path.join(d, 'm%02d.c' % i), 'w').write(
        '#include <stdio.h>\nint f%02d(void){return %d;}\n' % (i, i))
open(os.path.join(d, 'main.c'), 'w').write(
    '#include <stdio.h>\n' + ''.join('int f%02d(void);\n' % i for i in range(60)) +
    'int main(void){long s=0;' + ''.join('s+=f%02d();' % i for i in range(60)) +
    'printf("%ld\\n", s); return 0;}\n')
open(os.path.join(d, 'Makefile'), 'w').write(
    'OBJS=$(patsubst %.c,%.o,$(wildcard *.c))\nall: prog\nprog: $(OBJS)\n\t$(CC) -o $@ $(OBJS)\n')
PY
make -C "$M/build" -j8 >/dev/null 2>&1 || say "make failed"
[[ "$("$M/build/prog" 2>/dev/null)" == "1770" ]] || say "the program the mount built gives the wrong answer"
make -C "$M/build" -j8 -B >/dev/null 2>&1 || say "a rebuild failed"

# --- fio: random mixed I/O with its own verification ------------------------
fio --name=mix --directory="$M" --size=64M --numjobs=4 --bs=4k \
    --rw=randrw --rwmixread=50 --verify=crc32c --verify_fatal=1 \
    --group_reporting --output=/var/tmp/fio.txt --minimal >/dev/null 2>&1 \
    || say "fio reported a verification failure"
rm -f "$M"/mix.*.0

# --- everything still reads as it should ------------------------------------
( cd "$M/work" && find . -type f -print0 | sort -z | xargs -0 sha256sum ) > /var/tmp/t2.sums 2>/dev/null
diff -q /var/tmp/torture-src.sums /var/tmp/t2.sums >/dev/null || say "checksums drifted while the rest ran"
exit 0
