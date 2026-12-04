#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Every write the kernel module can do, judged by macOS.
#
# One case per line of what the driver is meant to be able to change about a
# volume, run against the corpus image that has the awkward version of it.
# Each case says what it does and what that is supposed to add and take away;
# kmod-write.sh checks the structure with fsck_apfs and then reads the volume
# back to see that nothing else moved.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
W=harness/linux/kmod-write.sh
FAIL=0
OUT=${TMPDIR:-/tmp}/apfuse-kmod-suite
mkdir -p "$OUT"
ONLY=${1:-}

run() {
    local name=$1; shift
    [[ -z $ONLY || $name == *$ONLY* ]] || return 0
    printf '\n--- %s\n' "$name"
    local log=$OUT/$name.log
    "$W" "$@" > "$log" 2>&1
    if grep -q 'KMOD WRITE OK' "$log"; then
        sed -n 's/^KMOD WRITE OK/  ok/p' "$log"
    else
        echo "  FAIL  $name"
        sed 's/^/    /' "$log" | tail -25
        FAIL=1
    fi
}

# Mounting a volume for writing is not a reason to write to it.
run idle harness/corpus/basic.img none

run mkdir harness/corpus/basic.img \
    'mkdir /mnt/k/newdir' '/newdir'

run create harness/corpus/basic.img \
    'touch /mnt/k/newfile' '/newfile'

run nested harness/corpus/basic.img \
    'mkdir -p /mnt/k/a/b/c && touch /mnt/k/a/b/c/f' \
    '/a
/a/b
/a/b/c
/a/b/c/f'

run rmdir harness/corpus/basic.img \
    'rmdir /mnt/k/empty' '' '/empty'

run unlink harness/corpus/basic.img \
    'rm /mnt/k/file.txt' '' '/file.txt'

# A file with blocks under it: the blocks have to come back, and the extent
# reference has to go with them.
run unlink-data harness/corpus/basic.img \
    'rm /mnt/k/medium.bin' '' '/medium.bin'

# A file made of a shared data stream. Removing one clone must leave the
# stream, its blocks and the other clones' contents exactly as they were.
run unlink-clone harness/corpus/clones.img \
    'B=$(sha256sum /mnt/k/clones/big | cut -d" " -f1); rm /mnt/k/clones/big.clone; A=$(sha256sum /mnt/k/clones/big | cut -d" " -f1); [ "$A" = "$B" ]' \
    '' '/clones/big.clone'

# And then the last user of it, which is what finally takes the blocks.
run unlink-clones-all harness/corpus/clones.img \
    'rm /mnt/k/clones/big /mnt/k/clones/big.clone /mnt/k/clones/big.clone2' \
    '' '/clones/big
/clones/big.clone
/clones/big.clone2'

# A compressed file keeps its contents in an extended attribute or a fork,
# so what has to go with it is not an extent.
run unlink-compressed harness/corpus/compress.img \
    'rm /mnt/k/compressed/text_1m' '' '/compressed/text_1m'

# One with a resource fork, which is a data stream under a different name.
run unlink-fork harness/corpus/compress.img \
    'rm /mnt/k/compressed/text_5m' '' '/compressed/text_5m'

# Enough entries to make the directory tree grow past one node, split it, and
# then grow the object map that names the nodes.
run many harness/corpus/basic.img \
    'mkdir /mnt/k/bulk; for i in $(seq 1 2000); do : > /mnt/k/bulk/f$i; done' \
    "/bulk
$(seq 1 2000 | sed 's|^|/bulk/f|')"

# Taking them away again empties the nodes back out, which is the other half
# of the same machinery.
run many-gone harness/corpus/basic.img \
    'mkdir /mnt/k/g; for i in $(seq 1 800); do : > /mnt/k/g/f$i; done; sync; for i in $(seq 1 800); do rm /mnt/k/g/f$i; done; rmdir /mnt/k/g' \
    '' ''

# ------------------------------------------------------------- file data
#
# Payloads made on this side, copied in by the driver, and read back by macOS,
# which is the only judge of whether what reached the device is what was
# written. The digests come from the same bytes the guest copies.
python3 harness/oracle/payloads.py harness/tmp
D=harness/tmp/DIGESTS
dg() { awk -v n="$1" '$1 == n {print $2}' "$D"; }

run write-small harness/corpus/basic.img \
    'cp /mnt/share/harness/tmp/small.bin /mnt/k/w-small' \
    '/w-small' '' "/w-small $(dg small.bin)"

run write-page harness/corpus/basic.img \
    'cp /mnt/share/harness/tmp/page.bin /mnt/k/w-page' \
    '/w-page' '' "/w-page $(dg page.bin)"

# Not a whole number of blocks: the tail of the last one has to read as zero
# to macOS and the size has to say where the file really stops.
run write-odd harness/corpus/basic.img \
    'cp /mnt/share/harness/tmp/odd.bin /mnt/k/w-odd' \
    '/w-odd' '' "/w-odd $(dg odd.bin)"

# Big enough to need more than one run of blocks, and to be written back by
# the page cache rather than at close.
run write-big harness/corpus/basic.img \
    'cp /mnt/share/harness/tmp/big.bin /mnt/k/w-big' \
    '/w-big' '' "/w-big $(dg big.bin)"

run write-huge harness/corpus/basic.img \
    'cp /mnt/share/harness/tmp/huge.bin /mnt/k/w-huge' \
    '/w-huge' '' "/w-huge $(dg huge.bin)"

# Written in small pieces, which is where an extent that grows in place earns
# its keep — and where one that does not shows up as a thousand records.
run write-dribble harness/corpus/basic.img \
    'for i in $(seq 1 300); do printf "%04d-0123456789abcdef\n" $i >> /mnt/k/w-drib; done' \
    '/w-drib'

# Written once, then written again over the top: the same blocks, no new ones.
run write-over harness/corpus/basic.img \
    'cp /mnt/share/harness/tmp/big.bin /mnt/k/w-over; sync; cp /mnt/share/harness/tmp/big.bin /mnt/k/w-over' \
    '/w-over' '' "/w-over $(dg big.bin)"

# Made shorter, which has to give the blocks back as well as the length.
run truncate-down harness/corpus/basic.img \
    'cp /mnt/share/harness/tmp/big.bin /mnt/k/w-cut; sync; truncate -s 4096 /mnt/k/w-cut' \
    '/w-cut' '' "/w-cut $(head -c 4096 harness/tmp/big.bin | shasum -a 256 | cut -d" " -f1)"

# And longer, which makes a hole rather than writing zeroes.
run truncate-up harness/corpus/basic.img \
    'cp /mnt/share/harness/tmp/page.bin /mnt/k/w-grow; sync; truncate -s 1048576 /mnt/k/w-grow' \
    '/w-grow'

# A hole in the middle, written round.
run write-sparse harness/corpus/basic.img \
    'dd if=/dev/zero of=/mnt/k/w-hole bs=1 count=1 seek=1048576 2>/dev/null; printf hello | dd of=/mnt/k/w-hole bs=1 conv=notrunc 2>/dev/null' \
    '/w-hole'

# Written and taken away again, so the blocks it took come back.
run write-gone harness/corpus/basic.img \
    'cp /mnt/share/harness/tmp/big.bin /mnt/k/w-tmp; sync; rm /mnt/k/w-tmp' '' ''

# What a build does: many files, each written once.
run write-many harness/corpus/basic.img \
    'mkdir /mnt/k/wm; for i in $(seq 1 400); do cp /mnt/share/harness/tmp/small.bin /mnt/k/wm/f$i; done' \
    "/wm
$(seq 1 400 | sed 's|^|/wm/f|')"

# ------------------------------------------------- the other kinds of thing
#
# A symbolic link keeps its target in an attribute, a device node keeps its
# numbers in an extended field, and macOS has to read back what each of them
# is as well as that it is there.

run symlink harness/corpus/basic.img \
    'ln -s /some/where/else /mnt/k/s-abs; ln -s file.txt /mnt/k/s-rel; readlink /mnt/k/s-abs | grep -qx /some/where/else' \
    '/s-abs
/s-rel'

run symlink-long harness/corpus/basic.img \
    'ln -s "$(python3 -c "print(\"d/\" * 500 + \"leaf\")")" /mnt/k/s-long' \
    '/s-long'

run mknod harness/corpus/basic.img \
    'mkfifo /mnt/k/n-fifo; mknod /mnt/k/n-chr c 1 3; mknod /mnt/k/n-blk b 7 0' \
    '/n-fifo
/n-chr
/n-blk'

run chmod harness/corpus/basic.img \
    'chmod 0711 /mnt/k/dir; chmod 0600 /mnt/k/lower; chown 1000:1000 /mnt/k/lower' \
    '' '' '' '/dir
/lower'

run symlink-gone harness/corpus/basic.img \
    'ln -s wherever /mnt/k/s-tmp; sync; rm /mnt/k/s-tmp' '' ''

# --------------------------------------------------------- more than one name
#
# A second name for a file turns the file's own record from the description
# of its name into one of several, and macOS reads a volume where those are
# out of step as a damaged one.

run link harness/corpus/basic.img \
    'ln /mnt/k/lower /mnt/k/l-two; [ "$(stat -c %h /mnt/k/lower)" = 2 ]' \
    '/l-two' '' '' '/lower'

run link-many harness/corpus/basic.img \
    'ln /mnt/k/lower /mnt/k/l-a; ln /mnt/k/l-a /mnt/k/l-b; mkdir /mnt/k/ld; ln /mnt/k/l-b /mnt/k/ld/l-c; [ "$(stat -c %h /mnt/k/lower)" = 4 ]' \
    '/l-a
/l-b
/ld
/ld/l-c' '' '' '/lower'

# Down to one name again: what is left has to look like a file that never had
# more, because that is what macOS wrote for every other file on the volume.
run link-undo harness/corpus/basic.img \
    'ln /mnt/k/lower /mnt/k/l-a; ln /mnt/k/l-a /mnt/k/l-b; sync; rm /mnt/k/l-a /mnt/k/l-b; [ "$(stat -c %h /mnt/k/lower)" = 1 ]' \
    '' '' '' '/lower'

# One name of a file macOS itself gave three names to.
run link-existing harness/corpus/basic.img \
    'rm /mnt/k/file.txt; [ "$(stat -c %h /mnt/k/hardlink-a)" = 2 ]' \
    '' '/file.txt' '' '/hardlink-a
/dir/hardlink-b'

# And all of them, which finally takes the file with it.
run link-existing-all harness/corpus/basic.img \
    'rm /mnt/k/file.txt /mnt/k/hardlink-a /mnt/k/dir/hardlink-b' \
    '' '/file.txt
/hardlink-a
/dir/hardlink-b'

# ------------------------------------------------------------ moving a name
#
# Four things say where something is: the entry in its directory, that
# directory's count, the record for the thing itself, and — when it has more
# than one name — the record for this particular one.

run rename harness/corpus/basic.img \
    'mv /mnt/k/lower /mnt/k/moved' '/moved' '/lower'

run rename-dir harness/corpus/basic.img \
    'mv /mnt/k/dir /mnt/k/dir-moved' \
    '/dir-moved
/dir-moved/hardlink-b
/dir-moved/nested
/dir-moved/nested/deeper' \
    '/dir
/dir/hardlink-b
/dir/nested
/dir/nested/deeper'

run rename-across harness/corpus/basic.img \
    'mkdir /mnt/k/rd; mv /mnt/k/medium.bin /mnt/k/rd/there' \
    '/rd
/rd/there' '/medium.bin'

# Onto a name that is already taken, which takes the thing that was there.
run rename-over harness/corpus/basic.img \
    'mv /mnt/k/lower /mnt/k/UPPER' '' '/lower' '' '/UPPER'

run rename-dir-into harness/corpus/basic.img \
    'mkdir /mnt/k/rd; mv /mnt/k/empty /mnt/k/rd/empty' \
    '/rd
/rd/empty' '/empty'

# A name of a file that has several: the entry moves and so does the record
# that says what that name is.
run rename-link harness/corpus/basic.img \
    'mv /mnt/k/hardlink-a /mnt/k/dir/renamed; [ "$(stat -c %h /mnt/k/file.txt)" = 3 ]' \
    '/dir/renamed' '/hardlink-a' '' '/file.txt
/dir/hardlink-b'

# And the one the file's own record was describing.
run rename-link-own harness/corpus/basic.img \
    'mv /mnt/k/file.txt /mnt/k/dir/first' \
    '/dir/first' '/file.txt' '' '/hardlink-a
/dir/hardlink-b'

run rename-many harness/corpus/basic.img \
    'mkdir /mnt/k/ra /mnt/k/rb; for i in $(seq 1 400); do : > /mnt/k/ra/f$i; done; sync; for i in $(seq 1 400); do mv /mnt/k/ra/f$i /mnt/k/rb/g$i; done' \
    "/ra
/rb
$(seq 1 400 | sed 's|^|/rb/g|')"

# ------------------------------------------------------- extended attributes

run xattr harness/corpus/basic.img \
    'setfattr -n user.one -v hello /mnt/k/lower; setfattr -n user.two -v world /mnt/k/lower; [ "$(getfattr --only-values -n user.one /mnt/k/lower)" = hello ]' \
    '' '' '' '/lower'

run xattr-replace harness/corpus/basic.img \
    'setfattr -n user.small -v replaced /mnt/k/file.txt; [ "$(getfattr --only-values -n user.small /mnt/k/file.txt)" = replaced ]' \
    '' '' '' '/file.txt
/hardlink-a
/dir/hardlink-b'

# Over one macOS put in a stream of its own, whose blocks have to come back.
run xattr-over-stream harness/corpus/basic.img \
    'setfattr -n user.big -v small /mnt/k/file.txt' \
    '' '' '' '/file.txt
/hardlink-a
/dir/hardlink-b'

run xattr-remove harness/corpus/basic.img \
    'setfattr -x user.small /mnt/k/file.txt' \
    '' '' '' '/file.txt
/hardlink-a
/dir/hardlink-b'

run xattr-remove-stream harness/corpus/basic.img \
    'setfattr -x user.big /mnt/k/file.txt' \
    '' '' '' '/file.txt
/hardlink-a
/dir/hardlink-b'

run xattr-big harness/corpus/basic.img \
    'python3 -c "import os; os.setxattr(\"/mnt/k/lower\", b\"user.k\", b\"z\" * 3000)"' \
    '' '' '' '/lower'

run xattr-many harness/corpus/basic.img \
    'for i in $(seq 1 60); do setfattr -n user.a$i -v v$i /mnt/k/lower; done' \
    '' '' '' '/lower'

# ------------------------------------------------------- writing to a clone
#
# A cloned file and the file it was cloned from are two names over one set of
# blocks. Writing to one of them must not be a write to the other.

run clone-write harness/corpus/clones.img \
    'B=$(sha256sum /mnt/k/clones/big | cut -d" " -f1); printf CHANGED | dd of=/mnt/k/clones/big.clone bs=1 conv=notrunc 2>/dev/null; A=$(sha256sum /mnt/k/clones/big | cut -d" " -f1); [ "$A" = "$B" ]' \
    '' '' '' '/clones/big.clone'

run clone-write-original harness/corpus/clones.img \
    'B=$(sha256sum /mnt/k/clones/medium.clone | cut -d" " -f1); printf CHANGED | dd of=/mnt/k/clones/medium bs=1 conv=notrunc 2>/dev/null; A=$(sha256sum /mnt/k/clones/medium.clone | cut -d" " -f1); [ "$A" = "$B" ]' \
    '' '' '' '/clones/medium'

run clone-truncate harness/corpus/clones.img \
    'truncate -s 4096 /mnt/k/clones/small.clone2' \
    '' '' '' '/clones/small.clone2'

# ------------------------------------------------ compressed, and then not
#
# macOS keeps a compressed file's contents in an attribute and marks the
# inode. Writing to one has to leave a file that is no longer compressed and
# that macOS still reads as what it now holds.

run uncompress harness/corpus/compress.img \
    'B=$(sha256sum /mnt/k/compressed/text_64k | cut -d" " -f1); printf CHANGED | dd of=/mnt/k/compressed/text_64k bs=1 conv=notrunc 2>/dev/null; A=$(sha256sum /mnt/k/compressed/text_64k | cut -d" " -f1); [ "$A" != "$B" ]' \
    '' '' '' '/compressed/text_64k'

# One whose contents were in a resource fork rather than in the attribute.
run uncompress-fork harness/corpus/compress.img \
    'printf CHANGED | dd of=/mnt/k/compressed/text_5m bs=1 conv=notrunc 2>/dev/null' \
    '' '' '' '/compressed/text_5m'

run uncompress-append harness/corpus/compress.img \
    'cat /mnt/share/harness/tmp/page.bin >> /mnt/k/compressed/zeros_64k' \
    '' '' '' '/compressed/zeros_64k'

run uncompress-truncate harness/corpus/compress.img \
    'truncate -s 100 /mnt/k/compressed/text_1m' \
    '' '' '' '/compressed/text_1m'

# ---------------------------------------------------------------- mappings

run mmap harness/corpus/basic.img \
    'python3 -c "
import mmap
f = open(\"/mnt/k/m-file\", \"w+b\"); f.write(b\"0\" * 65536); f.flush()
m = mmap.mmap(f.fileno(), 65536)
m[0:5] = b\"hello\"; m[40000:40005] = b\"world\"; m.flush(); m.close(); f.close()
"' '/m-file'

run mmap-existing harness/corpus/basic.img \
    'python3 -c "
import mmap
f = open(\"/mnt/k/medium.bin\", \"r+b\")
m = mmap.mmap(f.fileno(), 4096)
m[0:4] = b\"MMAP\"; m.flush(); m.close(); f.close()
"' '' '' '' '/medium.bin'

# ------------------------------------------------------------ all at once
#
# Every change to a tree is made under one lock, so what these look for is not
# a torn tree but the things that go wrong around a lock: a count kept
# somewhere else, a cached answer that outlived what it was about, an
# operation that read something before taking the lock and used it after.

run parallel-dirs harness/corpus/basic.img \
    'for w in 1 2 3 4 5 6 7 8; do ( mkdir /mnt/k/p$w; for i in $(seq 1 250); do : > /mnt/k/p$w/f$i; done ) & done; wait' \
    "$(for w in 1 2 3 4 5 6 7 8; do echo /p$w; seq 1 250 | sed "s|^|/p$w/f|"; done)"

# The same directory from eight writers, which is eight of them wanting the
# same leaf of the tree.
run parallel-one-dir harness/corpus/basic.img \
    'mkdir /mnt/k/pd; sync; for w in 1 2 3 4 5 6 7 8; do ( for i in $(seq 1 250); do : > /mnt/k/pd/w$w-$i; done ) & done; wait' \
    "/pd
$(for w in 1 2 3 4 5 6 7 8; do seq 1 250 | sed "s|^|/pd/w$w-|"; done)"

run parallel-mixed harness/corpus/basic.img \
    'mkdir /mnt/k/pm; sync;
     ( for i in $(seq 1 200); do cp /mnt/share/harness/tmp/page.bin /mnt/k/pm/a$i; done ) &
     ( for i in $(seq 1 200); do : > /mnt/k/pm/b$i; done ) &
     ( for i in $(seq 1 200); do mkdir /mnt/k/pm/d$i; done ) &
     ( for i in $(seq 1 200); do ln -s target /mnt/k/pm/s$i; done ) &
     wait
     ( for i in $(seq 1 200); do rm /mnt/k/pm/b$i; done ) &
     ( for i in $(seq 1 200); do mv /mnt/k/pm/a$i /mnt/k/pm/c$i; done ) &
     wait' \
    "/pm
$(seq 1 200 | sed 's|^|/pm/c|')
$(seq 1 200 | sed 's|^|/pm/d|')
$(seq 1 200 | sed 's|^|/pm/s|')"

# Eight readers while eight writers are working, which is what a build does.
run parallel-read-write harness/corpus/basic.img \
    'mkdir /mnt/k/pr; sync;
     for w in 1 2 3 4 5 6 7 8; do ( for i in $(seq 1 200); do : > /mnt/k/pr/w$w-$i; done ) & done
     for w in 1 2 3 4; do ( for i in $(seq 1 40); do ls -f /mnt/k/pr >/dev/null; cat /mnt/k/many/f1 >/dev/null; done ) & done
     wait' \
    "/pr
$(for w in 1 2 3 4 5 6 7 8; do seq 1 200 | sed "s|^|/pr/w$w-|"; done)"

printf '\n'
[[ $FAIL == 0 ]] && echo "KMOD WRITE SUITE OK" || echo "KMOD WRITE SUITE FAIL"
exit $FAIL
