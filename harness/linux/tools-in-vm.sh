#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Ordinary tools over a tree of files macOS compressed.
#
# A compressed file keeps its length in its inode, its contents in an
# attribute, and nothing at all in its data stream. Every path that reads the
# stream and calls that the file has been a separate bug — a write that
# discarded it, a stat that reported nothing, a copy that produced nothing, a
# seek that said the whole file was a hole. Rather than find them one at a
# time, this runs the tools people actually run and checks every byte.
set -u
M=${1:-/mnt/apfs}
SUB=${2:-bin}
cd "$M" || exit 1
mkdir -p /var/tmp/ct && rm -rf /var/tmp/ct && mkdir -p /var/tmp/ct

bad=0
say() { echo "BAD: $*"; bad=1; }

# What every one of them should agree on.
( cd "$M/$SUB" && sha256sum * ) | LC_ALL=C sort > /var/tmp/ct/want.txt
[ -s /var/tmp/ct/want.txt ] || say "nothing to compare"

# cp, the plain one and the archiving one.
cp "$M"/$SUB/* /var/tmp/ct/plain/ 2>/dev/null || { mkdir -p /var/tmp/ct/plain; cp "$M"/$SUB/* /var/tmp/ct/plain/; }
( cd /var/tmp/ct/plain && sha256sum * ) | LC_ALL=C sort > /var/tmp/ct/plain.txt
diff -q /var/tmp/ct/want.txt /var/tmp/ct/plain.txt >/dev/null || say "cp did not copy the contents"

cp -a "$M/$SUB" /var/tmp/ct/archived
( cd /var/tmp/ct/archived && sha256sum * ) | LC_ALL=C sort > /var/tmp/ct/archived.txt
diff -q /var/tmp/ct/want.txt /var/tmp/ct/archived.txt >/dev/null || say "cp -a did not copy the contents"

# cp --sparse, which asks where the data is rather than assuming.
mkdir -p /var/tmp/ct/sparse
cp --sparse=always "$M"/$SUB/* /var/tmp/ct/sparse/
( cd /var/tmp/ct/sparse && sha256sum * ) | LC_ALL=C sort > /var/tmp/ct/sparse.txt
diff -q /var/tmp/ct/want.txt /var/tmp/ct/sparse.txt >/dev/null || say "cp --sparse=always lost the contents"

# tar, both ways round.
tar cf /var/tmp/ct/bin.tar -C "$M" "$SUB"
mkdir -p /var/tmp/ct/untarred && tar xf /var/tmp/ct/bin.tar -C /var/tmp/ct/untarred
( cd /var/tmp/ct/untarred/$SUB && sha256sum * ) | LC_ALL=C sort > /var/tmp/ct/tar.txt
diff -q /var/tmp/ct/want.txt /var/tmp/ct/tar.txt >/dev/null || say "tar did not carry the contents"

# tar with sparse handling, which seeks.
tar -Scf /var/tmp/ct/bin-sparse.tar -C "$M" "$SUB"
mkdir -p /var/tmp/ct/untarred-s && tar xf /var/tmp/ct/bin-sparse.tar -C /var/tmp/ct/untarred-s
( cd /var/tmp/ct/untarred-s/$SUB && sha256sum * ) | LC_ALL=C sort > /var/tmp/ct/tars.txt
diff -q /var/tmp/ct/want.txt /var/tmp/ct/tars.txt >/dev/null || {
    say "tar -S did not carry the contents"
    diff /var/tmp/ct/want.txt /var/tmp/ct/tars.txt | head -6 | sed 's/^/BAD:   /'
    for f in "$M"/$SUB/*; do
        n=$(basename "$f")
        a=$(stat -c %s "$f"); b=$(stat -c %s "/var/tmp/ct/untarred-s/$SUB/$n" 2>/dev/null || echo missing)
        [ "$a" = "$b" ] || echo "BAD:   $n is $a here and $b out of tar -S"
    done
}

# rsync, including the sparse mode.
mkdir -p /var/tmp/ct/rsynced /var/tmp/ct/rsynced-s
rsync -a "$M/$SUB/" /var/tmp/ct/rsynced/
( cd /var/tmp/ct/rsynced && sha256sum * ) | LC_ALL=C sort > /var/tmp/ct/rsync.txt
diff -q /var/tmp/ct/want.txt /var/tmp/ct/rsync.txt >/dev/null || say "rsync did not copy the contents"
rsync -aS "$M/$SUB/" /var/tmp/ct/rsynced-s/
( cd /var/tmp/ct/rsynced-s && sha256sum * ) | LC_ALL=C sort > /var/tmp/ct/rsyncs.txt
diff -q /var/tmp/ct/want.txt /var/tmp/ct/rsyncs.txt >/dev/null || say "rsync -S did not copy the contents"

# Copying back onto the volume itself, which is what an install does. Left
# out when the mount cannot be written to, which is what the kernel module is
# for now; everything above reads, and reading is what it is being held to.
if [ "${APFUSE_RO:-0}" != 1 ]; then
    cp -a /var/tmp/ct/plain "$M/copied-back"
    ( cd "$M/copied-back" && sha256sum * ) | LC_ALL=C sort > /var/tmp/ct/back.txt
    diff -q /var/tmp/ct/want.txt /var/tmp/ct/back.txt >/dev/null || say "copying back onto the volume lost the contents"
fi

# And the tools that only look.
for f in "$M"/$SUB/*; do
    size=$(stat -c %s "$f")
    real=$(wc -c < "$f")
    [ "$size" = "$real" ] || say "$(basename "$f") stats as $size and reads as $real"
done
grep -c . "$M"/$SUB/* >/dev/null 2>&1 || true
find "$M/$SUB" -size +1k > /var/tmp/ct/found.txt
[ -s /var/tmp/ct/found.txt ] || say "find matched none of them by size"
du -sh "$M/$SUB" >/dev/null || say "du could not measure them"
cmp "$M/$SUB/$(ls "$M/$SUB" | head -1)" "/var/tmp/ct/plain/$(ls "$M/$SUB" | head -1)" \
    || say "cmp says a copy differs from its original"

# What the tools decide from: a file reporting no blocks at all is one GNU tar
# calls a hole from end to end without ever asking where its data is. Reported
# for the host to hold against what macOS says.
for f in "$M"/$SUB/*; do
    echo "BLOCKS $(basename "$f") $(stat -c %b "$f")"
done

# Always leaves quietly: the BAD lines are the report, as everywhere else.
exit 0
