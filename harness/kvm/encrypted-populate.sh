#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Fill the FileVault volume of a copy of the encrypted mixed fixture, through
# the apfuse CLI, with what an encrypted read path has to get right: a file
# of many extents, holes, sizes on and off block boundaries, links, a clone,
# attributes big enough for a data stream of their own, and enough long names
# that the filesystem tree has index nodes as well as leaves.
#
#   harness/kvm/encrypted-populate.sh APFUSE IMAGE
set -euo pipefail
APFUSE=$1
IMG=$2
PASSWORD=uuid-fixture-pass

vault() {
    local cmd=$1
    shift
    "$APFUSE" "$cmd" --volume=1 --password="$PASSWORD" "$@" "$IMG"
}

random() {
    head -c "$1" /dev/urandom
}

vault mkdir 0755 /fv
vault create 0644 /fv/large.bin
vault create 0644 /fv/between.bin
# Writes that take turns between two files leave each in many extents.
for i in $(seq 0 15); do
    random 524288 | vault write $((i * 524288)) /fv/large.bin
    random 4096 | vault write $((i * 4096)) /fv/between.bin
done

vault create 0644 /fv/sparse.bin
random 65536 | vault write 0 /fv/sparse.bin
random 65536 | vault write 10485760 /fv/sparse.bin
vault truncate 12583035 /fv/sparse.bin

for size in 1 511 512 4095 4096 4097 12345 65537; do
    vault create 0644 "/fv/size-$size"
    random "$size" | vault write 0 "/fv/size-$size"
done

vault symlink large.bin /fv/link
vault ln /fv/large.bin /fv/large.hard
vault clone /fv/between.bin /fv/between.clone
printf 'a small attribute' | vault setxattr user.small /fv/size-1
random 65536 | vault setxattr user.big /fv/size-1

vault mkdir 0755 /fv/a
vault mkdir 0755 /fv/a/b
vault mkdir 0755 /fv/a/b/c
vault create 0600 /fv/a/b/c/deep
random 20000 | vault write 0 /fv/a/b/c/deep

vault mkdir 0755 /fv/names
long=$(printf 'n%.0s' $(seq 1 200))
for i in $(seq -w 0 159); do
    vault create 0644 "/fv/names/$i-$long"
done
