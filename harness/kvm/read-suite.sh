#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The read-only kernel module against the userspace engine and against the C
# module it replaced, in a KVM guest.
#
#   harness/kvm/read-suite.sh [MODULE]
#
# Every volume is walked through the module and by the `apfuse` CLI, and the
# two listings must agree line for line: names, types, modes, owners, link
# counts, sizes, times, blocks, content hashes and attributes. The C module
# then walks the same volumes, and the two modules' listings, and where they
# say every file's data and holes are, must agree too. Targeted checks
# (read_checks.py) cover lookups by other spellings, seekdir, sparse files,
# FIEMAP, compressed and sealed files and the mount options. Read speed is
# measured through both modules on the same image.
#
# Apple-made fixtures come from macOS virtual machines and from a capture of
# an Apple system volume, kept outside the repository; DISKS names them,
# relative to APFS_FIXTURES. Linux-made volumes are made with mkapfs and
# filled through the C module by read-populate.sh.
#
#   APFS_OLD_MODULE  the C module, built at 3da03c6 for the running kernel
#   APFS_FIXTURES    where the Apple-made fixtures are
#   APFUSE           the CLI                     default: target/release/apfuse
#   APFS_READ_WORK   images and results          default: ~/.cache/apfs-kvm/read
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
MODULE=${1:-$ROOT/kmod/apfs.ko}
OLD=${APFS_OLD_MODULE:?the C module to compare with}
FIXTURES=${APFS_FIXTURES:?where the Apple-made fixtures are}
APFUSE=${APFUSE:-$ROOT/target/release/apfuse}
WORK=${APFS_READ_WORK:-$HOME/.cache/apfs-kvm/read}
IMAGES=$WORK/images
RUN=$WORK/run

# NAME  SOURCE: a fixture (.gz, or raw and attached as it is), or
# mkapfs:FLAGS:MIB for a Linux-made volume whose large.bin is MIB long.
#
# The xfields seeds hold macOS-compressed files (zlib and LZVN, inline and in
# resource forks) and clones; multi has volumes in slots 0 and 2, with slot 1
# deleted; time and space are 16 KiB-block volumes, the size of a page here;
# names has names up to 255 bytes; orphan has Apple hard links; snapshot has
# snapshots named first and second; sealed is a capture of a signed macOS
# system volume that holds the blocks of five files and no others, and
# sealed-tampered, made from it below, has a byte of one of them changed;
# encrypted has a FileVault volume in slot 1 between two plain ones, which
# needs its passphrase here and gets it in encrypted-suite.sh.
DISKS="
xf-folding apfs-xfields-nyRXrXp0/seed/folding.img.gz
xf-sensitive apfs-xfields-nyRXrXp0/seed/sensitive.img.gz
multi apfs-uuid-3gRazL8U/seed/multi.img.gz
time-16k apfs-time-Z73A7YyZ/native-final/time-16384.img.gz
time-4k apfs-time-Z73A7YyZ/native-final/time-4096.img.gz
space-16k apfs-space-Qsv82Bgp/apple-seeds/apple-16384.img.gz
names-folding apfs-acl-0dVuamj0/guest/input/apple-folding.img.gz
names-sensitive apfs-acl-0dVuamj0/guest/input/apple-sensitive.img.gz
orphan apfs-orphan-L5ld5Ijj/seed/folding.img.gz
snapshot apfs-sealed-aJpplWoK/named-oracle/snapshot-input/folding.img.gz
sealed apfs-sealed-aJpplWoK/dual.raw
encrypted apfs-hidden-reservations-XIedpbDp/encrypted-mixed.img
linux-folding mkapfs::512
linux-sensitive mkapfs:-s:64
linux-exact mkapfs:-s,-z:64
"

# LABEL  DISK  OPTIONS  CHECKS, as read-guest.sh takes them.
MOUNTS="
xf-folding xf-folding - walk,old,names:case-insensitive,contents,compressed,parallel
xf-sensitive xf-sensitive - walk,old,names:normalisation-insensitive,compressed
multi multi - walk,old
multi-2 multi volume=2 walk,old
time-16k time-16k - walk,old,contents,parallel
time-4k time-4k - walk,old
space-16k space-16k - walk,old
names-folding names-folding - walk,old,names:case-insensitive
names-sensitive names-sensitive - walk,old,names:normalisation-insensitive
orphan orphan - walk,old
snapshot snapshot - walk,old
snapshot-first snapshot snapshot=first walk,old
sealed sealed - sealed
sealed-tampered sealed-tampered - sealed:System/Library/CoreServices/SystemVersion.plist
linux-folding linux-folding - walk,old,names:case-insensitive,readdir,sparse,contents,bench
linux-sensitive linux-sensitive - walk,old,names:normalisation-insensitive,readdir,parallel
linux-exact linux-exact - walk,old,names:byte-exact,readdir,sparse
"

mkdir -p "$IMAGES"
rm -rf "$RUN"
mkdir -p "$RUN/expected"
mkapfs=$("$HERE/tools.sh")/mkapfs/mkapfs
disks=() fresh=()
declare -A image
while read -r name src; do
    [ -n "$name" ] || continue
    case $src in
    mkapfs:*)
        IFS=: read -r _ flags mib <<< "$src"
        image[$name]=$IMAGES/$name.img
        if [ ! -e "${image[$name]}" ]; then
            truncate -s 2G "${image[$name]}.new"
            "$mkapfs" ${flags//,/ } -L "$name" "${image[$name]}.new" >/dev/null
            fresh+=(--disk "$name=${image[$name]}.new")
            echo "bash read-populate.sh /dev/disk/$name $mib" >> "$RUN/populate"
        fi
        ;;
    *.gz)
        image[$name]=$IMAGES/$name.img
        [ -e "${image[$name]}" ] ||
            gzip -dc "$FIXTURES/$src" | cp --sparse=always /dev/stdin "${image[$name]}"
        ;;
    *)
        image[$name]=$FIXTURES/$src
        ;;
    esac
done <<< "$DISKS"

# Linux-made volumes are filled the first time, through the C module.
if [ ${#fresh[@]} -gt 0 ]; then
    python3 "$HERE/guest.py" --module "$OLD" "${fresh[@]}" \
        --file "$HERE/read-populate.sh:read-populate.sh" --file "$RUN/populate:populate" \
        --timeout 1200 -- 'set -e; . ./populate'
    for f in "$IMAGES"/*.img.new; do mv "$f" "${f%.new}"; done
fi

# The sealed capture again, with one byte of one file changed.
SEALED_REF=$FIXTURES/apfs-sealed-aJpplWoK/reference.txt
image[sealed-tampered]=$IMAGES/sealed-tampered.raw
if [ ! -e "${image[sealed-tampered]}" ]; then
    cp --reflink=auto --sparse=always "${image[sealed]}" "${image[sealed-tampered]}.new"
    python3 "$HERE/read_checks.py" tamper "${image[sealed-tampered]}.new" "$SEALED_REF" \
        System/Library/CoreServices/SystemVersion.plist
    mv "${image[sealed-tampered]}.new" "${image[sealed-tampered]}"
fi

for name in "${!image[@]}"; do
    [ -f "${image[$name]}" ] || { echo "read-suite: ${image[$name]} is not a regular file" >&2; exit 1; }
    disks+=(--disk "$name=${image[$name]}:ro")
done

# What the CLI lists for every mount it can make: it has no snapshot option.
uuid_of() {
    "$APFUSE" info "$1" | awk -v slot="volume slot $2:" \
        'index($0, slot) == 1 { found = 1 } found && $1 == "uuid" { print $2; exit }'
}
while read -r label disk opts checks; do
    [ -n "$label" ] || continue
    echo "$label $disk $opts $checks" >> "$RUN/manifest"
    [[ ,$checks, == *,walk,* && $opts != snapshot=* ]] || continue
    args=()
    [[ $opts == volume=* ]] && args+=(--volume="${opts#volume=}")
    "$APFUSE" walk "${args[@]}" "${image[$disk]}" | LC_ALL=C sort > "$RUN/expected/$label"
done <<< "$MOUNTS"

# Mount options, refusals and the volume a second mount of a device gets:
# see read_checks.py for the form.
second=$(uuid_of "${image[multi]}" 2)
cat > "$RUN/mount-rules" <<EOF
multi -|identity:First volume=0|identity:First volume=2|identity:Second vol=2|identity:Second volume_uuid=$second|identity:Second volume_uuid=$second,volume=2|identity:Second volume_uuid=$second,volume=0|ENOENT volume=1|ENOENT volume=9|ENOENT volume_uuid=not-a-uuid|EINVAL rw:-|EROFS rw:volume=2|EROFS snapshot=first|ENOENT volume=0&volume=2|EBUSY volume=2&volume_uuid=$second|mounted -&-|mounted
snapshot -|snapshot-views/moved:latest snapshot=first|snapshot-views/original:first snapshot=second|snapshot-views/moved:second snapshot=missing|ENOENT snapshot=first&snapshot=second|EBUSY snapshot=first&-|EBUSY
encrypted volume=1|ENOKEY volume=0|identity:First volume=2|identity:Replacement
EOF

python3 "$HERE/guest.py" --module "$MODULE" "${disks[@]}" --timeout 3000 \
    --file "$HERE/read-guest.sh:read-guest.sh" --file "$HERE/read_checks.py:read_checks.py" \
    --file "$ROOT/harness/linux/walk.py:walk.py" --file "$OLD:old-apfs.ko" \
    --file "$SEALED_REF:sealed-reference" \
    --file "$RUN/manifest:manifest" --file "$RUN/mount-rules:mount-rules" \
    --file "$RUN/expected:expected" --log "$RUN/console.log" -- bash read-guest.sh |
    tee "$RUN/results.txt"
