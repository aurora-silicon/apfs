#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The kernel module on a Mac's own NVMe, read-only, as root on that Mac.
#
#   nvme-row.sh KIT [DISK]
#
# KIT holds apfs.ko (the Rust-engine module, built for the running kernel),
# optionally old-apfs.ko (the C module, the same), apfuse and apfuse-mount
# (static builds), and read_checks.py, walk.py, magic_check.py and
# nvme_bench.py. DISK is the
# internal disk, default /dev/nvme0n1. Results go to KIT/out; summary.txt is
# the part that leaves the machine (no file names), the listings stay.
#
# Nothing is written to the disk:
#   - every volume is mounted read-only, by both modules and by FUSE;
#   - an unencrypted volume is read through a read-only loop device over its
#     partition, so even a write that got past the mount would fail;
#   - an encrypted volume has to be read from the partition itself (its key
#     is the NVMe controller's, which a loop device cannot use), so the
#     partition is set read-only at the block layer while it is mounted and
#     set back after.
# The run refuses to start when anything has an APFS volume mounted.
#
# Steps: the CLI checks every container's allocation maps; then each module
# mounts every volume it can, and the listing it gives (contents included) is
# held against the CLI's for each unencrypted volume, and against the other
# module's for an encrypted one, which only the kernel can unlock (through
# the Secure Enclave); last, nvme_bench.py times reading the System volume
# through the Rust-engine module, the C module and FUSE, interleaved.
set -u
K=$(cd "${1:?usage: nvme-row.sh KIT [DISK]}" && pwd)
DISK=${2:-/dev/nvme0n1}
OUT=$K/out
M=$(mktemp -d /run/apfs-nvme-row.XXXXXX)
mkdir -p "$OUT" "$M/k" "$M/f"
chmod 700 "$OUT"
: > "$OUT/summary.txt"
fail=0
say() { echo "$*" | tee -a "$OUT/summary.txt"; }
now() { local t; t=$(date +%s%N); echo $((10#$t)); }
since() { echo "$(( ($(now) - $1) / 1000000 )) ms"; }
bad() { say "FAIL $*"; fail=1; }

loops=()
ro_set=()
fuse_pid=
cleanup() {
    [ -n "$fuse_pid" ] && { umount "$M/f" 2>/dev/null; wait "$fuse_pid" 2>/dev/null; }
    mountpoint -q "$M/k" && umount "$M/k"
    for p in "${ro_set[@]}"; do blockdev --setrw "$p"; done
    for l in "${loops[@]}"; do losetup -d "$l" 2>/dev/null; done
    grep -q '^apfs ' /proc/modules && rmmod apfs
    rmdir "$M/k" "$M/f" "$M" 2>/dev/null
    chown -R --reference="$K" "$OUT"
}
trap cleanup EXIT

release=$(uname -r)
modules=("$K/apfs.ko")
[ -e "$K/old-apfs.ko" ] && modules+=("$K/old-apfs.ko")
for m in "${modules[@]}"; do
    want=$(modinfo -F vermagic "$m" | cut -d' ' -f1)
    [ "$want" = "$release" ] || { bad "$(basename "$m") is built for $want; this kernel is $release"; exit 1; }
done
if grep -q '^apfs ' /proc/modules || grep -qw apfs /proc/mounts; then
    bad "an APFS module is loaded or a volume mounted already"
    exit 1
fi
say "kernel $release, $(sha256sum "$K/apfs.ko" | cut -c1-12) apfs.ko, disk $DISK ($(lsblk -dno MODEL "$DISK" | xargs))"
mark="apfs-nvme-row-$(date +%s%N)"
echo "$mark" > /dev/kmsg

# Containers, and what the CLI makes of them with no module loaded.
parts=()
for p in $(lsblk -nrpo NAME,TYPE "$DISK" | awk '$2 == "part" {print $1}'); do
    [ "$(blkid -p -o value -s TYPE "$p" 2>/dev/null)" = apfs ] && parts+=("$p")
done
[ ${#parts[@]} -gt 0 ] || { bad "no APFS partitions on $DISK"; exit 1; }
t=$(now)
if "$K/apfuse" scan --check-allocation "$DISK" > "$OUT/scan.txt" 2>&1; then
    say "PASS allocation maps of ${#parts[@]} containers in $(since "$t")"
else
    bad "apfuse scan --check-allocation: $(tail -c 300 "$OUT/scan.txt")"
fi

# A read-only loop device over $1, in $loop.
ro_loop() {
    loop=$(losetup -r -f --show "$1") || return 1
    loops+=("$loop")
    [ "$(blockdev --getro "$loop")" = 1 ]
}

# One module's pass over every volume: walk.py's listing, contents included.
module_pass() {
    local tag=$1 ko=$2 part slot name role sealed enc dev rows
    insmod "$ko" || { bad "insmod $(basename "$ko")"; return; }
    for part in "${parts[@]}"; do
        "$K/apfuse" info "$part" > "$OUT/info.${part##*/}" 2>&1 || continue
        while read -r slot name role sealed enc; do
            if [ "$enc" = true ]; then
                dev=$part
                if [ "$(blockdev --getro "$part")" != 1 ]; then
                    blockdev --setro "$part" && ro_set+=("$part")
                fi
            else
                ro_loop "$part" || { bad "read-only loop over $part"; continue; }
                dev=$loop
            fi
            local id="${part##*/}.$slot"
            if ! mount -i -t apfs -o "ro,volume=$slot,nodev,nosuid,noexec" "$dev" "$M/k" 2> "$OUT/$tag.$id.mount"; then
                say "$tag $id ($role$( [ "$enc" = true ] && echo ", encrypted")$( [ "$sealed" = true ] && echo ", sealed")): not mounted: $(head -c 200 "$OUT/$tag.$id.mount")"
                continue
            fi
            t=$(now)
            if timeout 1200 python3 "$K/read_checks.py" walk "$M/k" "$OUT/$tag.$id.walk" > /dev/null 2> "$OUT/$tag.$id.err"; then
                rows=$(wc -l < "$OUT/$tag.$id.walk")
                say "$tag $id ($role$( [ "$enc" = true ] && echo ", encrypted")$( [ "$sealed" = true ] && echo ", sealed")): $rows entries read in $(since "$t")"
            else
                bad "$tag $id walk: $(tail -c 300 "$OUT/$tag.$id.err")"
            fi
            # File data has no checksum: a wrong file key reads as noise.
            if python3 "$K/magic_check.py" "$M/k" > "$OUT/$tag.$id.magic" 2>&1; then
                say "$tag $id: $(tail -1 "$OUT/$tag.$id.magic")"
            else
                bad "$tag $id: $(tail -1 "$OUT/$tag.$id.magic")"
            fi
            umount "$M/k" || bad "$tag unmount $id"
            if [ "$enc" = true ]; then
                for i in "${!ro_set[@]}"; do
                    [ "${ro_set[$i]}" = "$part" ] && { blockdev --setrw "$part"; unset "ro_set[$i]"; }
                done
            fi
        done < <(awk '/^volume slot/ {slot=$3; sub(":", "", slot); name=$4}
                      /^  role/ {role=$2} /^  sealed/ {sealed=$2}
                      /^  encrypted/ {print slot, name, role, sealed, $2}' "$OUT/info.${part##*/}")
    done
    rmmod apfs || bad "rmmod after $tag"
}

module_pass rust "$K/apfs.ko"
[ -e "$K/old-apfs.ko" ] && module_pass c "$K/old-apfs.ko"

# Every listing against the CLI's (unencrypted) or the other module's.
for w in "$OUT"/rust.*.walk; do
    [ -e "$w" ] || continue
    id=${w#"$OUT/rust."}; id=${id%.walk}
    part=/dev/${id%.*}; slot=${id##*.}
    if grep -q "^volume slot $slot:" "$OUT/info.${part##*/}" &&
       awk -v s="volume slot $slot:" '$0 ~ "^"s {f=1; next} /^volume slot/ {f=0} f && /^  encrypted/ {print $2}' \
           "$OUT/info.${part##*/}" | grep -q false; then
        ro_loop "$part" || { bad "loop for the CLI over $part"; continue; }
        "$K/apfuse" walk --volume="$slot" "$loop" 2> "$OUT/cli.$id.err" | LC_ALL=C sort > "$OUT/cli.$id.walk"
        if python3 "$K/read_checks.py" compare "$OUT/cli.$id.walk" "$w" > "$OUT/compare.$id" 2>&1; then
            say "PASS rust module = CLI on $id ($(wc -l < "$w") entries)"
        else
            bad "rust module and CLI differ on $id ($(grep -c '^    [-+]' "$OUT/compare.$id") rows; see out/compare.$id)"
        fi
    fi
    if [ -e "$OUT/c.$id.walk" ]; then
        if python3 "$K/read_checks.py" compare "$OUT/c.$id.walk" "$w" > "$OUT/compare-c.$id" 2>&1; then
            say "PASS rust module = C module on $id"
        else
            say "DIFF rust module and C module on $id ($(grep -c '^    [-+]' "$OUT/compare-c.$id") rows; see out/compare-c.$id)"
        fi
    fi
done

# Read speed on the System volume: the first sealed volume, or
# APFS_BENCH_VOLUME="PARTITION SLOT".
sys=${APFS_BENCH_VOLUME:-}
[ -n "$sys" ] || sys=$(for p in "${parts[@]}"; do awk -v p="$p" '/^volume slot/ {s=$3; sub(":", "", s)}
      /^  sealed/ && $2 == "true" {print p, s; exit}' "$OUT/info.${p##*/}"; done | head -1)
if [ -n "$sys" ]; then
    set -- $sys
    ro_loop "$1" && python3 "$K/nvme_bench.py" "$K" "$loop" "$2" "$M" | tee -a "$OUT/summary.txt"
fi

dmesg | sed -n "/$mark/,\$p" | tail -n +2 > "$OUT/kmsg"
trouble="WARNING: |BUG: |Oops|Call trace:|apfs rust panic|Unable to handle|checksum|did not unload"
if ! dmesg | grep -q "$mark"; then
    bad "kernel log overflowed during the row"
elif grep -Eq "$trouble" "$OUT/kmsg"; then
    bad "kernel log: $(grep -Ec "WARNING: " "$OUT/kmsg") warnings; first: $(grep -Em1 "$trouble" "$OUT/kmsg")"
fi
say "kernel log: $(grep -c apfs "$OUT/kmsg") apfs lines, $(wc -l < "$OUT/kmsg") in all"
say "$( [ $fail = 0 ] && echo PASS || echo FAIL ) nvme-row"
exit $fail
