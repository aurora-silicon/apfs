#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# DRAFT prototype (apfs#200, option b2): grow an Aurora stub to its target size
# on a running system whose root is a plain (unencrypted) single-device Btrfs
# boxed in by the ESP and /boot directly after the stub. No reboot and no
# initramfs: the root is moved with `btrfs device add` + `device remove`
# (each chunk relocation is transactional; a cut leaves two ordinary members
# that mount normally, and the remove is re-run), the ESP and /boot are moved
# by `aurora-stub relocate-grow` (A/B journal, resumable), then the root comes
# back to its final place the same way.
#
#   plain-btrfs-grow.sh --disk D --stub N --esp N --boot N --root N \
#       --root-mount DIR [--esp-mount DIR] [--boot-mount DIR] --target-mb MB \
#       [--margin-mb MB] [--relocate-args "..."] [--dry-run | --commit | --resume]
#
# Every phase is written to a journal on the root filesystem itself
# (<root-mount>/var/lib/aurora-stub/plain-grow.journal, flushed) before and
# after it runs. --resume re-runs the recorded plan from the first phase not
# marked done; every phase is idempotent and checks the disk before acting.
#
# Layout before:  [stub][ESP][/boot][root ........................]
# 1 shrink the root fs, then its partition   [root ..]   free
# 2 add T at the tail                         [root ..]   ...  [T]
# 3 btrfs add T, remove root                  (empty)     ...  [T]
# 4 delete the old root partition
# 5 relocate-grow shifts ESP + /boot right and grows the stub
#                 [stub.....][ESP][/boot]                ...  [T]
# 6 re-add the root partition (same number, type, PARTUUID) after /boot
# 7 btrfs add root, remove T, delete T, grow root to the end, resize max
#
# Boot safety: the shift must be at least the ESP + /boot size, so the move's
# destination never overlaps the old ESP and /boot; until the GPT flip the old
# copies stay intact and bootable, after it the new ones are complete.

set -euo pipefail

say() { printf 'plain-grow: %s\n' "$*"; }
die() { printf 'plain-grow: refusing: %s\n' "$*" >&2; exit 1; }
checkpoint() {  # marker for power-cut tests; the journal is already flushed
    if [ "${PLAINGROW_FAULT:-}" = "$1" ]; then
        sync; printf 'PLAINGROW_FAULT_POINT %s\n' "$1"; sleep 3600
    fi
    printf 'PLAINGROW_CHECKPOINT %s\n' "$1"
}

MODE=dry-run DISK= STUB= ESP= BOOT= ROOT= ROOTMNT= ESPMNT= BOOTMNT= TARGET_MB= MARGIN_MB=0 RELOC_ARGS=
while [ $# -gt 0 ]; do
    case $1 in
    --disk) DISK=$2; shift ;;
    --stub) STUB=$2; shift ;;
    --esp) ESP=$2; shift ;;
    --boot) BOOT=$2; shift ;;
    --root) ROOT=$2; shift ;;
    --root-mount) ROOTMNT=$2; shift ;;
    --esp-mount) ESPMNT=$2; shift ;;
    --boot-mount) BOOTMNT=$2; shift ;;
    --target-mb) TARGET_MB=$2; shift ;;
    --margin-mb) MARGIN_MB=$2; shift ;;
    --relocate-args) RELOC_ARGS=$2; shift ;;
    --dry-run) MODE=dry-run ;;
    --commit) MODE=commit ;;
    --resume) MODE=resume ;;
    *) die "unknown option $1" ;;
    esac
    shift
done
[ -n "$ROOTMNT" ] || die "--root-mount is required"
J=$ROOTMNT/var/lib/aurora-stub/plain-grow.journal

jset() {  # append key=value and flush the journal
    printf '%s=%s\n' "$1" "$2" >> "$J"
    sync "$J"
}
jget() { sed -n "s/^$1=//p" "$J" | tail -n 1; }
done_phase() { grep -qx "done=$1" "$J"; }
part() {
    case $DISK in
    *[0-9]) printf '%sp%s\n' "$DISK" "$1" ;;
    *) printf '%s%s\n' "$DISK" "$1" ;;
    esac
}
dump() { sfdisk -d "$DISK"; }
has_part() { t=$(dump); grep -q "^$(part "$1") " <<<"$t"; }
field() {  # field <part#> start|size|uuid|type
    dump | grep "^$(part "$1") " | tr ',' '\n' | sed -n "s/^.*$2= *\([^ ]*\) *$/\1/p" | head -n 1
}
# Rewrite partition <num> (or delete it when the spec is empty) in one full
# table write, keeping every other entry, the disk GUID and the numbering.
gpt_set() {
    dev=$(part "$1")
    new=$(dump | awk -v d="$dev" -v spec="$2" '
        $1 == d { if (spec != "") print d " : " spec; done = 1; next }
        { print }
        END { if (!done && spec != "") print d " : " spec }')
    printf '%s\n' "$new" | sfdisk --no-reread --no-tell-kernel -q "$DISK" >/dev/null
}
kernel_update() {
    partx -u "$DISK" 2>/dev/null || true
    partx -a "$DISK" 2>/dev/null || true
    udevadm settle 2>/dev/null || true
}
btrfs_devs() { btrfs filesystem show "$ROOTMNT" | awk '/ path /{print $NF}'; }
# Capture before matching: grep -q in a pipefail pipeline can race the writer.
in_devs() { devs=$(btrfs_devs); grep -qx "$1" <<<"$devs"; }

plan() {
    [ -b "$DISK" ] || die "--disk is not a block device"
    SS=$(blockdev --getss "$DISK")
    [ "$(findmnt -no FSTYPE "$ROOTMNT")" = btrfs ] || die "root is not Btrfs"
    [ "$(btrfs_devs | wc -l)" = 1 ] || die "root Btrfs spans several devices"
    [ "$(btrfs_devs)" = "$(part "$ROOT")" ] || die "root Btrfs is not on partition $ROOT"
    s_start=$(field "$STUB" start) s_size=$(field "$STUB" size)
    e_start=$(field "$ESP" start) e_size=$(field "$ESP" size)
    b_start=$(field "$BOOT" start) b_size=$(field "$BOOT" size)
    r_start=$(field "$ROOT" start) r_size=$(field "$ROOT" size)
    r_uuid=$(field "$ROOT" uuid) r_type=$(field "$ROOT" type)
    target=$((TARGET_MB * 1048576 / SS))
    if [ "$s_size" -ge "$target" ]; then say "stub is already at least the target; nothing to do"; exit 0; fi
    [ $((s_start + s_size)) = "$e_start" ] && [ $((e_start + e_size)) = "$b_start" ] &&
        [ $((b_start + b_size)) = "$r_start" ] || die "layout is not stub, ESP, /boot, root back to back"
    align=$((1048576 / SS))
    shift_s=$(( (target - s_size + align - 1) / align * align ))
    [ "$shift_s" -ge $((e_size + b_size)) ] ||
        die "the shift ($((shift_s * SS >> 20)) MiB) is smaller than ESP + /boot; the move would overwrite the bootable copies"
    # Allocated chunks on the root device, plus headroom: btrfs relocation marks
    # block groups read-only while it copies and needs unallocated space for that.
    dsize=$(btrfs device usage -b "$ROOTMNT" | awk '/Device size:/{print $3; exit}')
    unalloc=$(btrfs device usage -b "$ROOTMNT" | awk '/Unallocated:/{print $2; exit}')
    alloc=$((dsize - unalloc))
    # Headroom: one data chunk (10% of the device, at most 1 GiB) plus 512 MiB
    # for metadata/system chunks, or --margin-mb if larger.
    chunk=$((dsize / 10)); [ "$chunk" -le 1073741824 ] || chunk=1073741824
    margin=$((chunk + 536870912)); [ "$margin" -ge $((MARGIN_MB * 1048576)) ] || margin=$((MARGIN_MB * 1048576))
    need=$(( (alloc + margin + SS - 1) / SS ))
    need=$(( (need + align - 1) / align * align ))
    # The final root (right after the moved /boot) and the tail partition must
    # each hold the shrunk root, and the tail must not overlap the shrunk root.
    [ "$r_size" -ge $((shift_s + 2 * need)) ] ||
        die "not enough free space: the root partition needs $(( (shift_s + 2 * need) * SS >> 20 )) MiB, it has $(( r_size * SS >> 20 )) MiB (too full to move)"
    t_start=$(( (r_start + r_size - need) / align * align ))
    t_size=$((r_start + r_size - t_start))
    say "plan: stub $((s_size * SS >> 20)) -> $((target * SS >> 20)) MiB, shift $((shift_s * SS >> 20)) MiB, root shrinks to $((need * SS >> 20)) MiB, tail partition at sector $t_start"
}

KEYS="SS s_start s_size e_start e_size b_start b_size r_start r_size r_uuid r_type target shift_s need t_start t_size"
record_plan() {
    mkdir -p "$(dirname "$J")"
    : > "$J.tmp"
    for k in $KEYS; do eval "printf '%s=%s\n' $k \"\$$k\"" >> "$J.tmp"; done
    printf 'disk=%s\nstub=%s\nesp=%s\nboot=%s\nroot=%s\ntmpnum=%s\n' "$DISK" "$STUB" "$ESP" "$BOOT" "$ROOT" "$TNUM" >> "$J.tmp"
    dump > "$J.gpt-before"
    sync "$J.tmp" "$J.gpt-before"
    mv "$J.tmp" "$J"
    sync "$(dirname "$J")"
}
load_plan() {
    [ -s "$J" ] || die "no journal at $J"
    for k in $KEYS; do eval "$k=\$(jget $k)"; done
    DISK=$(jget disk) STUB=$(jget stub) ESP=$(jget esp) BOOT=$(jget boot) ROOT=$(jget root) TNUM=$(jget tmpnum)
}

free_num() {  # lowest unused partition number above the root
    n=$((ROOT + 1))
    while has_part "$n"; do n=$((n + 1)); done
    echo "$n"
}

devid_of() { btrfs filesystem show "$ROOTMNT" | awk -v d="$1" '$NF == d && /devid/ {print $2; exit}'; }

# Move the root Btrfs from <src> to <dst> with device add + remove. Both
# stay ordinary members while chunks move, so after a power cut a plain
# mount (udev scan, no degraded) finds both and boots; re-running the
# remove continues where it stopped. (btrfs replace was rejected: its target
# has devid 0, a scan does not register it, and a cut mid-replace leaves a
# root that only mounts degraded, i.e. an emergency shell at boot.)
migrate_into() {
    src=$1 dst=$2
    if in_devs "$dst" && ! in_devs "$src"; then return 0; fi
    if ! in_devs "$dst"; then
        wipefs -a -q "$dst" 2>/dev/null || true
        btrfs device add -f -K "$dst" "$ROOTMNT"
    fi
    checkpoint "added-$name"
    btrfs device remove "$src" "$ROOTMNT" &
    pid=$!
    sleep 0.2
    checkpoint "mid-$name"
    wait "$pid" || die "btrfs device remove $src failed"
    if ! in_devs "$dst" || in_devs "$src"; then die "the root did not move onto $dst"; fi
}

phase() {  # phase <name> <function>
    name=$1
    if done_phase "$name"; then return 0; fi
    jset start "$name"
    checkpoint "before-$name"
    "$2"
    jset done "$name"
    checkpoint "after-$name"
}

p_shrink_fs() { btrfs filesystem resize "$(devid_of "$(part "$ROOT")"):$((need * SS))" "$ROOTMNT" >/dev/null; }
p_shrink_part() {
    if [ "$(field "$ROOT" size)" != "$need" ]; then
        gpt_set "$ROOT" "start=$r_start, size=$need, type=$r_type, uuid=$r_uuid"
    fi
    kernel_update
}
p_add_tail() {
    if ! has_part "$TNUM"; then
        gpt_set "$TNUM" "start=$t_start, size=$t_size, type=0FC63DAF-8483-4772-8E79-3D69D8477DE4, name=\"aurora-grow-tmp\""
    fi
    kernel_update
    [ "$(field "$TNUM" start)" = "$t_start" ] || die "tail partition is not where planned (want $t_start): $(dump | grep "^$(part "$TNUM") ")"
}
p_replace_out() { migrate_into "$(part "$ROOT")" "$(part "$TNUM")"; }
p_drop_root() {
    if in_devs "$(part "$ROOT")"; then die "the old root partition is still in use"; fi
    if has_part "$ROOT" && [ "$(field "$ROOT" start)" = "$r_start" ]; then
        gpt_set "$ROOT" ""
    fi
    partx -d --nr "$ROOT" "$DISK" 2>/dev/null || true
}
p_move() {
    for m in "$ESPMNT" "$BOOTMNT"; do
        if [ -n "$m" ] && mountpoint -q "$m"; then umount "$m"; fi
    done
    # Writes made through the partition nodes (vfat/ext4 at umount) may be
    # newer than the whole-disk cache that probing filled; drop both views.
    sync
    blockdev --flushbufs "$(part "$ESP")" "$(part "$BOOT")" "$DISK"
    # shellcheck disable=SC2086
    st=$(aurora-stub relocate-grow --status --disk "$DISK" $RELOC_ARGS 2>&1 || true)
    case $st in
    *"active=true"*)
        say "resuming the interrupted ESP and /boot move"
        # shellcheck disable=SC2086
        aurora-stub relocate-grow --resume --disk "$DISK" --commit $RELOC_ARGS
        ;;
    *)
        if [ "$(field "$STUB" size)" -lt "$target" ]; then
            # shellcheck disable=SC2086
            aurora-stub relocate-grow --disk "$DISK" --device "$(part "$STUB")" \
                --target-mb "$((target * SS >> 20))" --move-through "$BOOT" --commit $RELOC_ARGS
        fi
        ;;
    esac
    kernel_update
    [ "$(field "$STUB" size)" -ge "$target" ] || die "the stub did not grow"
    if [ -n "$ESPMNT" ]; then mount "$(part "$ESP")" "$ESPMNT"; fi
    if [ -n "$BOOTMNT" ]; then mount "$(part "$BOOT")" "$BOOTMNT"; fi
}
p_add_final() {
    nb_end=$(( $(field "$BOOT" start) + $(field "$BOOT" size) ))
    f_size=$((t_start - nb_end))
    [ "$f_size" -ge "$need" ] || die "the final root slot is too small"
    # Same number, type and PARTUUID as the original root partition.
    if ! has_part "$ROOT"; then
        gpt_set "$ROOT" "start=$nb_end, size=$f_size, type=$r_type, uuid=$r_uuid"
    fi
    kernel_update
}
p_replace_back() { migrate_into "$(part "$TNUM")" "$(part "$ROOT")"; }
p_finish() {
    if in_devs "$(part "$TNUM")"; then die "the tail partition is still in use"; fi
    if has_part "$TNUM"; then
        gpt_set "$TNUM" ""
        partx -d --nr "$TNUM" "$DISK" 2>/dev/null || true
    fi
    f_start=$(field "$ROOT" start)
    if [ $((f_start + $(field "$ROOT" size))) != $((r_start + r_size)) ]; then
        gpt_set "$ROOT" "start=$f_start, size=$((r_start + r_size - f_start)), type=$r_type, uuid=$r_uuid"
    fi
    kernel_update
    btrfs filesystem resize "$(devid_of "$(part "$ROOT")"):max" "$ROOTMNT" >/dev/null
}

run_phases() {
    phase shrink-fs p_shrink_fs
    phase shrink-part p_shrink_part
    phase add-tail p_add_tail
    phase replace-out p_replace_out
    phase drop-root p_drop_root
    phase move p_move
    phase add-final p_add_final
    phase replace-back p_replace_back
    phase finish p_finish
    jset done all
    say "done: stub $(( $(field "$STUB" size) * SS >> 20 )) MiB, root on $(btrfs_devs)"
}

case $MODE in
dry-run)
    if [ -s "$J" ] && ! grep -qx done=all "$J"; then say "an unfinished journal exists at $J; use --resume"; fi
    [ -n "$DISK" ] || die "--disk is required"
    TNUM=0
    plan
    say "dry run: nothing written"
    ;;
commit)
    if [ -s "$J" ] && ! grep -qx done=all "$J"; then die "an unfinished journal exists at $J; use --resume"; fi
    [ -n "$DISK" ] || die "--disk is required"
    # Return empty chunks first so the size check counts what is really used.
    btrfs balance start -dusage=0 -musage=0 "$ROOTMNT" >/dev/null 2>&1 || true
    # Half-empty chunks count as allocated; compact them if that is all that
    # stands in the way (the size check below still decides).
    if ! (plan) >/dev/null 2>&1; then
        say "compacting partly used chunks before the size check"
        btrfs balance start -dusage=50 -musage=50 "$ROOTMNT" >/dev/null 2>&1 || true
    fi
    plan
    TNUM=$(free_num)
    record_plan
    run_phases
    ;;
resume)
    load_plan
    kernel_update
    run_phases
    ;;
esac
