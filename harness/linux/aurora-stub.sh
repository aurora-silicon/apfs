#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# End-to-end checks of aurora-stub on disposable copies of a stub image.
#
#   harness/linux/aurora-stub.sh <stub.img> <isc.img> <workdir> <m1n1.bin>
#
# <stub.img> is an image of a stub container (dd of its partition) and
# <isc.img> of the iSCPreboot container; both are only read. <m1n1.bin> is a
# Stage 1 to stage. Every scenario works on a reflinked copy in <workdir> and
# is checked with apfsck (relaxed by apfsck-stub.py for what an internal disk
# holds that apfsck does not model), the writer's allocation check, and walk
# comparisons. Set IPSW to the matching full IPSW (file or https URL) to also
# restage the installed release from Apple's image. The block-device scenario
# runs when passwordless sudo is available.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
STUB=$(realpath "$1")
ISC=$(realpath "$2")
W=$(realpath -m "$3")
M1N1=$(realpath "$4")
mkdir -p "$W"

nice -n 19 cargo build --release -q -p aurora-stub -p apfuse-cli --manifest-path "$ROOT/Cargo.toml"
T=$ROOT/target/release/aurora-stub
A=$ROOT/target/release/apfuse
PROGS=$("$ROOT/harness/kvm/tools.sh")
CKDIR=$W/apfsprogs-stub
if [ ! -x "$CKDIR/apfsck/apfsck" ]; then
    rm -rf "$CKDIR"
    cp -r "$PROGS" "$CKDIR"
    python3 -I "$HERE/apfsck-stub.py" "$CKDIR/apfsck"
    make -s -C "$CKDIR/apfsck" -j4 >/dev/null 2>&1
fi
CK=$CKDIR/apfsck/apfsck

UUID=$("$T" inspect --device "$STUB" --journal "$W/none.journal" | sed -n 's/^container \([^:]*\):.*/\1/p')
VG=$("$T" inspect --device "$STUB" --journal "$W/none.journal" | sed -n 's/^volume group //p')
SYS=$("$T" inspect --device "$STUB" --journal "$W/none.journal" | sed -n 's/^  System *slot \([0-9]*\).*/\1/p')
PRE=$("$T" inspect --device "$STUB" --journal "$W/none.journal" | sed -n 's/^  Preboot *slot \([0-9]*\).*/\1/p')
REC=$("$T" inspect --device "$STUB" --journal "$W/none.journal" | sed -n 's/^  Recovery *slot \([0-9]*\).*/\1/p')
ESP=$W/esp
mkdir -p "$ESP/m1n1"
echo stage2 >"$ESP/m1n1/boot.bin"
FAILED=0

fail() { echo "FAIL: $*"; FAILED=1; }
fresh() {
    rm -f "$W/$1.img" "$W/$1.journal"
    cp --reflink=auto "$STUB" "$W/$1.img"
    chmod u+w "$W/$1.img"
}
opts() { echo --device "$W/$1.img" --container-uuid "$UUID" --isc "$ISC" --journal "$W/$1.journal"; }
state() { "$T" inspect --device "$W/$1.img" --journal "$W/$1.journal" | sed -n 's/^state: \([a-zA-Z]*\).*/\1/p'; }
check() {
    "$CK" -w "$W/$1.img" >"$W/$1.apfsck" 2>&1 || { fail "$1: apfsck: $(tail -1 "$W/$1.apfsck")"; return; }
    "$A" space --check-allocation "$W/$1.img" >/dev/null || fail "$1: allocation check"
}
# Every path, type, mode, owner, link count, size and content digest on the
# System, Preboot and Recovery volumes; times are left out. Recovery's
# BaseSystem is LZFSE-compressed into a resource fork larger than the reader
# returns, so that volume is compared without contents or attributes.
walks() {
    {
        for v in "$SYS" "$PRE"; do "$A" walk --volume="$v" "$W/$1.img"; done
        "$A" walk --volume="$REC" --no-content --no-xattrs "$W/$1.img"
    } | cut -f1-7,11- >"$W/$1.walk"
}
same_as_pristine() {
    walks "$1"
    diff -q "$W/pristine.walk" "$W/$1.walk" >/dev/null || fail "$1: differs from the pristine stub"
}
unchanged() { [ "$(sha256sum <"$W/$1.img")" = "$PRISTINE" ] || fail "$1: the image changed"; }

fresh pristine
walks pristine
PRISTINE=$(sha256sum <"$W/pristine.img")
check pristine
[ "$(state pristine)" = installed ] || fail "pristine stub is not installed"

echo "== Stage 1: stage, arm, disarm, roll back"
fresh s1
"$T" stage-stage1 $(opts s1) --object "$M1N1" --esp "$ESP" >/dev/null
unchanged s1
"$T" stage-stage1 $(opts s1) --object "$M1N1" --esp "$ESP" --commit >/dev/null
"$T" arm-finish $(opts s1) --commit >/dev/null
[ "$(state s1)" = armed ] || fail "s1: not armed"
check s1
"$T" disarm $(opts s1) --commit >/dev/null
[ "$(state s1)" = installed ] || fail "s1: not disarmed"
"$T" rollback $(opts s1) --commit >/dev/null
check s1
same_as_pristine s1
[ ! -e "$W/s1.journal" ] || fail "s1: journal left after rollback"

# Kill the writer, or fail its write, at every device write of a commit. The
# stub must read as the state before or after the step, and the next run
# must settle the journal and carry on.
faults() {
    local name=$1 setup=$2 cmd=$3 before=$4 after=$5
    fresh "$name"
    eval "$setup"
    local n
    n=$(strace -f -qq -e trace=pwrite64 -o /dev/stdout $cmd 2>/dev/null | grep -c pwrite64 || true)
    echo "   $name: $n device writes"
    for k in $(seq 1 "$n"); do
        for how in signal=SIGKILL error=EIO; do
            fresh "$name"
            eval "$setup"
            strace -f -qq -o /dev/null -e trace=none -e inject=pwrite64:$how:when=$k $cmd >/dev/null 2>&1 || true
            local s
            s=$(state "$name")
            [ "$s" = "$before" ] || [ "$s" = "$after" ] || fail "$name $how at write $k: state $s"
            check "$name"
            $cmd >/dev/null 2>&1 || true
            [ "$(state "$name")" = "$after" ] || fail "$name $how at write $k: rerun did not reach $after"
            "$T" rollback $(opts "$name") --commit >/dev/null || fail "$name $how at write $k: rollback"
            same_as_pristine "$name"
        done
    done
}
echo "== Faults during commits"
faults f1 ":" "$T stage-stage1 $(opts f1) --object $M1N1 --esp $ESP --commit" installed installed
faults f2 "$T stage-stage1 \$(opts f2) --object $M1N1 --esp $ESP --commit >/dev/null" \
    "$T arm-finish $(opts f2) --commit" installed armed

echo "== Firmware: restage the installed release"
python3 -I "$HERE/aurora-stub-ipsw.py" --apfuse "$A" --image "$STUB" --vgid "$VG" --out "$W/same.ipsw"
fresh fw1
"$T" update-firmware --dry-run --device "$W/fw1.img" --isc "$ISC" --journal "$W/fw1.journal" --ipsw "$W/same.ipsw" >/dev/null
"$T" update-firmware --stage $(opts fw1) --ipsw "$W/same.ipsw" >/dev/null
unchanged fw1
"$T" update-firmware --stage $(opts fw1) --ipsw "$W/same.ipsw" --commit >"$W/fw1.log"
[ "$(state fw1)" = armed ] || fail "fw1: not armed"
check fw1
bundle_diff() {
    "$A" walk --volume="$PRE" --under="/$VG/Restore.prev-$2" "$W/$1.img" | sed "s#/$VG/Restore.prev-$2#/R#" | cut -f1-5,7,12 | sort >"$W/$1.old"
    "$A" walk --volume="$PRE" --under="/$VG/Restore" "$W/$1.img" | sed "s#/$VG/Restore#/R#" | cut -f1-5,7,12 | sort >"$W/$1.new"
    diff "$W/$1.old" "$W/$1.new" | grep -c '^[<>]' || true
}
BUILD=$("$T" inspect --device "$STUB" --journal "$W/none.journal" | sed -n 's/^  version: *[^ ]* (\(.*\))/\1/p')
# Only bless's personalized ticket, which no IPSW carries, may differ.
[ "$(bundle_diff fw1 "$BUILD")" = 1 ] || fail "fw1: restaged bundle differs from the installed one"
"$T" update-firmware --finalize $(opts fw1) --commit >/dev/null 2>&1 && fail "fw1: finalize before Finish Installation"
"$T" rollback $(opts fw1) --commit >/dev/null
check fw1
same_as_pristine fw1

echo "== Firmware: a new build with its BaseSystem"
python3 -I "$HERE/aurora-stub-ipsw.py" --apfuse "$A" --image "$STUB" --vgid "$VG" --out "$W/new.ipsw" --build 22G99 --basesystem $((8 << 20))
fresh fw2
"$T" update-firmware --stage $(opts fw2) --ipsw "$W/new.ipsw" --commit >"$W/fw2.log"
check fw2
dmg="/$VG/usr/standalone/firmware/arm64eBaseSystem.dmg"
[ "$("$A" cat --volume="$REC" "$dmg" "$W/fw2.img" | wc -c)" = $((8 << 20)) ] || fail "fw2: BaseSystem not replaced"
"$A" walk --volume="$REC" --no-content --no-xattrs --under="/$VG/usr/standalone/firmware" "$W/fw2.img" | grep "arm64eBaseSystem.dmg.prev-$BUILD" >/dev/null || fail "fw2: old BaseSystem not kept"
"$T" rollback $(opts fw2) --commit >/dev/null
check fw2
same_as_pristine fw2

echo "== Finish Installation, emulated, then --finalize"
finish() {
    rm -f "$W/$1-isc.img"
    truncate -s 64M "$W/$1-isc.img"
    "$PROGS/mkapfs/mkapfs" "$W/$1-isc.img" >/dev/null
    python3 -I "$HERE/aurora-stub-1tr.py" --apfuse "$A" --stub "$W/$1.img" --system "$SYS" --preboot "$PRE" \
        --vgid "$VG" --isc-source "$ISC" --isc "$W/$1-isc.img"
}
finalize() {
    local name=$1
    "$T" rollback $(opts "$name") --commit >/dev/null 2>&1 && fail "$name: rolled back past Finish Installation"
    "$T" update-firmware --finalize --device "$W/$name.img" --container-uuid "$UUID" --isc "$W/$name-isc.img" \
        --journal "$W/$name.journal" --commit >"$W/$name.log" 2>&1 || fail "$name: finalize: $(tail -1 "$W/$name.log")"
    [ ! -e "$W/$name.journal" ] && ls "$W/$name".journal.done-* >/dev/null 2>&1 || fail "$name: journal not closed"
    for v in "$SYS" "$PRE"; do
        "$A" walk --volume="$v" --no-content --no-xattrs "$W/$name.img" | grep '\.prev-' >/dev/null && fail "$name: .prev- left on slot $v"
    done
    "$T" inspect --device "$W/$name.img" --isc "$W/$name-isc.img" --journal "$W/$name.journal" >"$W/$name.inspect"
    grep -q '^state: installed' "$W/$name.inspect" || fail "$name: not installed after finalize"
    grep -q 'equals boot.bin: yes' "$W/$name.inspect" || fail "$name: enrolled object is not boot.bin"
    grep -q '^staged update: none' "$W/$name.inspect" || fail "$name: an update still shows as staged"
    check "$name"
}
fresh fin1
"$T" stage-stage1 $(opts fin1) --object "$M1N1" --esp "$ESP" --commit >/dev/null
"$T" arm-finish $(opts fin1) --commit >/dev/null
"$T" update-firmware --finalize $(opts fin1) --commit >/dev/null 2>&1 && fail "fin1: finalize while armed"
finish fin1
finalize fin1
fresh fin2
"$T" update-firmware --stage $(opts fin2) --ipsw "$W/same.ipsw" --commit >/dev/null
finish fin2
finalize fin2

echo "== Firmware: refusals before any write"
refuse_fw() {
    local name=$1
    shift
    python3 -I "$HERE/aurora-stub-ipsw.py" --apfuse "$A" --image "$STUB" --vgid "$VG" --out "$W/$name.ipsw" "$@"
    fresh "$name"
    if "$T" update-firmware --stage $(opts "$name") --ipsw "$W/$name.ipsw" --commit >"$W/$name.log" 2>&1; then
        fail "$name: staged"
    fi
    echo "   $name: $(tail -1 "$W/$name.log")"
    unchanged "$name"
}
refuse_fw tamper --tamper kernelcache.release.mac14j
refuse_fw personal --personalize
refuse_fw unsupported --version 14.0
refuse_fw newer --version 28.0

echo "== Refusals"
fresh r1
"$T" arm-finish --device "$W/r1.img" --container-uuid 00000000-0000-0000-0000-000000000000 --commit >/dev/null 2>&1 && fail "r1: wrong container"
"$T" arm-finish --device "$W/r1.img" --commit >/dev/null 2>&1 && fail "r1: no container named"
"$A" create --volume="$SYS" 0644 /.IAPhysicalMedia "$W/r1.img" >/dev/null
[ "$(state r1)" = INCONSISTENT ] || fail "r1: both markers not reported"
cp "$W/r1.img" "$W/r1.before"
"$T" arm-finish $(opts r1) --commit >/dev/null 2>&1 && fail "r1: armed with both markers"
cmp -s "$W/r1.img" "$W/r1.before" || fail "r1: image changed"
fresh r2
step2="/Finish Installation.app/Contents/Resources/step2.sh"
"$A" cat --volume="$SYS" "$step2" "$W/r2.img" >"$W/r2.step2"
at=$(grep -bo -m1 'VGID="' "$W/r2.step2" | cut -d: -f1)
printf 0000 | "$A" write --volume="$SYS" $((at + 6)) "$step2" "$W/r2.img" >/dev/null
"$T" arm-finish $(opts r2) --commit >/dev/null 2>&1 && fail "r2: armed for another volume group"
fresh r3
# Fill the container: append to a file until even a mebibyte does not fit.
"$A" create --volume="$SYS" 0644 /filler "$W/r3.img" >/dev/null
off=0
for chunk in $((64 << 20)) $((1 << 20)); do
    while head -c $chunk /dev/zero | "$A" write --volume="$SYS" $off /filler "$W/r3.img" >/dev/null 2>&1; do
        off=$((off + chunk))
    done
done
walks r3
cp "$W/r3.walk" "$W/r3.full"
"$T" stage-stage1 $(opts r3) --object "$M1N1" --esp "$ESP" --commit >"$W/r3.log" 2>&1 && fail "r3: staged into a full container"
echo "   r3: $(tail -1 "$W/r3.log")"
walks r3
diff -q "$W/r3.full" "$W/r3.walk" >/dev/null || fail "r3: full container changed"
[ ! -e "$W/r3.journal" ] || fail "r3: journal written for a refused step"
check r3

if [ -n "${IPSW:-}" ]; then
    echo "== Firmware: restage from $IPSW"
    fresh fw3
    "$T" update-firmware --stage $(opts fw3) --ipsw "$IPSW" --commit >"$W/fw3.log"
    check fw3
    [ "$(bundle_diff fw3 "$BUILD")" = 1 ] || fail "fw3: bundle from the IPSW differs from the installed one"
    "$T" rollback $(opts fw3) --commit >/dev/null
    same_as_pristine fw3
fi

if sudo -n true 2>/dev/null; then
    echo "== Block device"
    fresh bd
    size=$(stat -c %s "$W/bd.img")
    disk=$W/bd.disk
    rm -f "$disk"
    truncate -s $((size + (2 << 20))) "$disk"
    sgdisk -o -n 1:2048:+$((size / 512)) -t 1:7C3457EF-0000-11AA-AA11-00306543ECAC "$disk" >/dev/null
    dd if="$W/bd.img" of="$disk" bs=1M seek=1 conv=notrunc,fsync status=none
    loop=$(sudo losetup -P --show -f "$disk")
    sudo udevadm settle
    trap 'sudo losetup -d "$loop"' EXIT
    sudo "$T" inspect --device "${loop}p1" --journal "$W/bd.journal" | grep '^state: installed' >/dev/null || fail "bd: inspect"
    sudo "$T" arm-finish --device "$loop" --container-uuid "$UUID" --journal "$W/bd.journal" --commit >/dev/null 2>&1 && fail "bd: wrote a whole disk"
    sudo python3 -I -c 'import os, sys, time; os.open(sys.argv[1], os.O_RDWR | os.O_EXCL); time.sleep(5)' "${loop}p1" &
    sleep 1
    sudo "$T" arm-finish --device "${loop}p1" --container-uuid "$UUID" --journal "$W/bd.journal" --commit >/dev/null 2>&1 && fail "bd: wrote a device another writer holds"
    wait
    sudo "$T" arm-finish --device "${loop}p1" --container-uuid "$UUID" --journal "$W/bd.journal" --commit >/dev/null || fail "bd: arm-finish"
    sudo "$T" inspect --device "${loop}p1" --journal "$W/bd.journal" | grep '^state: armed' >/dev/null || fail "bd: not armed"
    sudo "$T" disarm --device "${loop}p1" --container-uuid "$UUID" --journal "$W/bd.journal" --commit >/dev/null || fail "bd: disarm"
    sudo losetup -d "$loop"
    trap - EXIT
    dd if="$disk" of="$W/bd.img" bs=1M skip=1 count=$((size >> 20)) status=none
    check bd
    same_as_pristine bd
fi

if [ "$FAILED" = 0 ]; then
    echo "aurora-stub: all scenarios passed"
else
    echo "aurora-stub: FAILURES above"
    exit 1
fi
