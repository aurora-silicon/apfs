#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# End-to-end verification of `aurora-stub create` on a disposable
# GPT-partitioned loopback block device.
#
#   harness/linux/aurora-stub-create.sh <ipsw> <workdir>
#
# Optional environment variables:
#   AURORA_STUB   path to aurora-stub binary (default: built from workspace)
#   APFUSE        path to apfuse binary (default: built from workspace)
#   APFUSE_MOUNT  path to apfuse-mount binary (optional: enables FUSE r/w check)
#   APFSCK        path to unmodified apfsck binary (default: built via tools.sh)
#   APFS_KO       path to built apfs.ko (optional: enables kmod r/w check)
#   BASESYSTEM    path to a decrypted UDIF BaseSystem .dmg (optional: for AEA IPSWs)
#   DEVICE_CLASS  override --device-class (default: auto-detected from Linux DT)
#   ISC           read-only iSCPreboot partition/image for live TSS personalization
#   ECID          explicit target ECID for TSS personalization (alternative to ISC)
#   APTICKET      pre-fetched personalized IM4M (offline personalization)
#   TSS_URL       override TSS server URL (optional)
#   SYSTEM_FIRMWARE explicit --system-firmware <version> for offline hosts (optional)
#   NO_PERSONALIZE set to 1 to test --no-personalize mode (skips boot/<nsih>)
#   SIZE_MB       partition size in MiB (default: 2048; >= 2048 matches apfsck's
#                 ceil(size / 512 MiB) max_file_systems rule for 4 volumes)
#
# Never touches any live disk partition; all writes target a disposable disk
# image inside <workdir>.
set -euo pipefail

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
IPSW=$(realpath "$1")
W=$(realpath -m "$2")
mkdir -p "$W"

SIZE_MB=${SIZE_MB:-2048}
if [ -z "${AURORA_STUB:-}" ] || [ -z "${APFUSE:-}" ]; then
    nice -n 19 cargo build --release -q -p aurora-stub -p apfuse-cli --manifest-path "$ROOT/Cargo.toml"
fi
T=${AURORA_STUB:-$ROOT/target/release/aurora-stub}
A=${APFUSE:-$ROOT/target/release/apfuse}
if [ -z "${APFSCK:-}" ]; then
    PROGS=$("$ROOT/harness/kvm/tools.sh")
    CK=$PROGS/apfsck/apfsck
else
    CK=$APFSCK
fi

FAILED=0
LOOP=""
MNT_FUSE=""
MNT_KMOD=""
LOADED_KMOD=0

cleanup() {
    set +e
    if [ -n "$MNT_KMOD" ] && sudo mountpoint -q "$MNT_KMOD"; then
        sudo umount "$MNT_KMOD"
    fi
    if [ -n "$MNT_FUSE" ] && sudo mountpoint -q "$MNT_FUSE"; then
        fusermount3 -u "$MNT_FUSE" 2>/dev/null || sudo umount "$MNT_FUSE"
    fi
    if [ "$LOADED_KMOD" = 1 ]; then
        sudo rmmod apfs 2>/dev/null || true
    fi
    if [ -n "$LOOP" ]; then
        sudo losetup -d "$LOOP" 2>/dev/null || true
    fi
}
trap cleanup EXIT

fail() { echo "FAIL: $*"; FAILED=1; }

# Prepare synthetic Stage 1 (raw m1n1 with STACKBOT), ESP, step2.sh, and app bundle.
M1N1=$W/m1n1-test.bin
python3 -I -c '
import sys
with open(sys.argv[1], "wb") as f:
    f.write(b"m1n1-test##m1n1_ver##v1.4.20\x00" + b"\x00" * 1024 + b"STACKBOT")
' "$M1N1"

ESP=$W/esp
mkdir -p "$ESP/m1n1"
printf 'stage2-test' >"$ESP/m1n1/boot.bin"

STEP2=$W/step2.sh
cat >"$STEP2" <<'EOF'
#!/bin/sh
VGID="##VGID##"
PREBOOT="##PREBOOT##"
DISTRO="##DISTRO##"
echo "enrolling $DISTRO ($VGID / $PREBOOT)"
kmutil configure-boot -c boot.bin --raw -v /Volumes/System
EOF

APP=$W/FinishApp
mkdir -p "$APP/Contents/MacOS"
printf '<plist/>' >"$APP/Contents/Info.plist"
printf '#!/bin/sh\necho finish\n' >"$APP/Contents/MacOS/finish"
chmod 755 "$APP/Contents/MacOS/finish"
ln -sf Info.plist "$APP/Contents/Link.plist"

DC_ARGS=()
if [ -n "${DEVICE_CLASS:-}" ]; then
    DC_ARGS+=(--device-class "$DEVICE_CLASS")
fi
if [ -n "${BASESYSTEM:-}" ]; then
    DC_ARGS+=(--basesystem "$(realpath "$BASESYSTEM")")
fi
if [ -n "${ISC:-}" ]; then
    DC_ARGS+=(--isc "$ISC")
fi
if [ -n "${ECID:-}" ]; then
    DC_ARGS+=(--ecid "$ECID")
fi
if [ -n "${APTICKET:-}" ]; then
    DC_ARGS+=(--apticket "$(realpath "$APTICKET")")
fi
if [ -n "${TSS_URL:-}" ]; then
    DC_ARGS+=(--tss-url "$TSS_URL")
fi
if [ -n "${SYSTEM_FIRMWARE:-}" ]; then
    DC_ARGS+=(--system-firmware "$SYSTEM_FIRMWARE")
fi
if [ "${NO_PERSONALIZE:-0}" = 1 ]; then
    DC_ARGS+=(--no-personalize)
fi

# Build a disposable GPT disk image with one Apple APFS partition.
DISK=$W/stub-gpt.disk
rm -f "$DISK" "$W/inspect.journal" "$W/life.journal" "$W"/life.journal.*
truncate -s "$((SIZE_MB + 4))M" "$DISK"
if command -v sfdisk >/dev/null 2>&1; then
    sfdisk -q "$DISK" <<EOF
label: gpt
start=2048, size=+${SIZE_MB}M, type=7C3457EF-0000-11AA-AA11-00306543ECAC
EOF
else
    sgdisk -o -n "1:2048:+${SIZE_MB}M" -t 1:7C3457EF-0000-11AA-AA11-00306543ECAC "$DISK" >/dev/null
fi
LOOP=$(sudo losetup -P --show -f "$DISK")
sudo udevadm settle
PART="${LOOP}p1"

COMMON_ARGS=(
    --ipsw "$IPSW"
    --name "Aurora Linux"
    --object "$M1N1"
    --esp-uuid "99999999-8888-7777-6666-555555555555"
    --esp "$ESP"
    --step2 "$STEP2"
    --app "$APP"
    "${DC_ARGS[@]}"
)

echo "== Safety refusals on disposable GPT loop device ($PART)"
sudo "$T" create --device "$LOOP" "${COMMON_ARGS[@]}" --commit >/dev/null 2>&1 \
    && fail "accepted whole disk $LOOP"

# Non-blank partition refused without --force.
printf 'NOT-BLANK' | sudo dd of="$PART" bs=9 count=1 conv=notrunc status=none
sudo "$T" create --device "$PART" "${COMMON_ARGS[@]}" --commit >/dev/null 2>&1 \
    && fail "overwrote non-blank partition without --force"
sudo dd if=/dev/zero of="$PART" bs=64K count=1 conv=notrunc status=none

# Exclusive-holder refusal.
sudo python3 -I -c 'import os, sys, time; os.open(sys.argv[1], os.O_RDWR | os.O_EXCL); time.sleep(4)' "$PART" &
HOLDER_PID=$!
sleep 1
sudo "$T" create --device "$PART" "${COMMON_ARGS[@]}" --commit >/dev/null 2>&1 \
    && fail "wrote partition held by another O_EXCL opener"
wait "$HOLDER_PID"

echo "== Dry-run (must leave partition zeroed)"
BEFORE_HASH=$(sudo sha256sum "$PART" | awk '{print $1}')
sudo "$T" create --device "$PART" "${COMMON_ARGS[@]}" >"$W/dry-run.log"
AFTER_HASH=$(sudo sha256sum "$PART" | awk '{print $1}')
[ "$BEFORE_HASH" = "$AFTER_HASH" ] || fail "dry-run modified partition bytes"

echo "== Create stub (--commit)"
sudo "$T" create --device "$PART" "${COMMON_ARGS[@]}" --commit >"$W/create.log"
cat "$W/create.log"
if [ "${NO_PERSONALIZE:-0}" != 1 ]; then
    grep -q 'apticket\.[^.]*\.<redacted>\.im4m' "$W/dry-run.log" \
        || fail "dry-run log missing redacted personalized apticket entry"
    grep -q 'apticket\.[^.]*\.<redacted>\.im4m' "$W/create.log" \
        || fail "create log missing redacted personalized apticket entry"
    if [ -n "${ECID:-}" ]; then
        ECID_HEX=$(printf '%X' "$((ECID))")
        if grep -qi "$ECID_HEX" "$W/dry-run.log" "$W/create.log"; then
            fail "ECID leaked into dry-run or create output"
        fi
    fi
fi

# Existing disposable stub container refused without --force and with --force alone.
sudo "$T" create --device "$PART" "${COMMON_ARGS[@]}" --commit >/dev/null 2>&1 \
    && fail "overwrote existing stub container without --force"
sudo "$T" create --device "$PART" "${COMMON_ARGS[@]}" --force --commit >/dev/null 2>&1 \
    && fail "overwrote existing stub container with --force alone (missing --replace-container)"

echo "== Inspect and userspace integrity checks"
INSPECT_EXTRA=()
if [ -n "${ISC:-}" ]; then
    INSPECT_EXTRA+=(--isc "$ISC")
fi
sudo "$T" inspect --device "$PART" --journal "$W/inspect.journal" "${INSPECT_EXTRA[@]}" >"$W/inspect.log"
cat "$W/inspect.log"
if [ "${NO_PERSONALIZE:-0}" = 1 ]; then
    grep -q '^state: incomplete: armed without boot directories' "$W/inspect.log" \
        || fail "unexpected inspect state for --no-personalize"
else
    grep -q '^state: armed: personalized boot directories ready; awaiting 1TR Finish Installation' "$W/inspect.log" \
        || fail "unexpected inspect state for personalized stub"
    grep -q 'all objects signed by it: yes (active)' "$W/inspect.log" \
        || fail "personalized boot/<nsih> did not pass signature verification in inspect"
fi

UUID=$(sed -n 's/^container \([^:]*\):.*/\1/p' "$W/inspect.log")
VG=$(sed -n 's/^volume group //p' "$W/inspect.log")
[ -n "$UUID" ] && [ -n "$VG" ] || fail "missing container UUID or VGID"

if [ "${NO_PERSONALIZE:-0}" != 1 ]; then
    NSIH_PRE=$(sudo "$A" cat --volume=2 "/$VG/boot/active" "$PART")
    NSIH_REC=$(sudo "$A" cat --volume=3 "/$VG/boot/active" "$PART")
    [ "${#NSIH_PRE}" = 96 ] || fail "Preboot boot/active length is ${#NSIH_PRE}, expected 96"
    [ "$NSIH_PRE" = "$NSIH_REC" ] || fail "Recovery boot/active differs from Preboot"
    sudo "$A" walk --no-content --no-xattrs --volume=3 "$PART" \
        | grep -Fq "/$VG/boot/$NSIH_REC/usr/standalone/firmware/arm64eBaseSystem.dmg" \
        || fail "Recovery boot/<nsih> BaseSystem symlink missing"
fi

sudo "$A" info "$PART" >"$W/info.log"
sudo "$A" verify "$PART" >"$W/verify.log"
sudo "$A" space --check-allocation "$PART" >"$W/space.log"
sudo "$CK" -cuw "$PART" >"$W/apfsck-create.log" 2>&1 \
    || fail "apfsck -cuw failed after create: $(tail -3 "$W/apfsck-create.log")"

echo "== Follow-on lifecycle: disarm and re-arm"
sudo "$T" disarm --device "$PART" --container-uuid "$UUID" --journal "$W/life.journal" --commit >/dev/null
sudo "$T" inspect --device "$PART" --journal "$W/life.journal" >"$W/inspect-disarm.log"
grep -q '^state: incomplete: no Stage 1 is enrolled' "$W/inspect-disarm.log" \
    || fail "unexpected state after disarm: $(grep '^state:' "$W/inspect-disarm.log" || true)"
sudo "$T" arm-finish --device "$PART" --container-uuid "$UUID" --journal "$W/life.journal" --commit >/dev/null
sudo "$CK" -cuw "$PART" >"$W/apfsck-life.log" 2>&1 \
    || fail "apfsck -cuw failed after disarm/arm: $(tail -3 "$W/apfsck-life.log")"

if [ -n "${APFUSE_MOUNT:-}" ] && [ -x "$APFUSE_MOUNT" ]; then
    echo "== FUSE read/write check across all 4 volumes"
    MNT_FUSE=$W/mnt-fuse
    mkdir -p "$MNT_FUSE"
    fuse_mount() {
        local opts=$1
        sudo "$APFUSE_MOUNT" "$PART" "$MNT_FUSE" -o "foreground,$opts" >/dev/null 2>&1 &
        FUSE_PID=$!
        for _ in $(seq 1 50); do
            sudo mountpoint -q "$MNT_FUSE" && return 0
            sleep 0.1
        done
        fail "FUSE mount ($opts) did not appear"
        return 1
    }
    fuse_umount() {
        sudo umount "$MNT_FUSE"
        wait "$FUSE_PID" 2>/dev/null || true
    }
    for slot in 0 1 2 3; do
        fuse_mount "volume=$slot"
        sudo ls -la "$MNT_FUSE" >/dev/null
        echo "fuse-slot-$slot" | sudo tee "$MNT_FUSE/.fuse-probe-$slot" >/dev/null
        sync
        fuse_umount
        fuse_mount "ro,volume=$slot"
        [ "$(sudo cat "$MNT_FUSE/.fuse-probe-$slot")" = "fuse-slot-$slot" ] \
            || fail "FUSE read-back mismatch on slot $slot"
        fuse_umount
        fuse_mount "volume=$slot"
        sudo rm "$MNT_FUSE/.fuse-probe-$slot"
        sync
        fuse_umount
    done
    sudo "$CK" -cuw "$PART" >"$W/apfsck-fuse.log" 2>&1 \
        || fail "apfsck -cuw failed after FUSE r/w: $(tail -3 "$W/apfsck-fuse.log")"
fi

if [ -n "${APFS_KO:-}" ] && [ -f "$APFS_KO" ]; then
    echo "== Kernel module (apfs.ko) read/write check across all 4 volumes"
    MNT_KMOD=$W/mnt-kmod
    mkdir -p "$MNT_KMOD"
    if ! lsmod | grep -q '^apfs '; then
        sudo insmod "$APFS_KO"
        LOADED_KMOD=1
    fi
    for slot in 0 1 2 3; do
        sudo mount -t apfs -o "rw,experiment,vol=$slot" "$PART" "$MNT_KMOD"
        sudo ls -la "$MNT_KMOD" >/dev/null
        echo "kmod-slot-$slot" | sudo tee "$MNT_KMOD/.kmod-probe-$slot" >/dev/null
        sync
        sudo umount "$MNT_KMOD"
    done
    if [ "$LOADED_KMOD" = 1 ]; then
        sudo rmmod apfs
        sudo insmod "$APFS_KO"
    fi
    for slot in 0 1 2 3; do
        sudo mount -t apfs -o "ro,vol=$slot" "$PART" "$MNT_KMOD"
        [ "$(sudo cat "$MNT_KMOD/.kmod-probe-$slot")" = "kmod-slot-$slot" ] \
            || fail "kmod cold read-back mismatch on slot $slot"
        sudo umount "$MNT_KMOD"
        sudo mount -t apfs -o "rw,experiment,vol=$slot" "$PART" "$MNT_KMOD"
        sudo rm "$MNT_KMOD/.kmod-probe-$slot"
        sync
        sudo umount "$MNT_KMOD"
    done
    if [ "$LOADED_KMOD" = 1 ]; then
        sudo rmmod apfs
        LOADED_KMOD=0
    fi
    sudo "$CK" -uw "$PART" >"$W/apfsck-kmod.log" 2>&1 \
        || fail "apfsck -uw failed after kmod r/w: $(tail -3 "$W/apfsck-kmod.log")"
    sudo "$A" space --check-allocation "$PART" >"$W/space-final.log"
fi

if [ "$FAILED" = 0 ]; then
    echo "aurora-stub-create: ALL CHECKS PASSED (UUID=$UUID VGID=$VG)"
else
    echo "aurora-stub-create: FAILURES ABOVE"
    exit 1
fi
