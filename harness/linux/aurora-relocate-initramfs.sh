#!/bin/sh
# SPDX-License-Identifier: MIT OR GPL-2.0-only
#
# Offline initramfs hook for aurora-stub in-place stub growth & relocation.
#
# Runs BEFORE cryptsetup/systemd-cryptsetup unlocks root and BEFORE ESP, /boot,
# or root are mounted. Inspects the target whole disk for an active A/B
# relocation journal, waits briefly for host power-supply drivers to probe in
# early initramfs, and resumes or finishes rollback while LUKS remains locked.
#
# Usage (initramfs pre-cryptsetup / pre-mount stage):
#   aurora-relocate-initramfs.sh <whole-disk> [--power-supply-root <dir>] [--chassis-type <type>] [--skip-power-check]
#
# Exit codes:
#   0 - No active relocation journal, or active relocation resumed and verified cleanly.
#   * - Resume/rollback refused (e.g. missing host battery telemetry, AC offline,
#       battery <= 50%) or failed; checkpoint is preserved and caller must NOT
#       unlock or mount moving partitions until resolved.

set -eu

if [ "$#" -lt 1 ]; then
    echo "usage: $0 <whole-disk> [extra aurora-stub relocate-grow flags...]" >&2
    exit 2
fi

DISK=$1
shift

AURORA_STUB=${AURORA_STUB:-aurora-stub}
POWER_WAIT_SECS=${AURORA_POWER_WAIT_SECS:-10}

STATUS_OUT=$("$AURORA_STUB" relocate-grow --status --disk "$DISK")
printf '%s\n' "$STATUS_OUT"

case "$STATUS_OUT" in
    *"active=true"*)
        ;;
    *)
        exit 0
        ;;
esac

# Wait briefly for early initramfs SMC / battery / AC drivers to populate sysfs.
if [ "$POWER_WAIT_SECS" -gt 0 ] 2>/dev/null; then
    command -v udevadm >/dev/null 2>&1 && udevadm settle --timeout=5 2>/dev/null || true
    POWER_DIR=/sys/class/power_supply
    PREV=""
    for arg in "$@"; do
        if [ "$PREV" = "--power-supply-root" ]; then
            POWER_DIR=$arg
            break
        fi
        case "$arg" in
            --power-supply-root=*)
                POWER_DIR=${arg#--power-supply-root=}
                break
                ;;
        esac
        PREV=$arg
    done
    i=0
    while [ "$i" -lt "$POWER_WAIT_SECS" ]; do
        if [ -d "$POWER_DIR" ] && [ -n "$(ls -A "$POWER_DIR" 2>/dev/null || true)" ]; then
            break
        fi
        sleep 1
        i=$((i + 1))
    done
fi

case "$STATUS_OUT" in
    *"phase=rolling-back"*)
        echo "aurora-relocate-initramfs: resuming interrupted rollback on $DISK"
        exec "$AURORA_STUB" relocate-grow --rollback --disk "$DISK" --commit "$@"
        ;;
    *)
        echo "aurora-relocate-initramfs: resuming interrupted offline relocation on $DISK (LUKS locked)"
        exec "$AURORA_STUB" relocate-grow --resume --disk "$DISK" --commit "$@"
        ;;
esac
