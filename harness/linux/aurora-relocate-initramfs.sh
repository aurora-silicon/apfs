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

# Persistent device links must settle before the first journal lookup,
# including when the telemetry wait is disabled. Some images use devtmpfs.
if command -v udevadm >/dev/null 2>&1; then
    udevadm settle --timeout=5
fi

# A missing recovery binary must never be mistaken for an idle journal.
# Block devices need blockdev even for status. Regular test images do not.
if ! command -v "$AURORA_STUB" >/dev/null 2>&1; then
    echo "aurora-relocate-initramfs: missing $AURORA_STUB. Keep volumes locked and offline. Boot a recovery image with aurora-stub." >&2
    exit 1
fi
if [ -b "$DISK" ] && ! command -v blockdev >/dev/null 2>&1; then
    echo "aurora-relocate-initramfs: missing blockdev. Keep volumes locked and offline. Boot a recovery image with util-linux blockdev." >&2
    exit 1
fi

STATUS_OUT=$("$AURORA_STUB" relocate-grow --status --disk "$DISK" "$@")
printf '%s\n' "$STATUS_OUT"

# Status must query the same journal as the action, including an explicit
# --journal-file or --journal-lba. Only a known inactive result permits boot.
case "$STATUS_OUT " in
    "RELOCATE_STATUS active=false "*) exit 0 ;;
    "RELOCATE_STATUS active=true phase=rolling-back "*) action=--rollback ;;
    "RELOCATE_STATUS active=true phase="*) action=--resume ;;
    *)
        echo "aurora-relocate-initramfs: unexpected journal status" >&2
        exit 1
        ;;
esac

# AC may appear before a laptop battery. The read-only plan checks the live
# chassis and the journal's battery requirement, even on a different boot.
if [ "$POWER_WAIT_SECS" -gt 0 ] 2>/dev/null; then
    i=0
    while ! "$AURORA_STUB" relocate-grow "$action" --disk "$DISK" --dry-run "$@" >/dev/null 2>&1; do
        i=$((i + 1))
        sleep 1
        if [ "$i" -ge "$POWER_WAIT_SECS" ]; then
            # Report the last refusal and stop before commit if still unsafe.
            "$AURORA_STUB" relocate-grow "$action" --disk "$DISK" --dry-run "$@"
            break
        fi
    done
fi

echo "aurora-relocate-initramfs: continuing offline relocation ($action), LUKS locked"
exec "$AURORA_STUB" relocate-grow "$action" --disk "$DISK" --commit "$@"
