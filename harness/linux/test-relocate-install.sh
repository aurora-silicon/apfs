#!/usr/bin/env bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Check the mkinitcpio install contract without a disk, root or systemd PID 1.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
source "$here/aurora-relocate.install"
work=$(mktemp -d)
trap 'rm -rf "${work:?}"' EXIT
BUILDROOT="$work"
mkdir -p "$work/usr/bin"
AURORA_RELOCATE_DISK=/dev/disk/by-id/virtio-aurora-fixture
AURORA_RELOCATE_STUB=/bin/true
AURORA_RELOCATE_HOOK="$here/aurora-relocate-initramfs.sh"

die() { echo "$1" >&2; exit 1; }
add_binary() {
    [[ $1 != "${missing:-}" ]] || return 1
    echo "${2:-$1}" >>"$work/programs"
}
add_file() {
    if [[ $1 == - ]]; then
        [[ $2 == /usr/lib/systemd/system/aurora-relocate.service ]] || return 1
        cat >"$work/service"
    else
        echo "$2" >>"$work/programs"
    fi
}
add_systemd_drop_in() {
    [[ $1 != "${broken:-}" ]] || return 1
    cat >"$work/$1.$2"
}

build
for tool in aurora-stub aurora-relocate-initramfs.sh blockdev partx udevadm systemctl sh sleep; do
    grep -Fxq "/usr/bin/$tool" "$work/programs"
done
grep -Fxq 'OnFailure=emergency.target' "$work/service"
notice="$work/emergency.service.10-aurora-relocate"
grep -Fxq '[Service]' "$notice"
grep -Fq 'ExecStartPre=-/usr/bin/sh -c ' "$notice"
grep -Fq 'if /usr/bin/systemctl is-failed --quiet aurora-relocate.service; then' "$notice"
grep -Fq 'charge above 50%%' "$notice"
grep -Fq 'independent Aurora recovery image' "$notice"
if grep -Eq '^ExecStart=|^StandardInput=|^Environment=' "$notice"; then exit 1; fi
grep -Fxq 'TimeoutStartSec=infinity' "$work/service"
grep -Fxq "ExecStartPre=/usr/bin/udevadm wait --timeout=15 $AURORA_RELOCATE_DISK" "$work/service"
grep -Fxq "ExecStart=/usr/bin/aurora-relocate-initramfs.sh $AURORA_RELOCATE_DISK" "$work/service"
if grep -Eq '^Condition|--skip-power-check|--power-supply-root|--chassis-type' "$work/service"; then
    exit 1
fi
for unit in aurora-vendor-firmware.service aurora-vendorfw-initrd.service \
            omarchy-vendorfw-initrd.service aurora-initrd-root.service \
            cryptsetup-pre.target systemd-cryptsetup@.service sysroot.mount; do
    grep -Fxq 'Requires=aurora-relocate.service' "$work/$unit.10-aurora-relocate"
    grep -Fxq 'After=aurora-relocate.service' "$work/$unit.10-aurora-relocate"
done

for invalid in '' /dev/vda /dev/disk/by-id/../vda /dev/disk/by-id/nvme-test-part10 \
               '/dev/disk/by-id/a%N' '/dev/disk/by-id/a --skip-power-check'; do
    if (AURORA_RELOCATE_DISK="$invalid" build) 2>/dev/null; then exit 1; fi
done
if (unset -f add_systemd_drop_in; build) 2>/dev/null; then exit 1; fi
if (AURORA_RELOCATE_STUB="$work/missing" build) 2>/dev/null; then exit 1; fi
if (AURORA_RELOCATE_HOOK="$work/missing" build) 2>/dev/null; then exit 1; fi
if (missing=/usr/bin/blockdev build) 2>/dev/null; then exit 1; fi
if (broken=systemd-cryptsetup@.service build) 2>/dev/null; then exit 1; fi
if (missing=/usr/bin/systemctl build) 2>/dev/null; then exit 1; fi
if (broken=emergency.service build) 2>/dev/null; then exit 1; fi
