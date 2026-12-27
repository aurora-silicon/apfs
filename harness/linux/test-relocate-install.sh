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
grep -Fq 'Warning: pressing Enter or continuing from a locked emergency prompt can exit emergency mode and retry partition writes.' "$notice"
if grep -Eq '^ExecStart=|^StandardInput=|^Environment=' "$notice"; then exit 1; fi

# Exercise the emergency.service ExecStartPre shell command with systemd's
# line-continuation and %% specifier unescaping.
notice_cmd=$(awk '
    /^ExecStartPre=-\/usr\/bin\/sh -c \047/ { sub(/^ExecStartPre=-\/usr\/bin\/sh -c \047/, ""); on = 1 }
    on {
        cont = sub(/\\$/, "")
        gsub(/%%/, "%")
        if (!cont) sub(/\047$/, "")
        printf "%s", $0
        if (!cont) on = 0
    }
' "$notice")
cat >"$work/mock-systemctl" <<'EOF'
#!/usr/bin/env bash
[[ $* == 'is-failed --quiet aurora-relocate.service' ]] || exit 2
exit "${MOCK_IS_FAILED_RC:?}"
EOF
chmod 755 "$work/mock-systemctl"
notice_cmd=${notice_cmd//\/usr\/bin\/systemctl/"$work/mock-systemctl"}
failed_out=$(MOCK_IS_FAILED_RC=0 /usr/bin/sh -c "$notice_cmd")
grep -Fq 'Aurora could not finish checking or recovering the partition move.' <<<"$failed_out"
grep -Fq 'charge above 50%.' <<<"$failed_out"
grep -Fq 'Restart from the independent Aurora recovery image to retry.' <<<"$failed_out"
grep -Fq 'Warning: pressing Enter or continuing from a locked emergency prompt can exit emergency mode and retry partition writes.' <<<"$failed_out"
ok_out=$(MOCK_IS_FAILED_RC=1 /usr/bin/sh -c "$notice_cmd")
[[ -z $ok_out ]]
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

# Verify Makefile packaging stages the opt-in hook and helper with exact modes
# without activating recovery on a normal OS image.
repo=$(cd "$here/../.." && pwd)
cat >"$work/fake-aurora-stub" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod 755 "$work/fake-aurora-stub"

pkg="$work/pkg"
mkdir -p "$pkg"
make -C "$repo/crates/aurora-stub" install \
    DESTDIR="$pkg" AURORA_STUB="$work/fake-aurora-stub" >/dev/null
[[ $(stat -c '%a' "$pkg/usr/bin/aurora-stub") == 755 ]]
[[ $(stat -c '%a' "$pkg/usr/lib/systemd/system/aurora-stub-finish.service") == 644 ]]
[[ $(stat -c '%a' "$pkg/usr/lib/aurora/aurora-relocate-initramfs.sh") == 755 ]]
[[ $(stat -c '%a' "$pkg/usr/lib/initcpio/install/aurora-relocate") == 644 ]]
cmp -s "$here/aurora-relocate-initramfs.sh" "$pkg/usr/lib/aurora/aurora-relocate-initramfs.sh"
cmp -s "$here/aurora-relocate.install" "$pkg/usr/lib/initcpio/install/aurora-relocate"
grep -Fq 'AURORA_RELOCATE_STUB:-/usr/bin/aurora-stub' "$pkg/usr/lib/initcpio/install/aurora-relocate"
grep -Fq 'AURORA_RELOCATE_HOOK:-/usr/lib/aurora/aurora-relocate-initramfs.sh' "$pkg/usr/lib/initcpio/install/aurora-relocate"
installed_files=$(cd "$pkg" && find . \( -type f -o -type l \) | LC_ALL=C sort)
expected_files=$(printf '%s\n' \
    ./usr/bin/aurora-stub \
    ./usr/lib/aurora/aurora-relocate-initramfs.sh \
    ./usr/lib/initcpio/install/aurora-relocate \
    ./usr/lib/systemd/system/aurora-stub-finish.service)
[[ $installed_files == "$expected_files" ]]

pkg_beta="$work/pkg-beta"
mkdir -p "$pkg_beta"
make -C "$repo/crates/aurora-stub" install-beta \
    DESTDIR="$pkg_beta" AURORA_STUB="$work/fake-aurora-stub" >/dev/null
[[ $(stat -c '%a' "$pkg_beta/usr/bin/aurora-stub") == 755 ]]
[[ $(stat -c '%a' "$pkg_beta/usr/lib/aurora/aurora-relocate-initramfs.sh") == 755 ]]
[[ $(stat -c '%a' "$pkg_beta/usr/lib/initcpio/install/aurora-relocate") == 644 ]]
[[ $(stat -c '%a' "$pkg_beta/etc/aurora/channel") == 644 ]]
cmp -s "$here/aurora-relocate-initramfs.sh" "$pkg_beta/usr/lib/aurora/aurora-relocate-initramfs.sh"
cmp -s "$here/aurora-relocate.install" "$pkg_beta/usr/lib/initcpio/install/aurora-relocate"
if find "$pkg_beta" \( -name '*mkinitcpio*' -o -name 'aurora-relocate.service' -o -name '*10-aurora-relocate*' -o -name '*.wants' \) | grep -q .; then
    exit 1
fi

# Run the DESTDIR-installed mkinitcpio hook directly against the DESTDIR-installed
# helper script and stub binary.
staged="$work/staged"
mkdir -p "$staged/usr/bin"
(
    work="$staged"
    BUILDROOT="$staged"
    AURORA_RELOCATE_DISK=/dev/disk/by-id/virtio-aurora-fixture
    AURORA_RELOCATE_STUB="$pkg/usr/bin/aurora-stub"
    AURORA_RELOCATE_HOOK="$pkg/usr/lib/aurora/aurora-relocate-initramfs.sh"
    source "$pkg/usr/lib/initcpio/install/aurora-relocate"
    build
)
for tool in aurora-stub aurora-relocate-initramfs.sh blockdev partx udevadm systemctl sh sleep; do
    grep -Fxq "/usr/bin/$tool" "$staged/programs"
done
grep -Fq 'Warning: pressing Enter or continuing from a locked emergency prompt can exit emergency mode and retry partition writes.' \
    "$staged/emergency.service.10-aurora-relocate"
grep -Fxq "ExecStart=/usr/bin/aurora-relocate-initramfs.sh $AURORA_RELOCATE_DISK" "$staged/service"
