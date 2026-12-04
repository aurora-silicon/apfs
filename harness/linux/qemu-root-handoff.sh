#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Boot a case-sensitive, unencrypted APFS volume as / in two AArch64 guests.
set -euo pipefail

if [[ $# != 4 || ! -f $1 || ! -f $2 || ! -f $3 ]]; then
    echo "usage: $0 CASE_SENSITIVE_IMAGE KERNEL_IMAGE APFS_KO NEW_OUTPUT_DIR" >&2
    exit 2
fi
src=$(realpath "$1")
kernel=$(realpath "$2")
module=$(realpath "$3")
out=$(realpath -m "$4")
mkdir "$out"
initrd="$out/initrd"
mkdir -p "$initrd"/{bin,dev,lib,m,proc,run,sys,usr}
ln -s ../lib "$initrd/usr/lib"

# Use native AArch64 guest tools and shared libraries from the build machine.
test "$(uname -m)" = aarch64
busybox=${BUSYBOX:-$(command -v busybox)}
touch "$initrd/root-libs"
for tool in "$busybox" "$(command -v mount)" "$(command -v switch_root)" "$(command -v kmod)"; do
    cp -L "$tool" "$initrd/bin/"
    # A static BusyBox has no dynamic dependencies.
    deps=$(LC_ALL=C ldd "$tool" 2>&1) || [[ "$deps" == *'not a dynamic executable'* ]]
    while read -r lib; do
        cp -L "$lib" "$initrd/lib/"
        if [[ $tool == "$busybox" ]]; then basename "$lib" >> "$initrd/root-libs"; fi
    done < <(awk '$2 == "=>" && $3 ~ /^\// {print $3} $1 ~ /^\// {print $1}' <<<"$deps")
done
ln -s busybox "$initrd/bin/sh"
ln -s kmod "$initrd/bin/insmod"
cp "$module" "$initrd/apfs.ko"
mmio=${VIRTIO_MMIO_KO:-$(modinfo -n virtio_mmio)}
if [[ $mmio != '(builtin)' ]]; then cp "$mmio" "$initrd/$(basename "$mmio")"; fi

cat > "$initrd/init" <<'GUEST'
#!/bin/sh
set -eu
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs devtmpfs /dev
mount -t tmpfs tmpfs /run
exec >/dev/console 2>&1
for module in /virtio_mmio.ko*; do
    if test -f "$module"; then insmod "$module"; fi
done
insmod /apfs.ko
test "$(busybox cat /sys/block/vda/serial)" = apfs-root-test
trap 'echo "APFS initramfs handoff failed" >&2; exec busybox poweroff -f' EXIT
case "$(busybox cat /proc/cmdline)" in
    *apfs_handoff=prepare*)
        mount -i -t apfs -o rw,experiment /dev/vda /m
        busybox mkdir -p /m/bin /m/lib /m/usr /m/sbin /m/dev /m/proc /m/sys /m/run
        busybox ln -s ../lib /m/usr/lib
        while read -r lib; do busybox cp "/lib/$lib" /m/lib/; done < /root-libs
        busybox cp /bin/busybox /m/bin/
        busybox ln -s busybox /m/bin/sh
        busybox cp /root-init /m/sbin/init
        busybox sync
        ;;
    *apfs_handoff=verify*) mount -i -t apfs -o ro /dev/vda /m ;;
    *) exit 1 ;;
esac
exec /bin/switch_root /m /sbin/init
GUEST

cat > "$initrd/root-init" <<'GUEST'
#!/bin/sh
set -eu
export PATH=/bin
test "$$" = 1
test "$(busybox cat /sys/block/vda/serial)" = apfs-root-test
trap 'echo "APFS root verification failed" >&2; exec busybox poweroff -f' EXIT
busybox awk '$2 == "/" && $3 == "apfs" {found=1} END {exit !found}' /proc/mounts
case "$(busybox cat /proc/cmdline)" in
    *apfs_handoff=prepare*)
        test ! -e /RootCase && test ! -e /rootcase || exit 1
        printf first > /RootCase
        if test -e /rootcase; then
            echo "The root fixture folds case" >&2
            exit 1
        fi
        printf second > /rootcase
        busybox sync
        ;;
    *apfs_handoff=verify*)
        busybox awk '$2 == "/" && $4 ~ /^ro(,|$)/ {found=1} END {exit !found}' /proc/mounts
        ;;
    *) exit 1 ;;
esac
test "$(busybox cat /RootCase)" = first
test "$(busybox cat /rootcase)" = second
test "$(busybox stat -c %i /RootCase)" != "$(busybox stat -c %i /rootcase)"
busybox awk '$2 == "/" {print "PID1_ROOT", $1, $3, $4}' /proc/mounts
echo APFS_ROOT_HANDOFF_PASS
# Give the emulated serial console time to transmit the result before poweroff.
busybox sleep 1
exec busybox poweroff -f
GUEST
chmod +x "$initrd/init" "$initrd/root-init"
(cd "$initrd" && find . -print0 | cpio --null -o --format=newc | gzip -1) > "$out/initrd.gz"
cp --sparse=always --reflink=auto "$src" "$out/root.img"

image="$out/root.img"
for mode in prepare verify; do
    disk="if=none,id=root,file=${image//,/,,},format=raw"
    if [[ $mode == verify ]]; then disk+=,readonly=on; fi
    timeout 120 nice -n 19 qemu-system-aarch64 -machine virt,accel=tcg,gic-version=3 \
        -cpu max -m 512M -smp 2 -nographic -no-reboot -nic none -kernel "$kernel" \
        -initrd "$out/initrd.gz" -append "console=ttyAMA0 panic=-1 rdinit=/init apfs_handoff=$mode" \
        -drive "$disk" -device virtio-blk-device,drive=root,serial=apfs-root-test \
        </dev/null > "$out/$mode.log" 2>&1
    if ! grep -q '^APFS_ROOT_HANDOFF_PASS' "$out/$mode.log"; then
        tail -20 "$out/$mode.log" >&2
        exit 1
    fi
    grep '^PID1_ROOT ' "$out/$mode.log"
    grep '^APFS_ROOT_HANDOFF_PASS' "$out/$mode.log"
done
