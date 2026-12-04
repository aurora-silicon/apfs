# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Load the module and read a volume macOS wrote.
set -u
cd /mnt/share/kmod
dmesg -C 2>/dev/null
insmod ./apfs.ko 2>&1 || { echo "INSMOD FAILED"; exit 1; }
echo "module loaded"
IMG=${1:-/mnt/share/harness/corpus/basic.img}
LOOP=$(losetup -f --show "$IMG") || { echo "no loop device"; rmmod apfs; exit 1; }
mkdir -p /mnt/k
if mount -t apfs -o ro "$LOOP" /mnt/k 2>/tmp/m.err; then
    echo "MOUNTED"
    echo "--- root listing:"; ls -la /mnt/k 2>&1 | head -12
    echo "--- a file:"; cat /mnt/k/file.txt 2>&1 | head -2
    echo "--- a nested path:"; ls /mnt/k/dir 2>&1 | head -5
    echo "--- statfs:"; stat -f /mnt/k 2>&1 | head -3
    umount /mnt/k
else
    echo "MOUNT FAILED: $(cat /tmp/m.err)"
fi
losetup -d "$LOOP"
rmmod apfs 2>/dev/null
echo "--- kernel said:"; dmesg 2>/dev/null | grep -i apfs | tail -8
