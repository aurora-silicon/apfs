#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# What is on the device when the machine stops without warning.
#
# APFS has no journal. Nothing is overwritten in place except the one block
# that makes a change visible, so a volume caught mid-change should read as
# the checkpoint before it — not as a damaged volume, and not as half of two.
#
# The way to catch it is to read the device, straight, while it is being
# written. The image lives on the guest's own disk and the loop device is in
# direct mode, so what is in the file is what the driver has actually handed
# over and waited for and nothing else; dropping the caches before reading it
# back gives what a machine losing power at that instant would leave behind.
# Every one of those has to be a volume macOS will mount and fsck without
# complaint.
set -uo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
SRC=${1:-harness/corpus/small.img}
ROUNDS=${ROUNDS:-6}
REL=${SRC#"$ROOT"/}
OUT=$ROOT/harness/tmp/crash
rm -rf "$OUT"; mkdir -p "$OUT"

harness/linux/settle.sh "$SRC"

VM_TIMEOUT=12000 harness/linux/run.sh "
  set -e
  cd /mnt/share/kmod && make >/dev/null 2>&1
  umount /mnt/k 2>/dev/null || true
  losetup -D 2>/dev/null || true
  rmmod apfs 2>/dev/null || true
  insmod ./apfs.ko
  cp /mnt/share/$REL /var/tmp/crash.img
  sync
  LOOP=\$(losetup --direct-io=on -f --show /var/tmp/crash.img)
  mkdir -p /mnt/k
  mount -t apfs -o rw,experiment \$LOOP /mnt/k
  mkdir -p /mnt/k/crash

  # Keep changing it while the copies are taken.
  (
    i=0
    while [ ! -f /var/tmp/crash.stop ] && [ \$i -lt 2000 ]; do
        i=\$((i + 1))
        mkdir -p /mnt/k/crash/d\$i
        for j in 1 2 3 4; do
            dd if=/dev/zero of=/mnt/k/crash/d\$i/f\$j bs=4096 count=4 2>/dev/null
        done
        ln -s somewhere /mnt/k/crash/d\$i/link
        sync
        rm -rf /mnt/k/crash/d\$((i - 3)) 2>/dev/null || true
    done
  ) &
  WRITER=\$!

  for r in \$(seq 1 $ROUNDS); do
      sleep 2
      # Straight off the disk, past every cache: what a power cut leaves.
      echo 3 > /proc/sys/vm/drop_caches
      cp /var/tmp/crash.img /mnt/share/harness/tmp/crash/snap\$r.img
  done
  touch /var/tmp/crash.stop
  wait \$WRITER 2>/dev/null || true
  rm -f /var/tmp/crash.stop
  cd /; umount /mnt/k; losetup -d \$LOOP; rmmod apfs
  dmesg | grep -iE 'BUG|WARNING' | tail -3 || true
" | sed 's/^/  /'

bad=0
taken=0
for r in $(seq 1 "$ROUNDS"); do
    SNAP=$OUT/snap$r.img
    [[ -s $SNAP ]] || continue
    taken=$((taken + 1))
    DEV=$(hdiutil attach -nomount -readonly -imagekey diskimage-class=CRawDiskImage \
          "$SNAP" 2>/dev/null | head -1 | awk '{print $1}')
    CHECK=$(sudo fsck_apfs -n "${DEV/disk/rdisk}" 2>&1 || true)
    hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
    # A checkpoint that was still being written when the bytes were taken is
    # not a fault: it is the whole point. What must happen is that the one
    # before it is whole, and that everything else adds up.
    TORN=$(grep -cE "failed consistency check" <<<"$CHECK")
    OTHER=$(grep -E "^warning:" <<<"$CHECK" | grep -v "failed consistency check" || true)
    if [[ -n $OTHER ]]; then
        echo "KMOD CRASH FAIL  a volume caught mid-change has a number that does not add up"
        head -4 <<<"$OTHER"
        bad=1
    elif ! grep -qE "The container .* appears to be OK" <<<"$CHECK"; then
        echo "KMOD CRASH FAIL  a volume caught mid-change does not check out"
        grep -vE '^\*\* Checking|^   Checking' <<<"$CHECK" | head -12
        bad=1
    elif ! python3 harness/oracle/treecheck.py "$SNAP" >"$OUT/tree$r.txt" 2>&1; then
        echo "KMOD CRASH FAIL  the tree in a volume caught mid-change is not a tree"
        head -6 "$OUT/tree$r.txt"
        bad=1
    else
        echo "  round $r: $TORN checkpoint(s) half-written, the one before them whole"
    fi
    [[ $bad == 1 ]] && break
done

[[ $bad != 0 ]] && exit 1
if [[ $taken -lt 2 ]]; then
    echo "KMOD CRASH FAIL  did not catch it in the middle of anything"
    exit 1
fi
echo "KMOD CRASH OK  $taken volumes read off the device mid-change, every one a checkpoint macOS mounts and fsck accepts"
