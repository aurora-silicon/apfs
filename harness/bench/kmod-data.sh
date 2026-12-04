#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Putting bytes into files, through the kernel module and through ext4 on the
# same kind of device.
#
# Both sides sit on a loop device over an image of their own, so that the
# comparison is between two filesystems rather than between a filesystem on a
# disk and a filesystem on a file on a filesystem.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT"
SRC=${1:-harness/corpus/bench.img}
PASSES=${PASSES:-3}
MB=${MB:-256}
SMALL=${SMALL:-2000}
SMALLSIZE=${SMALLSIZE:-65536}
REL=${SRC#"$ROOT"/}

harness/linux/settle.sh "$SRC"

VM_TIMEOUT=12000 harness/linux/run.sh "
  set -e
  cd /mnt/share/kmod && make >/dev/null 2>&1
  umount /mnt/k 2>/dev/null || true
  umount /mnt/ctl 2>/dev/null || true
  losetup -D 2>/dev/null || true
  rmmod apfs 2>/dev/null || true
  insmod ./apfs.ko
  cd /mnt/share
  mkdir -p /mnt/k /mnt/ctl
  SZ=\$(stat -c %s '$REL')
  CTL=/var/tmp/dctl-\$SZ.img
  if [ ! -f \$CTL ]; then truncate -s \$SZ \$CTL; mkfs.ext4 -q -F \$CTL; fi
  cp -f '$REL' /var/tmp/dbench.img
  LOOP=\$(losetup -f --show /var/tmp/dbench.img)
  CLOOP=\$(losetup -f --show \$CTL)
  mount -t apfs -o rw,experiment \$LOOP /mnt/k
  mount -t ext4 \$CLOOP /mnt/ctl

  echo \"ONE \$(python3 harness/bench/writedata.py big /mnt/ctl /mnt/k $PASSES $((MB * 1024 * 1024)))\"
  echo \"AGAIN \$(python3 harness/bench/writedata.py again /mnt/ctl /mnt/k $PASSES $((MB * 1024 * 1024)))\"
  echo \"SMALL \$(python3 harness/bench/writedata.py small /mnt/ctl /mnt/k $PASSES $SMALL $SMALLSIZE)\"

  cd /; umount /mnt/k; umount /mnt/ctl
  losetup -d \$LOOP; losetup -d \$CLOOP; rmmod apfs
" | while read -r tag e k rest; do
    case $tag in
    ONE|AGAIN)
        printf '%s %s MiB\n' "$([[ $tag == ONE ]] && echo 'one file, written' || echo 'the same file, again')" "$MB"
        printf '  ext4  %8.4f s  %7.1f MiB/s\n' "$e" "$(python3 -c "print($MB/$e)")"
        printf '  kmod  %8.4f s  %7.1f MiB/s   %.2fx\n' "$k" \
            "$(python3 -c "print($MB/$k)")" "$(python3 -c "print($e/$k)")" ;;
    SMALL)
        printf '%s files of %s bytes\n' "$SMALL" "$SMALLSIZE"
        printf '  ext4  %8.4f s  %8.0f/s\n' "$e" "$(python3 -c "print($SMALL/$e)")"
        printf '  kmod  %8.4f s  %8.0f/s   %.2fx\n' "$k" \
            "$(python3 -c "print($SMALL/$k)")" "$(python3 -c "print($e/$k)")" ;;
    *) printf '%s %s %s %s\n' "$tag" "$e" "$k" "$rest" ;;
    esac
done
