#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# What each kind of request costs the driver, and how many of them a piece of
# ordinary work takes.
#
# The mount's own `stats` option counts them; this drives it with the workload
# a checkout reduces to. The per-request figure is the driver's own time, not
# the round trip: on the ordinary transport that includes writing the reply,
# and on a ring it does not, so the two are not directly comparable — the wall
# time at the top is.
#
#     harness/linux/run.sh "bash harness/bench/requests.sh"
#
# APFUSE_EXTRA adds mount options, so the same measurement can be taken over
# another transport: APFUSE_EXTRA=uring,sqpoll
set -e
mkdir -p /mnt/apfs
./target-linux/release/apfuse-mount "${IMAGE:-bench-requests.img}" /mnt/apfs -o stats,foreground${APFUSE_EXTRA:+,$APFUSE_EXTRA} > /tmp/stats.txt 2>&1 &
for i in $(seq 200); do mountpoint -q /mnt/apfs && break; sleep 0.1; done
mountpoint -q /mnt/apfs
python3 - <<'PY'
import os, time
t0 = time.perf_counter()
for i in range(4000):
    d = '/mnt/apfs/bench/d%d' % (i // 100)
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, 'f%d' % i), 'wb').write(b'x' * 512)
el = time.perf_counter() - t0
print('create-many 4000 files in %.3fs = %.0f us each' % (el, el * 1e6 / 4000))
PY
cd /
umount /mnt/apfs
sleep 1
cat /tmp/stats.txt
