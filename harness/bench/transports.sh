#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The same workload over each of the three transports, back to back.
#
# Requests reach this filesystem one of three ways: through reads and writes on
# /dev/fuse, through an io_uring, or through an io_uring the kernel polls for
# itself. They do the same work; what differs is what a request costs to
# deliver and answer, which is most of what a small operation costs at all.
#
# Each run gets its own mountpoint and its own copy of the image, and the mount
# is gone before the next one starts. Run it from the repository root, inside
# the test virtual machine:
#
#     harness/linux/run.sh "bash harness/bench/transports.sh"
echo Y > /sys/module/fuse/parameters/enable_uring 2>/dev/null
run_one() {
    local label=$1 opts=$2 mnt=/mnt/b$1
    rm -rf "$mnt"; mkdir -p "$mnt"
    rm -f /tmp/$label.img; cp "${IMAGE:-bench-transports.img}" /tmp/$label.img
    setsid ./target-linux/release/apfuse-mount /tmp/$label.img "$mnt" -o "$opts" \
        > /tmp/bench-$label.log 2>&1 &
    local pid=$!
    for i in $(seq 100); do grep -q " $mnt " /proc/self/mounts && break; sleep 0.1; done
    grep -q " $mnt " /proc/self/mounts || { echo "$label: NOT MOUNTED"; cat /tmp/bench-$label.log | head -3; return; }
    sleep 1
    python3 - "$label" "$mnt" <<'PY'
import os, sys, time
label, mnt = sys.argv[1], sys.argv[2]
best = float('inf')
for attempt in range(3):
    d = os.path.join(mnt, 'run%d' % attempt)
    os.mkdir(d)
    t0 = time.perf_counter()
    for i in range(2000):
        sub = os.path.join(d, 'd%d' % (i // 100))
        if i % 100 == 0:
            os.mkdir(sub)
        with open(os.path.join(sub, 'f%d' % i), 'wb') as f:
            f.write(b'x' * 512)
    best = min(best, time.perf_counter() - t0)
print('%-6s create-many 2000 files: %.3fs  %.0f us each' % (label, best, best * 1e6 / 2000))
d = os.path.join(mnt, 'run0')
t0 = time.perf_counter()
n = 0
for dirpath, _, names in os.walk(d):
    for nm in names:
        n += len(open(os.path.join(dirpath, nm), 'rb').read())
el = time.perf_counter() - t0
print('%-6s read-all %d files: %.3fs  %.0f us each' % (label, 2000, el, el * 1e6 / 2000))
t0 = time.perf_counter()
for dirpath, dirs, names in os.walk(d):
    for nm in names:
        os.stat(os.path.join(dirpath, nm))
el = time.perf_counter() - t0
print('%-6s stat-all %d files: %.3fs  %.0f us each' % (label, 2000, el, el * 1e6 / 2000))
PY
    cd /
    umount "$mnt" 2>/dev/null
    for i in $(seq 50); do grep -q " $mnt " /proc/self/mounts || break; sleep 0.1; done
    wait $pid 2>/dev/null
    cd /mnt/share
}
run_one plain "foreground"
run_one uring "uring,foreground"
run_one sqpoll "uring,sqpoll,foreground"
echo "bench over"
