#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Many processes on the mount at once, each checking its own work.
#
# Writes are serialised behind one transaction, so what this asks is whether
# that serialisation is correct under load and whether readers see a coherent
# volume while it happens — not whether writes go in parallel.
set -u
M=/mnt/apfs
WORKERS=${WORKERS:-8}
ROUNDS=${ROUNDS:-200}

mkdir -p "$M/conc" || { echo "BAD: could not make a working directory"; exit 0; }

worker() {
    python3 - "$M/conc" "$1" "$ROUNDS" <<'PY'
import hashlib, os, random, sys
root, me, rounds = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
random.seed(1000 + me)
mine = os.path.join(root, 'w%d' % me)
os.makedirs(mine, exist_ok=True)
live = {}
bad = []
for r in range(rounds):
    op = random.random()
    name = os.path.join(mine, 'f%d' % random.randrange(40))
    if op < 0.40:
        data = os.urandom(random.choice([1, 500, 4096, 9000, 70000]))
        with open(name, 'wb') as f:
            f.write(data)
        live[name] = hashlib.sha256(data).hexdigest()
    elif op < 0.55 and live:
        # Append, and follow what it should now be.
        n = random.choice(list(live))
        extra = os.urandom(1000)
        with open(n, 'ab') as f:
            f.write(extra)
        live[n] = hashlib.sha256(open(n, 'rb').read()).hexdigest()
    elif op < 0.70 and live:
        n = random.choice(list(live))
        to = n + '.moved'
        os.replace(n, to)
        live[to] = live.pop(n)
    elif op < 0.80 and live:
        n = random.choice(list(live))
        os.unlink(n)
        del live[n]
    elif op < 0.90 and live:
        n = random.choice(list(live))
        got = hashlib.sha256(open(n, 'rb').read()).hexdigest()
        if got != live[n]:
            bad.append('%s read back wrong' % n)
    else:
        # Somebody else's directory, read only: it must at least be listable.
        other = os.path.join(root, 'w%d' % random.randrange(int(os.environ.get('WORKERS', '8'))))
        try:
            os.listdir(other)
        except FileNotFoundError:
            pass
# Everything this worker still owns must read back as it left it.
for n, want in live.items():
    try:
        got = hashlib.sha256(open(n, 'rb').read()).hexdigest()
    except OSError as e:
        bad.append('%s could not be read: %s' % (n, e))
        continue
    if got != want:
        bad.append('%s ended wrong' % n)
for b in bad:
    print('BAD:', b)
PY
}

export WORKERS
for i in $(seq 0 $((WORKERS - 1))); do
    worker "$i" &
done
wait
exit 0
