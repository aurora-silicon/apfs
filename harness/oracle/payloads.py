#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Make the byte patterns the write tests copy into a volume.

They are not in the repository: they are up to sixty-four megabytes, and the
same eleven lines make them again. What matters is that the digest recorded
beside each one is the digest of exactly those bytes, so that a file macOS
reads back differently is a driver that lost or moved something.
"""
import hashlib
import os
import sys

SPECS = [("small.bin", 11), ("page.bin", 4096), ("odd.bin", 100_000),
         ("big.bin", 8 << 20), ("huge.bin", 64 << 20)]


def pattern(size):
    out = bytearray()
    seed = 0x2545F4914F6CDD1D
    while len(out) < size:
        seed = (seed * 6364136223846793005 + 1442695040888963407) % 2**64
        out += seed.to_bytes(8, "little")
    return bytes(out[:size])


def main(where):
    os.makedirs(where, exist_ok=True)
    lines = []
    for name, size in SPECS:
        path = os.path.join(where, name)
        data = pattern(size)
        digest = hashlib.sha256(data).hexdigest()
        if not os.path.exists(path) or os.path.getsize(path) != size:
            with open(path, "wb") as f:
                f.write(data)
        lines.append(f"{name} {digest}")
    with open(os.path.join(where, "DIGESTS"), "w") as f:
        f.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "harness/tmp"))
