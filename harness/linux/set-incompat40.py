#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Test helper: set incompatible feature 0x40 on every volume superblock (APSB)
# of a plain test image without adding `fs_flags 0x100` or a physical
# key-upgrade tree, and refresh each one's Fletcher-64 checksum. It exercises
# the read-only fallback of a writable mount on an unsupported `0x40` layout.
#
#   set-incompat40.py IMAGE [BLOCK_SIZE]
import struct, sys
BS = int(sys.argv[2]) if len(sys.argv) > 2 else 4096
def fletcher(b):
    s1 = s2 = 0
    for (w,) in struct.iter_unpack('<I', b[8:]):
        s1 = (s1 + w) % 0xFFFFFFFF; s2 = (s2 + s1) % 0xFFFFFFFF
    c1 = 0xFFFFFFFF - ((s1 + s2) % 0xFFFFFFFF)
    c2 = 0xFFFFFFFF - ((s1 + c1) % 0xFFFFFFFF)
    return struct.pack('<Q', (c2 << 32) | c1)
n = 0
with open(sys.argv[1], 'r+b') as f:
    data = bytearray(f.read())
    for off in range(0, len(data), BS):
        blk = data[off:off+BS]
        if blk[32:36] != b'APSB' or fletcher(blk) != bytes(blk[:8]):
            continue
        inc, = struct.unpack_from('<Q', blk, 0x38)
        struct.pack_into('<Q', blk, 0x38, inc | 0x40)
        blk[:8] = fletcher(blk)
        data[off:off+BS] = blk; n += 1
    f.seek(0); f.write(data)
print(f"patched {n} volume superblocks")
