#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Time repeated 4 KiB pwrite calls to a committed file; fsync and verify each batch."""
import json
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time


def measure(directory):
    writes = 16384
    block = 4096
    region_blocks = 32
    original = bytes(range(128)) * 16384
    chunks = [bytes([v]) * block for v in range(256)]
    samples = []
    with tempfile.NamedTemporaryFile(dir=directory, buffering=0) as f:
        fd = f.fileno()
        assert f.write(original) == len(original)
        os.fsync(fd)
        for generation in range(6):
            start = time.perf_counter_ns()
            for i in range(writes):
                offset = ((i * 13) % region_blocks) * block
                assert os.pwrite(fd, chunks[(i + generation) % 256], offset) == block
            elapsed = time.perf_counter_ns() - start
            os.fsync(fd)
            expected = bytearray(original)
            for i in range(writes - region_blocks, writes):
                offset = ((i * 13) % region_blocks) * block
                expected[offset:offset + block] = chunks[(i + generation) % 256]
            assert os.pread(fd, len(original), 0) == expected
            if generation:
                samples.append(elapsed / writes)
    print(json.dumps({"ns_per_redirty": samples, "median": statistics.median(samples)}))


if __name__ == "__main__":
    measure(Path(sys.argv[1]))
