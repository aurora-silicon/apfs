#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Measure 1,024 conditional replacements and fsync on a disposable image."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import statistics
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "linux"))
from xattr_value import read_xattr


def benchmark(root):
    libc = ctypes.CDLL(None, use_errno=True)
    call = libc.fsetxattr
    call.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t]
    if sys.platform == "darwin":
        call.argtypes += [ctypes.c_uint32, ctypes.c_int]
        create, replace = (0, 2), (0, 4)
    else:
        call.argtypes += [ctypes.c_int]
        create, replace = (os.XATTR_CREATE,), (os.XATTR_REPLACE,)
    key = b"user.condition"
    values = [bytes([v]) * 96 for v in (65, 66)]
    samples = []
    with tempfile.TemporaryDirectory(dir=root) as temp:
        for iteration in range(6):
            path = Path(temp) / str(iteration)
            with path.open("xb", buffering=0) as file:
                fd = file.fileno()
                if call(fd, key, values[0], 96, *create):
                    raise OSError(ctypes.get_errno(), "create")
                os.fsync(fd)
                start = time.perf_counter_ns()
                for i in range(1024):
                    if call(fd, key, values[i % 2], 96, *replace):
                        raise OSError(ctypes.get_errno(), "replace")
                os.fsync(fd)
                elapsed = time.perf_counter_ns() - start
            # Check the stored value outside the timed portion on both OSes.
            assert read_xattr(path, key.decode()) == values[1]
            if iteration:
                samples.append(elapsed)
    print(json.dumps({"operations": 1024, "batch_ns": samples,
                      "median_ns": statistics.median(samples)}))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    benchmark(parser.parse_args().directory)
