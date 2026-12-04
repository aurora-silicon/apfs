#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Exercise truncate and last unlink across catalog leaves on a disposable APFS mount."""
import argparse
import os
from pathlib import Path

RUNS = 149
STRIDE = 32768
PAYLOAD = 4096
ATTRIBUTES = [f"user.release{i:03d}" for i in range(137)]
KEEP = 17


def value(index):
    size = 5200 if index % 23 == 0 else 96 + index % 11
    return bytes([index]) * size


def verify_data(path, runs):
    with path.open("rb", buffering=0) as file:
        for index in range(runs):
            file.seek(index * STRIDE)
            assert file.read(PAYLOAD) == bytes([index]) * PAYLOAD
            if index + 1 < runs:
                assert file.read(STRIDE - PAYLOAD) == bytes(STRIDE - PAYLOAD)


def verify_attributes(path):
    missing = set(ATTRIBUTES) - set(os.listxattr(path))
    assert not missing, sorted(missing)
    for index, key in enumerate(ATTRIBUTES):
        assert os.getxattr(path, key) == value(index)


def seed(root):
    for path in (root / "victim", root / "trimmed"):
        with path.open("xb", buffering=0) as file:
            for index in range(RUNS):
                file.seek(index * STRIDE)
                assert file.write(bytes([index]) * PAYLOAD) == PAYLOAD
            os.fsync(file.fileno())
    for index, key in enumerate(ATTRIBUTES):
        os.setxattr(root / "victim", key, value(index))
    os.link(root / "victim", root / "alias")
    verify_attributes(root / "victim")


def release(root):
    verify_data(root / "victim", RUNS)
    verify_attributes(root / "victim")
    (root / "victim").unlink()
    verify_attributes(root / "alias")
    (root / "alias").unlink()
    with (root / "trimmed").open("r+b") as file:
        file.truncate(KEEP * STRIDE + 91)
        os.fsync(file.fileno())


def verify(root):
    assert not (root / "victim").exists() and not (root / "alias").exists()
    path = root / "trimmed"
    verify_data(path, KEEP)
    assert path.stat().st_size == KEEP * STRIDE + 91
    with path.open("rb") as file:
        file.seek((KEEP - 1) * STRIDE + PAYLOAD)
        assert file.read(STRIDE - PAYLOAD) == bytes(STRIDE - PAYLOAD)
        assert file.read() == bytes([KEEP]) * 91


if __name__ == "__main__":
    actions = {"seed": seed, "release": release, "verify": verify}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=actions)
    parser.add_argument("mount", type=Path)
    args = parser.parse_args()
    actions[args.action](args.mount)
    print(f"PASS {args.action} fragmented file and multi-leaf attribute run")
