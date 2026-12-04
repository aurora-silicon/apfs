#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Read Linux-written space-policy fixtures with macOS APFS or benchmark their seed."""
import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import plistlib
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "linux"))
from xattr_value import read_xattr


def verify(view, mount):
    bs = os.statvfs(mount).f_frsize
    if view == "full":
        assert (mount / "capacity-test").read_bytes() == b"AB" + b"A" * (10 * bs - 2)
    elif view == "release":
        assert (mount / "capacity-test").read_bytes() == b"smaller"
    elif view == "owner":
        assert (mount / "capacity-test").read_bytes() == b"O" * (64 * bs)
    elif view == "race":
        values = []
        for name in ("left", "right"):
            path = mount / name
            if hasattr(os, "listxattr"):
                keys = os.listxattr(path)
            else:
                keys = subprocess.check_output(["/usr/bin/xattr", path], text=True).splitlines()
            if "user.space" in keys:
                values.append(read_xattr(path, "user.space") == name.encode()[:1] * (8 * bs))
        assert values == [True]
        assert read_xattr(mount / "marker", "user.kept") == b"accepted"
    else:
        expected = bytearray(b"S" * (64 * bs))
        assert (mount / "source").read_bytes() == expected
        if view != "preserved":
            expected[:bs] = b"N" * bs
            expected[bs+7:bs+10] = b"new"
            if view == "live":
                expected[5] = ord("R")
        assert (mount / "peer").read_bytes() == expected
    print(f"PASS {view}; available blocks {os.statvfs(mount).f_bavail}", flush=True)


@contextmanager
def attached(image, writable=False):
    if not image.is_file():
        raise ValueError(f"missing regular image {image}")
    flags = [] if writable else ["-readonly"]
    listing = subprocess.check_output(["hdiutil", "attach", "-nomount", "-imagekey",
                                       "diskimage-class=CRawDiskImage", "-plist", *flags, image])
    disks = [e.get("dev-entry", "") for e in plistlib.loads(listing)["system-entities"]]
    device = next(d for d in disks if re.fullmatch(r"/dev/disk[0-9]+", d))
    try:
        check = subprocess.run(["sudo", "/sbin/fsck_apfs", "-n", device.replace("/dev/", "/dev/r")],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        print(check.stdout, end="", flush=True)
        check.check_returncode()
        if re.search(r"^\s*(warning|error):", check.stdout, re.I | re.M):
            raise RuntimeError(f"fsck_apfs reported a diagnostic for {image.name}")
        containers = plistlib.loads(subprocess.check_output(["diskutil", "apfs", "list", "-plist"]))
        container, = [c for c in containers["Containers"]
                      if any(p["DeviceIdentifier"] == Path(device).name for p in c["PhysicalStores"])]
        volumes = {}
        for v in container["Volumes"]:
            if v["Name"] in volumes:
                raise ValueError("ambiguous fixture volume name")
            volumes[v["Name"]] = "/dev/" + v["DeviceIdentifier"]
        yield volumes
    finally:
        subprocess.run(["hdiutil", "detach", device], check=True)


@contextmanager
def mounted(device, writable=False, snapshot=None):
    with tempfile.TemporaryDirectory() as point:
        flags = ["-s", snapshot] if snapshot else []
        opts = "owners,nobrowse" if writable else "rdonly,owners,nobrowse"
        subprocess.run(["sudo", "/sbin/mount_apfs", "-o", opts, *flags, device, point], check=True)
        try:
            yield Path(point)
        finally:
            subprocess.run(["sudo", "umount", point], check=True)


def check(directory):
    cases = {"full": ("First", "full"), "quota": ("First", "release"),
             "sibling": ("Second", "owner"), "race": ("First", "race"),
             "preserved": ("First", "preserved"), "share": ("First", "live"),
             "snapshot": ("First", "live")}
    for name, (volume, view) in cases.items():
        with attached(directory / f"final-{name}.img") as volumes:
            with mounted(volumes[volume]) as point:
                verify(view, point)
            if name == "snapshot":
                with mounted(volumes[volume], snapshot="before") as point:
                    verify("frozen", point)


def benchmark(directory):
    seed = directory / "publish-bounded-seed.img"
    if not seed.is_file():
        raise ValueError("missing benchmark seed")
    workload = Path(__file__).resolve().parents[1] / "bench" / "xattr-replace.py"
    for trial in range(4):
        with tempfile.TemporaryDirectory(dir=directory) as scratch:
            image = Path(scratch) / "trial.img"
            subprocess.run(["cp", seed, image], check=True)
            with attached(image, writable=True) as volumes:
                with mounted(volumes["First"], writable=True) as point:
                    print(f"macOS APFS quota trial {trial + 1}", flush=True)
                    subprocess.run(["sudo", sys.executable, workload, point], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "benchmark", "mounted"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--view", choices=("full", "release", "owner", "race", "preserved", "live", "frozen"))
    args = parser.parse_args()
    if args.action == "mounted":
        if not args.view:
            parser.error("mounted requires --view")
        verify(args.view, args.directory)
    elif args.action == "check":
        check(args.directory)
    else:
        benchmark(args.directory)
