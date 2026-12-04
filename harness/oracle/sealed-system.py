#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Compare the Rust reader to the running Mac's sealed System snapshot."""
import hashlib
from pathlib import Path
import plistlib
import re
import subprocess
import sys


def plist(*args):
    return plistlib.loads(subprocess.check_output(["diskutil", *args]))


def main(cli):
    root = plist("info", "-plist", "/")
    container = root["APFSContainerReference"]
    store_list, = plist("apfs", "list", "-plist", container)["Containers"]
    store, = store_list["PhysicalStores"]
    systems = [v for v in store_list["Volumes"] if "System" in v["Roles"]]
    system, = systems
    device = "/dev/" + store["DeviceIdentifier"]
    info = subprocess.check_output([cli, "info", device], text=True)
    sections = re.split(r"(?=^volume slot \d+:)", info, flags=re.M)
    volume, = [s for s in sections if system["APFSVolumeUUID"].lower() in s.lower() and "  sealed       true" in s]
    slot = re.match(r"volume slot (\d+):", volume)[1]
    snap = root.get("APFSSnapshotName")
    if not snap:
        snapshots = plist("apfs", "listSnapshots", "-plist", system["DeviceIdentifier"])["Snapshots"]
        uuid = root.get("APFSSnapshotUUID", root.get("VolumeUUID"))
        snap, = [s["Name"] for s in snapshots if s["SnapshotUUID"].lower() == uuid.lower()]
    match = re.fullmatch(r"com\.apple\.os\.update-([0-9a-f]{64})", snap, re.I)
    assert match, snap
    seal = match[1].lower()
    for name in ("/System/Library/CoreServices/SystemVersion.plist", "/bin/ls", "/bin/bash",
                 "/usr/bin/true", "/usr/lib/dyld", "/usr/share/dict/web2"):
        expected = hashlib.sha256(Path(name).read_bytes()).digest()
        actual = subprocess.check_output([cli, "cat", "--volume=" + slot, "--snapshot=" + snap,
                                          "--seal_sha256=" + seal, name, device])
        assert hashlib.sha256(actual).digest() == expected, name
        print(f"{name}: {len(actual)} bytes matched", flush=True)
    print(f"Verified the booted System snapshot against root {seal}", flush=True)


if __name__ == "__main__":
    main(str(Path(sys.argv[1]).resolve()))
