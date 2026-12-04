#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Build a restore image from a stub's own Restore bundle, for testing.

The zip lays the bundle's files out at their IPSW paths, the way
asahi-installer's stub.py takes them from a full IPSW, so restaging it
reproduces the bundle. Options change the release a test stages:

  --build B         report build B instead (a "new" release, same firmware)
  --version V       report ProductVersion V
  --basesystem N    include an N-byte UDIF BaseSystem image
  --tamper PATH     flip one byte of the member at PATH
  --personalize     replace the global ticket by the personalized one

Files are read through `apfuse cat`; nothing is written to the image.
"""
import argparse
import hashlib
import plistlib
import subprocess
import zipfile


def cat(apfuse, image, volume, path):
    return subprocess.run(
        [apfuse, "cat", f"--volume={volume}", path, image], check=True, capture_output=True
    ).stdout


def walk(apfuse, image, volume, under):
    """(path, type, content sha256) for everything under a directory."""
    out = subprocess.run(
        [apfuse, "walk", f"--volume={volume}", "--no-xattrs", f"--under={under}", image],
        check=True, capture_output=True, text=True,
    ).stdout
    for line in out.splitlines():
        f = line.split("\t")
        yield f[0], f[1], f[11]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apfuse", required=True)
    ap.add_argument("--image", required=True)
    ap.add_argument("--vgid", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--build")
    ap.add_argument("--version")
    ap.add_argument("--basesystem", type=int, default=0)
    ap.add_argument("--tamper")
    ap.add_argument("--personalize", action="store_true")
    a = ap.parse_args()

    root = f"/{a.vgid}/Restore"
    manifest = plistlib.loads(cat(a.apfuse, a.image, 2, f"{root}/BuildManifest.plist"))
    identity = manifest["BuildIdentities"][0]
    variant = identity["Info"]["Variant"]
    device = identity["Info"]["DeviceClass"]
    links = {
        "Bootability/BootabilityBrain.framework/BootabilityBrain": "Versions/Current/BootabilityBrain",
        "Bootability/BootabilityBrain.framework/Resources": "Versions/Current/Resources",
        "Bootability/BootabilityBrain.framework/Versions/Current": "A",
    }

    def ipsw_path(rel):
        if rel == "Bootability/Bootability.trustcache":
            return "BootabilityBundle/Restore/Firmware/Bootability.dmg.trustcache"
        if rel.startswith("Bootability"):
            return "BootabilityBundle/Restore/" + rel
        if rel.startswith("apticket."):
            return f"Firmware/Manifests/restore/{variant}/{rel}"
        return rel

    members = {}
    for path, kind, digest in walk(a.apfuse, a.image, 2, root):
        rel = path[len(root) + 1:]
        if kind == "f":
            # The personalized ticket is bless's, not the IPSW's.
            if rel.startswith("apticket.") and rel.count(".") == 3:
                personalized = cat(a.apfuse, a.image, 2, path)
                continue
            members[ipsw_path(rel)] = cat(a.apfuse, a.image, 2, path)
        elif kind == "l":
            # `apfuse cat` does not follow links; the walk digests the target.
            if hashlib.sha256(links.get(rel, "").encode()).hexdigest() != digest:
                raise SystemExit(f"unexpected link {rel}")

    if a.build or a.version:
        for doc in ("BuildManifest.plist", "SystemVersion.plist"):
            v = plistlib.loads(members[doc])
            if a.build:
                v["ProductBuildVersion"] = a.build
            if a.version:
                v["ProductVersion"] = a.version
            members[doc] = plistlib.dumps(v)
    if a.personalize:
        members[f"Firmware/Manifests/restore/{variant}/apticket.{device}.im4m"] = personalized
    if a.tamper:
        b = bytearray(members[a.tamper])
        b[len(b) // 2] ^= 1
        members[a.tamper] = bytes(b)
    members["PlatformSupport.plist"] = cat(
        a.apfuse, a.image, 1, "/System/Library/CoreServices/PlatformSupport.plist"
    )
    if a.basesystem:
        base = identity["Manifest"]["BaseSystem"]["Info"]["Path"]
        members[base] = bytes(a.basesystem - 512) + b"koly" + bytes(508)

    with zipfile.ZipFile(a.out, "w") as z:
        z.writestr("BootabilityBundle/Restore/Bootability/", b"")
        for name, data in sorted(members.items()):
            # Disk images are stored, as in a real IPSW; the rest is deflated.
            method = zipfile.ZIP_STORED if name.endswith(".dmg") else zipfile.ZIP_DEFLATED
            z.writestr(zipfile.ZipInfo(name, (2023, 7, 1, 0, 0, 0)), data, method)
        for rel, target in links.items():
            info = zipfile.ZipInfo("BootabilityBundle/Restore/" + rel, (2023, 7, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o120755 << 16
            z.writestr(info, target)


if __name__ == "__main__":
    main()
