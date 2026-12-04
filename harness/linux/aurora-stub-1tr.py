#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Do to an image copy what Finish Installation does in 1TR, for testing.

`kmutil configure-boot` enrolls boot.bin: it writes a fuOS manifest that binds
the IM4P wrapping boot.bin, stores the pair as `kernelcache.custom.<coih>` in
Preboot's active boot directory, and the LocalPolicy is re-signed with that
`coih`. `step2.sh` then puts the two markers back. Nothing is signed here:
the manifest keeps its old signature bytes, which aurora-stub does not check.

The LocalPolicy is written into a stand-in iSCPreboot image made with mkapfs,
holding the real policy files with the new `coih`, and the system firmware's
SystemVersion.plist. The real iSCPreboot image is only read.
"""
import argparse
import hashlib
import subprocess


def run(*args, data=None):
    return subprocess.run(args, check=True, capture_output=True, input=data).stdout


def der(b, i):
    """(tag, value start, value length) of the element at i."""
    tag = b[i]
    i += 1
    if tag & 0x1F == 0x1F:
        while b[i] & 0x80:
            i += 1
        i += 1
    n = b[i]
    i += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    return tag, i, n


def items(b, start, length):
    out, i = [], start
    while i < start + length:
        tag, at, n = der(b, i)
        out.append((tag, i, at, n))
        i = at + n
    return out


def tlv(tag, value):
    n = len(value)
    if n < 0x80:
        head = bytes([n])
    else:
        size = n.to_bytes((n.bit_length() + 7) // 8, "big")
        head = bytes([0x80 | len(size)]) + size
    return bytes([tag]) + head + value


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apfuse", required=True)
    ap.add_argument("--stub", required=True)
    ap.add_argument("--system", type=int, required=True, help="System volume slot")
    ap.add_argument("--preboot", type=int, required=True, help="Preboot volume slot")
    ap.add_argument("--vgid", required=True)
    ap.add_argument("--isc-source", required=True)
    ap.add_argument("--isc", required=True, help="empty image made with mkapfs")
    a = ap.parse_args()
    A, vg = a.apfuse, a.vgid

    def cat(slot, path, image=a.stub):
        return run(A, "cat", f"--volume={slot}", path, image)

    def put(slot, path, data, image=a.stub):
        sel = [f"--volume={slot}"] if slot is not None else []
        run(A, "create", *sel, "0644", path, image)
        run(A, "write", *sel, "0", path, image, data=data)

    active = cat(a.preboot, f"/{vg}/boot/active").decode().strip()
    caches = f"/{vg}/boot/{active}/System/Library/Caches/com.apple.kernelcaches"
    listing = run(A, "walk", f"--volume={a.preboot}", "--no-content", "--no-xattrs", f"--under={caches}", a.stub)
    (old,) = [l.split("\t")[0] for l in listing.decode().splitlines() if "/kernelcache.custom." in l]
    bundle = cat(a.preboot, old)

    _, at, n = der(bundle, 0)
    _, im4p, manifest = items(bundle, at, n)[:3]
    fields = items(bundle, im4p[2], im4p[3])
    description = bundle[fields[2][2]:fields[2][2] + fields[2][3]]
    old_digest = hashlib.sha384(bundle[im4p[1]:im4p[2] + im4p[3]]).digest()
    _, m_at, m_len = der(bundle, manifest[2])
    old_manifest = bundle[manifest[2]:m_at + m_len]

    boot_bin = cat(a.system, "/Finish Installation.app/Contents/Resources/boot.bin")
    new_im4p = tlv(0x30, tlv(0x16, b"IM4P") + tlv(0x16, b"fuos") + tlv(0x16, description) + tlv(0x04, boot_bin))
    assert old_manifest.count(old_digest) == 1
    new_manifest = old_manifest.replace(old_digest, hashlib.sha384(new_im4p).digest())
    old_coih = old.rsplit(".", 1)[1]
    new_coih = hashlib.sha384(new_manifest).hexdigest().upper()
    put(a.preboot, f"{caches}/kernelcache.custom.{new_coih}",
        tlv(0x30, tlv(0x16, b"IMG4") + new_im4p + tlv(0xA0, new_manifest)))
    run(A, "rm", f"--volume={a.preboot}", old, a.stub)

    policy = f"/{vg}/LocalPolicy"
    for d in (f"/{vg}", policy, "/SFR", "/SFR/current"):
        run(A, "mkdir", "0755", d, a.isc)
    listing = run(A, "walk", "--no-content", "--no-xattrs", f"--under={policy}", a.isc_source)
    for line in listing.decode().splitlines():
        path = line.split("\t")[0]
        data = run(A, "cat", path, a.isc_source)
        if path.endswith(".fuos.im4m"):
            data = new_manifest
        elif path.endswith(".img4") and not path.endswith(".recovery.img4"):
            assert data.count(bytes.fromhex(old_coih)) == 1
            data = data.replace(bytes.fromhex(old_coih), bytes.fromhex(new_coih))
        put(None, path, data, a.isc)
    version = "/SFR/current/SystemVersion.plist"
    put(None, version, run(A, "cat", version, a.isc_source), a.isc)

    run(A, "mv", f"--volume={a.system}", "/.IAPhysicalMedia", "/IAPhysicalMedia-disabled.plist", a.stub)
    run(A, "mv", f"--volume={a.system}", "/System/Library/CoreServices/SystemVersion-disabled.plist",
        "/System/Library/CoreServices/SystemVersion.plist", a.stub)


if __name__ == "__main__":
    main()
