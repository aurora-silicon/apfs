#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Build a corpus image of decmpfs-compressed files.
#
# macOS will not compress a file on request — afsctool is not shipped and
# ditto --hfsCompression is a no-op here — but it does carry compression across
# a copy, and the system's own binaries are compressed. So the corpus is made
# of real compressed files, copied onto an image with ditto.
set -euo pipefail
cd "$(dirname "$0")/../.."
IMG=${1:-harness/corpus/decmpfs.img}

rm -f "$IMG"
VOLNAME=decmpfs bash harness/oracle/mkimage.sh "$IMG" 256 >/dev/null

DEV=$(hdiutil attach -nomount -imagekey diskimage-class=CRawDiskImage "$IMG" 2>/dev/null | head -1 | awk '{print $1}')
SLICE=$(diskutil apfs list -plist | python3 -c '
import plistlib, sys
store = sys.argv[1].removeprefix("/dev/")
d = plistlib.loads(sys.stdin.buffer.read())
for c in d.get("Containers", []):
    if any(p.get("DeviceIdentifier") == store for p in c.get("PhysicalStores", [])):
        print("/dev/" + c["Volumes"][0]["DeviceIdentifier"]); break
' "$DEV")
MNT=$(mktemp -d)
cleanup() {
    sudo umount "$MNT" 2>/dev/null || true
    rmdir "$MNT" 2>/dev/null || true
    hdiutil detach "$DEV" -force >/dev/null 2>&1 || true
}
trap cleanup EXIT
sudo mount_apfs "$SLICE" "$MNT"
sudo mkdir -p "$MNT/bin" "$MNT/lib" "$MNT/plain"

# A spread of sizes, so that single-chunk, multi-chunk and tail cases all
# appear: a 64 KiB chunk is the unit these formats work in.
for f in /bin/cat /bin/ls /bin/sh /bin/echo /usr/bin/vi /usr/bin/awk /usr/bin/sed \
         /usr/bin/openssl /usr/bin/perl /usr/bin/tclsh; do
    [[ -f $f ]] && sudo ditto "$f" "$MNT/bin/$(basename "$f")"
done
for f in /usr/lib/libSystem.B.dylib /usr/lib/libc++.1.dylib /usr/lib/libz.1.dylib; do
    [[ -f $f ]] && sudo ditto "$f" "$MNT/lib/$(basename "$f")"
done
# Small ones, where the payload stays in the attribute rather than moving to a
# resource fork.
find /usr/lib/usd -name '*.json' -size -2k 2>/dev/null | head -8 | while read -r f; do
    sudo ditto "$f" "$MNT/lib/small-$(echo "$f" | md5 -q | cut -c1-8).json"
done
# Uncompressed neighbours, so a listing shows both kinds.
printf 'plain file\n' | sudo tee "$MNT/plain/text" >/dev/null
sudo cp /System/Library/CoreServices/SystemVersion.plist "$MNT/plain/" 2>/dev/null || true

sudo python3 - "$MNT" <<'PY'
import ctypes, ctypes.util, struct, sys, os, collections
libc = ctypes.CDLL(ctypes.util.find_library("c"), use_errno=True)
def get(path, name, n=64):
    buf = ctypes.create_string_buffer(n)
    r = libc.getxattr(path.encode(), name.encode(), buf, ctypes.c_size_t(n),
                      ctypes.c_uint32(0), ctypes.c_int(0x0020))
    return None if r < 0 else buf.raw[:r]
counts = collections.Counter()
for dirpath, _, names in os.walk(sys.argv[1]):
    for nm in names:
        v = get(os.path.join(dirpath, nm), "com.apple.decmpfs")
        counts[struct.unpack_from('<I', v, 4)[0] if v else "plain"] += 1
print("  compression types:", dict(counts), file=sys.stderr)
PY
echo "$IMG"
