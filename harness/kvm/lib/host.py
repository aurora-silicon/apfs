#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Host-side checks of an image a write suite has finished with.

    host.py unpack OUTBOX DIR              the files the guest handed back
    host.py fsck LABEL IMAGE [--crashed]   apfsck, one result line
    host.py reread LABEL IMAGE [--walk W] [--expect E]...
                                           the image through the apfuse CLI
    host.py quota IMAGE BLOCKS             give volume 0 a quota
    host.py targets IMAGE                  where its metadata is, as JSON

`fsck` runs `apfsck -cuw`, or `apfsck -uw` on an image the guest was killed
over, which by definition was not unmounted cleanly. apfsck stops at its
first finding, and it compares block zero with the latest checkpoint last of
all, so a run that ends there has passed every other check: that finding is
reported under its own ID, fsck/LABEL/block-zero.

`reread` lists the image with `apfuse walk`. With --walk, the listing the
module gave of the same volume must agree with it line for line; with
--expect, every expectation the workload wrote (apfstest.Expect) must hold.

APFSCK and APFUSE name the tools; lib/suite.sh sets both.
"""

import argparse
import json
import os
import struct
import subprocess
import sys
import tarfile
from pathlib import Path

BLOCK_ZERO = "Block zero: the filesystem was not unmounted cleanly."
COLUMNS = ("path", "type", "mode", "uid", "gid", "nlink", "size", "mtime", "ctime", "btime",
           "blocks", "sha256", "xattrs")
NUMERIC = {"uid", "gid", "nlink", "size", "mtime", "ctime", "btime", "blocks"}


def emit(status, ident, detail="", details=()):
    print(f"{status} {ident}{' ' + detail if detail else ''}", flush=True)
    for d in list(details)[:25]:
        print(f"    {d if len(d) < 300 else d[:150] + ' ... ' + d[-140:]}", flush=True)


def unpack(outbox, dest):
    os.makedirs(dest, exist_ok=True)
    with open(outbox, "rb") as f:
        if f.read(512).count(0) == 512:
            return 0
        f.seek(0)
        with tarfile.open(fileobj=f, mode="r|") as tar:
            tar.extractall(dest, filter="data")
    return 0


def fsck(label, image, crashed):
    flags = "-uw" if crashed else "-cuw"
    result = subprocess.run([os.environ["APFSCK"], flags, image], capture_output=True, text=True)
    said = (result.stdout + result.stderr).strip()
    ident = f"fsck/{label}" + ("/crashed" if crashed else "")
    if result.returncode == 0:
        emit("PASS", ident, f"apfsck {flags}")
    elif said == BLOCK_ZERO:
        emit("FAIL", f"{ident}/block-zero", f"apfsck {flags}: {said} (every other check passed)")
    else:
        emit("FAIL", ident, f"apfsck {flags}: {said.splitlines()[-1] if said else result.returncode}",
             said.splitlines()[:-1])
    return 0


def listing(text):
    rows = {}
    for line in text.splitlines():
        fields = line.split("\t")
        rows[fields[0]] = dict(zip(COLUMNS, fields))
    return rows


def xattr_digests(field):
    out = {}
    for item in filter(None, field.split(",")):
        name, _, value = item.rpartition("=")
        out[name] = value.partition(":")[2]
    return out


def check_expectation(want, rows):
    """What is wrong with one expectation, or None."""
    path = want["path"]
    row = rows.get(path)
    if want.get("absent"):
        return f"{path}: present" if row else None
    if row is None:
        return f"{path}: missing"
    bad = []
    for key, value in want.items():
        if key in ("path", "absent"):
            continue
        if key == "entries":
            prefix = path.rstrip("/") + "/"
            got = sum(1 for p in rows if p.startswith(prefix) and "/" not in p[len(prefix):])
        elif key == "xattrs":
            got = xattr_digests(row["xattrs"])
        elif key in NUMERIC:
            got = int(row[key]) if row[key] != "-" else None
        else:
            got = row[key]
        if got != value:
            bad.append(f"{key} {got!r}, wanted {value!r}")
    return f"{path}: {'; '.join(bad)}" if bad else None


def reread(label, image, walk, expects):
    result = subprocess.run([os.environ["APFUSE"], "walk", image], capture_output=True)
    if result.returncode:
        emit("FAIL", f"reread/{label}", f"apfuse walk failed: {result.stderr.decode().strip()}")
        return 0
    text = result.stdout.decode("utf-8", "surrogateescape")
    rows = listing(text)
    if walk and not os.path.exists(walk):
        emit("FAIL", f"reread/{label}/agree", "the guest handed back no listing of its own")
    elif walk:
        mine = set(text.splitlines())
        theirs = set(Path(walk).read_text("utf-8", "surrogateescape").splitlines())
        details = [f"- module: {r}" for r in sorted(theirs - mine)]
        details += [f"+ apfuse: {r}" for r in sorted(mine - theirs)]
        emit("FAIL" if details else "PASS", f"reread/{label}/agree",
             f"apfuse and the module list {len(rows)} entries"
             + (f", {len(details)} lines differ" if details else " alike"), details)
    for expect in expects:
        if not os.path.exists(expect):
            emit("FAIL", f"reread/{label}/{Path(expect).stem}", "the guest handed back no expectations")
            continue
        wants = [json.loads(line) for line in Path(expect).read_text().splitlines()]
        bad = [b for b in (check_expectation(w, rows) for w in wants) if b]
        emit("FAIL" if bad else "PASS", f"reread/{label}/{Path(expect).stem}",
             f"{len(wants) - len(bad)} of {len(wants)} expectations hold through apfuse", bad)
    return 0


def fletcher64(body):
    n = len(body) // 4
    words = struct.unpack_from(f"<{n}I", body)
    s1 = sum(words) % 0xFFFFFFFF
    s2 = sum((n - i) * w for i, w in enumerate(words)) % 0xFFFFFFFF
    low = 0xFFFFFFFF - ((s1 + s2) % 0xFFFFFFFF)
    high = 0xFFFFFFFF - ((s1 + low) % 0xFFFFFFFF)
    return (high << 32) | low


def objects(f, wanted):
    """(block number, block) for every block of the image open as F that
    WANTED (a test of the block's first 64 bytes, cheap next to the
    checksum) picks and whose checksum holds. Holes are skipped."""
    bs = struct.unpack_from("<I", os.pread(f.fileno(), 4096, 0), 36)[0]
    size = os.fstat(f.fileno()).st_size
    pos = 0
    while pos < size:
        try:
            pos = os.lseek(f.fileno(), pos, os.SEEK_DATA)
        except OSError:
            return
        end = os.lseek(f.fileno(), pos, os.SEEK_HOLE)
        for off in range(pos - pos % bs, end, bs):
            head = os.pread(f.fileno(), 64, off)
            if wanted(head):
                block = os.pread(f.fileno(), bs, off)
                if fletcher64(block[8:]) == struct.unpack_from("<Q", block)[0]:
                    yield off // bs, block
        pos = end


def object_header(block):
    """(oid, xid, type, flags, subtype) of an object."""
    oid, xid, kind, subtype = struct.unpack_from("<QQII", block, 8)
    return oid, xid, kind & 0xFFFF, kind & 0xFFFF0000, subtype


def quota(image, blocks):
    """Set fs_quota_blockcount on the newest volume superblock of a volume
    mkapfs just made. mkapfs writes one checkpoint and one copy of the
    volume superblock, so that copy is the one every reader finds."""
    with open(image, "r+b") as f:
        found = sorted(((object_header(b)[1], n, b) for n, b in
                        objects(f, lambda head: head[32:36] == b"APSB")), reverse=True)
        if not found:
            raise SystemExit(f"quota: no volume superblock in {image}")
        _, n, block = found[0]
        block = bytearray(block)
        struct.pack_into("<Q", block, 80, int(blocks))
        struct.pack_into("<Q", block, 0, fletcher64(bytes(block[8:])))
        os.pwrite(f.fileno(), bytes(block), n * len(block))
    return 0


BTREE, BTREE_NODE, FSTREE, BTNODE_ROOT = 0x2, 0x3, 0xE, 0x1


def targets(image):
    """Where to inject faults: the checkpoint descriptor and data areas
    from block zero, and the newest copy of every node of the volume's
    catalog (the file-system tree), its root apart."""
    newest = {}
    with open(image, "rb") as f:
        nx = os.pread(f.fileno(), 4096, 0)
        desc_blocks, data_blocks, desc_base, data_base = struct.unpack_from("<IIQQ", nx, 104)

        def fstree_node(head):
            _, _, kind, flags, subtype = object_header(head)
            return kind in (BTREE, BTREE_NODE) and subtype == FSTREE and flags == 0

        for n, block in objects(f, fstree_node):
            oid, xid = object_header(block)[:2]
            root = bool(struct.unpack_from("<H", block, 32)[0] & BTNODE_ROOT)
            if xid > newest.get(oid, (-1,))[0]:
                newest[oid] = (xid, n, root)
    print(json.dumps({
        "desc": list(range(desc_base, desc_base + (desc_blocks & 0x7FFFFFFF))),
        "data": list(range(data_base, data_base + (data_blocks & 0x7FFFFFFF))),
        "catalog": sorted(n for _, n, root in newest.values() if not root),
        "root": sorted(n for _, n, root in newest.values() if root),
    }))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("unpack")
    p.add_argument("outbox")
    p.add_argument("dest")
    p = sub.add_parser("fsck")
    p.add_argument("label")
    p.add_argument("image")
    p.add_argument("--crashed", action="store_true")
    p = sub.add_parser("reread")
    p.add_argument("label")
    p.add_argument("image")
    p.add_argument("--walk")
    p.add_argument("--expect", action="append", default=[])
    p = sub.add_parser("quota")
    p.add_argument("image")
    p.add_argument("blocks")
    p = sub.add_parser("targets")
    p.add_argument("image")
    a = ap.parse_args()
    if a.cmd == "unpack":
        return unpack(a.outbox, a.dest)
    if a.cmd == "fsck":
        return fsck(a.label, a.image, a.crashed)
    if a.cmd == "reread":
        return reread(a.label, a.image, a.walk, a.expect)
    if a.cmd == "targets":
        return targets(a.image)
    return quota(a.image, a.blocks)


if __name__ == "__main__":
    sys.exit(main())
