#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Checks of the read-only apfs module, run inside the KVM guest.

Each subcommand checks one mounted volume and prints one line beginning
PASS or FAIL, followed by whatever explains a failure; the exit status says
the same. read-suite.sh decides which apply to which image.

    read_checks.py walk MOUNT OUT          the listing harness/linux/walk.py makes
    read_checks.py compare EXPECTED OUT    that listing against the apfuse CLI's
    read_checks.py layout MOUNT OUT        where every file's data and holes are
    read_checks.py names MOUNT KIND        case and normalisation lookups
    read_checks.py readdir DIR COUNT       telldir/seekdir over a large directory
    read_checks.py sparse FILE             SEEK_DATA, SEEK_HOLE and FIEMAP
    read_checks.py contents DIR            pread and mmap against read
    read_checks.py compressed DIR          what a decmpfs file shows and hides
    read_checks.py parallel DIR            many readers at once see what one sees
    read_checks.py mount DEV RULE...       mount options and refusals
    read_checks.py unlock DEV OPTS PASS PATH:TEXT  an encrypted volume's passphrase
    read_checks.py ranges FILE START-END...  where a file's data is, and its holes
    read_checks.py sealed MOUNT REF [PATH] a sealed volume's files, verified
    read_checks.py tamper IMAGE REF PATH   (on the host) change a byte of PATH
    read_checks.py bench DEV LABEL         read speed from cold caches
"""

import ctypes
import errno
import fcntl
import hashlib
import mmap
import os
import random
import stat
import struct
import sys
import time
import unicodedata

libc = ctypes.CDLL(None, use_errno=True)


def report(ok, what, details=()):
    print(f"{'PASS' if ok else 'FAIL'} {what}")
    for d in list(details)[:20]:
        print(f"    {d}")
    return 0 if ok else 1


def drop_caches():
    os.sync()
    with open("/proc/sys/vm/drop_caches", "w") as f:
        f.write("3\n")


def check_walk(mnt, out):
    # harness/linux/walk.py, which read-suite.sh copies in beside this file.
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import walk

    rows = sorted(walk.walk(mnt), key=lambda r: r.encode("utf-8", "surrogateescape"))
    with open(out, "wb") as f:
        for r in rows:
            f.write(r.encode("utf-8", "surrogateescape") + b"\n")
    return report(True, f"walk {mnt}: {len(rows)} entries")


# The CLI lists every attribute stored; a mount hides the two holding a
# compressed file's contents, as macOS does. `compressed` checks the hiding,
# and the comparison with the CLI leaves both out on either side.
CONTENTS_ATTRS = (b"com.apple.decmpfs=", b"com.apple.ResourceFork=")


def without_contents_attrs(row):
    *fields, attrs = row.split(b"\t")
    kept = [a for a in attrs.split(b",") if not a.startswith(CONTENTS_ATTRS)]
    return b"\t".join(fields + [b",".join(kept)])


def check_compare(expected, actual):
    """A walk against the CLI's listing of the same volume."""
    rows = []
    for path in (expected, actual):
        with open(path, "rb") as f:
            rows.append([without_contents_attrs(r) for r in f.read().splitlines()])
    missing = sorted(set(rows[0]) - set(rows[1]))
    extra = sorted(set(rows[1]) - set(rows[0]))
    details = [f"- {r.decode(errors='replace')}" for r in missing]
    details += [f"+ {r.decode(errors='replace')}" for r in extra]
    return report(rows[0] == rows[1], f"compare {actual} with {expected}: {len(rows[1])} entries",
                  details)


SEEK_DATA, SEEK_HOLE = 3, 4
FS_IOC_FIEMAP = 0xC020660B
FIEMAP_FLAG_SYNC = 1
FIEMAP_EXTENT_LAST = 1


def seek_map(fd, size):
    """The data ranges SEEK_DATA and SEEK_HOLE report."""
    ranges, pos = [], 0
    while pos < size:
        try:
            start = os.lseek(fd, pos, SEEK_DATA)
        except OSError as e:
            if e.errno == errno.ENXIO:
                break
            raise
        end = os.lseek(fd, start, SEEK_HOLE)
        ranges.append((start, end))
        pos = end
    return ranges


def fiemap(fd):
    """(logical, physical, length, flags) for every extent FIEMAP reports."""
    out, start = [], 0
    while True:
        count = 64
        head = struct.pack("=QQIIII", start, (1 << 64) - 1 - start, FIEMAP_FLAG_SYNC, 0, count, 0)
        buf = bytearray(head + b"\0" * (56 * count))
        fcntl.ioctl(fd, FS_IOC_FIEMAP, buf)
        mapped = struct.unpack_from("=I", buf, 20)[0]
        last = False
        for i in range(mapped):
            lo, ph, ln, _, _, fl = struct.unpack_from("=QQQQQI", buf, 32 + 56 * i)
            out.append((lo, ph, ln, fl))
            last = fl & FIEMAP_EXTENT_LAST
            start = lo + ln
        if last or mapped < count:
            return out


def check_layout(mnt, out):
    """Every regular file's data ranges and extents, for comparing two
    modules: both read the same on-disk extents, so both must agree."""
    lines = []
    for dirpath, dirs, files in os.walk(mnt):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(dirpath, name)
            st = os.lstat(path)
            if not stat.S_ISREG(st.st_mode):
                continue
            with open(path, "rb") as f:
                fd = f.fileno()
                data = seek_map(fd, st.st_size)
                try:
                    ext = fiemap(fd)
                except OSError as e:
                    ext = errno.errorcode[e.errno]
            lines.append(f"{os.path.relpath(path, mnt)}\t{st.st_size}\t{data}\t{ext}")
    with open(out, "w", errors="surrogateescape") as f:
        f.write("\n".join(lines) + "\n")
    return report(True, f"layout {mnt}: {len(lines)} files")


def inode_of(path):
    try:
        return os.lstat(path).st_ino
    except FileNotFoundError:
        return None


def variants(name):
    """Other spellings of a name, each with whether it differs in case."""
    for other, case in ((unicodedata.normalize("NFC", name), False),
                        (unicodedata.normalize("NFD", name), False),
                        (name.upper(), True), (name.lower(), True)):
        # Python's case mappings are not all case folds; keep those that are.
        if other != name and (not case or other.casefold() == name.casefold()):
            yield other, case


def check_names(mnt, kind):
    """Every entry is found under each spelling a volume of KIND takes for
    the same name, and under no other.

    KIND is case-insensitive (which is also normalisation-insensitive),
    normalisation-insensitive or byte-exact. Every lookup is made twice, with
    the dentry cache emptied in between: once a variant before the entry's
    own name, once after it, so a dentry left by either spelling has to
    answer for the other the way the volume would."""
    fold, normal = kind == "case-insensitive", kind != "byte-exact"
    cases = []
    for dirpath, dirs, files in os.walk(mnt):
        names = set(dirs) | set(files)
        for name in sorted(names):
            for other, case in variants(name):
                if other not in names:
                    cases.append((os.path.join(dirpath, name), os.path.join(dirpath, other),
                                  fold if case else normal))
    bad = []
    for variant_first in (True, False):
        drop_caches()
        for path, other, same in cases:
            if variant_first:
                got, want = inode_of(other), inode_of(path)
            else:
                want, got = inode_of(path), inode_of(other)
            if got != (want if same else None):
                order = "variant first" if variant_first else "name first"
                bad.append(f"{order}: {other!r} gave {got}, {path!r} {want}")
    # A name APFS could store but nothing has, and one longer than it can.
    for length, expect in ((300, errno.ENOENT), (1023, errno.ENAMETOOLONG)):
        try:
            os.lstat(os.path.join(mnt, "n" * length))
            bad.append(f"a {length}-byte name was found")
        except OSError as e:
            if e.errno != expect:
                bad.append(f"a {length}-byte name: {e.strerror}")
    return report(not bad and cases, f"names {mnt}: {len(cases)} variants, {kind}", bad)


class Dirent(ctypes.Structure):
    _fields_ = [("d_ino", ctypes.c_uint64), ("d_off", ctypes.c_int64),
                ("d_reclen", ctypes.c_ushort), ("d_type", ctypes.c_ubyte),
                ("d_name", ctypes.c_char * 256)]


def check_readdir(path, count):
    """Positions from telldir() resume a listing at that entry, however far
    into the directory, and a listing finds every entry once."""
    libc.opendir.restype = ctypes.c_void_p
    libc.readdir64.restype = ctypes.POINTER(Dirent)
    libc.readdir64.argtypes = [ctypes.c_void_p]
    libc.telldir.restype = ctypes.c_long
    libc.telldir.argtypes = [ctypes.c_void_p]
    libc.seekdir.argtypes = [ctypes.c_void_p, ctypes.c_long]
    libc.closedir.argtypes = [ctypes.c_void_p]
    d = libc.opendir(os.fsencode(path))
    entries = []
    while True:
        pos = libc.telldir(d)
        e = libc.readdir64(d)
        if not e:
            break
        entries.append((pos, e.contents.d_name, e.contents.d_ino))
    bad = []
    names = [n for _, n, _ in entries if n not in (b".", b"..")]
    if len(names) != int(count) or len(set(names)) != len(names):
        bad.append(f"{len(names)} entries, {len(set(names))} distinct, {count} expected")
    rng = random.Random(1)
    for pos, name, ino in rng.sample(entries, min(200, len(entries))) + entries[-3:]:
        libc.seekdir(d, pos)
        e = libc.readdir64(d)
        if not e or e.contents.d_name != name or e.contents.d_ino != ino:
            bad.append(f"seekdir({pos}) gave {e.contents.d_name if e else None}, not {name}")
    libc.seekdir(d, entries[-1][0])
    libc.readdir64(d)
    if libc.readdir64(d):
        bad.append("an entry after the last one")
    libc.closedir(d)
    if sorted(names) != sorted(os.fsencode(n) for n in os.listdir(path)):
        bad.append("listdir disagrees")
    if sorted(getdents(path, 64)) != sorted(names):
        bad.append("a listing a few entries at a time disagrees")
    return report(not bad, f"readdir {path}: {len(names)} entries, {len(entries)} positions", bad)


SYS_getdents64 = 61


def getdents_calls(path, size):
    """The names each getdents64 call into a SIZE-byte buffer returns, each
    call resuming where the last one's buffer filled up."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    buf = ctypes.create_string_buffer(size)
    libc.syscall.restype = ctypes.c_long
    call = (ctypes.c_long(SYS_getdents64), ctypes.c_long(fd), buf, ctypes.c_long(size))
    while (n := libc.syscall(*call)) > 0:
        names = []
        at = 0
        while at < n:
            reclen = struct.unpack_from("=H", buf, at + 16)[0]
            name = buf.raw[at + 19:at + reclen].split(b"\0", 1)[0]
            if name not in (b".", b".."):
                names.append(name)
            at += reclen
        yield names
    os.close(fd)
    if n < 0:
        raise OSError(ctypes.get_errno(), path)


def getdents(path, size):
    """Every name in a directory, listed a SIZE-byte buffer at a time."""
    return [name for names in getdents_calls(path, size) for name in names]


def check_parallel(path, threads=8):
    """Many tasks at once list, stat and read everything, and see what one
    task alone sees."""
    import threading

    def survey():
        seen = []
        for dirpath, dirs, files in os.walk(path):
            for name in sorted(dirs + files):
                p = os.path.join(dirpath, name)
                st = os.lstat(p)
                h = hashlib.sha256()
                if stat.S_ISREG(st.st_mode):
                    with open(p, "rb") as f:
                        while chunk := f.read(1 << 18):
                            h.update(chunk)
                seen.append((p, st.st_ino, st.st_size, h.hexdigest()))
        return sorted(seen)

    want = survey()
    drop_caches()
    got = [None] * int(threads)

    def run(i):
        got[i] = survey()

    tasks = [threading.Thread(target=run, args=(i,)) for i in range(int(threads))]
    for t in tasks:
        t.start()
    for t in tasks:
        t.join()
    bad = [f"task {i} saw something else" for i, g in enumerate(got) if g != want]
    return report(not bad, f"parallel {path}: {threads} tasks, {len(want)} entries", bad)


def check_sparse(path):
    """sparse.bin as read-populate.sh wrote it."""
    MiB = 1 << 20
    want = [(0, 64 << 10), (100 * MiB, 100 * MiB + 4096), (700 * MiB, 701 * MiB)]
    bad = []
    with open(path, "rb") as f:
        fd = f.fileno()
        size = os.fstat(fd).st_size
        got = seek_map(fd, size)
        if got != want:
            bad.append(f"SEEK_DATA/SEEK_HOLE: {got}")
        if os.lseek(fd, 700 * MiB + 5, SEEK_HOLE) != 701 * MiB:
            bad.append("SEEK_HOLE from inside data")
        try:
            os.lseek(fd, size, SEEK_DATA)
            bad.append("SEEK_DATA at EOF did not fail")
        except OSError as e:
            if e.errno != errno.ENXIO:
                bad.append(f"SEEK_DATA at EOF: {e}")
        ext = [(lo, ln) for lo, _, ln, _ in fiemap(fd)]
        if ext != [(a, b - a) for a, b in want]:
            bad.append(f"FIEMAP: {ext}")
        if os.pread(fd, 4096, 200 * MiB) != bytes(4096):
            bad.append("a hole did not read as zeros")
        tail = os.pread(fd, 8192, size - 4096)
        if tail != bytes(4096):
            bad.append("the tail hole did not read as zeros")
    return report(not bad, f"sparse {path}", bad)


def check_contents(path):
    """Unaligned preads, after the cache is dropped, and an mmap of every
    file match one sequential read: readahead, single folios and page
    faults all reach the same bytes, past the end of a file too."""
    whole, bad = {}, []
    for dirpath, _, files in os.walk(path):
        for name in files:
            p = os.path.join(dirpath, name)
            if stat.S_ISREG(os.lstat(p).st_mode):
                h = hashlib.sha256()
                with open(p, "rb") as f:
                    while chunk := f.read(1 << 20):
                        h.update(chunk)
                whole[p] = h.hexdigest(), os.path.getsize(p)
    drop_caches()
    rng = random.Random(2)
    for p, (digest, size) in sorted(whole.items()):
        with open(p, "rb") as f:
            fd = f.fileno()
            for _ in range(8):
                off = rng.randrange(0, size + 1) if size else 0
                n = rng.choice((1, 511, 4096, 4097, 16385, 65536 + 3))
                got = os.pread(fd, n, off)
                f.seek(off)
                if got != f.read(n):
                    bad.append(f"{p}: pread({n}, {off})")
            if size:
                h = hashlib.sha256()
                with mmap.mmap(fd, 0, prot=mmap.PROT_READ) as m, memoryview(m) as view:
                    for at in range(0, size, 1 << 20):
                        h.update(view[at:at + (1 << 20)])
                if h.hexdigest() != digest:
                    bad.append(f"{p}: mmap")
    return report(not bad, f"contents {path}: {len(whole)} files", bad)


STATX_ATTR_COMPRESSED = 0x4
AT_SYMLINK_NOFOLLOW = 0x100


def statx_attributes(path):
    buf = ctypes.create_string_buffer(256)
    if libc.statx(-100, os.fsencode(path), AT_SYMLINK_NOFOLLOW, 0xFFF, buf):
        raise OSError(ctypes.get_errno(), path)
    return struct.unpack_from("=Q", buf, 8)[0]


def check_compressed(path):
    """Files macOS compressed say so through statx, hide the attributes that
    hold their contents, have no extents to map and no holes to seek."""
    bad, n = [], 0
    for name in sorted(os.listdir(path)):
        p = os.path.join(path, name)
        if not stat.S_ISREG(os.lstat(p).st_mode):
            continue
        n += 1
        if not statx_attributes(p) & STATX_ATTR_COMPRESSED:
            bad.append(f"{name}: not reported compressed")
        if "com.apple.decmpfs" in os.listxattr(p):
            bad.append(f"{name}: decmpfs attribute listed")
        for attr in ("com.apple.decmpfs", "com.apple.ResourceFork"):
            try:
                os.getxattr(p, attr)
                bad.append(f"{name}: {attr} readable")
            except OSError as e:
                if e.errno != errno.ENODATA:
                    bad.append(f"{name}: {attr}: {e}")
        with open(p, "rb") as f:
            size = os.fstat(f.fileno()).st_size
            if os.lseek(f.fileno(), 0, SEEK_HOLE) != size:
                bad.append(f"{name}: a hole before the end")
            try:
                fiemap(f.fileno())
                bad.append(f"{name}: FIEMAP answered")
            except OSError as e:
                if e.errno != errno.EOPNOTSUPP:
                    bad.append(f"{name}: FIEMAP: {e}")
    return report(not bad and n > 0, f"compressed {path}: {n} files", bad)


MS_RDONLY = 1


def mount(dev, target, opts, flags=MS_RDONLY):
    libc.mount.argtypes = [ctypes.c_char_p] * 3 + [ctypes.c_ulong, ctypes.c_char_p]
    if libc.mount(dev.encode(), target.encode(), b"apfs", flags, opts.encode()):
        return ctypes.get_errno()
    return 0


def umount(target):
    if libc.umount(target.encode()):
        raise OSError(ctypes.get_errno(), target)


def check_mount(dev, *rules):
    """Each rule is OPTIONS|EXPECT. A mount with those options (- for none)
    succeeds and has a file reading EXPECT, given as PATH:TEXT, or fails with
    the errno EXPECT names. `rw:` before the options asks for a writable
    mount, and `A&B` mounts the device again with B while A is up."""
    first_mnt, second_mnt = "/mnt/check", "/mnt/check2"
    os.makedirs(first_mnt, exist_ok=True)
    os.makedirs(second_mnt, exist_ok=True)
    bad = []
    for rule in rules:
        opts, _, expect = rule.partition("|")
        opts, twice, again = opts.partition("&")
        flags = MS_RDONLY
        if opts.startswith("rw:"):
            opts, flags = opts[3:], 0
        opts, again = ("" if o == "-" else o for o in (opts, again))
        err = mount(dev, first_mnt, opts, flags)
        if err:
            if errno.errorcode[err] != expect:
                bad.append(f"{rule}: got {errno.errorcode[err]}")
            continue
        if twice:
            err = mount(dev, second_mnt, again)
            got = errno.errorcode[err] if err else "mounted"
            if not err:
                umount(second_mnt)
        else:
            name, _, _ = expect.partition(":")
            try:
                with open(os.path.join(first_mnt, name)) as f:
                    got = f"{name}:{f.read().strip()}"
            except OSError as e:
                got = f"{name}: {e.strerror}"
            with open("/proc/self/mounts") as f:
                shown = [line.split()[3] for line in f if line.split()[1] == first_mnt]
            print(f"    {opts or '(none)'}: {' '.join(shown)}")
        umount(first_mnt)
        if got != expect:
            bad.append(f"{rule}: got {got}")
    return report(not bad, f"mount {dev}: {len(rules)} cases", bad)


def passphrase_fd(passphrase):
    fd = os.memfd_create("apfs-passphrase")
    os.write(fd, passphrase.encode())
    return fd


def check_unlock(dev, opts, passphrase, marker):
    """An encrypted volume is refused without its passphrase, with another
    one and with an empty one, mounts with its own and holds MARKER
    (PATH:TEXT), and is refused again once unmounted: nothing of its key
    outlives the mount. The passphrase never shows among the options."""
    mnt = "/mnt/unlock"
    os.makedirs(mnt, exist_ok=True)
    name, _, text = marker.partition(":")
    bad = []
    cases = [("none", None, "ENOKEY"), ("wrong", "not-the-passphrase", "EACCES"),
             ("empty", "", "EINVAL"), ("right", passphrase, None), ("again", None, "ENOKEY")]
    for what, given, expect in cases:
        fd = None if given is None else passphrase_fd(given)
        full = opts if fd is None else f"{opts},passphrase_fd={fd}"
        err = mount(dev, mnt, full)
        if fd is not None:
            os.close(fd)
        got = errno.errorcode[err] if err else None
        if got != expect:
            bad.append(f"{what}: got {got or 'mounted'}, wanted {expect or 'mounted'}")
        if err:
            continue
        with open(os.path.join(mnt, name)) as f:
            if f.read() != text:
                bad.append(f"{what}: {name} does not read {text!r}")
        with open("/proc/self/mounts") as f:
            shown = [line.split()[3] for line in f if line.split()[1] == mnt]
        if any("passphrase" in s for s in shown):
            bad.append(f"{what}: the options show {shown}")
        umount(mnt)
    return report(not bad, f"unlock {dev} {opts}: {len(cases)} cases", bad)


def check_ranges(path, *spans):
    """FILE's data is where SEEK_DATA, SEEK_HOLE and FIEMAP all say it is,
    START-END each, and everything else reads as zeros."""
    want = [tuple(int(n) for n in s.split("-")) for s in spans]
    bad = []
    with open(path, "rb") as f:
        fd = f.fileno()
        size = os.fstat(fd).st_size
        got = seek_map(fd, size)
        if got != want:
            bad.append(f"SEEK_DATA/SEEK_HOLE: {got}")
        ext = [(lo, lo + ln) for lo, _, ln, _ in fiemap(fd)]
        if ext != want:
            bad.append(f"FIEMAP: {ext}")
        holes, at = [], 0
        for start, end in want + [(size, size)]:
            holes.append((at, start))
            at = end
        for start, end in holes:
            if os.pread(fd, end - start, start) != bytes(end - start):
                bad.append(f"the hole at {start} did not read as zeros")
    return report(not bad, f"ranges {path}", bad)


def sealed_reference(path):
    """The captured files, listed as `INODE SIZE PATH` then `SHA256 PATH`."""
    want = {}
    with open(path) as f:
        for line in f:
            fields = line.split()
            if len(fields) == 3:
                want.setdefault(fields[2], {}).update(ino=int(fields[0]), size=int(fields[1]))
            elif len(fields) == 2:
                want.setdefault(fields[1], {})["sha"] = fields[0]
    return want


def check_sealed(mnt, reference, tampered=None):
    """Files of a sealed system volume read back as macOS hashed them, and
    files whose blocks no longer match the seal fail to read.

    The image holds the blocks of the reference's files and no others', so
    any other file reads as zeros on the device, and TAMPERED, when given,
    had one byte changed by `tamper`."""
    bad = []
    for path, w in sorted(sealed_reference(reference).items()):
        p = os.path.join(mnt, path)
        try:
            st = os.stat(p)
            with open(p, "rb") as f:
                digest = hashlib.sha256(f.read()).hexdigest()
        except OSError as e:
            if path != tampered or e.errno not in (errno.EIO, errno.EUCLEAN):
                bad.append(f"{path}: {e}")
            continue
        if path == tampered:
            bad.append(f"{path} read although a byte of it changed")
        elif (st.st_ino, st.st_size, digest) != (w["ino"], w["size"], w["sha"]):
            bad.append(f"{path}: {st.st_ino} {st.st_size} {digest}")
    try:
        with open(os.path.join(mnt, "bin/cat"), "rb") as f:
            f.read()
        bad.append("bin/cat read although its blocks are not the sealed ones")
    except OSError as e:
        if e.errno not in (errno.EIO, errno.EUCLEAN):
            bad.append(f"bin/cat: {e}")
    what = f"sealed {mnt}" + (f", {tampered} changed" if tampered else "")
    return report(not bad, what, bad)


def tamper(image, reference, path, block=4096):
    """On the host: change one byte of PATH in a copy of the sealed image.

    PATH must be a file of less than a block that is stored uncompressed;
    its block is the one whose first bytes hash to what the reference says."""
    want = sealed_reference(reference)[path]
    with open(image, "r+b") as f:
        fd, found, pos = f.fileno(), [], 0
        end = os.fstat(fd).st_size
        while pos < end:
            try:
                pos = os.lseek(fd, pos, SEEK_DATA)
            except OSError:
                break
            stop = os.lseek(fd, pos, SEEK_HOLE)
            for at in range(pos, stop, block):
                if hashlib.sha256(os.pread(fd, want["size"], at)).hexdigest() == want["sha"]:
                    found.append(at)
            pos = stop
        if len(found) != 1:
            raise SystemExit(f"tamper: {path} found at {found}")
        at = found[0] + want["size"] // 2
        os.pwrite(fd, bytes([os.pread(fd, 1, at)[0] ^ 0x20]), at)
    return 0


def check_bench(dev, label, runs=5):
    """Read rates from cold caches, the median of RUNS each: all of
    large.bin in order, 4 KiB of it at random places, and every entry of the
    volume listed and stat()ed with its attributes.

    Each run has a mount of its own, after the page cache is dropped: the
    engine keeps a metadata cache that dropping caches does not reach, and
    only a fresh mount starts both modules from nothing. A first, untimed
    pass brings the image into the host's cache, so what is timed is the
    guest's own path to the data."""
    mnt = "/mnt/bench"
    os.makedirs(mnt, exist_ok=True)
    path = os.path.join(mnt, "large.bin")
    buf = bytearray(1 << 20)

    def sequential():
        with open(path, "rb", buffering=0) as f:
            while f.readinto(buf):
                pass

    def scattered():
        fd = os.open(path, os.O_RDONLY)
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_RANDOM)
        for off in offsets:
            os.pread(fd, 4096, off)
        os.close(fd)

    def tree():
        n = 0
        for dirpath, dirs, files in os.walk(mnt):
            for name in dirs + files:
                p = os.path.join(dirpath, name)
                os.lstat(p)
                os.listxattr(p, follow_symlinks=False)
                n += 1
        return n

    def timed(work):
        drop_caches()
        if mount(dev, mnt, ""):
            raise OSError(ctypes.get_errno(), dev)
        try:
            t = time.perf_counter()
            work()
            return time.perf_counter() - t
        finally:
            umount(mnt)

    def rate(work, amount):
        rates = sorted(amount / timed(work) for _ in range(int(runs)))
        return rates[len(rates) // 2]

    mount(dev, mnt, "")
    size = os.path.getsize(path)
    rng = random.Random(3)
    offsets = [rng.randrange(0, size // 4096) * 4096 for _ in range(8000)]
    sequential()
    entries = tree()
    umount(mnt)
    seq = rate(sequential, size / (1 << 20))
    rnd = rate(scattered, len(offsets))
    meta = rate(tree, entries)
    print(f"BENCH {label} sequential {seq:.0f} MiB/s random-4k {rnd:.0f} reads/s "
          f"tree {meta:.0f} entries/s")
    return 0


def main():
    checks = {
        "walk": check_walk, "compare": check_compare, "layout": check_layout, "names": check_names,
        "readdir": check_readdir, "sparse": check_sparse, "contents": check_contents,
        "compressed": check_compressed, "mount": check_mount, "sealed": check_sealed,
        "parallel": check_parallel, "tamper": tamper, "bench": check_bench,
        "unlock": check_unlock, "ranges": check_ranges,
    }
    return checks[sys.argv[1]](*sys.argv[2:])


if __name__ == "__main__":
    sys.exit(main())
