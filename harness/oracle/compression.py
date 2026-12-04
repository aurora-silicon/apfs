# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Disposable decmpfs files, read by macOS before and after the Linux round trip."""
import ctypes
import errno
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile

CHUNK = 65536
PATCH = b"Linux edit across two compression chunks"
LARGE_CHUNKS = 840
EXPAND_CHUNKS = 1152

def large_chunk():
    return hashlib.shake_256(b"shared chunk prefix").digest(20480) + b"A" * (CHUNK - 20480)


def content(inline):
    if inline:
        return (b"inline APFS data\n" * 2048)[:32000]
    return (b"A" * CHUNK + hashlib.shake_256(b"APFS incompressible piece").digest(CHUNK)
            + (bytes(range(251)) * 1024)[:CHUNK + 723])


def compression_kind(path):
    get = ctypes.CDLL(None, use_errno=True).getxattr
    get.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t,
                    ctypes.c_uint32, ctypes.c_int]
    get.restype = ctypes.c_ssize_t
    name = b"com.apple.decmpfs"
    n = get(os.fsencode(path), name, None, 0, 0, 0x20)
    if n < 16:
        raise AssertionError((path, n, ctypes.get_errno()))
    data = ctypes.create_string_buffer(n)
    assert get(os.fsencode(path), name, data, n, 0, 0x20) == n
    magic, kind, size = struct.unpack_from("<IIQ", data.raw)
    assert magic == 0x636D7066 and size == path.stat().st_size
    return kind


def seed(root):
    directory = root / "compressed"
    directory.mkdir()
    with tempfile.TemporaryDirectory() as tmp:
        for inline in [True, False]:
            plain = content(inline)
            zname = "zlib-inline" if inline else "zlib-fork"
            (Path(tmp) / zname).write_bytes(plain)
            archive = Path(tmp) / "fixture.tar"
            subprocess.run(["/usr/bin/tar", "-cf", archive, "-C", tmp, zname], check=True)
            subprocess.run(["/usr/bin/tar", "--hfsCompression", "-xf", archive, "-C", directory], check=True)
            lname = zname.replace("zlib", "lzvn")
            (directory / lname).write_bytes(plain)
            subprocess.run([os.environ.get("FSCMP", "fscmp"), "compress", "-V", directory / lname], check=True)
            for name, kind in [(zname, 3 if inline else 4), (lname, 7 if inline else 8)]:
                path = directory / name
                actual = compression_kind(path)
                assert actual == kind, (path, actual, kind)
                assert path.read_bytes() == plain
                subprocess.run(["/bin/cp", "-c", path, str(path) + "-edit"], check=True)
                assert compression_kind(Path(str(path) + "-edit")) == kind
                print(f"macOS verified compressed kind={kind} bytes={len(plain)}")
        # Each independent chunk contains incompressible bytes, but identical
        # chunks repeat. The resource fork crosses 16 MiB and the fixture
        # still compresses well for transfer.
        name = "large-zlib-fork"
        with (Path(tmp) / name).open("wb") as f:
            chunk = large_chunk()
            for _ in range(LARGE_CHUNKS):
                f.write(chunk)
        subprocess.run(["/usr/bin/tar", "-cf", archive, "-C", tmp, name], check=True)
        subprocess.run(["/usr/bin/tar", "--hfsCompression", "-xf", archive, "-C", directory], check=True)
        path = directory / name
        assert compression_kind(path) == 4
        subprocess.run(["/bin/cp", "-c", path, str(path) + "-truncate"], check=True)
        check_large(path)
        name = "expand72m"
        with (Path(tmp) / name).open("wb") as f:
            for i in range(EXPAND_CHUNKS):
                f.write(bytes([i % 251]) * CHUNK)
        subprocess.run(["/usr/bin/tar", "-cf", archive, "-C", tmp, name], check=True)
        # Keep the source volume's allocation independent of tar's transient
        # extraction by compressing on the temporary filesystem first.
        expanded = Path(tmp) / "extracted"
        expanded.mkdir()
        subprocess.run(["/usr/bin/tar", "--hfsCompression", "-xf", archive, "-C", expanded], check=True)
        subprocess.run(["/usr/bin/ditto", expanded / name, directory / name], check=True)
        assert compression_kind(directory / name) == 4
        subprocess.run(["/bin/cp", "-c", directory / name, directory / "pressure"], check=True)
        assert compression_kind(directory / "pressure") == 4




def check_large(path):
    assert path.stat().st_size == LARGE_CHUNKS * CHUNK
    chunk = large_chunk()
    with path.open("rb", buffering=0) as f:
        for n in (LARGE_CHUNKS - 1, 0, 511, 64, LARGE_CHUNKS // 2):
            assert os.pread(f.fileno(), CHUNK, n * CHUNK) == chunk, (path, n)


def edit(root):
    for name in ["keep-fork", "remove-fork"]:
        path = root / "compressed" / name
        path.touch(exist_ok=False)
        os.setxattr(path, "com.apple.ResourceFork", b"initial")
        os.setxattr(path, "com.apple.ResourceFork", b"application resource", os.XATTR_REPLACE)
        data = b"abcdefgh" * 8192
        os.setxattr(path, "user.large-value", data, os.XATTR_CREATE)
        assert os.getxattr(path, "user.large-value") == data
        os.setxattr(path, "user.large-value", b"short", os.XATTR_REPLACE)
        if name == "keep-fork":
            os.setxattr(path, "user.large-value", data, os.XATTR_REPLACE)
        else:
            os.removexattr(path, "user.large-value")
        if name == "remove-fork":
            os.removexattr(path, "com.apple.ResourceFork")
    large = root / "compressed" / "large-zlib-fork"
    check_large(large)
    os.truncate(str(large) + "-truncate", 0)
    with (root / "compressed" / "expand72m").open("r+b", buffering=0) as f:
        assert os.pwrite(f.fileno(), PATCH, CHUNK * 1131 - 9) == len(PATCH)
        os.fsync(f.fileno())
    # Materializing the first 72 MiB file leaves insufficient space for a
    # second copy, while its compressed sibling still fits. Refusal must
    # preserve the sibling and allow truncate-to-zero without expansion.
    pressure = root / "compressed" / "pressure"
    free = os.statvfs(pressure)
    assert free.f_bavail * free.f_frsize < pressure.stat().st_size, free
    with pressure.open("r+b", buffering=0) as f:
        try:
            os.pwrite(f.fileno(), b"X", CHUNK * 18)
        except OSError as e:
            if e.errno != errno.ENOSPC:
                raise
        else:
            raise AssertionError("full-volume expansion unexpectedly succeeded")
        assert os.pread(f.fileno(), 64, CHUNK * 18) == bytes([18]) * 64
        os.ftruncate(f.fileno(), 0)
        os.fsync(f.fileno())
    for codec in ["zlib", "lzvn"]:
        for inline in [True, False]:
            path = root / "compressed" / (codec + ("-inline" if inline else "-fork"))
            plain = content(inline)
            with path.open("rb", buffering=0) as f:
                for at in [len(plain) - 200, 0, min(CHUNK - 11, len(plain) // 2)]:
                    assert os.pread(f.fileno(), 937, at) == plain[at:at + 937], (path, at)
            with Path(str(path) + "-edit").open("r+b", buffering=0) as f:
                assert os.pwrite(f.fileno(), PATCH, 17 if inline else CHUNK - 9) == len(PATCH)
                os.fsync(f.fileno())


def verify(root):
    keep = root / "compressed" / "keep-fork"
    if os.uname().sysname == "Darwin":
        assert Path(str(keep) + "/..namedfork/rsrc").read_bytes() == b"application resource"
        assert subprocess.check_output(["/usr/bin/xattr", "-p", "user.large-value", keep]).rstrip(b"\n") == b"abcdefgh" * 8192
    else:
        assert os.getxattr(keep, "com.apple.ResourceFork") == b"application resource"
        assert os.getxattr(keep, "user.large-value") == b"abcdefgh" * 8192
        assert "com.apple.ResourceFork" not in os.listxattr(keep.with_name("remove-fork"))
    large = root / "compressed" / "large-zlib-fork"
    check_large(large)
    if os.uname().sysname == "Darwin":
        get = ctypes.CDLL(None, use_errno=True).getxattr
        get.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_void_p, ctypes.c_size_t,
                        ctypes.c_uint32, ctypes.c_int]
        get.restype = ctypes.c_ssize_t
        fork_bytes = get(os.fsencode(large), b"com.apple.ResourceFork", None, 0, 0, 0x20)
        assert fork_bytes > 16 << 20, fork_bytes
        print(f"macOS verified compressed fork of {fork_bytes} bytes")
    assert Path(str(large) + "-truncate").stat().st_size == 0
    assert (root / "compressed" / "pressure").stat().st_size == 0
    with (root / "compressed" / "expand72m").open("rb") as f:
        for i in range(EXPAND_CHUNKS):
            block = bytearray(bytes([i % 251]) * CHUNK)
            if i == 1130: block[-9:] = PATCH[:9]
            if i == 1131: block[:len(PATCH)-9] = PATCH[9:]
            assert f.read(CHUNK) == block, ("expand72m", i)
        assert f.read(1) == b""
    for codec in ["zlib", "lzvn"]:
        for inline in [True, False]:
            path = root / "compressed" / (codec + ("-inline" if inline else "-fork"))
            plain = content(inline)
            assert path.read_bytes() == plain, path
            expected = bytearray(plain)
            offset = 17 if inline else CHUNK - 9
            expected[offset:offset + len(PATCH)] = PATCH
            edited = Path(str(path) + "-edit")
            assert edited.read_bytes() == expected, path
            if os.uname().sysname == "Darwin":
                assert path.stat().st_flags & 0x20 and not (edited.stat().st_flags & 0x20)

