#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Verify ACL inheritance, replacement and setgid ownership on a disposable mount."""
import argparse
import errno
import os
from pathlib import Path
import stat
import struct
import subprocess

from xattr_value import read_xattr

ACCESS = "system.posix_acl_access"
DEFAULT = "system.posix_acl_default"
NAMED_USER = 71001
PARENT_GROUP = 72001
UNDEFINED = 0xffffffff


def acl(users, *, owner=7, group=5, mask=7, other=0, named=6):
    entries = [(1, owner, UNDEFINED)]
    entries.extend((2, named, NAMED_USER + i) for i in range(users))
    entries.append((4, group, UNDEFINED))
    if users:
        entries.append((16, mask, UNDEFINED))
    entries.append((32, other, UNDEFINED))
    return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)


def absent(path, key):
    if not hasattr(os, "getxattr"):
        names = subprocess.check_output(["/usr/bin/xattr", path], text=True).splitlines()
        assert key not in names, (path, key)
        return
    try:
        os.getxattr(path, key, follow_symlinks=False)
    except OSError as err:
        assert err.errno == errno.ENODATA, (path, key, err)
    else:
        raise AssertionError((path, key, "unexpected ACL"))


def permissions(path, mode, group):
    actual = path.lstat()
    assert stat.S_IMODE(actual.st_mode) == mode, (path, oct(actual.st_mode), oct(mode))
    assert actual.st_gid == group, (path, actual.st_gid, group)


def sync_directory(path):
    fd = os.open(path, os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def seed(root):
    parent = root / "acl-parent"
    parent.mkdir()
    os.chown(parent, -1, PARENT_GROUP)
    parent.chmod(0o2771)
    os.setxattr(parent, DEFAULT, acl(600))
    child = parent / "directory"
    child.mkdir(mode=0o770)
    fd = os.open(parent / "file", os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o640)
    os.write(fd, b"acl file")
    os.close(fd)
    (parent / "link").symlink_to("file")
    os.mkfifo(parent / "fifo", 0o640)
    assert os.getxattr(parent / "file", ACCESS) == acl(600, owner=6, mask=4)
    assert os.getxattr(child, DEFAULT) == acl(600)

    # Change the inherited mask, replace the stream with an embedded ACL,
    # and change the parent after creation so the child owns its own copy.
    (parent / "file").chmod(0o620)
    assert os.getxattr(parent / "file", ACCESS) == acl(600, owner=6, mask=2)
    os.setxattr(parent / "file", ACCESS, acl(1, owner=6, mask=4))
    os.setxattr(parent, DEFAULT, acl(1))
    (parent / "collapsed").touch()
    os.setxattr(parent / "collapsed", ACCESS, acl(0, owner=6, group=4))
    (parent / "removed").mkdir()
    os.removexattr(parent / "removed", DEFAULT)
    (parent / "removed" / "ordinary").touch(mode=0o666)
    sync_directory(parent)


def verify_storage(root):
    parent = root / "acl-parent"
    child = parent / "directory"
    assert read_xattr(parent, DEFAULT) == acl(1)
    assert read_xattr(child, DEFAULT) == acl(600)
    assert read_xattr(child, ACCESS) == acl(600)
    assert read_xattr(parent / "fifo", ACCESS) == acl(600, owner=6, mask=4)
    assert read_xattr(parent / "file", ACCESS) == acl(1, owner=6, mask=4)
    assert (parent / "file").read_bytes() == b"acl file"
    permissions(child, 0o2770, PARENT_GROUP)
    permissions(parent / "fifo", 0o640, PARENT_GROUP)
    permissions(parent / "link", 0o777, PARENT_GROUP)
    permissions(parent / "file", 0o640, PARENT_GROUP)
    permissions(parent / "collapsed", 0o640, PARENT_GROUP)
    permissions(parent / "removed" / "ordinary", 0o600, PARENT_GROUP)
    absent(parent / "collapsed", ACCESS)
    absent(parent / "removed", DEFAULT)
    absent(parent / "removed" / "ordinary", ACCESS)


def verify(root):
    verify_storage(root)
    # Start from the mounted directory so a host test's enclosing temp path
    # does not participate in the permission check.
    os.chdir(root)
    pid = os.fork()
    if pid == 0:
        os.setgroups([])
        os.setgid(NAMED_USER)
        os.setuid(NAMED_USER)
        ok = Path("acl-parent/file").read_bytes() == b"acl file"
        os._exit(0 if ok and not os.access("acl-parent/file", os.W_OK) else 1)
    _, status = os.waitpid(pid, 0)
    assert os.waitstatus_to_exitcode(status) == 0


def pressure(root):
    size = os.statvfs(root)
    assert root.is_mount() and 32 << 20 <= size.f_blocks * size.f_frsize <= 128 << 20
    parent = root / "capacity"
    parent.mkdir()
    target = parent / "file"
    target.touch()
    os.setxattr(target, ACCESS, acl(7800, owner=6, mask=4))
    os.setxattr(parent, DEFAULT, acl(7800))
    filler = root / "acl-filler"
    with filler.open("xb", buffering=0) as file:
        for _ in range(2):
            for chunk in (bytes(1 << 20), bytes(size.f_frsize)):
                while True:
                    try:
                        count = file.write(chunk)
                    except OSError as err:
                        assert err.errno == errno.ENOSPC, err
                        break
                    if count < len(chunk):
                        break
            os.fsync(file.fileno())
        # Buffered file writes and xattr streams have different admission
        # costs. Consume the remaining stream capacity with fresh attributes.
        index = 0
        for width in (len(acl(7800)), size.f_frsize):
            while True:
                try:
                    os.setxattr(file.fileno(), f"user.fill{index}", bytes(width))
                except OSError as err:
                    assert err.errno == errno.ENOSPC, err
                    break
                index += 1
            os.fsync(file.fileno())
    for label, operation in (("chmod", lambda: target.chmod(0o600)),
                             ("mkdir", lambda: (parent / "child").mkdir())):
        try:
            operation()
        except OSError as err:
            assert err.errno == errno.ENOSPC, err
        else:
            raise AssertionError((label, "expected allocation refusal", os.statvfs(root).f_bavail))
    assert not (parent / "child").exists()
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    assert os.getxattr(target, ACCESS) == acl(7800, owner=6, mask=4)
    filler.unlink()
    target.chmod(0o600)
    (parent / "child").mkdir()
    sync_directory(parent)


def verify_pressure(root):
    assert not (root / "acl-filler").exists()
    target = root / "capacity" / "file"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert read_xattr(target, ACCESS) == acl(7800, owner=6, mask=0)
    assert read_xattr(root / "capacity" / "child", DEFAULT) == acl(7800)


if __name__ == "__main__":
    actions = {
        "seed": seed,
        "verify": verify,
        "verify-storage": verify_storage,
        "pressure": pressure,
        "verify-pressure": verify_pressure,
    }
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=actions)
    parser.add_argument("mount", type=Path)
    args = parser.parse_args()
    os.umask(0o077)
    actions[args.action](args.mount.resolve())
    print(f"PASS {args.action} ACL inheritance, replacement and setgid ownership")
