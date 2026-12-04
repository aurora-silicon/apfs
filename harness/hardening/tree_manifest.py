#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Portable content/type/mode/link manifest; optionally capture native xattrs."""
import hashlib
import os
from pathlib import Path
import stat
import subprocess


def manifest(root, xattrs=False, hash_files=True):
    root = Path(root)
    if not root.is_dir():
        raise FileNotFoundError(f'Manifest root does not exist: {root}')
    result = {}
    for path in sorted(root.rglob('*')):
        st = path.lstat()
        row = {'mode': stat.S_IMODE(st.st_mode), 'type': stat.S_IFMT(st.st_mode)}
        if path.is_symlink():
            row['target'] = os.readlink(path)
        elif path.is_file():
            row.update(size=st.st_size, nlink=st.st_nlink)
            if hash_files:
                with path.open('rb') as stream:
                    row['sha256'] = hashlib.file_digest(stream, 'sha256').hexdigest()
        if xattrs and not path.is_symlink():
            if hasattr(os, 'listxattr'):
                row['xattrs'] = {
                    name: os.getxattr(path, name).hex()
                    for name in sorted(os.listxattr(path))
                }
            else:
                names = subprocess.check_output(
                    ['/usr/bin/xattr', str(path)], text=True
                ).splitlines()
                row['xattrs'] = {
                    name: ''.join(subprocess.check_output(
                        ['/usr/bin/xattr', '-px', name, str(path)], text=True
                    ).split()).lower()
                    for name in sorted(names)
                }
        result[str(path.relative_to(root))] = row
    return result
