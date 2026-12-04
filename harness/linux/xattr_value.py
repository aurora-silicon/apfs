# SPDX-License-Identifier: MIT OR GPL-2.0-only
"""Read an exact xattr value during Linux and macOS image verification."""
import os
import subprocess


def read_xattr(path, name):
    if hasattr(os, "getxattr"):
        return os.getxattr(path, name)
    return bytes.fromhex(subprocess.check_output(["/usr/bin/xattr", "-px", name, path]).decode())
