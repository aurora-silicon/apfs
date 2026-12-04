#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
set -euo pipefail
mkdir -p a/b
echo hello > a/hello.txt
dd if=/dev/urandom of=a/data.bin bs=64k count=4 status=none
ln -s hello.txt a/link
sync
