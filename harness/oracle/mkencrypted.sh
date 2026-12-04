#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Build a corpus image whose volume is encrypted.
#
# Every other corpus image has a script that makes it; this one did not, and
# the password it was made with was written down nowhere — so it could not be
# read, and the check that used it quietly stopped running. The password is
# here, in the open, because the image is a test fixture and nothing else.
set -euo pipefail
cd "$(dirname "$0")/../.."
IMG=${1:-harness/corpus/encrypted.img}
PASSWORD=${APFUSE_PASSWORD:-hunter2}

rm -f "$IMG"
NEWFS_ARGS="-E -S $PASSWORD" VOLNAME=encrypted APFUSE_PASSWORD="$PASSWORD" \
    bash harness/oracle/mkimage.sh "$IMG" 64 harness/oracle/populate-small.sh >/dev/null
echo "$IMG (password: $PASSWORD)"
