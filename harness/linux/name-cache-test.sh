#!/bin/sh
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Run on a disposable mounted volume. Keep our names in one private directory.
set -eu
dir=$(mktemp -d "${1:?mountpoint}/.apfs-names.XXXXXXXX")
trap 'rm -rf "$dir"' EXIT
cd "$dir"
test ! -e Case
test ! -e case
printf upper > Case
case "${2:?sensitive or folding}" in
    sensitive)
        test ! -e case
        printf lower > case
        test "$(cat Case)" = upper
        test "$(cat case)" = lower
        ;;
    folding)
        test "$(cat case)" = upper
        test "$(cat cAsE)" = upper
        rm cAsE
        test ! -e Case
        test ! -e case
        ;;
    *) exit 2 ;;
esac
# U+00E9 and U+0065 U+0301 are equivalent on normalized volumes in either mode.
composed=$(printf 'Caf\303\251')
decomposed=$(printf 'Cafe\314\201')
printf accent > "$composed"
test "$(cat "$decomposed")" = accent
mv "$decomposed" moved
test ! -e "$composed"
test ! -e "$decomposed"
test "$(cat moved)" = accent
