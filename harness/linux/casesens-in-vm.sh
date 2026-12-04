#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The Linux half of casesens.sh, against a case-sensitive volume.
set -u
cd /mnt/apfs || exit 1
python3 - <<'PY'
import os, unicodedata

bad = []
d = "/mnt/apfs/case"
os.makedirs(d, exist_ok=True)
os.chdir(d)

# Case is part of the name here, so these are two files.
open("Foo", "w").write("upper")
open("foo", "w").write("lower")
if open("Foo").read() != "upper" or open("foo").read() != "lower":
    bad.append("two spellings that differ only in case ran into each other")
if sorted(os.listdir(".")) != ["Foo", "foo"]:
    bad.append("the directory does not list both: %r" % sorted(os.listdir(".")))
if os.stat("Foo").st_ino == os.stat("foo").st_ino:
    bad.append("the two names share an inode")

# Renaming changes only the name it is given.
os.rename("Foo", "FOO")
if not os.path.exists("FOO") or not os.path.exists("foo"):
    bad.append("renaming one spelling disturbed the other")
if os.path.exists("Foo"):
    bad.append("the old spelling survived the rename")

# Removing one leaves the other.
os.unlink("foo")
if not os.path.exists("FOO") or os.path.exists("foo"):
    bad.append("removing one spelling took the other with it")

# Normal form is still folded: macOS sets that flag on a case-sensitive
# volume too, so these are one file under two spellings.
nfc = unicodedata.normalize("NFC", "café")
nfd = unicodedata.normalize("NFD", "café")
assert nfc != nfd
open(nfc, "w").write("accented")
if not os.path.exists(nfd):
    bad.append("the other normal form of a name did not find the file")
elif os.stat(nfc).st_ino != os.stat(nfd).st_ino:
    bad.append("the two normal forms are two files")
try:
    os.mkdir(nfd)
    bad.append("a directory was created over a file spelled another way")
except FileExistsError:
    pass

# Links and hard links across spellings.
open("Base", "w").write("base")
os.link("Base", "base")
if os.stat("Base").st_ino != os.stat("base").st_ino:
    bad.append("a hard link under another spelling is a different inode")
if os.stat("Base").st_nlink != 2:
    bad.append("link count is %d, not 2" % os.stat("Base").st_nlink)
os.unlink("Base")
if not os.path.exists("base") or os.path.exists("Base"):
    bad.append("unlinking one name of a link took the other")

os.sync()
for b in bad:
    print("BAD:", b)
PY
exit 0
