#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Fill a fresh mkapfs volume for the read tests, through the C module's
# writer (the module at 3da03c6 and before), inside the KVM guest.
#
#   read-populate.sh DEVICE MIB
#
# What the read tests then look for: a directory too large for one readdir
# batch, a sparse file with a known layout, large.bin of MIB random bytes,
# lengths either side of the 4 KiB block and the 16 KiB page, names that
# differ only in case or Unicode composition, links of both kinds, device
# nodes, attributes inline and streamed, and an access control list.
set -euo pipefail
dev=$1
large_mib=$2
mnt=/mnt/populate
mkdir -p "$mnt"
mount -t apfs -o rw,experiment "$dev" "$mnt"
cd "$mnt"

mkdir -p big nested/a/b/c names sizes
python3 - <<'EOF'
import os
for i in range(3000):
    open(f"big/f{i:04d}", "w").close()
# The same word composed and decomposed: one name on a normalisation-
# insensitive volume, two on a byte-exact one.
for name, body in (("Café", "nfc"), ("Mañana", "nfc"), ("Ångström", "nfc"),
                   ("STRASSE", "upper"), ("straße", "sharp-s"),
                   ("日本語のファイル", "cjk"), ("emoji-🎉", "astral")):
    with open(os.path.join("names", name), "w") as f:
        f.write(body)
EOF

truncate -s 1G sparse.bin
dd if=/dev/urandom of=sparse.bin bs=64K count=1 conv=notrunc status=none
dd if=/dev/urandom of=sparse.bin bs=4K count=1 seek=25600 conv=notrunc status=none
dd if=/dev/urandom of=sparse.bin bs=1M count=1 seek=700 conv=notrunc status=none
dd if=/dev/urandom of=large.bin bs=1M count="$large_mib" status=none
for n in 1 100 4095 4096 4097 16383 16384 16385 65537 1048577; do
    head -c "$n" /dev/urandom > "sizes/s$n"
done

ln -s large.bin link-short
ln -s "nested/a/b/c/$(printf 'x%.0s' $(seq 1 1000))" link-long
ln sizes/s4097 hardlink-a
ln sizes/s4097 nested/hardlink-b
mknod fifo p
mknod chr c 1 3
mknod blk b 7 0
echo nested > nested/a/b/c/file

setfattr -n user.small -v hello sizes/s1
python3 -c 'import os; os.setxattr("sizes/s100", "user.streamed", os.urandom(10000))'
setfattr -n trusted.marker -v 1 sizes/s4096
setfattr -n com.apple.FinderInfo -v 0x5445585474747874000000000000000000000000000000000000000000000000 sizes/s16384
setfacl -m u:1234:r-- sizes/s65537
setfacl -d -m u:1234:rwx nested

chown 1000:1000 sizes/s4095
chmod 4750 sizes/s16383
chmod 1777 nested/a
touch -d '1999-12-31 23:59:59.123456789' sizes/s16385

cd /
umount "$mnt"
