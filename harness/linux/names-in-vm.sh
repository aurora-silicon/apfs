#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# The Linux half of names.sh: run inside the VM against a mounted volume.
# Anything wrong prints a line beginning BAD:.
set -u
cd /mnt/apfs

# A name that is not UTF-8 has no hash, so no entry can carry it. It must be
# refused, and everything staged before it must survive.
echo kept > survivor
touch $'\xff' 2>/dev/null && echo 'BAD: a name with no hash was accepted'
mkdir $'\xfe' 2>/dev/null && echo 'BAD: a directory name with no hash was accepted'
[ "$(cat survivor 2>/dev/null)" = kept ] || echo 'BAD: the refusal threw away earlier work'
echo still-writing > second || echo 'BAD: the mount stopped taking writes'

# Unlinking by a different spelling must re-home the inode's own name rather
# than leave it pointing at an entry that has gone.
mkdir links && cd links || exit 1
echo x > README
ln README b
rm readme
ln b c
[ -e README ] && echo 'BAD: a deleted entry came back'
n=$(stat -c %h b)
[ "$n" = 2 ] || echo "BAD: link count is $n, not 2"
cd ..

# Renaming a name onto another name for the same inode changes nothing.
mkdir same && cd same || exit 1
echo y > one
ln one two
mv one two 2>/dev/null
{ [ -e one ] && [ -e two ]; } || echo 'BAD: renaming a link onto its twin lost a name'
n=$(stat -c %h two)
[ "$n" = 2 ] || echo "BAD: link count is $n, not 2"
cd ..

# And renaming by a different spelling of the source.
mkdir spelling && cd spelling || exit 1
echo z > Mixed
mv mixed moved
[ -e moved ] || echo 'BAD: a rename by another spelling did not move the file'
[ -e Mixed ] && echo 'BAD: the old name is still there'
cd ..

exit 0
