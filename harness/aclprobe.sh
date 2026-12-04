# SPDX-License-Identifier: MIT OR GPL-2.0-only
set -u
M=/mnt/apfs
mkdir -p "$M/probe"; cd "$M/probe"; touch f
echo "--- raw xattr round-trip (non-ACL name):"
setfattr -n user.plain -v hello f 2>&1 && getfattr -n user.plain --only-values f 2>&1; echo
echo "--- security.capability:"
setfattr -n security.capability -v 0sAQAAAgAgAAAAAAAAAAAAAAAAAAA= f 2>&1 && getfattr -n security.capability -e base64 f 2>&1 | tail -2
echo "--- system.posix_acl_access, written raw:"
setfattr -n system.posix_acl_access -v 0sAgAAAAEABgD/////AgAHAOgDAAAEAAcA/////xAABgD/////IAAEAP////8= f 2>&1
echo "  read back:"; getfattr -n system.posix_acl_access -e base64 f 2>&1 | tail -2
echo "--- what the driver actually stored:"
getfattr -d -m - f 2>&1 | tail -5
echo "--- setfacl then getfacl:"
setfacl -m u:1000:rwx f 2>&1; getfacl -p f 2>&1 | tail -6
