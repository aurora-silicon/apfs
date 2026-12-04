#!/bin/bash
# SPDX-License-Identifier: MIT OR GPL-2.0-only
# Put a real Linux root filesystem on an APFS volume and try to live in it.
#
# This is the question an Asahi install on APFS asks: not "can a tree be
# copied onto it" but "can Linux run from it" — device nodes, capabilities,
# access control lists, setuid bits, hard links, and a package manager that
# expects all of them to work.
set -u
M=${1:-/mnt/apfs}
bad=0
say() { echo "BAD: $*"; bad=1; }

command -v curl >/dev/null || { echo "BAD: no curl in the guest"; exit 0; }

ROOTFS_URL=${ROOTFS_URL:-https://dl-cdn.alpinelinux.org/alpine/v3.21/releases/aarch64/alpine-minirootfs-3.21.0-aarch64.tar.gz}
if [ ! -f /var/tmp/rootfs.tar.gz ]; then
    curl -sfL "$ROOTFS_URL" -o /var/tmp/rootfs.tar.gz || { echo "BAD: could not fetch a root filesystem"; exit 0; }
fi
echo "rootfs archive: $(du -h /var/tmp/rootfs.tar.gz | cut -f1)"

# Its own workspace, every time: the volume is reused between runs and a
# device node that is already there cannot be made again.
rm -rf "$M/root"
mkdir -p "$M/root"
# Everything a root filesystem carries: modes, owners, devices, links.
tar xzf /var/tmp/rootfs.tar.gz -C "$M/root" --numeric-owner -p 2>/tmp/tar.err || say "tar could not unpack the root filesystem"
[ -s /tmp/tar.err ] && { echo "--- tar complained:"; head -5 /tmp/tar.err; }

echo "unpacked: $(find "$M/root" | wc -l) entries"
[ -x "$M/root/bin/busybox" ] || say "busybox is not there or not executable"

# The pieces a root filesystem needs that an ordinary tree does not.
mknod "$M/root/dev/testnull" c 1 3 2>/dev/null || say "cannot make a character device"
mknod "$M/root/dev/testblk" b 8 0 2>/dev/null || say "cannot make a block device"
mkfifo "$M/root/dev/testfifo" 2>/dev/null || say "cannot make a fifo"
[ -c "$M/root/dev/testnull" ] || say "the character device is not one"
[ -b "$M/root/dev/testblk" ] || say "the block device is not one"
[ -p "$M/root/dev/testfifo" ] || say "the fifo is not one"
MAJMIN=$(stat -c "%t %T" "$M/root/dev/testnull" 2>/dev/null)
[ "$MAJMIN" = "1 3" ] || say "the character device reports $MAJMIN, not 1 3"

# setuid, which a root filesystem is full of.
cp "$M/root/bin/busybox" "$M/root/bin/suid-test" 2>/dev/null
chmod 4755 "$M/root/bin/suid-test" 2>/dev/null || say "cannot set the set-user-ID bit"
[ -u "$M/root/bin/suid-test" ] || say "the set-user-ID bit did not stay"

# Capabilities, which is how a modern system avoids setuid.
if command -v setcap >/dev/null 2>&1; then
    setcap cap_net_raw+ep "$M/root/bin/suid-test" 2>/tmp/setcap.err \
        || say "setcap failed: $(head -1 /tmp/setcap.err)"
    getcap "$M/root/bin/suid-test" 2>/dev/null | grep -q cap_net_raw \
        || say "the capability did not stay on the file"
else
    echo "note: setcap not in the guest, using the attribute directly"
    setfattr -n security.capability -v 0sAQAAAgAgAAAAAAAAAAAAAAAAAAA= \
        "$M/root/bin/suid-test" 2>/tmp/setcap.err \
        || say "cannot store security.capability: $(head -1 /tmp/setcap.err)"
fi

# Access control lists, which systemd puts on its journal.
if command -v setfacl >/dev/null 2>&1; then
    setfacl -m u:1000:rwx "$M/root/tmp" 2>/tmp/acl.err || say "setfacl failed: $(head -1 /tmp/acl.err)"
    # Numeric, because getfacl resolves the number to a name when it knows one.
    getfacl -pn "$M/root/tmp" 2>/dev/null | grep -q "user:1000:rwx" \
        || say "the access control list did not stay: $(getfacl -pn "$M/root/tmp" 2>&1 | tr '\n' ' ')"
else
    setfattr -n system.posix_acl_access -v 0sAgAAAAEABgD/////AgAHAOgDAAAEAAcA/////xAABgD/////IAAEAP////8= \
        "$M/root/tmp" 2>/tmp/acl.err || say "cannot store a POSIX access control list: $(head -1 /tmp/acl.err)"
fi

# And then the real question: can Linux run from it?
mount --bind /proc "$M/root/proc" 2>/dev/null
mount --bind /dev "$M/root/dev" 2>/dev/null
[ -L "$M/root/bin/ls" ] || say "busybox's applet symlinks did not survive the unpack"
OUT=$(chroot "$M/root" /bin/busybox sh -c \
    'export PATH=/bin:/sbin:/usr/bin:/usr/sbin; echo alive; cat /etc/alpine-release; ls -la /bin/ls; id -u' 2>&1)
echo "--- chroot said: $(echo "$OUT" | tr '\n' ' ')"
echo "$OUT" | grep -q alive || say "could not run anything inside the root filesystem"
# Living in it, rather than only unpacking into it: fetch and install real
# packages, then build and run something. A package manager is a hard workload
# for a filesystem — thousands of small files, hard links, permissions set
# after the fact, databases rewritten in place, and every one of them fsynced.
if [ "${ROOTFS_DEEP:-1}" = "1" ]; then
    cp /etc/resolv.conf "$M/root/etc/resolv.conf" 2>/dev/null
    mount --bind /sys "$M/root/sys" 2>/dev/null
    DEEP=$(chroot "$M/root" /bin/busybox sh -c '
        export PATH=/bin:/sbin:/usr/bin:/usr/sbin
        apk add --no-cache --quiet gcc musl-dev make >/dev/null 2>&1 || { echo "apk-failed"; exit 1; }
        echo "int main(void){return 42;}" > /tmp/t.c
        gcc -o /tmp/t /tmp/t.c || { echo "gcc-failed"; exit 1; }
        /tmp/t; [ $? = 42 ] && echo "built-and-ran"
        apk info 2>/dev/null | wc -l
        find / -xdev -type f 2>/dev/null | wc -l
    ' 2>&1)
    echo "--- lived in it: $(echo "$DEEP" | tr '\n' ' ')"
    echo "$DEEP" | grep -q "built-and-ran" || say "could not install packages and build inside it"
    umount "$M/root/sys" 2>/dev/null
fi
umount "$M/root/dev" 2>/dev/null; umount "$M/root/proc" 2>/dev/null

exit 0
