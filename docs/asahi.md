# Linux on an APFS volume, in the container macOS is already using

Asahi Linux today asks for a partition. The installer shrinks the APFS
container, makes room beside it, and puts an ext4 or btrfs root there. The
space is decided once, at install time, and moving it afterwards means moving
a partition.

APFS containers do not work that way among themselves. Volumes in one
container share its free space: macOS adds a Data volume, a Preboot, a
Recovery, a VM volume, and none of them has a size — they take what they need
from one pool. A Linux root that was an APFS volume in the same container
would work the same way. No shrinking, no fixed size, and adding one is
`diskutil apfs addVolume`, which is what macOS does to itself.

That is the idea. What follows is what has actually been tried.

## What works

`harness/linux/rootfs.sh` builds a case-sensitive APFS volume with macOS's own
`newfs_apfs -e`, mounts it on Linux through this driver, and installs a
distribution onto it:

- an Alpine root filesystem unpacks with `tar --numeric-owner -p`, all five
  hundred entries: symbolic links, hard links, set-user-ID binaries, and the
  modes and owners each of them came with
- device nodes come out as device nodes — a character device made with
  `mknod c 1 3` reads back as character device 1:3, and block devices and
  fifos likewise
- `setcap` stores a file's capabilities in `security.capability`, and `getcap`
  reads them back
- `setfacl` stores an access control list in `system.posix_acl_access`, and
  `getfacl` prints what was set
- `chroot` runs binaries out of it
- inside that chroot, `apk` installs twenty-nine packages over the network —
  gcc, musl-dev, make — and gcc then compiles a program and runs it

and afterwards `fsck_apfs` calls the volume clean. macOS considers a volume
Linux has installed itself onto to be a valid APFS volume, and lists the Linux
attributes alongside its own.

A package manager is the useful part of that test. It is thousands of small
files, hard links, permissions applied after the file is written, a database
rewritten in place, and an `fsync` after nearly all of it.

## Booting with the kernel driver

An AArch64 QEMU guest loaded the APFS kernel module from an initramfs, mounted
a disposable copy of an Apple-formatted case-sensitive volume, and handed
control to `/sbin/init` on APFS with `switch_root`. The init process verified
PID 1 and the APFS mount at `/`. It wrote `RootCase` and `rootcase` with
different contents and inode numbers. A second guest started from the same
volume with a read-only virtual disk and verified both files.

Run the harness on AArch64 Linux with a case-sensitive APFS image containing
space for a test init, BusyBox with the shell and file applets, and a QEMU
virt-compatible kernel with built-in virtio block support. Supply the kernel's
matching APFS module and a new output directory. Set `BUSYBOX` for a BusyBox
binary outside `PATH`, and `VIRTIO_MMIO_KO` when the guest kernel's MMIO
module differs from the host's. The harness creates its own image copy and
retains both boot logs. [QEMU root handoff](../harness/linux/qemu-root-handoff.sh)

```sh
bash harness/linux/qemu-root-handoff.sh case-sensitive.img /boot/vmlinuz-linux-aurora kmod/apfs.ko root-handoff-result
```

The independent Linux checker accepted the plain test image after both boots.
On two Apple-created fixtures it reported a long directory name and a
compressed-file metadata limit, respectively. The same diagnostics occur on
the source images before Linux mounts them.

For installation alongside macOS, its installer can create the case-sensitive
volume with `diskutil apfs addVolume`. The QEMU harness accepts an existing
image so volume preparation and the boot test can run on separate machines.

The chroot workload covers distribution files and package installation.
The QEMU handoff covers booting a minimal Linux init from the kernel-mounted
volume. A distribution boot on a physical Apple silicon Mac, including early
encrypted storage discovery, remains unverified. Kernel and native macOS
workload measurements are recorded with their hardware and storage conditions.
[Kernel driver results](kmod.md)
