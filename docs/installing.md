# Putting it on a machine

For a machine you do not mind losing. The driver is checked hard — every
change it makes is judged by `fsck_apfs`, by an independent reading of the
tree, and by macOS reading the volume back — but it is new, and a filesystem
earns trust over years rather than days. Read "What it will not do" at the
bottom before you decide what to put on it.

## Building it

    cd kmod
    make LLVM=1
    sudo make LLVM=1 install

`mount.apfs` is installed with the module. It supplies FileVault passwords
through the new mount API without putting them in mount options or process
arguments.

Use the build tree for the target kernel, configured with `CONFIG_RUST=y`,
its matching Rust compiler and the kernel Rust crate metadata in
`rust/libcore.rmeta`. Some distribution header packages omit this metadata.
The encrypted-volume backend also uses Aurora's Apple SEP and block-crypto
interfaces.

    make -C kmod LLVM=1 KDIR=/path/to/prepared/kernel/build

A kernel built with rustup and a distribution compiler with the same release
number can export different Rust symbol names. Match the compiler distribution
listed in the kernel configuration. The 7.3.0-1-28-ARCH package used upstream
rustup 1.99.0. In its matching configured source build, the Kbuild targets
`rust/core.o` and `rust/compiler_builtins.o` produce the metadata used by
this module.

The driver reads the volume's case-sensitivity setting at mount. To prepare
a case-sensitive test volume, format a disposable image as APFS (Case-sensitive)
on macOS. Linux tooling can also produce test images with `mkapfs -s`.

## Finding volumes on a Linux disk

    sudo apfuse scan /dev/nvme0n1

The inventory opens the disk and its partitions read-only. For a whole GPT
disk it checks both GPT headers and partition arrays, then compares the slot
number, byte offset and length of every entry with Linux sysfs. A stale
kernel map produces an error. The scan also reports an APFS, iBoot System or
Recovery GPT entry with a missing APFS signature, even if other containers
are readable. On the M2 Pro this check matched all six
partition extents at a 4 KiB logical sector size. Four contained APFS.
Mount the reported Linux partition node and specify the APFS volume slot.
A kernel mount rejects conflicting `vol=` and `volume=` selections.

    sudo apfuse scan --check-allocation /dev/nvme0n1

`--check-allocation` also verifies the space-manager tables, reserved ranges,
internal pool, pending frees and every main-device chunk bitmap. These checks
cover single-device containers with direct CIB addresses. They verified 660
chunks on that NVMe. For a single container, use `apfuse space --check-allocation`.

The Rust allocation check also verifies per-volume quotas and the container's
reservation counters. `apfuse info` reports configured space limits in blocks.
[Quota and reservation semantics](volume-space.md)

### Selecting a volume by UUID

`scan` prints each volume's UUID beside its slot. Pass that value with
`volume_uuid` to the kernel module, FUSE or the CLI. The selector checks
the live APFS volume superblocks in the container you opened. A volume
group, GPT partition and APFS container each have a separate identity.

    sudo mount -t apfs -o "ro,volume_uuid=$volume_uuid" /dev/nvme0n1p3 /mnt/apfs
    apfuse cat --partition=3 --volume_uuid="$volume_uuid" /identity backup.img
    apfuse-mount backup.img /mnt/apfs -o "ro,partition=3,volume_uuid=$volume_uuid"

To require both the identity and the current slot, pass `volume=2` and
`volume_uuid=…` together. The CLI spelling is `--volume=2 --volume_uuid=…`.
The CLI accepts volume selectors on commands that address one volume. A UUID
must match exactly one occupied slot at the selected checkpoint. Missing,
duplicate or conflicting identities fail before writable mount recovery.
Selecting by slot alone reads that volume even when an unrelated sibling
is damaged. The kernel checks the selected identity again when reusing an
existing mount or accepting a remount. A snapshot selector uses the UUID
of its live parent volume. Mounts with no volume selector default to slot 0.

On an Apple-created container with slots 0 and 2 occupied, both Linux
mounts and the CLI targeted the case-sensitive second volume. macOS
independently matched the UUIDs and verified the live files and named
snapshot. After macOS replaced the second volume in slot 2, Linux refused
the original pin. Apple also unlocked an encrypted sibling and verified the
marker written by the Rust CLI. Wrong UUID requests left pending orphans
intact and the complete case-sensitive and case-insensitive recovery images
byte-identical. A static SFR version plist on the M2 Pro's live iSCPreboot
volume matched byte for byte when read by slot and by UUID.
[Regression workload](../harness/linux/volume-uuid.py) ·
Apple slot reuse (private archive) ·
Native snapshot and encrypted-volume verification (private archive)

### Whole-disk images

    apfuse scan --check-allocation backup.img
    apfuse cat --partition=3 --volume=0 /marker backup.img
    apfuse-mount backup.img /mnt/apfs -o ro,partition=3,volume=0

GPT entry numbers start at **1**. APFS volume slots inside a container start
at **0**. The shared Rust image backend checks the image's logical sector size
(512 bytes through 64 KiB), the usable LBA bounds, the CRCs, the partition
ranges and the unique partition GUIDs. With one valid GPT copy, read-only
selection uses that copy and `scan` reports which one survived. Two valid
maps that disagree, including competing logical sector sizes, are ambiguous.

For a writable rehearsal use a detached, disposable regular image. Supply
`--partition=N` to the CLI or `-o rw,partition=N` to FUSE. Both GPT copies
must describe the same disk and matching entry arrays, with a conventional
protective MBR. The view holds the lock on the whole opened image and
bounds every read and write to the selected partition. On physical media,
select the Linux partition node so the block layer manages ownership.
[UEFI GPT layout](https://uefi.org/specs/UEFI/2.11/05_GUID_Partition_Table_Format.html)

The regression workload uses util-linux to create disk images with 512-byte
and 4 KiB sectors. It checks both mirror failure directions, inconsistent
but independently checksummed maps, ambiguous sector sizes, 128 KiB entry
strides, damaged boundaries, wrong target options, and a sparse 20 TiB
partition offset. Its `--mounts` mode checks CLI, FUSE and kernel writes to
the same partition, verifies that bytes outside it stayed identical, and
detects a stale kernel map. Apple checked both APFS containers from each
sector-size fixture. macOS also selected the partitions directly from the
whole 512-byte-sector disk and verified the Linux-written markers and
case-distinct names. [Regression workload](../harness/linux/gpt-images.py) ·
Native macOS verification (private archive)

The Rust CLI and FUSE server take an exclusive Linux block-device handle for
writable access. A kernel mount holding the device makes a second writer's
open fail with `EBUSY`. For regular image files the Rust tools use shared
reader locks and an exclusive writer lock on the opened inode, including when
the same image is reached by another filename. Other tools and loop-device
backing files use their own locking protocols. Unmount a loop image before
opening its backing file in a writer.

## Mounting it

    sudo mount -t apfs -o ro /dev/loop0 /mnt/apfs

Pass `ro` whenever you only mean to read: without it, a volume without
encryption is mounted for writing (see below). A container holds several
volumes; `-o volume=n` picks one, counting from zero:

    sudo mount -t apfs -o ro,volume=1 /dev/nvme0n1p2 /mnt/apfs

The kernel's encrypted mount path uses an Apple media keybag with ANS/SEP
inline crypto. Software-encrypted disk images with a container keybag alone
are supported by the Rust CLI and FUSE. The kernel returns `EOPNOTSUPP`
for that layout.

For a supported encrypted volume the mount helper prompts on the controlling terminal. Automation can pass
an already-open descriptor instead:

    mount.apfs /dev/nvme0n1p2 /mnt/apfs -o ro,volume=1 --passphrase-fd 3

The descriptor must contain only the password bytes. The mount helper reads its password from the descriptor.

A volume without encryption mounts for writing unless you say `ro`:

    sudo mount -t apfs -o loop scratch.img /mnt/apfs

Writing an encrypted volume is newer, and takes `experiment` as well:

    sudo mount -t apfs -o loop,rw,experiment scratch.img /mnt/apfs

A volume the driver will not write mounts read-only instead of failing, and
the kernel log (`dmesg`) says why: an encrypted volume without `experiment`,
a sealed System volume, a snapshot, a volume whose key-upgrade feature
layout (`0x40`/`0x100`) is not supported for writing, or a volume macOS has
yet to revert to a snapshot, since the revert would discard what Linux
wrote. Back
up first, and mount with `ro` anything you only mean to read.

In `/etc/fstab`, if you have decided:

    /dev/nvme0n1p2  /mnt/apfs  apfs  ro,noauto,volume=0  0  0

Unmount a container before mounting a different volume slot from the same
block device. The module rejects a conflicting second mount with `EBUSY`.
Switching from read-only to writable requires a fresh mount.

## Root filesystem (`mkinitcpio`)

To boot an Arch Linux root filesystem on APFS, install the module, `mount.apfs`,
and the `mkinitcpio` hook:

    sudo make -C kmod LLVM=1 install install-initcpio

Add `apfs` to `HOOKS` in `/etc/mkinitcpio.conf` (after `block`, alongside
`filesystems`; works with both the `systemd` and `udev` hooks) and rebuild the
initramfs. On the kernel command line, pass `rootfstype=apfs` and the APFS mount
options in `rootflags=`:

    root=/dev/nvme0n1p2 rootfstype=apfs rw rootflags=volume=1,experiment

List the same root entry in `/etc/fstab` (for example `rw,experiment,volume=1`)
so `systemd-remount-fs` and shutdown read-only remounts succeed through
`mount.apfs`.

For a FileVault-encrypted root volume, `mount.apfs` prompts for the passphrase
through `systemd-ask-password` when using the `systemd` hook, or on the boot
console when using the `udev` hook (which also accepts `apfs_keyfile=<path>`
for a keyfile bundled in the initramfs via `FILES=()`).

## What it has been made to do

A Linux root filesystem, unpacked onto an APFS volume through this driver and
then lived in: device nodes, setuid bits, capabilities, POSIX access control
lists, hard links, symbolic links; `chroot` into it, install packages with a
package manager, compile a program and run it. That is
`harness/linux/kmod-rootfs.sh`, and it ends by asking `fsck_apfs` whether the
volume is still a volume.

Sixty-three separate write checks besides — every operation the driver has,
including eight writers at once — each judged the same three ways.

Reading matches macOS byte for byte on thirteen images: every column of
`stat`, the contents, and every extended attribute with a digest of its value.

## What it will not do

**Encrypted volumes need Apple SEP and ANS support.** On Apple silicon with the
Aurora SEP and NVMe changes, FileVault and Data Protection volumes are accessible through the hardware key path. Writable mounts also require a supported volume feature set. Other machines return `ENOKEY` rather than handling plaintext
keys in software.

**Snapshots and sealed volumes.** The kernel module reads the live filesystem of
a volume with snapshots read-only. Unencrypted SHA-256 sealed System volumes
support verified read-only mounts when the seal is intact, and unverified
read-only mounts (with a warning in the kernel log naming what is and is not
verified) when macOS has marked the seal broken (`APFS_SEAL_BROKEN`, such as
when a staged update has modified the live System volume). Pass
`-o ro,seal_sha256=<digest>` (in FUSE and `apfuse cat`) to require an intact
sealed catalog root; a broken seal is refused. Add `snapshot=<name>` to read a
named snapshot (including the intact booted System snapshot). Use
`apfuse snapshot list --volume=N <device>` to list the snapshot names.

**Formatting.** The repository does not ship a formatter.

**Reflinks.** The module supports `cp --reflink=always` and aligned range
clones on unencrypted, uncompressed regular files. Whole-file cloning shares
the source stream. Independent writes preserve shared siblings, including
through writable mappings. Encrypted and compressed reflinks return
`EOPNOTSUPP`.

**Extended attributes.** Regular large attributes and resource forks use
separate data streams. New streamed xattrs on multi-key encrypted volumes
return `EOPNOTSUPP`.

## If something goes wrong

The driver refuses rather than guesses: a structure it does not recognise, a
checksum that does not match, a feature it does not know. What that looks like
is a mount that fails or an operation that returns an error, with a line in
`dmesg` beginning `apfs:`.

A volume it has written can always be checked from macOS:

    sudo fsck_apfs -n /dev/rdiskNsM

That is the same judge the test suite uses, and it is the one that matters.
Nothing here treats an `fsck_apfs` warning as acceptable.
