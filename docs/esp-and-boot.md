# Booting Linux from an APFS volume, and what happens to the ESP

`asahi.md` establishes the goal: a Linux root that is an APFS volume in the
container macOS is already using, sharing its free space, with nothing shrunk.
It leaves the bootloader as an open question. This is that question.

## The ESP is not a thing the Mac needs

An Apple silicon Mac has no EFI System Partition. Here is a fresh macOS 27.0
install on j414s, the machine this targets:

```
/dev/disk0 (internal, physical, 500.3 GB)
  disk0s1   Apple_APFS_ISC        524.3 MB    iSCPreboot   (LocalPolicy lives here)
  disk0s2   Apple_APFS            494.4 GB    container disk3
  disk0s3   Apple_APFS_Recovery     5.4 GB    recoveryOS

container disk3:  37.6 GB used, 456.7 GB unallocated (92.4% free)
  disk3s1  Macintosh HD  (System, sealed, FileVault unlocked)
  disk3s2  Preboot       (10.8 GB)
  disk3s3  Recovery
  disk3s5  Data
  disk3s6  VM
```

Three partitions, every one of them APFS-family. No FAT32, no `EF00`, no ESP.
There is no UEFI in Apple's boot chain at all.

So the "EFI - ASAHI" partition in a normal Asahi install is not there to satisfy
the Mac. It is there to satisfy *Asahi's own bootloader*: m1n1's chainloader
speaks FAT32, and U-Boot speaks FAT and ext4, so FAT32 is where the pieces that
change often — stage2, kernel, initramfs, DTB — get kept.

**The ESP is a convention of the bootloader, not a requirement of the machine.**
That is the whole answer. It can be deleted, and what replaces it is a
bootloader that can read APFS.

## How the machine actually boots

1. SecureROM authenticates and loads LLB (iBoot1) from NOR flash.
2. LLB reads the selected volume group's LocalPolicy from the iSCPreboot volume
   in the iBoot System Container. LLB verifies the policy and the selected iBoot2
   in the OS container's Preboot volume.
3. iBoot2 loads the OS-paired firmware and boot object for that group.
4. The boot object is a Mach-O. Under **Permissive Security** it can be an
   arbitrary one — which is precisely what Asahi does: the boot object is
   **m1n1 stage1**.
5. Stage1 is then free to do anything. Today it reads
   `chainload=<PartUUID>;<path>` from its own payload, finds that GPT partition
   over NVMe, mounts it FAT32, and jumps into what it finds.

Two consequences matter here. Boot policy is **per volume group**, so a
Permissive group can sit beside a Full Security macOS without weakening it. And
step 5 is *our code* — the only reason it wants a FAT partition is that
`rust/src/chainload.rs` uses the `fatfs` crate.

## Updating Apple firmware from Linux

On a running 14-inch M2 Pro (`apple,j414s`, T6020), the Linux device tree
reported the following values under `/proc/device-tree/chosen/`. These describe
the boot that produced the device tree. They do not establish which update a
particular Linux kernel can boot.

| Boot component | Version property | Loader property |
| --- | --- | --- |
| System | `asahi,system-fw-version` = 27.0 | `asahi,iboot1-version` = mBoot-20457.1.29 |
| Selected OS | `asahi,os-fw-version` = 13.5 | `asahi,iboot2-version` = iBoot-8422.141.2 |

**Selecting IPSW files.** Two locally available Apple BuildManifests, 27.0
(`26A428`) and 27.2.1 (`26B131`), give the same instructive result. Filter
`BuildIdentities` by device class `j414sap`, board `0x04`, and chip `0x6020`,
then inspect the `Info.Variant` and `Manifest` of each match. The
`macOS Customer` identity used by the Asahi stub installer contains 37 entries,
including iBoot2, AOP firmware, and the paired BaseSystem. Both full restore
identities contain 82 entries, including LLB. Even the `macOS Customer` stub
identity uses the IPSW label `RestoreBehavior=Erase`. That label describes the
identity and gives no instruction to erase a target. Selecting the first
board match would conflate two different operations.
[Asahi identity selection and stub layout](https://github.com/AsahiLinux/asahi-installer/blob/dffbb38ef0c00c0431c609ecd8a00f42deb5b24c/src/stub.py)

**Version compatibility.** A Linux updater for this project should reject a
stub newer than the installed system firmware and report unknown combinations.
Even a matching product version only passes that first check. Asahi's installer
also compares the release's minimum iBoot, SFR and host macOS versions, checks
the chip and device, and filters for the target OS's supported firmware.
The host macOS check is a prerequisite for Asahi's installer. The Linux
kernel and device-specific drivers separately need support for the chosen
coprocessor firmware ABI. For example, 27.2.1 has a matching device identity
but exceeds this machine's reported 27.0. The 27.0 manifest establishes board
coverage only.
[Installer selection logic](https://github.com/AsahiLinux/asahi-installer/blob/dffbb38ef0c00c0431c609ecd8a00f42deb5b24c/src/main.py)
· [Asahi firmware compatibility](https://asahilinux.org/docs/platform/quirks/)

**Offline iBoot2 preparation.** For the M2 Pro (`j414sap`), the public
13.5 IPSW's iBoot IM4P and its
`Firmware/Manifests/restore/macOS Customer/apticket.j414sap.im4m` reproduce
the installed **843,626-byte iBoot.img4 byte for byte**. The DER sequence
contains the `IMG4` tag, the original IM4P, and the IM4M wrapped in
context-specific tag 0. This comparison used a read-only view of the selected
stub's Preboot volume. Both 27.x builds separately name an AEA-wrapped
BaseSystem, so preparing the paired recovery also needs the matching usable
image. [Apple 13.5 IPSW](https://updates.cdn-apple.com/2023SummerFCS/fullrestores/032-69606/D3E05CDF-E105-434C-A4A1-4E3DC7668DD0/UniversalMac_13.5_22G74_Restore.ipsw)

The same checks passed for the `macOS Customer` tickets of both `j414sap`
and `j773gap` in 27.0 and 27.2.1. In all five tickets, the signer certificate
verified under **Apple X86 Secure Boot Root CA - G1** (root SHA-256
`ef4e4b368694cce627aeccdb55486e4f9603e52492377da80aae9011e96bcff6`).
The leaf verified the RSA/SHA-384 signature on the DER manifest body.
The `ibot/DGST` measurement matched SHA-384 of the entire IM4P and the
iBoot digest in the board's BuildIdentity. The signed manifest properties
specified the board and chip and omitted ECID and BNCH. “X86” names the
certificate authority in this global signing chain. The M2 Pro ticket
specifies the T6020 chip. [Root certificate bytes](https://github.com/acidanthera/OpenCorePkg/blob/ebea824880706ac9faa8ee45604245de62be658b/Library/OcAppleKeysLib/OcAppleKeysLib.c)
· [Apple 27.0 IPSW](https://updates.cdn-apple.com/2026FallFCS/afcfc88e-bbe6-44bf-a5da-07c56eebc06c/UniversalMac_27.0_26A428_Restore.ipsw)
· [Apple 27.2.1 IPSW](https://updates.cdn-apple.com/2026FallFCS/c202a724-db7e-4d56-917b-110aa0226507/UniversalMac_27.2.1_26B131_Restore.ipsw)

**Authorizing a new build.** The selected M2 Pro volume group's LocalPolicy
had both `smb0` and `smb1` set. Its `nsih` exactly matched SHA-384 of the
13.5 IPSW IM4M. The board-matched 27.0 ticket verified under the same CA but
had a different manifest hash. Preboot even contained a second iBoot.img4
with the same IM4P and a different IM4M. Only the first matched the policy.
Apple documents LLB checking this hash and names 1TR, recoveryOS and macOS
as environments that can update it. Offline preparation of the globally
signed object is demonstrated. Activation of a different manifest with the
existing policy would fail the documented hash comparison. The Secure Enclave
holds the key that signs an updated LocalPolicy. Apple describes separate
online, device-specific authorization for its personalized Full Security path.
Apple's published `bless` implementation delegates making a
volume bootable to the Bootability framework. Asahi uses authenticated recovery
tools when initially configuring the custom boot object. Which authorized
environment can activate an update to an **existing** Linux stub still needs
verification.
[Apple boot chain](https://support.apple.com/guide/security/secac71d5623/web)
· [LocalPolicy fields](https://support.apple.com/guide/security/secc745a0845/web)
· [Apple update authorization](https://support.apple.com/guide/security/secf683e0b36/web)
· [Apple bless source](https://github.com/apple-oss-distributions/bless/blob/87117e9ad2d7d44f7e3e004e1fe7e553cf9be1ae/bootability.m)
· [Asahi recovery step](https://github.com/AsahiLinux/asahi-installer/blob/dffbb38ef0c00c0431c609ecd8a00f42deb5b24c/src/step2/step2.sh)

**System Firmware and Recovery (SFR).** A whole-NVMe image covers the iBoot
System Container and System Recovery. iSCPreboot's `SFR/current` and
`SFR/fallback` expose version and ticket metadata. LLB itself resides in NOR,
and some peripheral firmware resides in separate flash. A successful APFS
checkpoint cannot make an update across those devices atomic. The exact order
macOS uses to stage, authorize, activate, and recover an interrupted update
on this board remains unverified. Comparing an authorized macOS update's logs
and before/after artifacts on a separate test Mac would distinguish the APFS
preparation from the firmware updater's work. The documented DFU revive is a
separate, externally hosted recovery path.
[Asahi storage and boot flow](https://asahilinux.org/docs/platform/introduction/)
· [iSCPreboot layout](https://asahilinux.org/docs/platform/stock-partition-layout/)
· [Apple firmware recovery](https://support.apple.com/en-us/108900)

## Target layout: nothing new on the partition table

```
disk0s1  iSCPreboot           unchanged  + one LocalPolicy for the stub group
disk0s2  container disk3      UNSHRUNK
         ├─ Macintosh HD + Data + Preboot + Recovery + VM   (macOS, untouched)
         ├─ AuroraStub  (System+Data group)  ~3-15 GB
         │     └─ its Preboot entry holds m1n1 stage1 as the boot object
         └─ AuroraRoot  (case-sensitive, unencrypted, no fixed size)
               └─ the ALARM root, /boot included
disk0s3  recoveryOS           unchanged
```

Both OSes draw from one 456.7 GB pool. Neither has a size. Adding the volumes is
`diskutil apfs addVolume`, which is what macOS does to itself — exactly the
"two macOS installs" shape.

Because full macOS stays on the machine, the stub does **not** carry firmware
responsibility the way a standard Asahi stub does; macOS keeps applying firmware
updates itself. The stub's only job is to own a boot policy and hold a boot
object. That makes this simpler than a normal Asahi install, not harder.

## Three ways to do it

### Option C — everything in the boot object (works today, no new code)

Bake m1n1 + DTB + kernel + initramfs into the stage1 Mach-O, the way
`boot.bin` already concatenates m1n1 + DTBs + gzipped U-Boot, and bless that as
the boot object. No partitions, no filesystem reading, nothing new to write.

The cost is that every kernel or initramfs change needs a recoveryOS
`kmutil configure-boot` re-bless. Unusable as a development loop.

**Keep it anyway, as a rescue path.** A second stub group holding a frozen
Option-C boot object cannot be broken by a bad stage2 or a bad kernel, and it
is the difference between a mistake costing a reboot and costing a DFU restore.

### Option B — one small FAT32 partition (the interim, de-risked)

Carve ~512 MB of the container's free space into a FAT32 partition and use the
chainloader that already exists. This *is* a shrink, but of 512 MB out of
494 GB, once, and it puts no ceiling on the Linux root — the root is still an
APFS volume sharing the whole pool.

m1n1 needs **zero new code**. Only the root filesystem needs APFS, and that is
the kernel module's job, not the bootloader's. This is what makes it possible to
boot ALARM-on-APFS before an APFS bootloader exists, which is why it should be
the first milestone rather than the last.

### Option A — no ESP at all (the goal)

Teach m1n1 stage1 to read APFS, and the FAT partition disappears.

This is a smaller job than it sounds, because both halves already exist:

- m1n1's Rust side is already `no_std` + `alloc`, and already has `gpt.rs` and
  `nvme.rs`. It reads GPT partitions and talks to the NVMe controller today.
  `chainload.rs` is 2.5 KB of glue over the `fatfs` crate.
- `apfuse-core` compiles clean, today, for exactly m1n1's target:

  ```
  cargo build -p apfuse-core --no-default-features \
        --target aarch64-unknown-none-softfloat     # Finished, 1.12s
  ```

`apfuse-fs` does **not** yet, and it is worth knowing why, because the reason is
cheap to remove:

```
error[E0425]: cannot find type `Vec` in this scope
  --> crates/apfuse-crypto/src/kdf.rs:63
warning: enabling the `neon` target feature on the current target is unsound
  --> crates/apfuse-crypto/src/sha256.rs:154   #[target_feature(enable = "sha2")]
```

Both failures are in **`apfuse-crypto`**, which `apfuse-fs` depends on
unconditionally — and which a bootloader reader does not need at all. The volume
stage1 reads is unencrypted and unsealed by construction, and APFS block
integrity is Fletcher64, which lives in `apfuse-core` and is already clean.
Crypto is only for keybags and sealed volumes' hashed trees.

The coupling is shallow: 14 references, confined to `apfuse-fs/src/keybag.rs`
and `apfuse-fs/src/container.rs`. So the work is:

1. gate `apfuse-crypto` behind an `encryption` feature in `apfuse-fs`, so a
   read-only bare-metal build can drop it entirely — this alone should make
   `apfuse-fs` build for `aarch64-unknown-none-softfloat`;
2. if crypto is ever wanted no_std anyway, add `use alloc::vec::Vec` in
   `kdf.rs` and stop enabling `sha2`/NEON on a softfloat target (currently a
   future-incompatibility warning, a hard error in a later rustc).

And the reader only has to *read*: find the latest valid checkpoint superblock,
walk the object map, walk one directory path, follow extents. None of the
allocator, space manager, free queues or transaction machinery that dominates
the write path is involved.

The chainload spec grows a volume selector:

```
chainload=<PartUUID of disk0s2>;<volume UUID or name>;/boot/m1n1/stage2.bin
```

Constraints this imposes on the Linux volume: it must be **unencrypted** (stage1
has no key material and no way to prompt), and it must not be sealed. Both are
things we control at creation.

### Recommended order

**B first** — get a booting, iterable ALARM-on-APFS install with no new
bootloader code. **C alongside it** — as the frozen rescue group. **A last** —
delete the partition once the APFS reader is proven, which is a bootloader
change that cannot lose data because the rootfs never moves.

## The load-bearing assumption, and what the installer source says about it

Everything above rests on one claim:

> A second **bootable volume group** can be created inside the *existing*
> container, and given its own Permissive Security boot policy, without
> disturbing the macOS group's Full Security policy.

Asahi's installer makes a **new partition** for its stub
(`main.py:401`, `addPartition(..., STUB_SIZE)`), which is what forces the shrink.
But reading how it then builds the stub, `src/stub.py:prepare_volume()`, the
container is a *parameter*, not a constant:

```python
ctref = self.part.container["ContainerReference"]
...
if not by_role.get(("Data",),    None): self.dutil.addVolume(ctref, label, role="D")
if not by_role.get(("System",),  None): self.dutil.addVolume(ctref, label, role="S",
                                                             groupWith=data_volume)
if not by_role.get(("Preboot",), None): self.dutil.addVolume(ctref, "Preboot",  role="B")
if not by_role.get(("Recovery",),None): self.dutil.addVolume(ctref, "Recovery", role="R")
```

Three things follow, and they are better news than expected:

- The volume group is assembled out of ordinary `diskutil apfs addVolume` calls
  with roles and `groupWith`. Nothing here is specific to a fresh container.
- Every call is already guarded by *"only if the container does not have one"*.
  The macOS container has a Preboot and a Recovery **already**, so pointed at
  `disk3` those two calls simply do not fire, and the group would share the
  container's existing Preboot exactly as two macOS installs do.
- So a new partition is what the installer *does*, not something the mechanism
  requires.

**The obstacle is an assertion, not the platform.** `stub.py:check_volume()`
does:

```python
os = self.osinfo.collect_part(self.part)
if len(os) != 1:
    raise Exception("Container is not ready for OS install")
```

It expects exactly one OS in the target container. `disk3` already holds macOS,
so ours would be the second and this guard trips. That is an installer-side
sanity check written for the fresh-partition flow, and relaxing it is a
one-line change — but it is a check somebody wrote deliberately, so understand
why before removing it.

This is still **not proven**, only made plausible by the source. Cheap
experiments, in order, none destructive:

1. `diskutil apfs addVolume disk3 APFS TestVol` — confirm a volume can be added
   to the live container at all, then delete it. Two minutes.
2. Install macOS itself to a new volume in `disk3`, letting the real installer
   build the group, its Preboot entry and its LocalPolicy. This is the honest
   proof that two bootable groups coexist in one container. ~15 GB, reversible
   by deleting the volume group.
3. `bputil -d -v <vgid>` on both groups — confirm the policies are independent,
   and that lowering ours to Permissive leaves macOS at Full Security.
4. `kmutil configure-boot -c stage1.macho -v <stub volume>` from recoveryOS, and
   see whether m1n1 comes up.

If (2) or (3) fails, the fallback is one additional partition for a stub
container — a few GB, still no meaningful shrink, and the Linux root still lives
in the macOS container untouched. **The goal survives either way**; only the
stub's address changes.

## Linux root filesystem status

The module can be loaded from an initramfs before mounting the real root.
On AArch64 QEMU, PID 1 ran from an Apple-formatted, case-sensitive APFS
volume after `switch_root`. It wrote two files whose names differed only in
case. A second guest booted from the same image with its virtual disk set
read-only and verified both contents and distinct inode numbers.
[Root handoff test](../harness/linux/qemu-root-handoff.sh)

Case-sensitive APFS supports both plain directory keys and hashed keys with
Unicode normalization. Both Linux frontends also recover open files parked in
the private directory after unlink. The independent Linux `apfsck` can check
test images. The module can mount named snapshots read-only. Writable kernel
mounts require a supported volume without snapshots.
[Directory keys, orphan recovery and snapshot support](kmod.md)

Booting a distribution on the physical Mac still needs validation of the
Apple boot chain and early storage discovery. An encrypted root additionally
needs the SEP and ANS interfaces and the gigalocker extent map before the
root mount. The QEMU test uses an unencrypted virtual disk.

## Constraints worth writing down now

- **Free space is genuinely shared.** Linux filling the container starves
  macOS and the reverse. That is the point of the design, but if it matters,
  APFS volumes take a reserve or a quota at creation.
- **`Erase All Content and Settings` erases the container**, Linux included.
- **macOS updates** rewrite their own group's Preboot, which should not touch
  ours — but major updates have been observed to reset boot policy. Re-verify
  the stub's policy after every macOS update, and expect to occasionally
  re-bless.
- **A bad stage1 needs recoveryOS**, which needs physical access. This is the
  single most expensive mistake available, and the reason the frozen rescue
  group earns its few gigabytes.
- **Kernel and DTB provenance.** On the existing Asahi install the DTB came from
  inside `boot.bin`, so a DTS change did nothing until `boot.bin` was rebuilt.
  Booting the kernel directly from m1n1 makes the DTB an explicit file instead,
  which removes that trap — worth keeping that way.

## Milestones

1. APFS root boots in QEMU, module built in, no FUSE. *(no Mac involved)*
2. Asahi installer's stub-creation path read; experiments 1–3 above run on the
   live container.
3. Stub group + m1n1 stage1 blessed; Option C boot object reaches a shell.
4. Option B: FAT partition, iterable stage2, ALARM userland on an APFS root.
5. Frozen rescue group.
6. Option A: APFS reader in stage1, FAT partition deleted.
