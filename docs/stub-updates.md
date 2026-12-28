# Updating the macOS stub from Linux

An Asahi or Aurora install keeps a small macOS "stub" in its own APFS
container: a System, Data, Preboot and Recovery volume that exist so the Mac's
boot chain has something to start. The stub holds Stage 1 (m1n1 or aura, in
`Finish Installation.app`) and the macOS firmware the stub boots with (the
"OS firmware" Linux reports as `asahi,os-fw-version`). `aurora-stub` changes both from Linux, as far as Linux can, and can also create
a new stub container from nothing ([docs/stub-creation.md](stub-creation.md)).

Updating Stage 2 (`m1n1/boot.bin` on the ESP) needs none of this. It is a FAT
file, and it stays the normal way to update the boot loader. Stage 1 only has
to change for a new chip, a new iBoot handoff, or a different chainload
target.

## What needs recoveryOS, and why

What the stub may boot is decided by its LocalPolicy, a file in the
iSCPreboot partition that the Secure Enclave signs. It names the firmware by
hash (`nsih`, the hash of the firmware's ticket) and the custom Stage 1 by
hash (`coih`, the hash of the manifest that binds `boot.bin`). Changing
either byte means a new signature. Linux holds no key for it, and Apple lets
the custom-object hash change only in One True recoveryOS (1TR), through
`kmutil configure-boot`. On this M2 Pro the chain was checked byte for byte:
the policy's `coih` is the hash of the fuOS manifest, that manifest's digest
is the hash of the IM4P wrapping `boot.bin`, and the enrolled object's
payload is `boot.bin` exactly.

So Linux can stage files and arm the stub's Finish Installation app; it
cannot make the Mac accept them. Accepting them takes one long-press boot,
where the installer's `step2.sh` runs `bputil` and `kmutil` and asks for macOS
administrator credentials twice. A firmware change also needs macOS once,
before that, to personalize the new firmware for this Mac.

## Safety rules the tool keeps

- Without `--commit`, every command prints the exact operations it would
  carry out and writes nothing. With it, the device is opened exclusively
  (`O_EXCL`), so a kernel mount or another writer makes it fail.
- A writing command needs `--device` naming the stub's partition (never a
  whole disk) and `--container-uuid`, which must match the container on it.
- It writes only the stub's System, Preboot and Recovery volumes, and refuses
  any that is sealed, encrypted or has snapshots. It never writes the Data
  volume, iSCPreboot, the `boot/` directories in Preboot and Recovery, or
  `boot/active`; Apple's tools own those. iSCPreboot is only read.
- New files are written beside the old ones (`.next`), and the switch is a set
  of renames. Each step is one APFS transaction on one volume, so a crash
  leaves the volume as it was before the step or after it. After each commit
  the container is mounted again and everything the step wrote is read back
  and compared, and the allocation maps are checked.
- Every step is recorded in a journal outside the stub
  (`/var/lib/aurora-stub/<container uuid>.journal` by default), written before
  the commit and marked after it reads back. A step interrupted mid-commit is
  settled on the next `--commit` run by looking at the volume. `rollback`
  undoes the recorded steps exactly, newest first.

## Inspecting

```sh
sudo aurora-stub inspect --device /dev/nvme0n1p3 --isc /dev/nvme0n1p1
```

This prints the container UUID (to pass as `--container-uuid`), the volumes,
the state (installed, armed, incomplete or inconsistent), `boot.bin` with its
m1n1 version and variables, the Restore bundle's release and ticket, every
boot directory checked against its ticket, the enrolled Stage 1 checked
against its manifest and against `boot.bin`, the LocalPolicy's `nsih` and
`coih` checked against all of those, the firmware the running system booted,
and any update in progress. On this machine it reports an installed stub on
macOS 13.5 (22G74) firmware with every check passing.

For an armed stub, inspection checks the app named by the recovery marker.
Its Info.plist must name a nonempty executable in Contents/MacOS.
Finish Installation also needs a nonempty `step2.sh` and `boot.bin`.
If this check fails, `inspect` reports the problem, finishes the boot and
policy report and exits with an error on a partition. Image rehearsals show
the same diagnostic and allow incomplete bundles. Inspection never runs the
app or verifies that Startup Options can display it.

### Reading the boot firmware map

`aurora-stub sysfw status --adt <saved-adt>` reads the supplied Apple Device
Tree without probing live ANS namespaces. For SPI NOR, the firmware count and
total bytes describe the regions in the tree. Gaps do not contribute to the
total. The count cannot identify an active slot or establish how many complete
boot copies exist.

The report marks each available factory data and NVRAM map as disjoint after
checking all ranges together. A missing or empty map remains unchecked.
Overlapping, malformed or conflicting firmware maps make storage discovery
unreadable. The firmware version verdict remains separate. Linux can expose
factory data inside a partition named `firmware`. Never use the partition
label or its size as a firmware update boundary.

## Staging a new Stage 1

1. Check the plan, then write it:

   ```sh
   sudo aurora-stub stage-stage1 --device /dev/nvme0n1p3 --container-uuid <uuid> \
       --object m1n1.bin
   sudo aurora-stub stage-stage1 ... --object m1n1.bin --commit
   ```

   A plain `m1n1.bin` (ending at its `STACKBOT` marker) gets this install's
   variables appended, as the installer does, and is padded to 16 KiB pages.
   An object that already carries variables must carry exactly this install's.
   The Stage 2 the variables chainload must exist on the mounted ESP (or pass
   `--esp <dir>`). The result is written as `boot.bin.next`; nothing else
   changes. `--format macho` takes an aura Mach-O object as it is;
   `--step2 <template>` writes a new `step2.sh.next`, and the tool refuses a
   format that `step2.sh` would enroll with the wrong `kmutil` flags.

2. Arm Finish Installation:

   ```sh
   sudo aurora-stub arm-finish --device /dev/nvme0n1p3 --container-uuid <uuid> --commit
   ```

   In one transaction this renames `boot.bin` to `boot.bin.prev-<hash>`,
   `boot.bin.next` to `boot.bin`, `SystemVersion.plist` to
   `SystemVersion-disabled.plist` and `IAPhysicalMedia-disabled.plist` to
   `.IAPhysicalMedia`. A normal (short-press) boot still starts Linux with the
   old Stage 1.

3. At the Mac: shut down and wait 25 seconds; press and hold the power button
   until "Loading startup options…" appears; choose the stub's volume; in the
   Terminal window press Enter and give macOS administrator credentials for
   `bputil`, then for `kmutil`. The Mac restarts into the new Stage 1. If the
   stub was not the default startup disk, `step2.sh` sets it and asks for one
   more long-press boot.

4. Back in Linux, `inspect` should show the enrolled Stage 1 equal to
   `boot.bin`. `update-firmware --finalize` (below) then checks the policy and
   removes `boot.bin.prev-*`.

## Updating the OS firmware

The target must be no newer than the system firmware macOS installed (27.0
here), and the kernel's drivers must speak it: the Asahi GPU driver has
interfaces for 12.3 and 13.5 only, so this machine cannot move to a 27.x OS
firmware until the kernel can. The tool refuses both, and refuses unless at
least 1 GiB stays free in the stub container.

An installer that knows the required release can run `check-firmware`
before growing the container or disarming Finish Installation. Supply
`--device`, `--isc`, `--ipsw`, `--firmware <version>` and `--build <build>`.
Pass the same `--basesystem` override if staging will use one. This read-only
check selects the board identity and checks the restore plan and firmware
requirements. It skips personalization, space checks and staging.

Pass the same version and build to `update-firmware --dry-run` and
`update-firmware --stage` so each operation checks the selected manifest
again. Release matching does not verify the contents of a separate disk
image or replace hardware qualification. Finalization takes neither option.

1. Dry run, reading only what it needs from the IPSW (a file, or an https
   URL read with range requests through `curl`):

   ```sh
   sudo aurora-stub update-firmware --dry-run --device /dev/nvme0n1p3 \
       --isc /dev/nvme0n1p1 --ipsw <UniversalMac_..._Restore.ipsw or URL>
   ```

   It picks this Mac's "macOS Customer" identity, checks every firmware member
   against the release's global ticket (board, chip, no ECID, and a SHA-384
   per member), prints the new `nsih` and the space needed, and lists every
   operation.

2. Stage it: the same with `--stage --container-uuid <uuid> --commit`. In
   order, one transaction each: write `<vgid>/Restore.next` in Preboot; write
   `arm64eBaseSystem.dmg.next` in Recovery when the build changes (from the
   IPSW, or `--basesystem <decrypted.dmg>` when the IPSW's BaseSystem is
   encrypted); write `.next` copies of `SystemVersion.plist`,
   `PlatformSupport.plist` and `bootcaches.plist` on System; swap the Restore
   bundle (`Restore` becomes `Restore.prev-<build>`); swap the BaseSystem; and
   arm, swapping in the metadata. Linux still boots as before.

3. Personalize the new firmware for this Mac, with network access.

   Firmware personalization and policy authorization are still separate from
   Linux staging. Startup Options ("Options") opens the paired 1TR of the
   default startup volume only. A one-shot (`bless --nextonly`) or a picker
   selection of a stub that is not the default opens the default group's
   recovery instead, which reports the stub as Not Paired (seen on a J616s,
   2026-12-07). So: if the stub is the default, hold the power button and
   choose Options. If it is not, the owner-run enrol runner makes it the
   temporary default with a fallback armed (the old default stays bootable),
   the owner holds the power button and chooses Options, and the runner
   restores the previous default on success or failure. Refresh the owner files with `owner-sync` from the
   current macOS Preboot before enrolment. Run `bputil -nc` and `kmutil` in
   that same visit, with no reboot between them.

4. Complete Finish Installation in that paired 1TR, using the existing Stage 1
   on disk. Verify that the object supports the incoming firmware; retain its
   full padding and variables. Avoid repeated downloads into the recoveryOS
   RAM disk.

5. Back in Linux:

   ```sh
   sudo aurora-stub update-firmware --finalize --device /dev/nvme0n1p3 \
       --container-uuid <uuid> --isc /dev/nvme0n1p1 --commit
   ```

   It checks that Preboot and Recovery now boot the staged release's global
   ticket or its ECID-personalized sibling, that every
   object in the new boot directories is signed by it, that both policies name
   it, that the enrolled Stage 1 is `boot.bin` and matches the policy's `coih`,
   and that the running system reports the new OS firmware. Then it removes
   the `.prev-*` copies and closes the journal. Regenerate the ESP's `vendorfw`
   afterwards with the distribution's firmware tool.

## When a step fails

| What happened | State | What to do |
| --- | --- | --- |
| A command refused | nothing written by that step | read the reason; nothing to undo |
| Interrupted during a commit (crash, power loss) | the volume is before or after that step | run the same command again with `--commit`; the journal settles the step first |
| Staged or armed, and you changed your mind | Linux boots as before | `disarm` undoes the arming; `rollback --commit` undoes everything recorded |
| `bputil` or `kmutil` failed in 1TR | Finish Installation stays armed | long-press boot again; `step2.sh` retries |
| After `bless`, before Finish Installation completes | the stub boots only into Finish Installation; macOS is unaffected | complete the long-press boot; `rollback` refuses, since the policy no longer names the old firmware |
| Finish Installation done but `--finalize` refuses | the stub boots what the policy names | `inspect` shows which check failed; the old generation is still on disk |
| The stub container is damaged | Linux does not boot; macOS, iSCPreboot and system firmware are untouched | boot macOS and restore the partition from an image (`dd` of it, taken first), or reinstall the stub |

Take an image of the stub partition before the first real run:
`sudo dd if=/dev/nvme0n1p3 of=<elsewhere>/stub.img bs=4M status=progress`.

## What has been verified, and what has not

Verified, on images of this machine's stub and iSCPreboot partitions (never
on the disk itself) with `harness/linux/aurora-stub.sh`:

- `inspect` reproduces every hash of the trust chain above, and checks all 19
  objects of each of the four boot directories against their tickets.
- Stage 1: stage, arm, disarm and rollback, after which every file had its
  old content, mode and owner (Recovery's compressed BaseSystem compared by
  size). The writer killed, or its write failed, at every
  device write of the staging and the arming commits: each time the stub read
  as exactly the state before or after, and the next run settled the journal.
- Firmware: restaging 13.5 (22G74) from Apple's own IPSW, read over HTTPS,
  produced a Restore bundle byte-identical to the installer's, including its
  reduced `BuildManifest.plist`, except the personalized ticket that `bless`
  adds; the staged `SystemVersion.plist` is identical too. A new build with
  its BaseSystem staged and rolled back. A tampered member, a personalized
  ticket, a release the kernel does not support, one newer than the system
  firmware, a wrong container UUID, a stub with both markers present, a
  `step2.sh` for another volume group, and a full container all refused with
  nothing written. On a partition of a loop device, the whole disk and a
  device held by another exclusive writer were refused.
- `--finalize` after an emulation of what Finish Installation leaves (a new
  fuOS manifest and enrolled object for `boot.bin`, the policy's `coih`
  changed to match, the markers put back), for a Stage 1 update and for a
  firmware restage: the checks passed, the `.prev-*` copies were removed and
  the journal closed. `rollback` refused once the emulated policy changed.
- After every scenario, the System, Preboot and Recovery volumes passed
  apfsprogs' `apfsck -w` (relaxed only for the hardware-wrapped keybag, the
  encrypted Data volume and LZFSE content it cannot read; see
  `harness/linux/apfsck-stub.py`) and the writer's allocation check.

Not verified, because each needs a real boot or macOS:

- That recoveryOS offers and runs a Finish Installation armed by Linux, and
  that `kmutil` enrolls a Stage 1 staged by Linux. The same renames and file
  are what `rearm-finish-installation.sh` makes from macOS.
- That `bless --setBoot` from macOS accepts a stub that is already armed and
  builds the new boot directories from a Restore bundle Linux staged; that
  `bputil` then keeps or changes `coih`; and that the paired recoveryOS boots
  a BaseSystem Linux wrote (uncompressed, because the writer does not write
  LZFSE). Try a firmware update on a secondary Mac first.
- `--finalize` on what `bputil` and `kmutil` really write; the emulation makes
  no signatures, and the tool checks none.

Not done by the tool:

- It does not check the tickets' certificate chain to Apple's root; the
  boot chain does that, and the tickets come from Apple's IPSW. A BaseSystem is
  checked only for its UDIF trailer, not against the release's
  `base_system_root_hash`.
- Preboot and System change in separate transactions (the writer commits one
  volume at a time), ordered so the System flip comes last; a crash between
  them leaves a journaled, consistent intermediate state that `rollback`
  undoes.
- A 27.x update of this 2.5 GB stub would not fit: its BaseSystem is about
  1.8 GB uncompressed beside the old one, and the tool refuses rather than
  delete the old one first.

## In-place upgrade recipe audit

`update-firmware --dry-run` checks the same marker, journal and occupied-path
preconditions as staging and prints the seven-rule audit before its operation
list. A firmware update preserves the current Stage 1: if `boot.bin.next` or
`step2.sh.next` exists, finish or roll back that separate update first. State
inspection accepts existing padded objects up to the boot-object reader's
256 MiB bound, including their full padding and variables.

| Rule | What the firmware update does | Remaining prerequisite |
| --- | --- | --- |
| Keep the group | Retains container, volume and group UUIDs; never writes Data | An existing valid group and its live encrypted Data key record |
| Awaiting install | Activates `.IAPhysicalMedia`, disables `SystemVersion.plist` in the final transaction | The paired 1TR enrol runner completes the install |
| Startup selection | Performs no startup-default write; says Options opens only the default volume's 1TR | A non-default stub goes through the enrol runner's temporary default, with a fallback armed and the previous default restored |
| Owner files | Reports presence and preserves `Preboot/<group>/var/db` | `owner-sync` checks freshness against current macOS Preboot (separate owner-sync work) |
| Ticket layout | Writes the new global ticket; preserves the previous bundle, including ECID tickets, for rollback | Ticket-layout validation is separate; personalization must create the new release's ECID sibling |
| Padded Stage 1 | Keeps the existing file and script byte for byte, including padding, variables and ESP target | Verify that existing Stage 1 supports the incoming firmware; an upgrade does not create a new Stage 1 |
| Identity and enrolment | Addresses the opened container/group by UUID; describes one uninterrupted bputil/kmutil visit | The enrol runner must resolve mounted volumes by UUID |

A complete operation list is a dry-run result, not proof of a bootable upgrade.
The system-firmware, kernel-support and free-space checks remain active.
27.2 staging is still refused by the existing kernel-support list; the updater
needs a board-specific support qualification before admitting it. For an
AEA-encrypted BaseSystem, pass the matching decrypted UDIF with `--basesystem`;
the tool does not decode AEA or authenticate that override against the release's
root hash. It also still requires firmware personalization outside this update
command. These are explicit gaps in an entirely Linux-driven upgrade, not steps
that a dry run has completed.

Synthetic image tests exercise staging and rollback with the real space policy,
including group identity, owner records, a padded Mach-O larger than the former
16 MiB read limit, the awaiting-install markers and both ticket filenames.
Finalization's boot verification follows `boot/active` to the personalized
sibling and rejects a ticket whose firmware digests belong to an older release;
Preboot and Recovery must both match before cleanup. Hardware enrolment and a
runtime 27.2 boot are still required to qualify the upgrade.
