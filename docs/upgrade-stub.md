# In-place stub upgrades with `aurora-stub upgrade-stub`

`aurora-stub upgrade-stub` upgrades an existing Aurora macOS boot stub in place
from Linux in a single command: it updates the stub's OS firmware (default
`27.2`, gated by data-driven qualification) and stages a verified replacement
Stage 1 Aura bootloader. Your files in macOS and Linux stay as they are.

**The boot policies of every system on the Mac, macOS included, are signed
again.** They share one nonce in the Secure Enclave, and a new policy for the
stub moves it. After that there is no way back to the old firmware: finish the
upgrade in Recovery, and never copy an old iSCPreboot backup back. If nothing
starts any more, revive the Mac from a second one ("Revive", not "Restore").

## Interactive preview and staging

Use `sudo aurora-stub upgrade-stub --dry-run` for a firmware preview or
`sudo aurora-stub upgrade-aura --dry-run` for a Stage 1 preview. Without
`--device`, both commands match the booted volume group to a unique APFS
container on the disk containing iSCPreboot. They also check the chosen
container UUID when available. A missing or ambiguous match stops the command.

For macOS 27.2, automatic target selection uses the running Mac’s board and
SoC to look up the restore build in the built-in inventory. A missing or
ambiguous match stops automatic image selection. Use `--ipsw` to supply
media explicitly. The usual firmware and upgrade qualification checks still
apply to both paths.

To preview a different stub on the same disk, run
`sudo aurora-stub upgrade-stub --target "Other Linux" --dry-run`.
Use its exact volume name or volume group UUID. An explicit target never
defaults to the booted stub when a lookup fails. Check the printed booted
and selected names, partitions and selected group. The upgrade stops if
the booted stub has an unfinished transaction. The target must already be
installed. Finish a new stub's enrollment before upgrading it.
Use `--target` with `--status` to inspect either volume.

For development on a second installed stub only, an explicit `--target`
can be combined with `--dev-allow-unqualified` during a preview or a new
upgrade. The booted-stub default rejects this override. The system firmware
floor, power check and normal confirmation still apply. The helper records
the override in the upgrade state. Automatic cleanup stays disabled for
these runs. After enrollment, boot through the upgraded stub and use the
printed group UUID to run `--verify`, then `--finalize --commit` only after
verification succeeds. Omit the override from both commands.

**Omitting `--dry-run` in automatic mode requests a real upgrade.** The
command asks for confirmation in a terminal before staging and asks again
before powering off. With an explicit `--device`, writes still require
`--commit`. A dry run cannot be combined with a write.

A Full upgrade needs one sealed macOS installation with matching main and
Recovery policies on the same disk. If there are several, choose one with
`--owner-volume-group <uuid>`. If several users can unlock it, choose the
owner with `--owner <uuid>`. The helper mounts only that installation's Preboot
volume by UUID, read-only in a private Linux mount namespace. It checks the
mount, reads the selected owner's records and unmounts before asking for
the password. Missing or stale records on the stub are updated through the
upgrade journal after backup. An explicit device upgrade still requires
`--owner-container` and `--owner-mount` for Full policy authorization.

When another volume is already the startup default it must be a verified
fallback. If the target itself is the default, the command prefers an
enrolled Linux stub with matching boot directories and paired policies.
Otherwise it can use a sealed macOS install with paired policies. Choose
among eligible volumes with `--fallback <name>`. An ambiguous picker name
or changed startup selection stops the upgrade. Check `--status` and keep
the records if a change occurs after staging.

Growth still requires explicit options. Production release keys and image
integration are pending.

## First Linux boot

The unit `aurora-stub-finish.service` runs `aurora-stub finish-upgrade`.
To build and stage the helper and enable the matching service in a fresh
Linux image, set `DESTDIR` to the existing image root and run these commands
from the source tree.

```sh
make -C crates/aurora-stub all
make -C crates/aurora-stub install-image DESTDIR="$DESTDIR"
```

For a cross build, pass `AURORA_STUB` pointing to the matching target
binary at installation time. Package builders can use `install` instead of
`install-image` to leave enablement to the distribution. Image assembly must
include the Linux APFS module with owner record support, util-linux, the
Aurora startup tools, release keys and the configured channel.

The service only handles records created by confirmed automatic staging. A
matching boot group, completed handoff and unambiguous policy state are
required. The helper verifies the running firmware and Stage 1, the enrolled
image, policies and journal before cleanup. A changed record or another
startup selection stops cleanup. Keep all records and backups if verification
fails. Use `--status` and `--verify` to inspect the upgrade before retrying.
Older records and explicit-device upgrades retain manual finalization.

## Stage 1 only

The draft `upgrade-aura` command keeps the installed firmware and all policy
directories in place. It needs the same stub and iSCPreboot inputs as
`upgrade-stub`. Before it arms Finish Installation it checks for an open
upgrade, adequate free space, an external power source on laptops, matching
boot directories and a single policy generation matching the enrolled image.
The two commands share an upgrade record and journal. A successful Stage 1
update verifies the new enrollment and the original active boot directories
before removing the previous image. A failed or ambiguous verification keeps
the backup and journal for inspection.

### A Stage 1 that was installed by hand

If somebody ran `kmutil configure-boot` on a file that is not in the stub, the
enrolled Stage 1 matches neither `boot.bin` nor `boot.macho`, and `upgrade-aura`
refuses. With `--replace-hand-enrolled` it first takes the enrolled object out
of Preboot, checks it against the LocalPolicy, and keeps it twice: as
`/var/lib/aurora-stub/<container>.stage1-<id>` on this system, and in the stub
as the previous `boot.bin`. Both happen before the new Stage 1 is staged. The
upgrade then goes on as usual, and `--rollback` undoes it until you have been
to Recovery. The option does not apply to installs made with the macOS Aurora
Installer.

If the new Stage 1 was enrolled and does not start Linux, leave the startup disk
as it is, hold the power button and choose **Options**. Picking the disk itself
would only start the new Stage 1 again. In that Recovery open Utilities >
Terminal and run the `restore-stage1.prev-<id>` script whose full path
`upgrade-aura` printed. It enrolls the previous Stage 1 again. `--rollback`
does not recognise that state and refuses without changing anything, so keep
the upgrade records and ask before the next upgrade. The script and the copy in
the stub are removed once the upgrade is verified and finished. The copy under
`/var/lib/aurora-stub` stays.

## Selecting Stage 1

Use `aurora-stub upgrade-aura --list` to read the running Stage 1 version and
check the four channel catalogs. Both upgrade commands accept `--version`.
The default channel comes from `/etc/aurora/channel`, with `stable` as the
fallback when the file is absent. The other channels are `beta`, `nightly`
and `edge`. An exact tag such as `v1.0.0b21` or `1.0.0b21.1` resolves within
the configured channel. Older Aura builds require `--allow-downgrade`.

For beta packages, run `make -C crates/aurora-stub install-beta DESTDIR="$pkgdir"`
with an existing package root and the built helper. Ship `/etc/aurora/channel`
containing `beta` and the complete public bundle under
`/usr/share/aurora-stub/keys/stage1-metadata/`. Install each file as a regular
file owned by root:root with mode 0644. Ordinary `make install` leaves channel
selection alone. Provide OpenSSL 3.5 or newer at `/usr/bin/openssl`.

The helper pins both production root keys. The Ed25519 and ML-DSA-87
signatures must each verify on the beta certificate and revocation list.
The certificate binds both signing keys to the channel, purpose and time
window. Revoking either fingerprint disables the pair. Ship updated
root-signed revocations through package updates. Both Ed25519 and ML-DSA-65
signatures on the catalog are mandatory even for an explicit tag such as
`v1.0.0b23`. Other channels remain disabled.

The reader checks the catalog validity window,
sequence, tag, SoC, minimum firmware, archive digest and six required member
digests. A verified download in commit mode records its sequence and manifest
digest under `/var/lib/aurora-stub/stage1`. A dry run checks the saved sequence
without advancing it.

For a custom image, use `--version ./build/` (reads `aura.bin`) or provide an
explicit path to the binary. The helper displays **UNSIGNED**, its version and
SHA-256. Type `yes` interactively or give `--i-know-this-is-custom`. This trusts
the local build. Structural checks, 16 KiB alignment, and embedded driver
compatibility strings can reject mismatched inputs but cannot establish
publisher identity or prove hardware support. The upgrade record keeps both
the input digest and the digest after applying this install's boot settings.

## One-trip design (default)

On an Apple Silicon Mac booted into Linux, `upgrade-stub --commit` executes:

1. **Read-only preflight**:
   - Detects the Mac's SoC and board from `/proc/device-tree/compatible` or the
     stub's `BuildManifest.plist` (`--soc`/`--board` override for offline image
     rehearsals).
   - Verifies the Mac's system firmware (`SFR/current/SystemVersion.plist` on
     `iSCPreboot`) is at least as new as the target OS firmware. This check is
     never overridable.
   - Refuses unless the running kernel, and the default one where `grubby`
     names it, has Aurora's graphics driver for this Mac's GPU. Other kernels
     can't use graphics on 27.2.
   - Evaluates `(soc, board, firmware, build)` against the schema v1
     qualification table (`crates/aurora-stub/data/qualified-firmware.json`,
     overridable via `--qualified-data`). Refuses unqualified firmware unless
     `--dev-allow-unqualified` (or `--allow-missing-fwabi`) is passed.
   - Verifies AC power on battery-equipped laptops (`--skip-power-check` for
     offline image runs).
   - Resolves the selected Stage 1, checks its version and the Stage 2 target
     on the ESP, and preserves the boot variables. A legacy Asahi m1n1 version
     is evaluated separately from Aura version numbers. Existing low-level
     `--stage1` and `--stage1-manifest` inputs accept caller-supplied media.
     They cannot be combined with `--version`.
   - Supports updated delegating launchers via `--step2` plus repeatable
     `--launcher-file <path>` companions (staged into
     `Finish Installation.app/Contents/Resources/` and journaled before
     `arm-finish`, so pre-commit rollback removes/restores every companion).
     Validates that invoked companion helpers (such as PTY auth helpers) are
     present and that the enrolling launcher binds directly to the prepared
     `boot.bin` (or a byte-identical staged companion).
   - Checks owner records on the stub's Preboot volume, confirms another volume
     group on `iSCPreboot` holds a complete `Main` + `Recovery` LocalPolicy pair
     as a bootable fallback, and refuses if `<vgid>/LocalPolicy.before-upgrade`
     already exists (repeat-upgrade guard) or if an open upgrade journal/state
     exists.
2. **SHA-256 verified backups**:
   - Streams `iSCPreboot`, the stub container, and (with `--disk`) the primary
     GPT region to `--backup-dir`, writes `.sha256` sidecars and `manifest.json`,
     and verifies every backup file by read-back SHA-256 before modifying any
     container.
   - Stores the Recovery image compressed (decmpfs type 12), as Apple's tools
     do. An Asahi stub (2.4 GB) has no room for the old and the new one, so the
     old one first moves into the verified backup as `recovery-old.lzfse`.
     Linux doesn't need it to start, and `--rollback` puts it back. Keep the
     backup folder until the upgrade is finished. If the stub is still too
     small, the command refuses before it writes anything.
3. **Optional in-place container growth (`--grow-stub`)**:
   - If the stub container is smaller than `--grow-target-mb` (default
     `5722` MiB = 5,999,951,872 bytes, the same 6 GB stub aurora-installer
     creates; a stub already at or above the target is left as is and never
     shrunk), extends the partition into contiguous unallocated GPT space
     (preserving partition number and PARTUUID, never shrinking Linux or
     creating a sibling stub) and grows the APFS container in place via
     `apfuse_fs::manage::resize_container`.
4. **Unified staging without Recovery cross-wiring**:
   - Stages the personalized firmware (`Restore`, `arm64eBaseSystem.dmg`,
     `SystemVersion.plist`, `PlatformSupport.plist`, `bootcaches.plist`, and
     personalized `boot/<nsih>` on Preboot and Recovery) while keeping every
     prior Recovery generation linked to its own `.prev-<build>` BaseSystem.
   - Stages the replacement Stage 1 (`boot.bin.next` and optional
     `step2.sh.next`) and swaps everything atomically in `arm-finish`.
   - Verifies staged boot objects and bundle hashes on read-back before touching
     `iSCPreboot`.
5. **One-trip LocalPolicy transition**:
   - If the target stub is the current NVRAM startup default, temporarily swaps
     the NVRAM default to the verified `--fallback` volume (recording the exact
     original `system:boot-volume` string in the state file).
   - Retires the entire target `<vgid>/LocalPolicy` directory to
     `<vgid>/LocalPolicy.before-upgrade`, bringing the group into the no-live-policy
     state proven on J616s (`traces/installer/20261207-j616s-p10-group/`).
   - Uses the Mac owner password collected before backup (no-echo `/dev/tty`
     in automatic mode, zeroized on drop) and runs `aurora-stub policy` (`Phase::Commit`) through `/dev/sep-pnon` to
     prepare Full main and Recovery policies for the target. The pre-commit
     hook checks the restitched boot files before committing the pair. Earlier
     recovery-only upgrade records retain their original verification rules.
   - Selects the target for Recovery unless `--fallback-default` was requested.
     Before displaying the picker instructions it checks the volume group in
     NVRAM, the name from `aurora-bless --get-boot` and the starred volume in
     `aurora-bless --list-volumes`. Duplicate names stop the upgrade.
6. **Single Recovery visit**:
   - Shut down (`sudo poweroff`, or pass `--poweroff`), hold the power button
     until Startup Options loads, select the named stub and choose Continue.
     If Recovery reports “not paired”, power off and repeat the same selection
     once. If it happens again, stop and keep the upgrade records.
   - Enter the Mac owner's password in the paired Recovery window so Finish
     Installation enrolls Stage 1 (`bputil -nc` +
     `kmutil configure-boot`), and restarts directly into Linux.
7. **Post-boot verification and finalization**:
   - `sudo aurora-stub upgrade-stub --verify --device <stub> --isc <isc>`
     checks the selected upgrade record, staging journal, running firmware,
     installation markers, LocalPolicies and enrolled Stage 1. Use the same
     `--state` and `--journal` overrides you used during staging. Resolve
     relative paths from the original working directory.
   - If the record is missing, use `--status` to inspect the installation
     without writing. Keep the journal and backups. Verification and cleanup
     require the matching upgrade record. A standalone firmware operation
     has no unified upgrade record.
   - `sudo aurora-stub upgrade-stub --finalize --commit --device <stub> --container-uuid <uuid> --isc <isc>`
     requires a Linux boot from the upgraded group on physical devices. It
     compares both running versions and verifies the enrolled Stage 1 digest.
     It restores the saved startup volume before removing `.prev-*` backups
     inside the stub. A changed startup selection stops cleanup. Success archives
     the journal and marks the upgrade state
     `finalized`. If the record reads `closing`, rerun verification and then
     retry finalization with the original paths. The command checks the
     completed cleanup and its journal before saving the final record.
     Regenerate the ESP `vendorfw` afterwards.

## Two-trip fallback (`--two-trip`) and future zero-trip path

- **`--two-trip`**: performs preflight, verified backups, optional growth,
  unified staging, temporary NVRAM default swap, and `policy-retire`, then stops
  without calling `/dev/sep-pnon`. The user authorizes the stub in Fallback
  Recovery (Apple Startup Disk) and then enters paired 1TR on a second hold-power
  visit.
- **Future zero-trip (firmware-only)**: once Linux SEP policy re-signing with
  existing `fuos.im4m` preserved is proven (for upgrades that do not change
  Stage 1), it slots into the same state machine as an additional policy mode.

## Qualification data (`schema_version: 1`)

Firmware admission is data-driven, never chip-gated in code. The repository
carries `crates/aurora-stub/data/qualified-firmware.json` (`schema_version: 1`):

- Top-level `expected_blocks` (e.g. `gpu`, `ave`, `isp`, `ane`, `dcp`) and
  `expected_checks` (e.g. `boot`, `stub`, `gpu`, `display`, `ext-display`,
  `video-enc`, `video`, `camera`, `ane`, `s2idle`, `deep-sleep`).
- `required_blocks` (`gpu`) and `required_checks` (`boot`, `stub`) name the
  entries that decide. The others are printed as not recorded yet. A table
  without these lists requires every expected entry.
- Each row in `rows` identifies an exact `(soc, board, firmware, build,
  kernel_sha, aura_sha)` tuple with per-block `fwabi` states
  (`merged` / `missing` / `unknown` / `not_applicable`), per-check `hardware`
  states (`pass` / `released` / `fail` / `missing` / `not_applicable`),
  `evidence` URLs, an optional `held` reason, and `qualified`. `released` means
  nobody has recorded the check yet, but the released installer puts fresh
  installs of this model on this firmware.
- A tuple qualifies only when the exact `(soc, board, firmware, build)` matches,
  every required `fwabi` block is `merged` or `not_applicable`, every required
  `hardware` check is `pass`, `released` or `not_applicable`, `evidence` is
  non-empty, there is no `held` reason, and `qualified` is `true`.
- `data/qualify-from-release.py` writes the rows from the released installer's
  firmware list, the held models and the shipped kernel. Run it again when a
  hold is lifted.

## Rollback and crash-safety boundaries

`upgrade-stub` persists its progress atomically in
`/var/lib/aurora-stub/<container-uuid>.upgrade-state.json` (override with
`--state`):

| State / failure point | Rollback (`--rollback --commit`) | What happens |
| --- | --- | --- |
| Preflight refusal | Not needed | Nothing written to disk or NVRAM. |
| Failure or cancel before SEP commit (including `--two-trip` before Recovery, or definite SEP refusal) | Allowed (verified) | Verifies the recorded pre-upgrade digest (`source_sha256`), exact staged journal digest (`staged_journal_sha256`), and current NVRAM startup selection (refusing to overwrite a third-party default change or roll back with a missing/altered journal). Restores `LocalPolicy.before-upgrade` -> `LocalPolicy`, rolls back all journaled stub transactions, re-verifies the restored baseline digest before restoring the original NVRAM default, and removes the state file. Pre-commit unwind uses the exact same checks as `--rollback`. |
| Commit outcome unknown or post-commit check failed (`policy-commit-sent` or `policy-commit-ambiguous`) | **Refused** | **Do not reboot or restore old policies.** Keep the upgrade record and journal. Check policy status before proceeding. |
| Commit confirmed but startup handoff incomplete (`policy-committed`) | **Refused** | Check the actual startup selection against the intended default before rebooting. Keep the records and do not repeat the commit. |
| One-trip handoff recorded (`ready-for-recovery`) | **Refused** | Check the installation markers with `--status`. The saved phase can stay the same after Finish Installation runs. |

For a one-trip upgrade, follow any `ACTION REQUIRED` warning first. Do not
restore old policies after sending a commit. If the handoff succeeded and
the saved phase is `ready-for-recovery`, read the `markers` line for the
same stub.

- **Armed** — Finish Installation is pending. Follow the paired Recovery
  instructions above.
- **Installed** — There is no need to repeat Recovery based on the saved
  phase alone. Check that Linux booted from the upgraded stub and run
  `--verify`. Keep the records and backups until verification succeeds.
- **Inconsistent** — Keep the upgrade records and check the stub before
  rebooting.

## Companion submodes

```sh
# Inspect stub, qualification, policies, upgrade state, and rollback safety
sudo aurora-stub upgrade-stub --status --device /dev/nvme0n1p3 --isc /dev/nvme0n1p1

# Undo a staged pre-commit upgrade cleanly
sudo aurora-stub upgrade-stub --rollback --commit \
    --device /dev/nvme0n1p3 --container-uuid <uuid> --isc /dev/nvme0n1p1

# Read-only post-boot verification
sudo aurora-stub upgrade-stub --verify --device /dev/nvme0n1p3 --isc /dev/nvme0n1p1

# Clean up .prev-* copies and close the journal after a verified boot
sudo aurora-stub upgrade-stub --finalize --commit \
    --device /dev/nvme0n1p3 --container-uuid <uuid> --isc /dev/nvme0n1p1
```

## Verification status

Verified offline on synthetic APFS stub and `iSCPreboot` containers with a
simulated Secure Enclave (`cargo test -p aurora-stub`):

- Full one-trip flow: dry-run zero-write check, SHA-256 backup verification,
  unified 13.5 -> 27.2 firmware + slim `AURORA-S1-CFG01` Stage 1 staging with
  per-generation Recovery link preservation, temporary NVRAM default swap +
  policy-retire + simulated SEP recovery-policy commit (preserving sibling
  `fuos.im4m`) + default restore, `--status`, and post-commit `--rollback`
  refusal.
- Ambiguous commit fail-closed handling (forbids rollback and retry; keeps
  fallback default).
- Definite SEP refusal automatic pre-commit unwind back to exact baseline.
- `--two-trip` fallback and full pre-Recovery `--rollback`.
- Preflight refusals: built-in unqualified J316s `t6000` `27.2` (`gpu=missing`),
  system firmware floor below target (even with `--dev-allow-unqualified`),
  repeat-upgrade pre-existing `LocalPolicy.before-upgrade` guard, Stage 1
  anti-downgrade guard, delegating launcher helper/object completeness checks,
  interrupted cancellation & startup-selection rollback guards, suppressed
  premature manual Recovery handoff messages, and in-place container growth
  preserving container and volume-group UUIDs.

Live single-visit hardware proof on the J316s disposable 13.5 test stub
(`0CAF5A8A`) and non-default Recovery picker behavior (`aurora-installer#391`)
remain unproven on physical hardware and require Ryan's hands-on enrollment
window and explicit GO.

## Offline recovery in a systemd initramfs

The optional [mkinitcpio install hook](../harness/linux/aurora-relocate.install)
gates early consumers on recovery of a pending on-disk relocation journal.
It does not initiate a move. It cannot find an external journal file.
Keep this integration confined to a separately bootable recovery image.
Its kernel, initramfs and boot chain must remain readable even when the
target ESP, boot filesystem and encrypted root are in transit.

Package the hook as `/usr/lib/initcpio/install/aurora-relocate` and add
`aurora-relocate` after `base` and `systemd` in the recovery preset's
`HOOKS`. Keep the image's usual storage and unlock hooks, including
`sd-encrypt` where applicable. Set `AURORA_RELOCATE_DISK` in the build
configuration to a verified, unique whole-disk path under `/dev/disk/by-id/`.
The hook checks the syntax and embeds that path. The packager must verify
that it resolves to the intended disk in early userspace. A missing link
fails the service after a 15-second device wait.

The default inputs are `/usr/bin/aurora-stub` and
`/usr/lib/aurora/aurora-relocate-initramfs.sh`. Use absolute paths in
`AURORA_RELOCATE_STUB` and `AURORA_RELOCATE_HOOK` to stage other build
inputs. Include the platform's storage, power supply and chassis support
in the independent image. Verify AC and host battery detection there.

The firmware and root units listed in the hook, `cryptsetup-pre.target`,
`systemd-cryptsetup@.service` and `sysroot.mount` each require the recovery
service and wait for it to succeed. Ordering alone lets a failed job
release its dependents. A long replay has no service start timeout.
Progress goes to the console. On failure keep the volumes locked and
offline, correct the cause and retry from independent recovery.

A failed disk wait or replay requests `emergency.target`. The hook stages
`systemctl` and adds an optional pre-start message to the distribution's
`emergency.service`. It appears only if `aurora-relocate.service` failed.
The root account can be locked in the initramfs. No login is required to
read the message. Leave the affected volumes offline. Check that the
intended disk is available, connect AC and charge laptops above 50%.
Retry from the same independent recovery image after correcting the
failure. If the disk ID is wrong, correct the image configuration first.
Do not start another move or remove the journal.

Before shipping, inspect the generated units and boot transaction for
other consumers. The drop-ins do not cover bootloader reads, udev probes,
custom unlock scripts or mounts outside the listed units. Check the final
signed image on the target architecture. Test an idle disk, interrupted
move, interrupted rollback, torn GPT publication, missing tools, absent
disk and unsafe power. Confirm no consumer enters on failure and compare
the entire refused disk with its input. On success verify both GPTs, APFS
identity, relocated data and a cold unlock before enabling the workflow.
