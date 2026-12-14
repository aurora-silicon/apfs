# In-place stub upgrades with `aurora-stub upgrade-stub`

`aurora-stub upgrade-stub` upgrades an existing Aurora macOS boot stub in place
from Linux in a single command: it updates the stub's OS firmware (default
`27.2`, gated by data-driven qualification) and stages a verified replacement
Stage 1 Aura bootloader, leaving macOS volumes and the Linux root filesystem
untouched.

Without `--commit`, `upgrade-stub` performs read-only preflight checks and prints
the full plan without writing to any disk or NVRAM.

## One-trip design (default)

On an Apple Silicon Mac booted into Linux, `upgrade-stub --commit` executes:

1. **Read-only preflight**:
   - Detects the Mac's SoC and board from `/proc/device-tree/compatible` or the
     stub's `BuildManifest.plist` (`--soc`/`--board` override for offline image
     rehearsals).
   - Verifies the Mac's system firmware (`SFR/current/SystemVersion.plist` on
     `iSCPreboot`) is at least as new as the target OS firmware. This check is
     never overridable.
   - Evaluates `(soc, board, firmware, build)` against the schema v1
     qualification table (`crates/aurora-stub/data/qualified-firmware.json`,
     overridable via `--qualified-data`). Refuses unqualified firmware unless
     `--dev-allow-unqualified` (or `--allow-missing-fwabi`) is passed.
   - Verifies AC power on battery-equipped laptops (`--skip-power-check` for
     offline image runs).
   - Defaults to the latest Stage 1 in a trusted release manifest supplied
     via `--stage1-manifest`. The caller must authenticate the manifest.
     A missing manifest stops a default upgrade before changes. Status,
     rollback, verification and finalization work without it.
   - Resolves and cryptographically verifies the replacement Stage 1 (`--stage1`
     local binary, `.zip`, HTTPS URL with `--stage1-sha256`, or release channel
     tag via `--stage1-manifest`), checks 16 KiB page alignment for firmware
     `>= 26`, verifies the Stage 2 target on the ESP, allows clean forward
     migration from legacy `m1n1` (e.g. `v1.5.2`) to Aura, and refuses
     downgrading an Aura Stage 1 to an older or unversioned candidate unless
     `--allow-downgrade`. Firmware qualification overrides do not grant downgrade consent.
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
3. **Optional in-place container growth (`--grow-stub`)**:
   - If the stub container is smaller than `--grow-target-mb` (default
     `8192` MiB), extends the partition into contiguous unallocated GPT space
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
   - Prompts the Mac owner's password once in memory (from `--password-fd` or
     no-echo `/dev/tty`, zeroized on drop, never written to disk/logs/env) and
     runs `aurora-stub policy` (`Phase::Commit`) through `/dev/sep-pnon` to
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
- Each row in `rows` identifies an exact `(soc, board, firmware, build,
  kernel_sha, aura_sha)` tuple with per-block `fwabi` states
  (`merged` / `missing` / `unknown` / `not_applicable`), per-check `hardware`
  states (`pass` / `fail` / `missing` / `not_applicable`), `evidence` URLs, and
  `qualified`.
- A tuple qualifies only when the exact `(soc, board, firmware, build)` matches,
  every expected `fwabi` block is `merged` or `not_applicable`, every expected
  `hardware` check is `pass` or `not_applicable`, `evidence` is non-empty, and
  `qualified` is `true`. Partial data never qualifies.

## Rollback and crash-safety boundaries

`upgrade-stub` persists its progress atomically in
`/var/lib/aurora-stub/<container-uuid>.upgrade-state.json` (override with
`--state`):

| State / failure point | Rollback (`--rollback --commit`) | What happens |
| --- | --- | --- |
| Preflight refusal | Not needed | Nothing written to disk or NVRAM. |
| Failure or cancel before SEP commit (including `--two-trip` before Recovery, or definite SEP refusal) | Allowed (verified) | Verifies the recorded pre-upgrade digest (`source_sha256`), exact staged journal digest (`staged_journal_sha256`), and current NVRAM startup selection (refusing to overwrite a third-party default change or roll back with a missing/altered journal). Restores `LocalPolicy.before-upgrade` -> `LocalPolicy`, rolls back all journaled stub transactions, re-verifies the restored baseline digest before restoring the original NVRAM default, and removes the state file. Pre-commit unwind uses the exact same checks as `--rollback`. |
| SEP commit sent or committed (`policy-commit-sent`, `policy-committed`, `ready-for-recovery` in one-trip mode) | **Refused** | The Secure Enclave local-policy nonce moved. Never blindly restore pre-commit `iSCPreboot` backups; complete the single paired Recovery visit instead. |
| Unknown commit outcome or post-commit verification failure (`policy-commit-ambiguous`) | **Refused** | **Do not reboot** and do not restore old `iSCPreboot` files. Inspect SEP nonces and `iSCPreboot` first; `--status` reports the exact state. |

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
