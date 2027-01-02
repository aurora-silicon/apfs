# Creating an Aurora boot stub from Linux

`aurora-stub create` builds a fresh Apple Silicon Aurora/Asahi boot stub APFS
container from nothing on Linux — **without booting macOS or running `bless`**:

1. Formats a blank partition or image and creates the four stub volumes with a
   real APFS System + Data volume group (`VOLGRP_SYSTEM_INO_SPACE`).
2. Extracts and verifies the IPSW Restore bundle and paired `BaseSystem`.
3. **Personalizes the stub's firmware from Linux** against Apple's Ticket
   Signing Service (TSS) — matching `idevicerestore` / `libtatsu` AP IMG4
   requests using the target Mac's `ECID`, `ApBoardID`, `ApChipID`,
   `ApSecurityDomain`, and fresh `ApNonce`/`SepNonce` (read from `--isc` or
   passed explicitly) — verifies the returned `ApImg4Ticket`, stitches every
   `bootcaches.plist` `bless2.BootObjects` payload into an `IMG4`, and writes
   `Preboot/<vgid>/boot/<nsih>`, `Recovery/<vgid>/boot/<nsih>` (with the
   relative `arm64eBaseSystem.dmg` symlink), `boot/active`, and
   `Preboot/<vgid>/Restore/apticket.<class>.<ECID>.im4m`.
4. Writes the armed System stub skeleton (including optional Stage 1
   `m1n1`/`aura`, `step2.sh`, and recovery app bundle) and verifies the
   entire container end to end before returning.

A personalized container can still lack its recovery app. For example,
staging just `boot.bin` creates the bundle directory. If the launch files
are incomplete, `create` reports the problem in place of enrollment steps.
Complete the app and run `aurora-stub inspect` before selecting the stub.

For updating Stage 1 or OS firmware on an existing stub, see
[docs/stub-updates.md](stub-updates.md).

## Scope: what this tool creates vs. follow-up & 1TR

This tool is scoped to **APFS container creation, firmware staging, and
Linux-side TSS personalization** (never requiring macOS or `bless`). Creating
and signing the stub's paired-recovery LocalPolicy (`iSCPreboot/<vgid>/LocalPolicy`)
is the separate `aurora-stub policy` command (below). Once that LocalPolicy is in place,
Permissive Security and Stage 1 (`fuOS`) enrollment run in **One True
recoveryOS (1TR)** after owner authentication:

| Step | Performed by | What it writes |
| --- | --- | --- |
| GPT partition (`7C3457EF-0000-11AA-AA11-00306543ECAC`) | Linux (`sgdisk` / installer) | Partition entry sized for the stub (typically >= 2.5 GiB) |
| APFS container (`max_file_systems = clamp(ceil(size / 512 MiB), 4, 100)`, 4096 B blocks) | Linux (`aurora-stub create`) | `NXSB`, space manager, omap, checkpoint ring |
| 4 volumes: `<Name> - Data` (slot 0, `DATA`), `<Name>` (slot 1, `SYSTEM`, grouped with slot 0 with `VOLGRP_SYSTEM_INO_SPACE` and `0:0 0755` root), `Preboot` (slot 2, `PREBOOT`), `Recovery` (slot 3, `RECOVERY`) | Linux (`aurora-stub create`) | Volume superblocks, volume-group UUID (`vgid` = Data volume UUID), System inode space (`0x0fff_ffff_0000_0010+`); on a partition the Data volume is encrypted as macOS makes it (see [Encrypted Data volume](#encrypted-data-volume)) |
| Preboot Restore bundle (`/<vgid>/<RestoreBundlePath>/...`, default `/<vgid>/Restore/...`) | Linux (`aurora-stub create`) | Single-identity `BuildManifest.plist`, ticket-verified IM4P firmware members, unstitched `ManifestRule 0` objects (such as `Ap,ExclaveOS` `.dmg.aea` alongside its IM4P `.integrity_catalog`/`.trustcache`/`.root_hash` sidecars), `SystemVersion.plist`, `RestoreVersion.plist`, `usr/standalone/bootcaches.plist`, `Bootability/` tree + symlinks + `Bootability.trustcache`, global `apticket.<class>.im4m`, and personalized `apticket.<class>.<ECID>.im4m` (honoring `bless2.RestoreBundlePath` from `usr/standalone/bootcaches.plist`) |
| Personalized boot directories (`Preboot/<vgid>/boot/<nsih>`, `Recovery/<vgid>/boot/<nsih>`, `boot/active`) | Linux (`aurora-stub create` via Apple TSS or `--apticket`) | Verified `System/Library/Caches/apticket.der`, all `bootcaches.plist` `bless2.BootObjects` stitched with the personalized `IM4M` (rewriting `Img4PayloadType` tags such as `dcpf` -> `dcp2`) or copied raw for `ManifestRule 0` objects, `ExtraPaths` payloads, Recovery `arm64eBaseSystem.dmg` relative symlink, and `boot/active` (`nsih` = uppercase SHA-384 of `apticket.der`) |
| Recovery BaseSystem (`/<vgid>/usr/standalone/firmware/arm64eBaseSystem.dmg`) | Linux (`aurora-stub create`) | Paired UDIF `BaseSystem` from the IPSW (or decrypted `--basesystem`) |
| System stub skeleton (armed) | Linux (`aurora-stub create`) | `/System/Library/CoreServices/SystemVersion-disabled.plist` (with `" (stub)"`), `/System/Library/CoreServices/PlatformSupport.plist`, `/usr/standalone/bootcaches.plist`, `/<RestoreBundlePath>` symlink -> `/Volumes/Preboot/<vgid>/<RestoreBundlePath>`, `/.IAPhysicalMedia`, plus optional `Finish Installation.app`, Stage 1 `boot.bin`, and `step2.sh` |
| Paired-recovery LocalPolicy creation | Linux (`aurora-stub policy`, through the Secure Enclave via `/dev/sep-pnon` and the owner's password) | `iSCPreboot/<vgid>/LocalPolicy/<new nonce>.recovery.img4`, plus every existing group's policies re-signed under the new nonce (`<new nonce>.img4`, `.recovery.img4`, a copy of `.fuos.im4m`) beside the generation in force; then the local-policy nonce is committed |
| Permissive Security + Stage 1 (`fuOS`) enrollment | **One True recoveryOS (1TR) only** (long-press power boot into `<Name>`, no macOS boot) | Owner authenticates in 1TR; `bputil -nc`/`-nca` sets Permissive Security; `kmutil configure-boot` signs and enrolls Stage 1 (`kernelcache.custom.<coih>`); Finish Installation flips `.IAPhysicalMedia` -> `IAPhysicalMedia-disabled.plist` and `SystemVersion-disabled.plist` -> `SystemVersion.plist` |

> **Startup safety rule:** never set a Linux-built stub as the default startup
> volume until it has booted once via the boot picker / one-shot.

`aurora-stub create` never writes `iSCPreboot` (which is opened strictly
read-only when `--isc` is supplied to read the target Mac's hardware identity
and system firmware version).

## Personalization from Linux

By default `aurora-stub create` personalizes the stub from Linux before writing
any bytes to `--device`:

- **Target hardware identity:**
  - On the target Mac running Linux, pass `--isc /dev/nvme0n1p1` (read-only) to
    automatically read `ECID`, `ApBoardID`, `ApChipID`, `ApSecurityDomain`,
    `CPRO`, and `CSEC` from `iSCPreboot/SFR/current/apticket.der` (as well as
    the system firmware floor).
  - From another Linux host (e.g., cross-provisioning over USB-C), pass
    `--device-class <class> --system-firmware <version> --ecid <hex|dec>`
    (plus `--board-id`, `--chip-id`, `--security-domain`, `--ap-nonce`,
    `--sep-nonce` as needed).
- **Strict system-firmware pre-flight:**
  - `create` always verifies that the target IPSW is no newer than the target
    Mac's installed system firmware, supplied directly by target evidence via
    `--isc` (`SFR/current/SystemVersion.plist`) or `--system-firmware <version>`.
    Host `/proc/device-tree/chosen/asahi,system-fw-version` is never used as a
    substitute for target firmware evidence. When `--isc` is a partition on the
    running Mac's live boot disk (with matching DT device class and no explicit
    target identity overrides), `create` additionally compares
    `/proc/device-tree/chosen/asahi,iboot1-version` against the IPSW's `iBoot`
    IM4P version string to catch point-release mismatches.
  - Missing system-firmware information is refused rather than silently
    bypassed. When the IPSW is newer than the system firmware, the refusal
    names both remediation paths: updating macOS, or performing a non-erase
    DFU revive (`idevicerestore` update mode) from another machine when macOS
    is not installed.
- **TSS request & verification:**
  - Builds an Apple TSS XML plist request matching `libtatsu` / `idevicerestore`
    (evaluating each manifest entry's `RestoreRequestRules` against
    `ApProductionMode` / `ApSecurityMode` and including all `Trusted` /
    rule-bearing components while omitting `BaseSystem`, restore ramdisks, and
    cryptexes).
  - Queries Apple's TSS over authenticated HTTPS
    (`https://gs.apple.com/TSS/controller?action=2` by default; override with
    `--tss-url <https://...>` and optional `--tss-cacert <pem>` for custom
    HTTPS endpoints or local mirrors). Because `gs.apple.com:443` chains to
    Apple's `Apple Root CA` (omitted from standard Linux CA bundles),
    `aurora-stub` bundles Apple's official Root CA certificates and passes them
    to `curl -q --cacert` for `gs.apple.com` (`-q` disables ambient `.curlrc`
    overrides) so TLS encryption and certificate verification are always
    enforced (plain HTTP and `--insecure` are never used). Every returned
    `ApImg4Ticket` is additionally verified against the target `ECID`, `BORD`,
    `CHIP`, `SDOM`, `BNCH`, and every component's SHA-384 digest.
  - Preserves the required on-disk personalized ticket filename
    (`apticket.<class>.<ECID>.im4m`) inside `Preboot/<vgid>/<RestoreBundlePath>/`
    while redacting the ECID from printed operation plans and error messages.
  - Supports offline workflows via `--apticket <file.im4m>` (verifies and
    stitches without contacting TSS) and an explicit opt-out `--no-personalize`
    for testing container creation without `boot/<nsih>`.

## Safety rails

- **Dry-run by default:** without `--commit`, `aurora-stub create` validates
  every input, verifies the IPSW manifest, global ticket, member SHA-384
  digests, BaseSystem UDIF trailer, runs TSS personalization (if enabled), and
  verifies Stage 1 / `step2.sh` consistency, then prints the full operation
  plan without writing a byte.
- **Personalize before touching disk:** any TSS error (`STATUS=94`), network
  failure, or ticket mismatch aborts before `format_container` writes to
  `--device`.
- **Exclusive device & live boot disk checks:** `--device` must be a partition
  (never a whole block device) or a regular image file not backing a loop
  device, and must not be mounted or held by another device. On the disk behind
  the live system's active `/`, `/boot`, `/boot/efi`, or `/efi` mounts
  (resolving dm-crypt/LUKS/LVM/md slaves and btrfs mount sources), which on a
  Mac running Linux is the internal disk, only a partition that the disk's GPT
  types as APFS (`7C3457EF-0000-11AA-AA11-00306543ECAC`, checked against the
  kernel's partition start) is accepted, and the container gates below still
  apply to it. That exception needs the booted container's UUID from the
  bootloader (`/proc/device-tree/chosen/apfs-preboot-uuid`); without it, the
  whole live boot disk is refused, since the gates could not tell the running
  Mac's own stub apart. Linux, ESP, iBoot and recoveryOS partitions there are always
  refused. With `--commit`, the device is opened exclusively (`O_EXCL` / file
  lock).
- **Protected container and filesystem gates (before `--force`):** any existing
  APFS container is inspected before `--force` is consulted. Sealed, encrypted,
  snapshotted, non-stub-role, `iSCPreboot`/SFR, currently booted, or ordinary
  APFS System/Data containers lacking positive Aurora stub markers — as well as
  recognized non-APFS filesystems/partition tables (GPT, LUKS, ext2/3/4, btrfs,
  XFS, HFS+, FAT/ESP, or unreadable `NXSB`) — are always refused, even with
  `--force`. An encrypted volume is protected too, except the Data volume of a
  container that carries every positive Aurora stub marker (a stub's Data
  volume is encrypted). The same goes for one plain `Update` volume, which a
  macOS system firmware update can add to a stub. Replacing an existing unsealed disposable Aurora stub
  requires both `--force` and `--replace-container <exact-existing-uuid>`. The
  replaced container's volume key records (only those under its own volumes'
  UUIDs) are read through its media key before anything is written (an
  unreadable keybag is refused) and retired in the enclave right after the
  format (the one under a reused Data UUID just before the new key is made); `create` prints how many it found and retired. Without
  `/dev/apfs-keys` (a `--data plain` replace) it says that they stay
  registered.
  Arbitrary non-zero scratch bytes in the first 128 KiB require `--force`.
- **No hardcoded model tables:** when `--device-class` is omitted on Apple
  Silicon Linux, the BuildManifest `DeviceClass` is derived directly from
  `/proc/device-tree/compatible` (for example `apple,j413` -> `j413ap`), and
  hardware identity + `bootcaches.plist` object mappings are read dynamically
  from `--isc` / the IPSW rather than static model tables.
- **End-to-end read-back verification:** after committing Preboot, Recovery,
  and System in separate atomic transactions, `create` reopens the container
  through `Stub::open`, checks the System root mode/owner (`0:0 0755`),
  verifies every Restore bundle file at the configured `bless2.RestoreBundlePath`
  (including the personalized ticket copy) and its matching System symlink,
  runs `boot::check_dir` on both `Preboot/<vgid>/boot/<nsih>` and
  `Recovery/<vgid>/boot/<nsih>`, checks the Recovery `arm64eBaseSystem.dmg`
  symlink target, confirms the stub markers are `Armed`, and runs
  `Allocator::check_allocation`.

## Usage

1. Preview the plan without writing anything (personalizing directly from Linux):

   ```sh
   sudo aurora-stub create \
       --device /dev/nvme0n1pX \
       --isc /dev/nvme0n1p1 \
       --ipsw UniversalMac_..._Restore.ipsw \
       --name "Aurora Linux" \
       --object m1n1.bin \
       --esp-uuid <esp-partition-uuid> \
       --esp /boot/efi \
       --step2 step2.sh.template \
       --app /path/to/Finish\ Installation.app
   ```

   On a partition of a disk whose inline engine takes wrapped keys (the
   internal NVMe of a Mac: `queue/crypto/hw_wrapped_keys`) the Data volume is
   encrypted by default, which needs apfs.ko
   with `/dev/apfs-keys` (see [Encrypted Data volume](#encrypted-data-volume));
   `--data plain` makes it unencrypted, which iBoot does not boot from.

   If the IPSW's BaseSystem is AEA-encrypted, supply a decrypted UDIF image with
   `--basesystem <decrypted.dmg>`. When running from another Linux host without
   local access to the target Mac's `iSCPreboot`, pass `--device-class <class>`,
   `--system-firmware <version>`, and `--ecid <hex>` (plus `--board-id` /
   `--chip-id` if needed), or supply a pre-fetched personalized manifest with
   `--apticket <file.im4m>`.

   To write the Mac owner's user lists (`AdminUserRecoveryInfo.plist`,
   `AllUsersInfo.plist`, `CryptoUserInfo.plist`) into the new group's
   `Preboot/<vgid>/var/db`, where `bputil` in the stub's 1TR looks for the
   owner, add `--owner-container <macOS container>` and `--owner-mount <its
   Preboot, mounted read only>` (both or neither), and `--owner <uuid>` if
   macOS lists more than one user. The files are checked for the owner's record
   before anything is written; a bad source stops `create` with the target
   untouched. Without these flags, run `aurora-stub owner-sync` with the same
   two flags before Finish Installation.

   If the macOS container holds more than one macOS install (two volume groups
   with a Data volume each, such as a second macOS installed beside the
   first), also add `--owner-volume-group <uuid>`: the volume group UUID of the
   install whose owner will authorize the stub's 1TR. Without it, `create` and
   `owner-sync` refuse before anything is written, listing each install as its
   volume group UUID followed by the role and name of each of its volumes; they
   never guess. A run without `--commit` only reads, so it is a safe way to get
   that list (`diskutil apfs listVolumeGroups` in macOS shows the same UUIDs).
   A UUID that names no install is refused the same way. With a single install
   the flag is optional; if given, it must name that install. The installs share
   the container's Preboot volume, so `--owner-mount` is the same for every
   install. The owner files come from `Preboot/<that group>/var/db`, and
   `--owner` picks among the users that install lists.

   The files are a snapshot: if the macOS owner changes (user added, removed or
   renamed) before Finish Installation, re-run `aurora-stub owner-sync` (with the
   same `--owner-volume-group`, if any); it keeps any file it replaces as
   `<name>.prev-<sha>`.

2. Format, personalize, and populate the stub partition:

   Re-run the same command with `--commit` (adding `--force` only for non-blank
   scratch bytes, or `--force --replace-container <existing-uuid>` to replace an
   existing disposable stub container).

3. Inspect and verify the created stub from Linux:

   ```sh
   sudo aurora-stub inspect --device /dev/nvme0n1pX --isc /dev/nvme0n1p1
   apfuse info /dev/nvme0n1pX
   apfuse verify /dev/nvme0n1pX
   apfuse space --check-allocation /dev/nvme0n1pX
   ```

4. Create the stub's paired-recovery LocalPolicy from Linux (`aurora-stub
   policy`). It needs a kernel with apple-sep's `/dev/sep-pnon`, `apfs.ko` with
   owner records (`APFS_IOC_OWNER_RECORDS`), the macOS container's Preboot
   mounted read only, and the macOS owner's password on a file descriptor:

   ```sh
   sudo mount -t apfs -o ro,volume=<Preboot slot> /dev/nvme0n1p2 /run/macos-preboot
   # reads only: the nonces in force and every group's policies on iSCPreboot
   sudo aurora-stub policy --device /dev/nvme0n1pX --isc /dev/nvme0n1p1
   # each later phase includes the earlier ones; txn and write are undone at the end
   sudo aurora-stub policy --device /dev/nvme0n1pX --isc /dev/nvme0n1p1 \
       --owner-container /dev/nvme0n1p2 --owner-mount /run/macos-preboot \
       --password-fd 3 --phase write --commit 3< password-file
   # irreversible: commits the new local-policy nonce
   ... --phase commit --commit
   sudo umount /run/macos-preboot
   ```

   The phases: `plan` reads; `txn` proves the owner and has the enclave create
   and re-sign every policy, then resets; `write` also puts the new generation
   on iSCPreboot in one transaction, reads it back and has the enclave pair
   every new main/recovery pair, then removes it and resets; `commit` also
   commits the nonce and checks it is in force. A declined commit undoes the
   files; a commit with no answer leaves everything for a person to look at.
   Every owner-password attempt counts against that user in the enclave.
   On a container with more than one macOS install, the phases past `plan`
   also need `--owner-volume-group <uuid>` (see step 1). `policy` hides UUIDs in
   its messages, so get the list from `create` or `owner-sync` without
   `--commit`.

5. Complete the remaining handoff step printed at the end of `aurora-stub create`:
   - **1TR enrollment** (once the stub has a paired-recovery LocalPolicy): shut
     down for 25 seconds, press and hold the power button until "Loading startup
     options..." appears, enter 1TR for `<Name>`, and authenticate as a Mac
     owner in Finish Installation so 1TR runs `bputil` (Permissive Security) and
     `kmutil configure-boot` (Stage 1) and flips the markers. No macOS boot is
     required.
   - **Reaching the stub's own 1TR:** pick the stub once in the boot picker
     first; the "verify startup disk" authorization on that first pick writes
     its main policy. The 1TR that "Loading startup options..." opens belongs to
     the *default* startup disk: picking a non-default stub, or a one-shot
     (`bless --nextonly`), lands in the default's 1TR, where `bputil -nc`
     reports "Not Paired". Make the stub the default only for the enrollment
     minutes, from the command line (`bless --mount "/Volumes/<Name>"
     --setBoot`): the Startup Disk app refuses a stub that is awaiting
     installation ("this version of macOS needs to be reinstalled"). Restore the
     previous default right after `kmutil` or on any failure. Never leave an
     unproven stub as the default.

## Encrypted Data volume

macOS encrypts a group's Data volume even without FileVault, and iBoot expects
that. `aurora-stub create` makes it the same way on a partition, through the
APFS module's root-only `/dev/apfs-keys` (apfs.ko on a kernel with the apple-sep
calls `apple_sep_fv_new_volume_key()` and `apple_sep_fv_new_media_key()`):

1. The enclave makes a media key for the new container (a 40-byte key wrapped
   for protection class 14), and one block of the target is read through it,
   so a disk the inline engine cannot serve is refused untouched.
2. Still before anything is written, the enclave makes the volume key bound
   to the Data volume's UUID (a key record of about 346 bytes, registered in
   the enclave), so a kernel that refuses it (for instance under
   `xart_guard=2`) leaves the old container as it was. When the new Data
   volume reuses the UUID of a replaced volume, that volume's record is
   retired first, so the new record never meets it; a refused retire also
   stops here. Then the container is formatted and the replaced container's
   other records are retired.
   The new container's media keybag (plain, one tag-7 entry
   under the container UUID) and container keybag (one tag-2 entry with the
   volume key record, under the Data UUID, ciphered under the media key) are
   written.
3. The Data volume's first node is written through the volume key with the
   ANS inline engine (each 4096-byte block ciphered under its own block
   number) and flagged encrypted. The superblock has neither UNENCRYPTED nor
   ONEKEY set, and has meta_crypto 5 / class 6 / key revision 1, with the
   stub's macOS build as the key OS version.

If anything fails after the volume key is made, it is retired again (a failed
retire is printed). The keys
never leave the enclave and the ANS controller; nothing in userspace sees
them. Without `/dev/apfs-keys`, `--data encrypted` (the default on such a
partition) is refused before anything is written, and so is an explicit
`--data encrypted` on a disk without the engine (`--data auto` makes a plain
Data volume there, with a note). Image files take `--data plain`, since the
inline engine only works on the internal disk.

## Verification

- **Unit and integration tests (`cargo test -p aurora-stub --locked`):**
  covers dry-run zero-mutation, Apple TSS request construction (including
  `RestoreRequestRules`), response parsing (`STATUS=0` and `STATUS=94`),
  ticket verification (`ECID`/`BORD`/`CHIP`/`SDOM`/`BNCH`/digests),
  `bootcaches.plist`-driven `IMG4` stitching and `Img4PayloadType` tag
  rewriting (including large > 64 KiB DER lengths), `--isc` read-only identity
  extraction from a synthetic `iSCPreboot`, end-to-end personalized `create
  --commit` against a local mock HTTPS TSS server (with `--tss-cacert`, plus
  refusal of plain HTTP and untrusted TLS certificates), ECID redaction in
  dry-run/commit output and errors while keeping the exact on-disk
  `apticket.<class>.<ECID>.im4m`, `ManifestRule 0` raw BootObjects and
  `ExtraPaths` agreement between planner and final verification,
  `update-firmware` refusal of `RestoreBundlePath` layout changes before
  staging, offline `--apticket` and `--no-personalize` modes, volume group and
  `VOLGRP_SYSTEM_INO_SPACE`
  invariants, System `0:0 0755` root and `0x0fff_ffff_0000_0010+` inode space,
  `/Restore` and Recovery `arm64eBaseSystem.dmg` symlinks, Stage 1 `STACKBOT`
  variables and `step2.sh` placeholder substitution, follow-on `inspect` /
  `disarm` / `arm-finish`, and all refusal paths leaving the target untouched.
- **Bare-metal loopback hardware verification (`harness/linux/aurora-stub-create.sh`):**
  verified on a MacBook Air M2 (J413) against a disposable GPT-partitioned
  loopback device (`7C3457EF-0000-11AA-AA11-00306543ECAC`) using a Restore
  bundle extracted read-only from the machine's macOS 27.2 (`26B123`) stub with
  `--device-class` auto-detected from `/proc/device-tree/compatible` (`j413ap`)
  and live Apple TSS personalization via read-only `--isc`. Verified
  whole-disk/holder/non-blank/existing-container refusals, dry-run zero
  mutation, live TSS signing and `boot/<nsih>` + `boot/active` materialization
  in both Preboot and Recovery, `aurora-stub inspect` (including `--isc`),
  `apfuse info` / `verify` / `space --check-allocation`, unmodified `apfsck
  -cuw`, and bare-metal `apfs.ko` + `apfuse-mount` read/write round-trips across
  all four volumes.
- **`aurora-stub policy` tests:** a fake enclave and a synthetic iSCPreboot
  container (iSCPreboot and xART volumes) cover each phase (plan and txn change
  nothing and reset; write lands, reads back, pairs and removes the
  generation, a new group's directory included; commit moves the nonce and
  keeps both generations, files owned `0:0` `0644` as macOS owns them), a
  declined commit undoing the files, a refused owner password beginning
  nothing, and refusal of a group that already has policies.
- **Not yet verified on hardware:** the `aurora-stub policy` command end to end
  (its steps were run from Linux on T8112 with the earlier lab client, owner
  proof through commit), and then booting that stub into 1TR and running
  `bputil` and `kmutil configure-boot` on it.
