# System firmware inspection, planning, and staging from Linux

An Apple silicon Mac's system firmware (LLB / iBoot1, auxiliary boot firmware,
SEP OS, and system recoveryOS) must be at least as new as any OS stub booted on
the machine (`aurora-stub create`, `policy`, and `upgrade-stub` enforce the
27.2 floor).

> **Beta scope note:** For the 27.2 beta, system firmware upgrades stay out of
> scope for automated Linux execution: users update macOS to 27.2 or newer first
> (or run a proven non-erase DFU update restore) before running
> `aurora-stub upgrade-stub`. `aurora-stub sysfw stage` is an offline and
> fixture-verified prototype of Step 1 of the post-beta Linux-native upgrade
> pipeline. Live hardware writes remain unconditionally refused.

## Commands

### `aurora-stub sysfw status`

Read-only inventory of a Mac's system firmware state and storage layout:

- Reads `iSCPreboot` `SFR/current/{SystemVersion.plist,apticket.der}`, optional
  `SFR/fallback/SystemVersion.plist`, pending `SFR/proposed/` entries, and all
  `SystemRecovery/<nsih>` records.
- Reads `/proc/device-tree/chosen/asahi,{system-fw,iboot1,os-fw,iboot2}-version`.
- Parses `/sys/firmware/apple/adt` (or offline `--adt <file>`) purely by ADT
  properties (no chip or board tables):
  - Presence of `/defaults/pcie-nand-boot-supported` selects PCIe NAND (`0x0e`
    ANS FW/Boot namespace resolved by ADT type code, never by hardcoded NSID).
  - Absence with validated disjoint `spinor/firmware` extents selects SPI NOR
    and checks disjointness against `syscfg` and `anvram`.
  - ANS EAN (`0x0d`) is mapped by ADT type code on both backends and its 4 KiB
    directory header is checked including its CRC-32/ISO-HDLC at offset `0xffc`.
- Exit codes: `0` (meets `--target`), `3` (below target), `4` (unknown),
  `5` (inconsistent: `/chosen` and `SFR/current` disagree, or `SFR/proposed/`
  contains pending entries from an unfinished staging step).

### `aurora-stub sysfw plan`

Runs `status`, validates an optional `--ipsw <file|https URL>` for a matching
`RestoreBehavior == "Update"` BuildIdentity, checks `--disk` for an
`Apple_APFS_Recovery` container (`dfu-update` refuses disks without one), and
prints the ordered steps for the chosen `--route`:

- `dfu-update` (default, proven): non-erase DFU update restore from a second
  Linux host with `idevicerestore`.
- `macos-update` (proven): Software Update inside an installed macOS volume.
- `recovery-install`: Apple installer run inside recoveryOS onto a throwaway
  APFS volume.
- `installer-usb`: external HFS+ installer media (full macOS install, not a
  standalone firmware-only prompt).
- `stub-finish`: refused (a stub newer than system firmware stalls at the Apple
  logo).
- `linux-native`: refused for live execution until the open gates below close;
  use `sysfw stage` for offline and fixture validation.

### `aurora-stub sysfw stage`

Prototype of Step 1 of the Linux upgrade flow. Validates inputs and builds
verified staged artifacts for offline review and regular-file fixtures without
touching live hardware:

```sh
# Offline dry-run validation against an IPSW or SFR OTA archive
aurora-stub sysfw stage \
  --isc isc-fixture.img \
  --adt board.adt \
  --ean ean-fixture.img \
  --ipsw UniversalMac_27.2.1_26B131_Restore.ipsw \
  --apticket personalized-sfr.im4m \
  --dry-run

# Materialize verified staged artifacts + stage-plan.json receipts
aurora-stub sysfw stage ... --output ./staged-bundle

# Stage SFR/proposed and EAN A/B slot swap into regular-file fixtures
aurora-stub sysfw stage ... \
  --stage-isc-image isc-fixture.img \
  --stage-ean-image ean-fixture.img \
  --swap-ean
```

What `sysfw stage` verifies and builds:

1. **Preflight guards:** refuses `Verdict::Inconsistent` (including any
   existing `SFR/proposed/` directory), refuses downgrades below installed SFR,
   requires `--allow-same-version` for same-version rehearsals, rejects corrupt
   EAN directory CRCs, and refuses missing `RecoveryOSContainer` when `--disk`
   is supplied.
2. **Archive & manifest check:** opens either a full IPSW (`BuildManifest.plist`)
   or an SFR OTA ZIP (`AssetData/boot/BuildManifest.plist`), selects the unique
   `RestoreBehavior == "Update"` BuildIdentity for `(ApBoardID, ApChipID)` (or
   explicit offline selector), classifies payloads purely from BuildManifest
   `Info` flags (`IsFirmwarePayload`, `IsSecondaryFirmwarePayload`,
   `IsiBootEANFirmware`, `IsiBootNonEssentialFirmware`, `SEP`/`SEPPatches`,
   `IsFTAB`), parses each payload as `IM4P`, and verifies its SHA-384 digest
   against the BuildManifest `Digest`.
3. **Personalization & IMG4 stitching (`--apticket`):** checks the `IM4M`
   properties (`BORD`, `CHIP`, `SDOM`, and `ECID` against `iSCPreboot` when
   supplied), verifies every present object `DGST`, stitches each `IM4P` + `IM4M`
   into an `IMG4`, and round-trip parses the stitched output.
4. **Boot-hash-aware EAN A/B bundle staging:** compares the currently booted
   `SFR/current/apticket.der` SHA-384 against `ifw2`'s inner header hash so a
   fallback boot stages into `ifw1` rather than overwriting the running slot;
   otherwise stages into `ifw2` with monotonic generation (`max(ifw1, ifw2) + 1`,
   never triggering a reset ceiling) and prepares the atomic `ifw1` <-> `ifw2`
   directory key swap. In `--stage-ean-image` fixture mode, payload writes are
   flushed before rewriting the 4 KiB directory header with a fresh CRC-32, and
   read-back verifies both the staged slot and byte-identical preservation of
   the fallback slot.
5. **ADT-selected boot-firmware output:**
   - **PCIe NAND (`0x0e`):** builds the 16 KiB-aligned firmware payload stream
     and the 4 KiB-padded v1 host snapshot descriptor (272-byte table of 4 KiB
     block extents), checking total size against the ADT `0x0e` namespace limit.
   - **SPI NOR:** records validated disjoint `spinor/firmware` extents from the
     ADT (`syscfg` and `anvram` kept disjoint) and emits the primary boot
     payload for offline inspection.
6. **Atomic `SFR/proposed/` fixture staging:** in `--stage-isc-image` mode,
   writes `SystemVersion.plist`, `RestoreVersion.plist`, `apticket.der`,
   `sep-firmware.img4`, and optional `sep-patches.img4` in a single APFS
   transaction leaving `SFR/current/` and all `<vgid>/LocalPolicy/` trees
   untouched, then re-opens the container read-only to verify every file's
   SHA-256 and confirm `sysfw status` flags the pending proposal.

## Safety boundary and open gates before live writes

`sysfw stage` unconditionally refuses `--commit`, `--device`, `--container-uuid`,
and `--journal`, and rejects symlinks or non-regular files (block devices,
character devices, MTD partitions, directories) on every fixture flag.

Live hardware flashing stays disabled until all five gates close:

1. **M2a (Storage write contracts):** opt-in Linux kernel interface for ANS
   `0x0e` snapshot descriptor submission (vendor opcode `0xe1` / rollback `0xe2`)
   and verified SPI NOR candidate-header A/B commit semantics across layouts.
2. **M2b (TSS nonce acquisition):** safe Linux acquisition of the AP (`BNCH`)
   and SEP (`snon`) nonce slots accepted by Apple TSS for SFR personalization
   without corrupting SEP state.
3. **M2c (Post-reboot promotion & SEP commit):** proof of whether normal boot
   promotes `SFR/proposed/` + SEP firmware + `pnon` LocalPolicy renewal cleanly
   without Apple's `boot-command=upgrade` stage, and confirmation of peripheral
   updater requirements.
4. **M3 (Kernel UAPI):** minimal, narrowly scoped, opt-in kernel interfaces for
   the storage and nonce operations above.
5. **M5 (Recovery & fallback proof):** proven per-Mac DFU revive and physical
   A/B fallback verification before any live write, with explicit per-Mac go.
