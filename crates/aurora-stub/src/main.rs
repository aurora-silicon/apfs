// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! aurora-stub: create and update macOS boot stubs for Aurora Linux from Linux.
//!
//! `create` builds a stub's Data, System, Preboot, and Recovery volumes and
//! personalizes its boot firmware via Apple's TSS (writing `boot/<nsih>` and
//! `boot/active` on new stubs). `policy` has the Secure Enclave sign the new
//! stub's paired-recovery LocalPolicy from Linux and writes it to iSCPreboot;
//! Permissive Security and Stage 1 (`fuOS`) enrollment remain in One True
//! recoveryOS (1TR) via `bputil` and `kmutil configure-boot`. Update
//! commands stage changes beside what they replace for the owner's 1TR step.
//! Full upgrades also change the paired policies on iSCPreboot.
//!
//! Explicit device writes require `--commit`. Automatic upgrades require
//! interactive confirmation and can opt in to verified first-boot cleanup.

// This binary runs a single subcommand. During upgrade writes all progress,
// including nested journal and firmware messages, must tolerate lost pipes.
// Keep normal stdout/stderr behavior for other subcommands and dry runs.
static BEST_EFFORT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

macro_rules! println {
    ($($arg:tt)*) => {{
        if crate::BEST_EFFORT.load(std::sync::atomic::Ordering::Relaxed) {
            use std::io::Write as _;
            let _ = writeln!(std::io::stdout(), $($arg)*);
        } else {
            std::println!($($arg)*);
        }
    }};
}

macro_rules! eprintln {
    ($($arg:tt)*) => {{
        if crate::BEST_EFFORT.load(std::sync::atomic::Ordering::Relaxed) {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), $($arg)*);
        } else {
            std::eprintln!($($arg)*);
        }
    }};
}

mod boot;
// The SEP transport that calls these lands with the kernel interface.
#[cfg_attr(not(test), allow(dead_code))]
mod bootpolicy;
mod create;
mod edit;
mod error;
mod firmware;
mod growth_power;
mod hash;
mod image4;
mod inspect;
mod iscp;
mod journal;
mod json;
mod keys;
mod live_relocate;
mod luks_shrink;
mod m1n1;
mod offer;
mod owner;
mod plist;
mod policy;
mod qualify;
#[cfg_attr(not(test), allow(dead_code))]
mod sepdev;
mod session;
mod source;
mod stage1;
mod window;
mod stage1_release;
mod stage1_catalog;
mod stub;
mod stub_relocate;
mod system;
mod sysfw;
mod tss;
mod upgrade_host;
mod upgrade_source;
mod upgrade_stub;
mod zip;

use std::path::PathBuf;
use std::process::ExitCode;

use error::Error;
use session::{Options, Session};

const USAGE: &str = "\
usage: aurora-stub <command> --device <partition|image> [options]
       aurora-stub upgrade-stub|upgrade-aura [--dry-run] [options]
       aurora-stub offer [--status] [--quiet] [--defer | --defer-days <N> | --clear-defer]
       aurora-stub sysfw status|plan [--isc <path>] [options]

commands:
  create            create a new stub container from nothing (format + personalize + populate)
      --ipsw <file|https URL>  the full IPSW for this Mac (required)
      --basesystem <dmg>       a decrypted BaseSystem, for an encrypted one
      --name <name>            OS / System volume name (default \"Aurora Linux\")
      --device-class <class>   BuildManifest DeviceClass (default: Linux DT)
      --board-id <hex>         BuildManifest ApBoardID filter (default: --isc or unique)
      --chip-id <hex>          BuildManifest ApChipID filter (default: --isc or unique)
      --ecid <hex|dec>         target Mac ECID for Apple TSS personalization
                               (default: read from --isc SFR/current/apticket.der)
      --security-domain <hex>  target ApSecurityDomain (default: --isc or manifest)
      --ap-nonce <hex>         32-byte ApNonce for TSS request (default: random)
      --sep-nonce <hex>        20-byte SepNonce for TSS request (default: random)
      --apticket <file>        pre-fetched personalized IM4M (skips live TSS query)
      --tss-url <url>          HTTPS TSS server URL (default https://gs.apple.com)
      --tss-cacert <pem>       CA bundle for HTTPS --tss-url (default: bundled Apple Root CAs for gs.apple.com)
      --no-personalize         skip TSS personalization and boot/<nsih> creation
      --system-firmware <ver>  target Mac system firmware version for offline builds
                               (required when --isc does not provide SFR/current/SystemVersion.plist)
      --vgid <uuid>            explicit Data / volume-group UUID (default random)
      --data encrypted|plain   the Data volume: encrypted under new Secure Enclave
                               keys as macOS makes it (default on a partition;
                               needs the APFS module's /dev/apfs-keys), or plain
                               (image files only: iBoot will not boot a stub
                               whose Data volume is unencrypted or missing, so
                               a partition always gets an encrypted one)
      --object <file>          Stage 1 m1n1.bin to place in Finish Installation.app
      --format raw|macho       how step2.sh enrolls Stage 1 (default raw)
      --esp-uuid <uuid>        ESP partition UUID for Stage 1 STACKBOT variables
      --chainload <path>       relative path on ESP for Stage 2 (default m1n1/boot.bin)
      --esp <directory>        the mounted ESP, to check the Stage 2 it chainloads
      --step2 <template>       step2.sh template (##VGID##, ##PREBOOT##, ##DISTRO##)
      --app-name <name>        recovery app name in .IAPhysicalMedia
                               (default \"Finish Installation.app\")
      --app <directory>        recovery app bundle directory to copy onto System
      --force                  overwrite non-blank scratch bytes (never protected disks/containers)
      --replace-container <uuid>
                               with --force, replace an existing disposable stub container
                               whose container UUID matches <uuid>
      --owner-container <path> the macOS container (read only), with --owner-mount: write
                               the Mac owner's files into the new group (as owner-sync)
      --owner-mount <dir>      its Preboot volume, mounted read only
      --owner <uuid>           the owner (default: the only user macOS lists)
      --owner-volume-group <uuid>
                               the macOS install to take them from, by its volume
                               group UUID (needed when the container holds more
                               than one; default: the only one)
      --allow-stub-owner       permit reading owner credentials from an owner-enrolled
                               Aurora stub container (for macOS-free hosts)
  inspect           report the stub's state (reads only)
  stage-stage1      write a new Stage 1 beside the current one
      --object <file>          m1n1.bin, or a built boot object
      --format raw|macho       how step2.sh enrolls it (default raw)
      --step2 <template>       a new step2.sh (##VGID##, ##PREBOOT##, ##DISTRO##)
      --esp <directory>        the mounted ESP, to check the Stage 2 it chainloads
  arm-finish        arm Finish Installation, swapping in what is staged
  disarm            undo arm-finish
  check-firmware    check restore media before disarming or growing a stub
      --ipsw <file|https URL> [--basesystem <dmg>]
      --firmware <version> --build <build>   require this exact release
  update-firmware   replace the stub's OS firmware from a restore image
      --dry-run | --stage | --finalize
      --firmware <version> --build <build>   optional release check for plan or stage
      --ipsw <file|https URL>  the full IPSW for this Mac
      --basesystem <dmg>       a decrypted BaseSystem, for an encrypted one
      --personalize            have Apple's signing server personalize the new
                               firmware for this Mac, from Linux (needs --isc)
  rollback          undo every step of the update in progress
  sysfw status      report the Mac's system firmware (iSCPreboot SFR record,
                    /chosen versions, ADT boot-firmware storage backend, NOR/ANS
                    EAN inventory) against a target macOS; reads only; exit 3
                    when below the target, 4 when unknown, 5 when iSCPreboot and
                    the running firmware disagree
  sysfw plan        status, then the steps that would raise the system
                    firmware by one route (dry run; there is no write path)
      --target <version>       the stub macOS it must carry (default 27.2)
      --route <route>          dfu-update (default, proven) | recovery-install |
                               macos-update (proven) | installer-usb (full
                               install only) | stub-finish (refused) |
                               linux-native (refused)
      --ipsw <file|https URL>  check the IPSW has an Update identity for this Mac
      --isc <path>             the iSCPreboot partition (strongly recommended)
      --disk <path>            the whole internal disk (or a GPT image), read
                               only: is there a recoveryOS container? dfu-update
                               refuses a disk without one
      --adt <path>             Apple Device Tree binary (default
                               /sys/firmware/apple/adt when present)
  policy            create the stub's first LocalPolicy from Linux, through the
                    Secure Enclave (/dev/sep-pnon); needs --isc
      --phase plan|txn|write|commit  how far to go (default plan; past plan
                               needs --commit; commit is irreversible)
      --owner-container <path> the macOS container (read only)
      --owner-mount <dir>      its Preboot volume, mounted read only with apfs.ko
      --owner <uuid>           the owner (default: the only user macOS lists)
      --owner-volume-group <uuid>
                               the macOS install, by volume group UUID (default:
                               the only one in the container)
      --uid <n>                the session uid of the owner's context (default 501)
      --password-fd <n>        read the owner's password from this descriptor
      --create-main-full       create Full-Security main (0x4E) + paired-recovery
                               (0x52) LocalPolicy pair bound to a live TSS snuf
                               ticket; on --phase commit, atomically restitches
                               Preboot/Recovery boot/<nsih> before iSCPreboot
                               writes or 0x03 commit (needs --container-uuid)
      --save-ticket <path>     save the snuf-bound IM4M ticket (mode 0600)
      --probe-main-full        non-destructive --phase txn probe of 0x52+0x4E
                               using a random scratch VGID (zero disk writes)
  policy-retire     set the stub's LocalPolicy aside on iSCPreboot (a rename),
                    so that choosing the stub in Startup Options has macOS make
                    a new one for the firmware update-firmware staged; needs
                    --isc. Not while that stub is the Mac's startup default.
      --from-this-stub         allow it while running from that stub: Linux
                               cannot start again until Stage 1 is enrolled
  policy-restore    put it back
  owner-sync        copy the Mac owner's user lists (AdminUserRecoveryInfo,
                    AllUsersInfo, CryptoUserInfo) from the macOS install's
                    Preboot var/db into the stub's, so bputil in the stub's 1TR
                    finds the owner; replaced files are kept as .prev-<sha>
      --owner-container <path> the macOS container (read only)
      --owner-mount <dir>      its Preboot volume, mounted read only
      --owner <uuid>           the owner (default: the only user macOS lists)
      --owner-volume-group <uuid>
                               the macOS install, by volume group UUID (default:
                               the only one in the container)
  finish-upgrade    verify and close a pending automatic handoff on the booted stub
  upgrade-aura      replace only Stage 1 and leave firmware and policies in place
      --list                   list the installed version and signed channel releases
  upgrade-stub      one-command in-place stub firmware + Stage 1 upgrade
                    (default Full main and Recovery policy pair from Linux,
                    single Recovery visit, --two-trip fallback)
      --target <name|VG UUID>  upgrade-stub only, select a different stub on this disk
      Without --target both commands use the stub that booted Linux.
      --dry-run                preview without staging
      --device <stub>          explicit device mode requires --commit for writes
      --status | --rollback | --verify | --finalize
      --firmware <ver>         target OS firmware (default 27.2, checked against
                               the schema v1 qualification table)
      --ipsw <file|https URL>  the full IPSW for this Mac
      --basesystem <dmg>       a decrypted BaseSystem, for an encrypted one
      --qualified-data <path>  override built-in qualified-firmware.json
      --dev-allow-unqualified  development only, requires --target or --device
                               manual verification and cleanup required
      --soc <soc>              override detected SoC (offline image runs)
      --board <board>          override detected board (offline image runs)
      --version <selection>    stable, beta, nightly, edge, exact tag or ./build/
      --i-know-this-is-custom  acknowledge an unsigned local Stage 1 image
      --stage1 <path|ver>      Stage 1 binary, .zip, or tag (default latest)
      --stage1-format raw|macho Stage 1 format (auto-detected if omitted)
      --stage1-sha256 <hex>    expected SHA-256 of the Stage 1 artifact
      --stage1-manifest <path> release manifest JSON for tag / \"latest\" lookup
      --step2 <template>       optional updated step2.sh template
      --launcher-file <path>   companion launcher script/file for Finish Installation.app
                               (may be repeated)
      --esp <directory>        the mounted ESP, to check the Stage 2 target
      --two-trip               skip Linux SEP commit (two-visit Recovery fallback)
      --full-main-policy       explicitly select the default Full policy pair
      --allow-downgrade        permit an older Aura Stage 1 version
      --fallback <name>        choose among eligible temporary startup volumes
      --fallback-default       keep the fallback as NVRAM default until 1TR completes
      --from-this-stub         confirm upgrading the stub that booted this Linux
      --owner-container <path> explicit device mode only, read-only owner source
      --owner-mount <dir>      its Preboot volume, mounted read only
      --owner <uuid>           the owner (default: the only user macOS lists)
      --owner-volume-group <uuid>
                               the macOS install, by volume group UUID
      --uid <n>                owner session uid (default 501)
      --password-fd <n>        read owner password from fd (else no-echo /dev/tty)
      --backup-dir <dir>       SHA-256 verified backup directory
      --state <path>           upgrade state file (default /var/lib/aurora-stub/<uuid>.upgrade-state.json)
      --disk <path>            whole internal disk (GPT backup and in-place grow)
      --grow-stub              grow stub container in place if smaller than target (default on in automatic mode)
      --no-grow-stub           skip automatic in-place stub growth
      --grow-target-mb <mb>    in-place grow target in MiB (default 5722 = 6 GB)
      --recovery-image <path>  verified independent aurora-relocate recovery image/dir for live root move
      --allow-no-recovery-image
                               opt in to live root move without a locally verified recovery image
      --skip-power-check       skip AC adapter check (offline/image rehearsals)
      --poweroff               power off automatically after ReadyForRecovery
  shrink-root       verify and shrink an encrypted (LUKS2+btrfs) or plain root partition
      --disk <path>            whole disk containing the GPT partition table
      --device <path>          partition to shrink from its tail
      --target-mb <mb>         new partition size in MiB (must be smaller than current)
      --mount <path>           mounted filesystem path (auto-detected when omitted)
      --dry-run                verify layout and print shrink plan without writing
      --token-only             require an enrolled token for cryptsetup resize, never prompt
      --non-interactive        never prompt interactively on a terminal
  relocate-grow     crash-safe partition right-shift and in-place stub grow (offline or --live)
      --live                   online shrink + live dm-mirror move of mounted LUKS2 root (no reboot)
      --token-only             with --live, require an enrolled LUKS2 token (never prompt)
      --non-interactive        with --live, never prompt interactively on a terminal
      --recovery-image <path>  with --live, verified independent aurora-relocate recovery image/dir
      --allow-no-recovery-image
                               with --live, opt in without a locally verified recovery image
      --disk <path>            whole disk containing the GPT partition table
      --device <path>          stub partition to grow in place
      --target-mb <mb>         new stub partition size in MiB (must be larger than current)
      --move-through <n>       optional last partition number in the right-shift chain
      --chunk-mb <mb>          chunk size in MiB (default 4; clamped to <= shift)
      --journal-file <path>    external A/B journal file (default: on-disk reserved tail)
      --journal-lba <lba>      explicit on-disk journal start LBA
      --no-grow-apfs           skip in-place APFS container resize after GPT update
      --resume                 resume an interrupted relocation from its A/B journal
      --rollback               roll back an interrupted relocation and restore original GPT
      --status                 inspect relocation journal status without writing
      --dry-run                verify layout, power and offline state without writing
      --skip-power-check       skip AC/battery check (tests/images only)
      --power-supply-root <d>  override /sys/class/power_supply path (tests only)
      --chassis-type <type>    override DT chassis-type (tests only)

options:
  --device <path>              the stub container's partition, or an image of it
  --container-uuid <uuid>      required by mutating commands on existing stubs;
                               optional explicit UUID for `create`
  --isc <path>                 the iSCPreboot partition or image
  --journal <path>             default /var/lib/aurora-stub/<container>.journal
  --commit                     permit writes in explicit device mode
";

#[derive(Default)]
struct Args {
    command: String,
    device: Option<PathBuf>,
    container: Option<String>,
    vgid: Option<String>,
    data: Option<String>,
    name: Option<String>,
    device_class: Option<String>,
    board_id: Option<String>,
    chip_id: Option<String>,
    ecid: Option<String>,
    security_domain: Option<String>,
    ap_nonce: Option<String>,
    sep_nonce: Option<String>,
    apticket: Option<PathBuf>,
    tss_url: Option<String>,
    tss_cacert: Option<PathBuf>,
    no_personalize: bool,
    system_firmware: Option<String>,
    isc: Option<PathBuf>,
    journal: Option<PathBuf>,
    commit: bool,
    force: bool,
    replace_container: Option<String>,
    object: Option<PathBuf>,
    format: Option<String>,
    esp_uuid: Option<String>,
    chainload: Option<String>,
    step2: Option<PathBuf>,
    esp: Option<PathBuf>,
    app_name: Option<String>,
    app: Option<PathBuf>,
    ipsw: Option<String>,
    basesystem: Option<PathBuf>,
    mode: Option<firmware::Mode>,
    phase: Option<String>,
    owner_container: Option<PathBuf>,
    owner_mount: Option<PathBuf>,
    owner: Option<String>,
    owner_volume_group: Option<String>,
    allow_stub_owner: bool,
    uid: Option<String>,
    personalize: bool,
    from_this_stub: bool,
    probe_main_full: bool,
    create_main_full: bool,
    save_ticket: Option<PathBuf>,
    password_fd: Option<String>,
    sysfw_action: Option<String>,
    target: Option<String>,
    route: Option<String>,
    disk: Option<PathBuf>,
    adt: Option<PathBuf>,
    // upgrade-stub options
    upgrade_status: bool,
    upgrade_rollback: bool,
    upgrade_verify: bool,
    firmware: Option<String>,
    build: Option<String>,
    qualified_data: Option<PathBuf>,
    dev_allow_unqualified: bool,
    soc: Option<String>,
    board: Option<String>,
    aura_version: Option<String>,
    custom: bool,
    list_releases: bool,
    interactive: bool,
    peers: Option<Vec<PathBuf>>,
    selection: Option<upgrade_host::Selection>,
    stage1: Option<String>,
    stage1_format: Option<String>,
    stage1_sha256: Option<String>,
    stage1_manifest: Option<PathBuf>,
    stage2_bin: Option<PathBuf>,
    launcher_files: Vec<PathBuf>,
    // offer options
    offer_quiet: bool,
    offer_defer: bool,
    offer_defer_days: Option<String>,
    offer_clear_defer: bool,
    offer_chosen_dir: Option<PathBuf>,
    offer_channel_file: Option<PathBuf>,
    offer_state_dir: Option<PathBuf>,
    two_trip: bool,
    full_main_policy: bool,
    allow_downgrade: bool,
    fallback: Option<String>,
    fallback_default: bool,
    backup_dir: Option<PathBuf>,
    state: Option<PathBuf>,
    grow_stub: bool,
    no_grow_stub: bool,
    grow_target_mb: Option<String>,
    skip_power_check: bool,
    poweroff: bool,
    // shrink-root & relocate-grow options
    target_mb: Option<String>,
    mount: Option<PathBuf>,
    token_only: bool,
    non_interactive: bool,
    move_through: Option<String>,
    chunk_mb: Option<String>,
    journal_file: Option<PathBuf>,
    journal_lba: Option<String>,
    no_grow_apfs: bool,
    relocate_resume: bool,
    relocate_live: bool,
    recovery_image: Option<PathBuf>,
    allow_no_recovery_image: bool,
    power_supply_root: Option<PathBuf>,
    chassis_type: Option<String>,
}

fn parse(mut argv: impl Iterator<Item = String>) -> Result<Args, Error> {
    let usage = |what: String| Error::Usage(format!("{what}\n\n{USAGE}"));
    let mut a = Args {
        command: argv.next().ok_or_else(|| usage("no command".into()))?,
        ..Default::default()
    };
    if a.command == "sysfw" {
        match argv.next().as_deref() {
            Some(act @ ("status" | "plan")) => a.sysfw_action = Some(act.into()),
            _ => return Err(usage("sysfw needs status or plan".into())),
        }
    }
    let command = a.command.clone();
    let allowed: &[&str] = match command.as_str() {
        "finish-upgrade" => {
            if argv.next().is_some() {
                return Err(usage("finish-upgrade takes no options".into()));
            }
            return Ok(a);
        }
        "sysfw" => &["--target", "--route", "--ipsw", "--disk", "--adt"],
        "offer" => &[
            "--status",
            "--quiet",
            "--defer",
            "--defer-days",
            "--clear-defer",
            "--esp",
            "--chosen-dir",
            "--channel-file",
            "--state-dir",
        ],
        "create" => &[
            "--ipsw",
            "--basesystem",
            "--name",
            "--device-class",
            "--board-id",
            "--chip-id",
            "--ecid",
            "--security-domain",
            "--ap-nonce",
            "--sep-nonce",
            "--apticket",
            "--tss-url",
            "--tss-cacert",
            "--no-personalize",
            "--system-firmware",
            "--vgid",
            "--data",
            "--object",
            "--format",
            "--esp-uuid",
            "--chainload",
            "--esp",
            "--step2",
            "--app-name",
            "--app",
            "--force",
            "--replace-container",
            "--owner-container",
            "--owner-mount",
            "--owner",
            "--owner-volume-group",
            "--allow-stub-owner",
        ],
        "inspect" | "policy-restore" => &[],
        "policy-retire" => &["--from-this-stub"],
        "policy" => &[
            "--phase",
            "--owner-container",
            "--owner-mount",
            "--owner",
            "--owner-volume-group",
            "--allow-stub-owner",
            "--uid",
            "--password-fd",
            "--probe-main-full",
            "--create-main-full",
            "--save-ticket",
            "--tss-url",
            "--tss-cacert",
        ],
        "owner-sync" => &[
            "--owner-container",
            "--owner-mount",
            "--owner",
            "--owner-volume-group",
            "--allow-stub-owner",
        ],
        "stage-stage1" => &["--object", "--format", "--step2", "--esp"],
        "arm-finish" | "disarm" | "rollback" => &[],
        "restitch-boot" => &["--apticket"],
        "check-firmware" => &["--ipsw", "--basesystem", "--firmware", "--build"],
        "update-firmware" => &[
            "--firmware",
            "--build",
            "--ipsw",
            "--basesystem",
            "--dry-run",
            "--stage",
            "--finalize",
            "--personalize",
            "--apticket",
            "--tss-url",
            "--tss-cacert",
        ],
        "upgrade-aura" => &[
            "--dry-run",
            "--status", "--verify", "--finalize", "--rollback", "--state", "--esp", "--stage2-bin",
            "--version", "--list", "--i-know-this-is-custom", "--allow-downgrade",
        ],
        "upgrade-stub" => &[
            "--target",
            "--dry-run",
            "--version", "--i-know-this-is-custom",
            "--status",
            "--rollback",
            "--verify",
            "--finalize",
            "--firmware",
            "--ipsw",
            "--basesystem",
            "--apticket",
            "--tss-url",
            "--tss-cacert",
            "--qualified-data",
            "--dev-allow-unqualified",
            "--allow-missing-fwabi",
            "--soc",
            "--board",
            "--stage1",
            "--stage1-format",
            "--stage1-sha256",
            "--stage2-bin",
            "--stage1-manifest",
            "--step2",
            "--launcher-file",
            "--esp",
            "--allow-downgrade",
            "--two-trip",
            "--full-main-policy",
            "--fallback",
            "--fallback-default",
            "--from-this-stub",
            "--owner-container",
            "--owner-mount",
            "--owner",
            "--owner-volume-group",
            "--allow-stub-owner",
            "--uid",
            "--password-fd",
            "--backup-dir",
            "--state",
            "--disk",
            "--grow-stub",
            "--no-grow-stub",
            "--grow-target-mb",
            "--skip-power-check",
            "--poweroff",
            "--token-only",
            "--non-interactive",
            "--recovery-image",
            "--allow-no-recovery-image",
            "--power-supply-root",
            "--chassis-type",
        ],
        "shrink-root" => &[
            "--disk",
            "--target-mb",
            "--mount",
            "--dry-run",
            "--token-only",
            "--non-interactive",
        ],
        "relocate-grow" => &[
            "--disk",
            "--target-mb",
            "--move-through",
            "--chunk-mb",
            "--journal-file",
            "--journal-lba",
            "--no-grow-apfs",
            "--resume",
            "--rollback",
            "--status",
            "--dry-run",
            "--live",
            "--token-only",
            "--non-interactive",
            "--recovery-image",
            "--allow-no-recovery-image",
            "--skip-power-check",
            "--power-supply-root",
            "--chassis-type",
        ],
        "-h" | "--help" | "help" => return Err(Error::Usage(USAGE.into())),
        other => return Err(usage(format!("unknown command {other:?}"))),
    };
    while let Some(arg) = argv.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f.to_string(), Some(v.to_string())),
            None => (arg.clone(), None),
        };
        if command == "relocate-grow" && flag == "--journal" {
            return Err(usage(
                "relocate-grow takes --journal-file or --journal-lba instead of --journal".into(),
            ));
        }
        let common = [
            "--device",
            "--container-uuid",
            "--isc",
            "--journal",
            "--commit",
        ];
        if !common.contains(&flag.as_str()) && !allowed.contains(&flag.as_str()) {
            return Err(usage(format!("{command} takes no {flag}")));
        }
        if matches!(
            flag.as_str(),
            "--commit"
                | "--force"
                | "--no-personalize"
                | "--dry-run"
                | "--stage"
                | "--finalize"
                | "--personalize"
                | "--from-this-stub"
                | "--probe-main-full"
                | "--create-main-full"
                | "--allow-stub-owner"
                | "--status"
                | "--rollback"
                | "--verify"
                | "--dev-allow-unqualified"
                | "--allow-missing-fwabi"
                | "--list"
                | "--i-know-this-is-custom"
                | "--allow-downgrade"
                | "--two-trip"
                | "--full-main-policy"
                | "--fallback-default"
                | "--grow-stub"
                | "--no-grow-stub"
                | "--skip-power-check"
                | "--poweroff"
                | "--token-only"
                | "--non-interactive"
                | "--no-grow-apfs"
                | "--resume"
                | "--live"
                | "--allow-no-recovery-image"
                | "--quiet"
                | "--defer"
                | "--clear-defer"
        ) {
            if inline.is_some() {
                return Err(usage(format!("{flag} takes no value")));
            }
            let mode = match flag.as_str() {
                "--commit" => {
                    if std::mem::replace(&mut a.commit, true) {
                        return Err(usage("--commit given twice".into()));
                    }
                    continue;
                }
                "--force" => {
                    if std::mem::replace(&mut a.force, true) {
                        return Err(usage("--force given twice".into()));
                    }
                    continue;
                }
                "--no-personalize" => {
                    if std::mem::replace(&mut a.no_personalize, true) {
                        return Err(usage("--no-personalize given twice".into()));
                    }
                    continue;
                }
                "--personalize" => {
                    if std::mem::replace(&mut a.personalize, true) {
                        return Err(usage("--personalize given twice".into()));
                    }
                    continue;
                }
                "--from-this-stub" => {
                    if std::mem::replace(&mut a.from_this_stub, true) {
                        return Err(usage("--from-this-stub given twice".into()));
                    }
                    continue;
                }
                "--status" => {
                    if std::mem::replace(&mut a.upgrade_status, true) {
                        return Err(usage("--status given twice".into()));
                    }
                    continue;
                }
                "--rollback" => {
                    if std::mem::replace(&mut a.upgrade_rollback, true) {
                        return Err(usage("--rollback given twice".into()));
                    }
                    continue;
                }
                "--verify" => {
                    if std::mem::replace(&mut a.upgrade_verify, true) {
                        return Err(usage("--verify given twice".into()));
                    }
                    continue;
                }
                "--dev-allow-unqualified" | "--allow-missing-fwabi" => {
                    if std::mem::replace(&mut a.dev_allow_unqualified, true) {
                        return Err(usage(format!("{flag} given twice")));
                    }
                    continue;
                }
                "--list" | "--i-know-this-is-custom" => {
                    let slot = if flag == "--list" { &mut a.list_releases } else { &mut a.custom };
                    if std::mem::replace(slot, true) {
                        return Err(usage(format!("{flag} given twice")));
                    }
                    continue;
                }
                "--allow-downgrade" => {
                    if std::mem::replace(&mut a.allow_downgrade, true) {
                        return Err(usage("--allow-downgrade given twice".into()));
                    }
                    continue;
                }
                "--two-trip" => {
                    if std::mem::replace(&mut a.two_trip, true) {
                        return Err(usage("--two-trip given twice".into()));
                    }
                    continue;
                }
                "--full-main-policy" => {
                    if std::mem::replace(&mut a.full_main_policy, true) {
                        return Err(usage("--full-main-policy given twice".into()));
                    }
                    continue;
                }
                "--fallback-default" => {
                    if std::mem::replace(&mut a.fallback_default, true) {
                        return Err(usage("--fallback-default given twice".into()));
                    }
                    continue;
                }
                "--grow-stub" => {
                    if std::mem::replace(&mut a.grow_stub, true) {
                        return Err(usage("--grow-stub given twice".into()));
                    }
                    continue;
                }
                "--no-grow-stub" => {
                    if std::mem::replace(&mut a.no_grow_stub, true) {
                        return Err(usage("--no-grow-stub given twice".into()));
                    }
                    continue;
                }
                "--skip-power-check" => {
                    if std::mem::replace(&mut a.skip_power_check, true) {
                        return Err(usage("--skip-power-check given twice".into()));
                    }
                    continue;
                }
                "--poweroff" => {
                    if std::mem::replace(&mut a.poweroff, true) {
                        return Err(usage("--poweroff given twice".into()));
                    }
                    continue;
                }
                "--token-only" => {
                    if std::mem::replace(&mut a.token_only, true) {
                        return Err(usage("--token-only given twice".into()));
                    }
                    continue;
                }
                "--non-interactive" => {
                    if std::mem::replace(&mut a.non_interactive, true) {
                        return Err(usage("--non-interactive given twice".into()));
                    }
                    continue;
                }
                "--no-grow-apfs" => {
                    if std::mem::replace(&mut a.no_grow_apfs, true) {
                        return Err(usage("--no-grow-apfs given twice".into()));
                    }
                    continue;
                }
                "--resume" => {
                    if std::mem::replace(&mut a.relocate_resume, true) {
                        return Err(usage("--resume given twice".into()));
                    }
                    continue;
                }
                "--live" => {
                    if std::mem::replace(&mut a.relocate_live, true) {
                        return Err(usage("--live given twice".into()));
                    }
                    continue;
                }
                "--allow-no-recovery-image" => {
                    if std::mem::replace(&mut a.allow_no_recovery_image, true) {
                        return Err(usage("--allow-no-recovery-image given twice".into()));
                    }
                    continue;
                }
                "--probe-main-full" => {
                    if std::mem::replace(&mut a.probe_main_full, true) {
                        return Err(usage("--probe-main-full given twice".into()));
                    }
                    continue;
                }
                "--create-main-full" => {
                    if std::mem::replace(&mut a.create_main_full, true) {
                        return Err(usage("--create-main-full given twice".into()));
                    }
                    continue;
                }
                "--allow-stub-owner" => {
                    if std::mem::replace(&mut a.allow_stub_owner, true) {
                        return Err(usage("--allow-stub-owner given twice".into()));
                    }
                    continue;
                }
                "--quiet" => {
                    if std::mem::replace(&mut a.offer_quiet, true) {
                        return Err(usage("--quiet given twice".into()));
                    }
                    continue;
                }
                "--defer" => {
                    if std::mem::replace(&mut a.offer_defer, true) {
                        return Err(usage("--defer given twice".into()));
                    }
                    continue;
                }
                "--clear-defer" => {
                    if std::mem::replace(&mut a.offer_clear_defer, true) {
                        return Err(usage("--clear-defer given twice".into()));
                    }
                    continue;
                }
                "--dry-run" => firmware::Mode::DryRun,
                "--stage" => firmware::Mode::Stage,
                _ => firmware::Mode::Finalize,
            };
            if a.mode.replace(mode).is_some() {
                return Err(usage(
                    "give one of --dry-run, --stage and --finalize".into(),
                ));
            }
            continue;
        }
        let value = match inline {
            Some(v) => v,
            None => argv
                .next()
                .ok_or_else(|| usage(format!("{flag} needs a value")))?,
        };
        let slot = match flag.as_str() {
            "--device" => a.device.replace(value.into()).map(drop),
            "--container-uuid" => a.container.replace(value).map(drop),
            "--replace-container" => a.replace_container.replace(value).map(drop),
            "--vgid" => a.vgid.replace(value).map(drop),
            "--data" => a.data.replace(value).map(drop),
            "--name" => a.name.replace(value).map(drop),
            "--device-class" => a.device_class.replace(value).map(drop),
            "--board-id" => a.board_id.replace(value).map(drop),
            "--chip-id" => a.chip_id.replace(value).map(drop),
            "--ecid" => a.ecid.replace(value).map(drop),
            "--security-domain" => a.security_domain.replace(value).map(drop),
            "--ap-nonce" => a.ap_nonce.replace(value).map(drop),
            "--sep-nonce" => a.sep_nonce.replace(value).map(drop),
            "--apticket" => a.apticket.replace(value.into()).map(drop),
            "--tss-url" => a.tss_url.replace(value).map(drop),
            "--tss-cacert" => a.tss_cacert.replace(value.into()).map(drop),
            "--system-firmware" => a.system_firmware.replace(value).map(drop),
            "--isc" => a.isc.replace(value.into()).map(drop),
            "--journal" => a.journal.replace(value.into()).map(drop),
            "--object" => a.object.replace(value.into()).map(drop),
            "--format" => a.format.replace(value).map(drop),
            "--esp-uuid" => a.esp_uuid.replace(value).map(drop),
            "--chainload" => a.chainload.replace(value).map(drop),
            "--step2" => a.step2.replace(value.into()).map(drop),
            "--esp" => a.esp.replace(value.into()).map(drop),
            "--app-name" => a.app_name.replace(value).map(drop),
            "--app" => a.app.replace(value.into()).map(drop),
            "--ipsw" => a.ipsw.replace(value).map(drop),
            "--basesystem" => a.basesystem.replace(value.into()).map(drop),
            "--phase" => a.phase.replace(value).map(drop),
            "--owner-container" => a.owner_container.replace(value.into()).map(drop),
            "--owner-mount" => a.owner_mount.replace(value.into()).map(drop),
            "--owner" => a.owner.replace(value).map(drop),
            "--owner-volume-group" => a.owner_volume_group.replace(value).map(drop),
            "--uid" => a.uid.replace(value).map(drop),
            "--password-fd" => a.password_fd.replace(value).map(drop),
            "--save-ticket" => a.save_ticket.replace(value.into()).map(drop),
            "--target" => a.target.replace(value).map(drop),
            "--route" => a.route.replace(value).map(drop),
            "--disk" => a.disk.replace(value.into()).map(drop),
            "--adt" => a.adt.replace(value.into()).map(drop),
            "--firmware" => a.firmware.replace(value).map(drop),
            "--build" => a.build.replace(value).map(drop),
            "--qualified-data" => a.qualified_data.replace(value.into()).map(drop),
            "--soc" => a.soc.replace(value).map(drop),
            "--board" => a.board.replace(value).map(drop),
            "--version" => a.aura_version.replace(value).map(drop),
            "--stage1" => a.stage1.replace(value).map(drop),
            "--stage1-format" => a.stage1_format.replace(value).map(drop),
            "--stage1-sha256" => a.stage1_sha256.replace(value).map(drop),
            "--stage1-manifest" => a.stage1_manifest.replace(value.into()).map(drop),
            "--stage2-bin" => a.stage2_bin.replace(value.into()).map(drop),
            "--defer-days" => a.offer_defer_days.replace(value).map(drop),
            "--chosen-dir" => a.offer_chosen_dir.replace(value.into()).map(drop),
            "--channel-file" => a.offer_channel_file.replace(value.into()).map(drop),
            "--state-dir" => a.offer_state_dir.replace(value.into()).map(drop),
            "--launcher-file" => {
                a.launcher_files.push(value.into());
                None
            }
            "--fallback" => a.fallback.replace(value).map(drop),
            "--backup-dir" => a.backup_dir.replace(value.into()).map(drop),
            "--state" => a.state.replace(value.into()).map(drop),
            "--grow-target-mb" => a.grow_target_mb.replace(value).map(drop),
            "--target-mb" => a.target_mb.replace(value).map(drop),
            "--mount" => a.mount.replace(value.into()).map(drop),
            "--move-through" => a.move_through.replace(value).map(drop),
            "--chunk-mb" => a.chunk_mb.replace(value).map(drop),
            "--journal-file" => a.journal_file.replace(value.into()).map(drop),
            "--journal-lba" => a.journal_lba.replace(value).map(drop),
            "--recovery-image" => a.recovery_image.replace(value.into()).map(drop),
            "--power-supply-root" => a.power_supply_root.replace(value.into()).map(drop),
            "--chassis-type" => a.chassis_type.replace(value).map(drop),
            _ => unreachable!("flag checked against the allowed list"),
        };
        if slot.is_some() {
            return Err(usage(format!("{flag} given twice")));
        }
    }
    if matches!(a.command.as_str(), "upgrade-aura" | "upgrade-stub")
        && a.mode == Some(firmware::Mode::DryRun)
        && (a.commit || a.upgrade_status || a.upgrade_rollback || a.upgrade_verify || a.poweroff)
    {
        return Err(usage("--dry-run only previews a new upgrade".into()));
    }
    if a.command == "check-firmware" || (a.command == "update-firmware"
        && (a.firmware.is_some() || a.build.is_some()))
    {
        if a.mode == Some(firmware::Mode::Finalize)
            || a.firmware.as_deref().is_none_or(|v| v.trim().is_empty())
            || a.build.as_deref().is_none_or(|b| b.trim().is_empty())
        {
            return Err(usage("give --firmware and --build together for a restore plan or stage".into()));
        }
    }
    if a.command == "upgrade-stub" && let Some(target) = &a.target {
        if a.device.is_some() || a.container.is_some() || a.from_this_stub || a.isc.is_some() {
            return Err(usage("--target cannot be combined with an explicit device or --from-this-stub".into()));
        }
        if target.trim().is_empty() || target.trim() != target
            || target.starts_with('-') || target.contains('/') || target.chars().any(char::is_control) {
            return Err(usage("--target needs an exact volume name or volume group UUID".into()));
        }
    }
    if a.list_releases && (a.commit || a.device.is_some() || a.container.is_some()
        || a.journal.is_some() || a.isc.is_some() || a.state.is_some() || a.esp.is_some()
        || a.aura_version.is_some() || a.allow_downgrade || a.custom || a.upgrade_status
        || a.upgrade_verify || a.upgrade_rollback || a.mode.is_some())
    {
        return Err(usage("use upgrade-aura --list by itself".into()));
    }
    if a.aura_version.is_some() && (a.stage1.is_some() || a.stage1_manifest.is_some()
        || a.stage1_format.is_some() || a.stage1_sha256.is_some())
    {
        return Err(usage("--version cannot be combined with --stage1 options".into()));
    }
    if a.custom && !a.aura_version.as_deref().is_some_and(stage1_release::custom_path) {
        return Err(usage("--i-know-this-is-custom requires --version with an explicit local path".into()));
    }
    Ok(a)
}

/// The UUID given as `flag` (--owner, --owner-volume-group), if any.
fn uuid_arg(flag: &str, value: Option<&str>) -> Result<Option<[u8; 16]>, Error> {
    match value {
        Some(u) => stub::parse_uuid(u)
            .map(Some)
            .ok_or_else(|| Error::Usage(format!("{flag} is not a UUID\n\n{USAGE}"))),
        None => Ok(None),
    }
}

/// The Mac owner's files for `create`: both of --owner-container and
/// --owner-mount, or neither (and --owner and --owner-volume-group only with
/// them).
fn create_owner(a: &Args) -> Result<Option<owner::OwnerFiles>, Error> {
    let usage = |what: &str| Error::Usage(format!("{what}\n\n{USAGE}"));
    match (&a.owner_container, &a.owner_mount) {
        (Some(cont), Some(mount)) => {
            let explicit = uuid_arg("--owner", a.owner.as_deref())?;
            let group = uuid_arg("--owner-volume-group", a.owner_volume_group.as_deref())?;
            let files = owner::OwnerFiles::from_container(
                cont,
                mount,
                explicit,
                group,
                a.allow_stub_owner,
            )?;
            Ok(Some(files))
        }
        (None, None)
            if a.owner.is_none() && a.owner_volume_group.is_none() && !a.allow_stub_owner =>
        {
            Ok(None)
        }
        _ => Err(usage(
            "create needs --owner-container and --owner-mount together \
             (and --owner and --owner-volume-group only with them)",
        )),
    }
}

fn run(mut a: Args) -> Result<(), Error> {
    let usage = |what: &str| Error::Usage(format!("{what}\n\n{USAGE}"));
    if a.list_releases { return stage1_catalog::list(); }
    if a.command == "finish-upgrade" {
        return upgrade_host::finish();
    }
    if a.command == "shrink-root" {
        let Some(disk) = a.disk.clone() else {
            return Err(usage("shrink-root needs --disk <whole-disk>"));
        };
        let Some(partition) = a.device.clone() else {
            return Err(usage("shrink-root needs --device <partition>"));
        };
        let Some(target_mb_str) = a.target_mb.as_deref() else {
            return Err(usage("shrink-root needs --target-mb <mib>"));
        };
        let target_mb: u64 = target_mb_str
            .parse()
            .map_err(|_| usage("--target-mb must be a positive integer MiB value"))?;
        let target_bytes = target_mb
            .checked_mul(1024 * 1024)
            .ok_or_else(|| usage("--target-mb overflow"))?;
        if a.token_only && a.non_interactive {
            return Err(usage("use at most one of --token-only and --non-interactive"));
        }
        let auth_policy = if a.token_only {
            luks_shrink::ResizeAuthPolicy::TokenOnly
        } else if a.non_interactive {
            luks_shrink::ResizeAuthPolicy::NonInteractiveOnly
        } else {
            luks_shrink::ResizeAuthPolicy::TryNonInteractiveThenPrompt
        };
        let dry_run = a.mode == Some(firmware::Mode::DryRun);
        if dry_run && a.commit {
            return Err(usage("shrink-root cannot combine --dry-run and --commit"));
        }
        return luks_shrink::run_shrink_root(&luks_shrink::ShrinkOptions {
            disk,
            partition,
            target_bytes,
            mountpoint: a.mount.clone(),
            auth_policy,
            dry_run,
            commit: a.commit,
        });
    }
    if a.command == "relocate-grow" {
        let Some(disk) = a.disk.clone() else {
            return Err(usage("relocate-grow needs --disk <whole-disk>"));
        };
        let mode_count = usize::from(a.relocate_resume)
            + usize::from(a.upgrade_rollback)
            + usize::from(a.upgrade_status);
        if mode_count > 1 {
            return Err(usage(
                "use at most one of --resume, --rollback, and --status",
            ));
        }
        let action = if a.upgrade_status {
            stub_relocate::RelocateAction::Status
        } else if a.relocate_resume {
            stub_relocate::RelocateAction::Resume
        } else if a.upgrade_rollback {
            stub_relocate::RelocateAction::Rollback
        } else {
            stub_relocate::RelocateAction::Start
        };
        let target_bytes = match a.target_mb.as_deref() {
            Some(s) => {
                let mb: u64 = s
                    .parse()
                    .map_err(|_| usage("--target-mb must be a positive integer MiB value"))?;
                Some(
                    mb.checked_mul(1024 * 1024)
                        .ok_or_else(|| usage("--target-mb overflow"))?,
                )
            }
            None => None,
        };
        let move_through = match a.move_through.as_deref() {
            Some(s) => {
                let n: usize = s
                    .parse()
                    .map_err(|_| usage("--move-through must be a positive partition number"))?;
                if n == 0 {
                    return Err(usage("--move-through must be >= 1"));
                }
                Some(n)
            }
            None => None,
        };
        let chunk_bytes = match a.chunk_mb.as_deref() {
            Some(s) => {
                let mb: u64 = s
                    .parse()
                    .map_err(|_| usage("--chunk-mb must be a positive integer MiB value"))?;
                Some(
                    mb.checked_mul(1024 * 1024)
                        .ok_or_else(|| usage("--chunk-mb overflow"))?,
                )
            }
            None => None,
        };
        let journal_lba = match a.journal_lba.as_deref() {
            Some(s) => Some(
                s.parse::<u64>()
                    .map_err(|_| usage("--journal-lba must be an unsigned integer LBA"))?,
            ),
            None => None,
        };
        let dry_run = a.mode == Some(firmware::Mode::DryRun);
        if dry_run && a.commit {
            return Err(usage("relocate-grow cannot combine --dry-run and --commit"));
        }
        if a.relocate_live {
            if action != stub_relocate::RelocateAction::Start {
                return Err(usage(
                    "relocate-grow --live cannot combine with --resume, --rollback, or --status",
                ));
            }
            if a.journal_file.is_some() || a.journal_lba.is_some() || move_through.is_some() {
                return Err(usage(
                    "relocate-grow --live uses the automatic on-disk tail journal and moving chain",
                ));
            }
            let Some(stub_partition) = a.device.clone() else {
                return Err(usage("relocate-grow --live needs --device <stub-partition>"));
            };
            let Some(target_bytes) = target_bytes else {
                return Err(usage("relocate-grow --live needs --target-mb <mib>"));
            };
            let auth_policy = if a.token_only {
                luks_shrink::ResizeAuthPolicy::TokenOnly
            } else if a.non_interactive {
                luks_shrink::ResizeAuthPolicy::NonInteractiveOnly
            } else {
                luks_shrink::ResizeAuthPolicy::TryNonInteractiveThenPrompt
            };
            return live_relocate::run_live_relocate_grow(&live_relocate::LiveRelocateOptions {
                disk,
                stub_partition,
                target_bytes,
                chunk_bytes,
                grow_apfs: !a.no_grow_apfs,
                dry_run,
                commit: a.commit,
                auth_policy,
                skip_power_check: a.skip_power_check,
                power_supply_root: a.power_supply_root.clone(),
                chassis_type: a.chassis_type.clone(),
                recovery_image: a.recovery_image.clone(),
                allow_no_recovery_image: a.allow_no_recovery_image,
            });
        }
        return stub_relocate::run_relocate_grow(&stub_relocate::RelocateOptions {
            action,
            disk,
            stub_partition: a.device.clone(),
            target_bytes,
            move_through,
            chunk_bytes,
            journal_file: a.journal_file.clone(),
            journal_lba,
            grow_apfs: !a.no_grow_apfs,
            dry_run,
            commit: a.commit,
            skip_power_check: a.skip_power_check,
            power_supply_root: a.power_supply_root.clone(),
            chassis_type: a.chassis_type.clone(),
        });
    }
    if matches!(a.command.as_str(), "upgrade-stub" | "upgrade-aura") {
        upgrade_host::configure(&mut a)?;
    }
    if a.command == "offer" {
        if a.device.is_some() || a.commit || a.journal.is_some() || a.container.is_some() || a.isc.is_some() {
            return Err(usage(
                "offer takes no --device, --isc, --commit, --journal or --container-uuid",
            ));
        }
        if a.offer_defer && a.offer_defer_days.is_some() {
            return Err(usage("give either --defer or --defer-days, not both"));
        }
        let defer_days = if let Some(raw) = a.offer_defer_days {
            let days = raw
                .parse::<u64>()
                .map_err(|_| usage("--defer-days must be a positive integer"))?;
            Some(Some(days))
        } else if a.offer_defer {
            Some(None)
        } else {
            None
        };
        return offer::run(&offer::Args {
            status: a.upgrade_status,
            quiet: a.offer_quiet,
            defer_days,
            clear_defer: a.offer_clear_defer,
            chosen_dir: a.offer_chosen_dir,
            esp: a.esp,
            channel_file: a.offer_channel_file,
            state_dir: a.offer_state_dir,
        });
    }
    if a.command == "sysfw" {
        if a.device.is_some() || a.commit || a.journal.is_some() || a.container.is_some() {
            return Err(usage(
                "sysfw takes only --isc, --disk, --adt, --target, --route and --ipsw",
            ));
        }
        if a.sysfw_action.as_deref() == Some("status") && (a.route.is_some() || a.ipsw.is_some()) {
            return Err(usage("--route and --ipsw belong to sysfw plan"));
        }
        let verdict = sysfw::run(&sysfw::Args {
            action: a.sysfw_action.unwrap_or_default(),
            isc: a.isc,
            target: a.target,
            route: a.route,
            ipsw: a.ipsw,
            disk: a.disk,
            adt: a.adt,
        })?;
        return Err(Error::Exit(match verdict {
            sysfw::Verdict::Meets => 0,
            sysfw::Verdict::Below => sysfw::EXIT_BELOW,
            sysfw::Verdict::Unknown => sysfw::EXIT_UNKNOWN,
            sysfw::Verdict::Inconsistent => sysfw::EXIT_INCONSISTENT,
        }));
    }
    let Some(device) = a.device.clone() else {
        return Err(usage("name the stub with --device"));
    };
    let container = match &a.container {
        Some(text) => {
            Some(stub::parse_uuid(text).ok_or_else(|| usage("--container-uuid is not a UUID"))?)
        }
        None => None,
    };
    if a.command == "create" {
        if a.journal.is_some() {
            return Err(usage("create takes no --journal"));
        }
        let owner = create_owner(&a)?;
        let Some(ipsw) = a.ipsw else {
            return Err(usage("create needs --ipsw"));
        };
        let vgid = match &a.vgid {
            Some(text) => Some(stub::parse_uuid(text).ok_or_else(|| usage("--vgid is not a UUID"))?),
            None => None,
        };
        let replace_container = match &a.replace_container {
            Some(text) => Some(
                stub::parse_uuid(text)
                    .ok_or_else(|| usage("--replace-container is not a UUID"))?,
            ),
            None => None,
        };
        let data = match a.data.as_deref() {
            None => create::DataMode::Auto,
            Some("encrypted") => create::DataMode::Encrypted,
            Some("plain") => create::DataMode::Plain,
            Some(_) => return Err(usage("--data is encrypted or plain")),
        };
        let format = match a.format.as_deref() {
            None => m1n1::Format::Raw,
            Some(f) => m1n1::Format::parse(f).ok_or_else(|| usage("--format is raw or macho"))?,
        };
        return create::run(&create::CreateArgs {
            device,
            container_uuid: container,
            replace_container,
            vgid,
            data,
            name: a.name.unwrap_or_else(|| "Aurora Linux".into()),
            ipsw,
            basesystem: a.basesystem,
            device_class: a.device_class,
            board_id: a.board_id,
            chip_id: a.chip_id,
            ecid: a.ecid,
            security_domain: a.security_domain,
            ap_nonce: a.ap_nonce,
            sep_nonce: a.sep_nonce,
            apticket: a.apticket,
            tss_url: a.tss_url,
            tss_cacert: a.tss_cacert,
            no_personalize: a.no_personalize,
            system_firmware: a.system_firmware,
            isc: a.isc,
            object: a.object,
            format,
            esp_uuid: a.esp_uuid,
            chainload: a.chainload,
            esp: a.esp,
            step2: a.step2,
            app_name: a.app_name.unwrap_or_else(|| "Finish Installation.app".into()),
            app_dir: a.app,
            force: a.force,
            commit: a.commit,
            owner,
        });
    }
    if a.command == "policy" {
        return policy_command(a, device, container);
    }
    if matches!(a.command.as_str(), "upgrade-stub" | "upgrade-aura") {
        return upgrade_stub_command(a, device, container);
    }
    if matches!(a.command.as_str(), "policy-retire" | "policy-restore") {
        return rename_policies(a, device, container);
    }
    let writes = match a.command.as_str() {
        "inspect" | "check-firmware" => false,
        "update-firmware" => a.mode != Some(firmware::Mode::DryRun),
        _ => true,
    };
    if a.commit && !writes {
        return Err(usage(&format!("{} never writes; drop --commit", a.command)));
    }
    let opts = Options {
        device,
        container,
        journal: a.journal,
        isc: a.isc,
        commit: a.commit,
    };
    let partition = std::fs::metadata(&opts.device)
        .map(|m| std::os::unix::fs::FileTypeExt::is_block_device(&m.file_type()))
        .unwrap_or(false);
    let mut s = Session::open(opts, writes)?;
    if writes && !s.commit {
        println!("plan only: nothing is written without --commit");
    }
    match a.command.as_str() {
        "inspect" => inspect::run(&s, partition),
        "stage-stage1" => {
            let format = match a.format.as_deref() {
                None => m1n1::Format::Raw,
                Some(f) => {
                    m1n1::Format::parse(f).ok_or_else(|| usage("--format is raw or macho"))?
                }
            };
            let Some(object) = a.object else {
                return Err(usage("stage-stage1 needs --object"));
            };
            stage1::stage(
                &mut s,
                &stage1::Stage1Args {
                    object,
                    format,
                    step2: a.step2,
                    esp: a.esp,
                },
            )
        }
        "owner-sync" => {
            let explicit = uuid_arg("--owner", a.owner.as_deref())?;
            let group = uuid_arg("--owner-volume-group", a.owner_volume_group.as_deref())?;
            let (Some(cont), Some(mount)) = (a.owner_container, a.owner_mount) else {
                return Err(usage("owner-sync needs --owner-container and --owner-mount"));
            };
            owner::sync(
                &mut s,
                &owner::OwnerFiles::from_container(
                    &cont,
                    &mount,
                    explicit,
                    group,
                    a.allow_stub_owner,
                )?,
            )
        }
        "arm-finish" => stage1::arm(&mut s),
        "disarm" => stage1::disarm(&mut s),
        "rollback" => stage1::rollback(&mut s),
        "restitch-boot" => {
            let Some(isc) = s.isc.clone() else {
                return Err(usage("restitch-boot needs --isc <iSCPreboot partition>"));
            };
            let Some(apticket) = a.apticket else {
                return Err(usage("restitch-boot needs --apticket <im4m path>"));
            };
            firmware::restitch_boot(&mut s, &isc, &apticket)
        }
        "check-firmware" => firmware::check_media(
            &s,
            a.ipsw,
            a.basesystem,
            a.firmware.as_deref().zip(a.build.as_deref()).expect("required by parse"),
        ),
        "update-firmware" => {
            let Some(mode) = a.mode else {
                return Err(usage(
                    "update-firmware needs --dry-run, --stage or --finalize",
                ));
            };
            if !a.personalize
                && (a.apticket.is_some() || a.tss_url.is_some() || a.tss_cacert.is_some())
            {
                return Err(usage(
                    "--apticket, --tss-url and --tss-cacert go with --personalize",
                ));
            }
            let args = firmware::Args {
                ipsw: a.ipsw,
                basesystem: a.basesystem,
                mode,
                personalize: a.personalize.then_some(firmware::Personalize {
                    apticket: a.apticket,
                    tss_url: a.tss_url,
                    tss_cacert: a.tss_cacert,
                }),
            };
            match a.firmware.as_deref().zip(a.build.as_deref()) {
                Some(expected) => firmware::stage_release(&mut s, &args, expected),
                None => firmware::run(&mut s, &args),
            }
        }
        _ => unreachable!("command checked by parse"),
    }
}

fn upgrade_policy_mode(two_trip: bool, full: bool) -> Result<upgrade_stub::PolicyMode, Error> {
    match (two_trip, full) {
        (true, true) => Err(Error::Usage(
            "--two-trip and --full-main-policy cannot be used together".into(),
        )),
        (true, false) => Ok(upgrade_stub::PolicyMode::TwoTrip),
        (false, _) => Ok(upgrade_stub::PolicyMode::FullMainAndRecovery),
    }
}

fn upgrade_stub_command(
    a: Args,
    device: PathBuf,
    container: Option<[u8; 16]>,
) -> Result<(), Error> {
    let usage = |what: &str| Error::Usage(format!("{what}\n\n{USAGE}"));
    let Some(isc) = a.isc else {
        return Err(usage("upgrade-stub needs --isc <iSCPreboot partition>"));
    };
    let finalize = a.mode == Some(firmware::Mode::Finalize);
    let mode_count = usize::from(a.upgrade_status)
        + usize::from(a.upgrade_rollback)
        + usize::from(a.upgrade_verify)
        + usize::from(finalize);
    if mode_count > 1 {
        return Err(usage(
            "give at most one of --status, --rollback, --verify and --finalize",
        ));
    }
    let action = if a.upgrade_status {
        if a.commit {
            return Err(usage("upgrade-stub --status never writes; drop --commit"));
        }
        upgrade_stub::Action::Status
    } else if a.upgrade_rollback {
        upgrade_stub::Action::Rollback
    } else if a.upgrade_verify {
        if a.commit {
            return Err(usage("upgrade-stub --verify never writes; drop --commit"));
        }
        upgrade_stub::Action::Verify
    } else if finalize {
        upgrade_stub::Action::Finalize
    } else {
        upgrade_stub::Action::Upgrade
    };
    let stage1_format = match a.stage1_format.as_deref() {
        None => None,
        Some(f) => Some(
            m1n1::Format::parse(f)
                .ok_or_else(|| usage("--stage1-format is raw or macho"))?,
        ),
    };
    let uid = match &a.uid {
        Some(u) => u.parse().map_err(|_| usage("--uid is a number"))?,
        None => 501,
    };
    let password_fd = match &a.password_fd {
        Some(fd) => Some(fd.parse().map_err(|_| usage("--password-fd is a number"))?),
        None => None,
    };
    let grow_target_mb = match &a.grow_target_mb {
        Some(mb) => mb
            .parse::<u64>()
            .ok()
            .filter(|&n| n >= 512)
            .ok_or_else(|| usage("--grow-target-mb must be an integer >= 512"))?,
        None => upgrade_stub::DEFAULT_GROW_TARGET_MB,
    };
    let owner = uuid_arg("--owner", a.owner.as_deref())?;
    let owner_volume_group = uuid_arg("--owner-volume-group", a.owner_volume_group.as_deref())?;
    let up_args = upgrade_stub::Args {
        interactive: a.interactive,
        peers: a.peers,
        selection: a.selection,
        automatic_handoff: None,
        action,
        device,
        container,
        isc,
        journal: a.journal,
        state_path: a.state,
        commit: a.commit,
        firmware: a
            .firmware
            .unwrap_or_else(|| qualify::DEFAULT_TARGET_FIRMWARE.into()),
        ipsw: a.ipsw,
        basesystem: a.basesystem,
        apticket: a.apticket,
        tss_url: a.tss_url,
        tss_cacert: a.tss_cacert,
        qualified_data: a.qualified_data,
        dev_allow_unqualified: a.dev_allow_unqualified,
        soc: a.soc,
        board: a.board,
        stage1: a.stage1,
        stage1_format,
        stage1_sha256: a.stage1_sha256,
        stage1_manifest: a.stage1_manifest,
        step2: a.step2,
        launcher_files: a.launcher_files,
        esp: a.esp,
        stage2_bin: a.stage2_bin,
        policy_mode: if a.command == "upgrade-aura" {
            upgrade_stub::PolicyMode::Stage1Only
        } else {
            upgrade_policy_mode(a.two_trip, a.full_main_policy)?
        },
        aura_version: a.aura_version,
        custom: a.custom,
        allow_downgrade: a.allow_downgrade,
        owner_container: a.owner_container,
        owner_mount: a.owner_mount,
        owner,
        owner_volume_group,
        allow_stub_owner: a.allow_stub_owner,
        uid,
        password_fd,
        fallback: a.fallback,
        fallback_default: a.fallback_default,
        from_this_stub: a.from_this_stub,
        backup_dir: a.backup_dir,
        disk: a.disk,
        grow_stub: a.grow_stub && !a.no_grow_stub,
        grow_target_mb,
        skip_power_check: a.skip_power_check,
        poweroff: a.poweroff,
        power_supply_root: a.power_supply_root,
        chassis_type: a.chassis_type,
        token_only: a.token_only,
        non_interactive: a.non_interactive,
        recovery_image: a.recovery_image,
        allow_no_recovery_image: a.allow_no_recovery_image,
        #[cfg(test)]
        skip_container_backup_for_test: false,
    };
    upgrade_stub::run(&up_args)
}

/// `policy-retire` and `policy-restore`: the stub is only read; its group's
/// LocalPolicy directory on iSCPreboot is renamed.
fn rename_policies(a: Args, device: PathBuf, container: Option<[u8; 16]>) -> Result<(), Error> {
    let retire = a.command == "policy-retire";
    let Some(isc_path) = a.isc else {
        return Err(Error::Usage(format!("{} needs --isc\n\n{USAGE}", a.command)));
    };
    let Some(container) = container else {
        return Err(Error::Refused("name the container with --container-uuid".into()));
    };
    let s = Session::open(
        Options {
            device,
            container: Some(container),
            journal: a.journal,
            isc: Some(isc_path.clone()),
            commit: false,
        },
        false,
    )?;
    let vgid = s.stub.vgid_text();
    if retire {
        // Require a completed personalized firmware stage for this group before
        // setting aside its live policy, and verify the staged boot files and
        // fallback startup default.
        firmware::check_staged_for_retire(&s)?;
        firmware::policy_preflight(&s.stub, &isc_path)?;
        firmware::verify_staged_boot(&s.stub)?;
        let default = boot::startup_default()?;
        let fallback = boot::policy_generations_opt(&isc_path, &stub::uuid_text(&default))?;
        boot::check_retire(
            &s.stub.vgid,
            &default,
            fallback.as_ref(),
            boot::chosen(&vgid).is_some(),
            a.from_this_stub,
        )?;
    }
    let what = if retire { "set aside" } else { "put back" };
    println!("iSCPreboot: the stub's LocalPolicy is to be {what}");
    if !a.commit {
        println!("plan only: nothing is written without --commit");
        return Ok(());
    }
    iscp::Isc::open(&isc_path, true)?.rename_policies(&s.stub.vgid, retire)?;
    println!("  {what} and read back");
    Ok(())
}

/// `policy`: the stub is only read; iSCPreboot is written from the write
/// phase on, and the enclave's nonce state changes from the txn phase on.
fn policy_command(a: Args, device: PathBuf, container: Option<[u8; 16]>) -> Result<(), Error> {
    // Its messages leave the machine in reports: every diagnostic, from
    // setup to cleanup, without UUIDs or nonce digests.
    policy_steps(a, device, container).map_err(|e| match e {
        Error::Refused(m) => Error::Refused(policy::redact(&m)),
        Error::Verify(m) => Error::Verify(policy::redact(&m)),
        Error::Usage(m) => Error::Usage(policy::redact(&m)),
        other => other,
    })
}

fn policy_steps(a: Args, device: PathBuf, container: Option<[u8; 16]>) -> Result<(), Error> {
    let usage = |what: &str| Error::Usage(format!("{what}\n\n{USAGE}"));
    let phase = match a.phase.as_deref() {
        None => policy::Phase::Plan,
        Some(p) => {
            policy::Phase::parse(p).ok_or_else(|| usage("--phase is plan, txn, write or commit"))?
        }
    };
    if phase > policy::Phase::Plan && !a.commit {
        return Err(usage("phases past plan need --commit"));
    }
    if phase == policy::Phase::Plan && a.commit {
        return Err(usage("the plan phase never writes; drop --commit"));
    }
    let Some(isc_path) = a.isc else {
        return Err(usage("policy needs --isc <iSCPreboot partition>"));
    };
    let restitch_stub = a.create_main_full && phase == policy::Phase::Commit;
    let mut s = Session::open(
        Options {
            device,
            container,
            journal: a.journal,
            isc: None,
            commit: restitch_stub,
        },
        restitch_stub,
    )?;
    // iBoot does not boot a volume group whose Data volume is unencrypted:
    // a LocalPolicy for one would only arm an unbootable stub.
    if !s.stub.vol(stub::Role::Data).encrypted {
        return Err(Error::Refused(
            "the stub's Data volume is unencrypted, so iBoot will not boot it; recreate it with `create --data encrypted` before a policy".into(),
        ));
    }
    if a.probe_main_full && a.create_main_full {
        return Err(usage(
            "give at most one of --probe-main-full and --create-main-full",
        ));
    }
    // The stub must not be newer than the Mac's system firmware: checked
    // before the enclave or iSCPreboot is touched. (Skipped for the read-only
    // scratch-VGID --probe-main-full diagnostic, which writes zero bytes.)
    let manifest = if a.probe_main_full {
        Vec::new()
    } else {
        firmware::policy_preflight(&s.stub, &isc_path)?
    };
    // From here a run may owe cleanup (a reset, files to remove), so losing
    // stdout must not end it: SIGPIPE is ignored and progress is best effort.
    // SAFETY: setting a signal disposition; the call takes integers only.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    let mut isc = iscp::Isc::open(
        &isc_path,
        !a.probe_main_full && phase >= policy::Phase::Write,
    )?;
    let mut sep = sepdev::SepPnon::open()?;
    let uid = match &a.uid {
        Some(u) => u.parse().map_err(|_| usage("--uid is a number"))?,
        None => 501,
    };
    let (password, unlock, volume_key) = if phase > policy::Phase::Plan {
        let explicit = uuid_arg("--owner", a.owner.as_deref())?;
        let group = uuid_arg("--owner-volume-group", a.owner_volume_group.as_deref())?;
        let (Some(cont), Some(mount), Some(fd)) = (a.owner_container, a.owner_mount, a.password_fd)
        else {
            return Err(usage(
                "past plan, policy needs --owner-container, --owner-mount and --password-fd",
            ));
        };
        let (volume, group) = owner::owner_data_volume(&cont, group, a.allow_stub_owner)?;
        let user = owner::choose_owner(&mount, &group, explicit)?;
        let (unlock, key) = owner::records(&mount, &volume, &group, &user)?;
        let fd = fd.parse().map_err(|_| usage("--password-fd is a number"))?;
        (owner::password_from_fd(fd)?, unlock, key)
    } else {
        (owner::SecretBytes::empty(), Vec::new(), Vec::new())
    };
    let mut log_line = |line: &str| {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{line}");
        let _ = out.flush();
    };
    if a.probe_main_full {
        if phase != policy::Phase::Txn {
            return Err(usage("--probe-main-full requires --phase txn --commit"));
        }
        let identity = firmware::installed_identity(&s.stub)?;
        let isc_id = tss::identity_from_apticket(&isc.read("SFR/current/apticket.der")?)?;
        let tss_url = a.tss_url.as_deref().unwrap_or(tss::DEFAULT_TSS_URL);
        let tss_cacert = a.tss_cacert.as_deref();
        // Fresh random scratch VGID: never touches any real volume group on disk.
        let scratch_vgid = tss::random_bytes::<16>()?;
        let result = policy::probe_main_full(
            &mut sep,
            &isc,
            &policy::Inputs {
                vgid: scratch_vgid,
                manifest: &manifest,
                unlock: &unlock,
                volume_key: &volume_key,
                password: &password,
                uid,
            },
            |proposed| {
                let target = tss::TargetIdentity {
                    ecid: isc_id.ecid,
                    board_id: Some(isc_id.board_id),
                    chip_id: Some(isc_id.chip_id),
                    security_domain: Some(isc_id.security_domain),
                    production_mode: isc_id.production_mode,
                    security_mode: isc_id.security_mode,
                    ap_nonce: tss::random_bytes()?,
                    sep_nonce: tss::random_bytes()?,
                    snuf: Some(proposed),
                };
                tss::personalize_ticket(&identity, &target, tss_url, tss_cacert)
            },
            &mut log_line,
        );
        drop(password);
        return result;
    }
    if a.create_main_full {
        let identity = firmware::installed_identity(&s.stub)?;
        let isc_id = tss::identity_from_apticket(&isc.read("SFR/current/apticket.der")?)?;
        let tss_url = a.tss_url.as_deref().unwrap_or(tss::DEFAULT_TSS_URL);
        let tss_cacert = a.tss_cacert.as_deref();
        let vgid = s.stub.vgid;
        // Pre-open `--save-ticket` before starting the SEP transaction so an
        // unwritable path fails cleanly before `0x03 commit`.
        let mut ticket_file = if phase > policy::Phase::Plan {
            if let Some(path) = &a.save_ticket {
                use std::os::unix::fs::OpenOptionsExt;
                Some(
                    std::fs::OpenOptions::new()
                        .write(true)
                        .create(true)
                        .truncate(true)
                        .mode(0o600)
                        .open(path)?,
                )
            } else {
                None
            }
        } else {
            None
        };
        let result = policy::run_main_full_with_hook(
            &mut sep,
            &mut isc,
            &policy::Inputs {
                vgid,
                manifest: &manifest,
                unlock: &unlock,
                volume_key: &volume_key,
                password: &password,
                uid,
            },
            phase,
            |proposed| {
                let target = tss::TargetIdentity {
                    ecid: isc_id.ecid,
                    board_id: Some(isc_id.board_id),
                    chip_id: Some(isc_id.chip_id),
                    security_domain: Some(isc_id.security_domain),
                    production_mode: isc_id.production_mode,
                    security_mode: isc_id.security_mode,
                    ap_nonce: tss::random_bytes()?,
                    sep_nonce: tss::random_bytes()?,
                    snuf: Some(proposed),
                };
                tss::personalize_ticket(&identity, &target, tss_url, tss_cacert)
            },
            |ticket, _proposed| {
                if restitch_stub {
                    firmware::restitch_boot_bytes(&mut s, &isc_id, ticket)
                } else {
                    Ok(())
                }
            },
            &mut log_line,
        );
        drop(password);
        if let Ok(Some(outcome)) = &result {
            log_line(&format!("policy-kind: {}", outcome.kind.as_str()));
            if let Some(mut f) = ticket_file.take() {
                use std::io::Write;
                f.write_all(&outcome.manifest)?;
                f.sync_all()?;
            }
        }
        return result.map(|_| ());
    }
    let result = policy::run(
        &mut sep,
        &mut isc,
        &policy::Inputs {
            vgid: s.stub.vgid,
            manifest: &manifest,
            unlock: &unlock,
            volume_key: &volume_key,
            password: &password,
            uid,
        },
        phase,
        &mut log_line,
    );
    drop(password);
    if result.is_ok() && phase > policy::Phase::Plan {
        log_line(&format!(
            "policy-kind: {}",
            policy::PolicyKind::RecoveryOnly.as_str()
        ));
    }
    result
}

fn main() -> ExitCode {
    // A reader that stops reading (`| head`) ends the run at its next print.
    // Upgrade writes override this before they can owe cleanup.
    // SAFETY: restoring the default disposition of SIGPIPE, which Rust's
    // runtime ignores; the call takes integers only.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    match parse(std::env::args().skip(1)).and_then(run) {
        Ok(()) | Err(Error::Exit(0)) => ExitCode::SUCCESS,
        Err(Error::Exit(code)) => ExitCode::from(code),
        Err(Error::Usage(text)) => {
            eprintln!("{text}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("aurora-stub: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_args(args: &[&str]) -> Result<Args, Error> {
        parse(args.iter().map(|s| (*s).to_string()))
    }

    #[test]
    fn release_checks_need_both_fields_and_never_apply_to_finalize() {
        for cmd in ["check-firmware", "update-firmware"] {
            assert!(parse_args(&[cmd, "--firmware=27.2"]).is_err());
            assert!(parse_args(&[cmd, "--build=26B123"]).is_err());
            assert!(parse_args(&[cmd, "--firmware=27.2", "--build="]).is_err());
            assert!(parse_args(&[cmd, "--firmware=27.2", "--build=26B123"]).is_ok());
            assert!(parse_args(&[cmd, "--firmware=27.2", "--build=26B123", "--finalize"]).is_err());
        }
        assert!(parse_args(&["check-firmware"]).is_err());
        assert!(parse_args(&["check-firmware", "--firmware=27.2", "--build=26B123", "--personalize"]).is_err());
        assert!(parse_args(&["update-firmware", "--finalize"]).is_ok());
    }

    #[test]
    fn relocation_rejects_the_unrelated_journal_option() {
        assert!(parse_args(&["relocate-grow", "--journal", "state"]).is_err());
        assert!(parse_args(&["relocate-grow", "--journal=state"]).is_err());
        assert!(parse_args(&["relocate-grow", "--journal-file", "state"]).is_ok());
        assert!(parse_args(&["relocate-grow", "--journal-lba=960"]).is_ok());
    }

    #[test]
    fn parses_create_flags() {
        let a = parse_args(&[
            "create",
            "--device=/tmp/stub.img",
            "--ipsw",
            "/tmp/macOS.ipsw",
            "--name",
            "Aurora Linux",
            "--device-class=j413ap",
            "--vgid",
            "AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE",
            "--ecid=0x123456789abcdef0",
            "--security-domain",
            "0x1",
            "--ap-nonce",
            "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            "--sep-nonce=00112233445566778899aabbccddeeff00112233",
            "--tss-url=http://127.0.0.1:8080/TSS/controller?action=2",
            "--tss-cacert",
            "/tmp/apple-root.pem",
            "--force",
            "--replace-container=11111111-2222-4333-8444-555555555555",
            "--commit",
        ])
        .unwrap();
        assert_eq!(a.command, "create");
        assert_eq!(a.device.as_deref(), Some(std::path::Path::new("/tmp/stub.img")));
        assert_eq!(a.ipsw.as_deref(), Some("/tmp/macOS.ipsw"));
        assert_eq!(a.name.as_deref(), Some("Aurora Linux"));
        assert_eq!(a.device_class.as_deref(), Some("j413ap"));
        assert_eq!(a.ecid.as_deref(), Some("0x123456789abcdef0"));
        assert_eq!(a.security_domain.as_deref(), Some("0x1"));
        assert!(a.ap_nonce.is_some());
        assert!(a.sep_nonce.is_some());
        assert_eq!(
            a.tss_url.as_deref(),
            Some("http://127.0.0.1:8080/TSS/controller?action=2")
        );
        assert_eq!(
            a.tss_cacert.as_deref(),
            Some(std::path::Path::new("/tmp/apple-root.pem"))
        );
        assert!(a.force);
        assert_eq!(
            a.replace_container.as_deref(),
            Some("11111111-2222-4333-8444-555555555555")
        );
        assert!(a.commit);

        let no_pers = parse_args(&[
            "create",
            "--device=/tmp/stub.img",
            "--ipsw=/tmp/macOS.ipsw",
            "--no-personalize",
        ])
        .unwrap();
        assert!(no_pers.no_personalize);

        let offline = parse_args(&[
            "create",
            "--device=/tmp/stub.img",
            "--ipsw=/tmp/macOS.ipsw",
            "--apticket=/tmp/ticket.im4m",
        ])
        .unwrap();
        assert_eq!(
            offline.apticket.as_deref(),
            Some(std::path::Path::new("/tmp/ticket.im4m"))
        );
    }

    #[test]
    fn rejects_create_only_flags_on_inspect() {
        assert!(parse_args(&["inspect", "--device", "/tmp/x", "--force"]).is_err());
        assert!(parse_args(&["inspect", "--device", "/tmp/x", "--replace-container", "11111111-2222-4333-8444-555555555555"]).is_err());
        assert!(parse_args(&["inspect", "--device", "/tmp/x", "--name", "Foo"]).is_err());
        assert!(parse_args(&["inspect", "--device", "/tmp/x", "--ecid", "0x1"]).is_err());
        assert!(parse_args(&["inspect", "--device", "/tmp/x", "--no-personalize"]).is_err());
        assert!(parse_args(&["inspect", "--device", "/tmp/x", "--apticket", "/tmp/t"]).is_err());
    }

    #[test]
    fn create_owner_flags_go_together() {
        let base = ["create", "--device=/tmp/stub.img", "--ipsw=/tmp/macOS.ipsw"];
        let with = |extra: &[&str]| parse_args(&[&base[..], extra].concat()).unwrap();
        assert!(create_owner(&with(&[])).unwrap().is_none());
        for extra in [
            &["--owner-container=/dev/nvme0n1p2"][..],
            &["--owner-mount=/run/macos-preboot"][..],
            &["--owner=11111111-2222-4333-8444-555555555555"][..],
            &["--owner-mount=/run/macos-preboot", "--owner=11111111-2222-4333-8444-555555555555"][..],
            &["--owner-volume-group=11111111-2222-4333-8444-555555555555"][..],
            &[
                "--owner-container=/dev/nvme0n1p2",
                "--owner-volume-group=11111111-2222-4333-8444-555555555555",
            ][..],
        ] {
            let e = create_owner(&with(extra)).err().expect("refused");
            assert!(e.to_string().contains("--owner-container and --owner-mount together"), "{extra:?}: {e}");
        }
    }

    #[test]
    fn owner_volume_group_is_an_owner_flag() {
        let vg = "--owner-volume-group=11111111-2222-4333-8444-555555555555";
        for cmd in ["create", "policy", "owner-sync"] {
            let a = parse_args(&[cmd, "--device=/tmp/x", vg]).unwrap();
            let group = uuid_arg("--owner-volume-group", a.owner_volume_group.as_deref());
            assert_eq!(group.unwrap(), stub::parse_uuid(&vg[21..]));
            assert!(
                parse_args(&[cmd, "--device=/tmp/x", vg, vg]).is_err(),
                "{cmd}: given twice"
            );
        }
        for cmd in ["inspect", "stage-stage1", "arm-finish", "update-firmware"] {
            assert!(parse_args(&[cmd, "--device=/tmp/x", vg]).is_err(), "{cmd}");
        }
        let a = parse_args(&[
            "owner-sync",
            "--device=/tmp/x",
            "--owner-volume-group=macOS-HV",
        ])
        .unwrap();
        let e = uuid_arg("--owner-volume-group", a.owner_volume_group.as_deref())
            .unwrap_err()
            .to_string();
        assert!(e.starts_with("--owner-volume-group is not a UUID"), "{e}");
    }

    #[test]
    fn create_takes_the_owner_from_the_chosen_macos_install() {
        let dir = owner::TestDir::new("create-owner-vg");
        let img = dir.0.join("macos.img");
        let mnt = dir.0.join("preboot");
        let u = |s: &str| stub::parse_uuid(s).unwrap();
        let (hd, hv) = (
            "C0000000-0000-4000-8000-0000000000A2",
            "C0000000-0000-4000-8000-0000000000B2",
        );
        let (hd_user, hv_user) = (
            "0AA8170B-0000-4000-8000-000000000002",
            "92C97846-0000-4000-8000-000000000001",
        );
        owner::test_macos_container(
            &img,
            &[
                (
                    "Macintosh HD",
                    u("D0000000-0000-4000-8000-0000000000A1"),
                    u(hd),
                ),
                ("macOS-HV", u("D0000000-0000-4000-8000-0000000000B1"), u(hv)),
            ],
        );
        owner::test_preboot_owner_files(&mnt, &u(hd), &[hd_user]);
        owner::test_preboot_owner_files(&mnt, &u(hv), &[hv_user]);
        let base = [
            "create".to_string(),
            "--device=/tmp/stub.img".into(),
            "--ipsw=/tmp/macOS.ipsw".into(),
            format!("--owner-container={}", img.display()),
            format!("--owner-mount={}", mnt.display()),
        ];
        let with = |extra: &[String]| parse(base.iter().chain(extra).cloned()).unwrap();
        let e = create_owner(&with(&[]))
            .err()
            .expect("two installs, none named")
            .to_string();
        assert!(
            e.contains("holds 2 macOS installs") && e.contains(hd) && e.contains(hv),
            "{e}"
        );
        for (group, user) in [(hd, hd_user), (hv, hv_user)] {
            let files = create_owner(&with(&[format!("--owner-volume-group={group}")]))
                .unwrap()
                .unwrap();
            assert_eq!(files.user, u(user));
        }
        let e = create_owner(&with(&[
            "--owner-volume-group=C0000000-0000-4000-8000-0000000000FF".into(),
        ]))
        .err()
        .expect("no such install")
        .to_string();
        assert!(e.contains("no macOS install in volume group"), "{e}");
    }

    #[test]
    fn development_override_never_selects_the_running_stub_automatically() {
        for flags in [
            vec!["--dev-allow-unqualified"],
            vec!["--allow-missing-fwabi", "--dry-run"],
            vec!["--target=Other", "--dev-allow-unqualified", "--status"],
            vec!["--target=Other", "--dev-allow-unqualified", "--rollback"],
            vec!["--target=Other", "--dev-allow-unqualified", "--finalize"],
            vec!["--target=Other", "--dev-allow-unqualified", "--verify"],
        ] {
            let mut command = vec!["upgrade-stub"];
            command.extend(flags);
            let mut args = parse_args(&command).unwrap();
            let e = upgrade_host::configure(&mut args).unwrap_err().to_string();
            assert!(e.contains("overrides"), "{e}");
        }
    }

    #[test]
    fn target_names_another_stub_without_changing_the_default_command() {
        assert!(parse_args(&["upgrade-stub"]).unwrap().target.is_none());
        let a = parse_args(&["upgrade-stub", "--target", "Linux Test", "--dry-run"]).unwrap();
        assert_eq!(a.target.as_deref(), Some("Linux Test"));
        assert!(!a.commit && !a.from_this_stub);
        assert!(parse_args(&["upgrade-stub", "--target=Linux Test", "--status"]).is_ok());
        assert!(parse_args(&["upgrade-aura", "--target=test"]).is_err());
        for bad in ["--target=another", "--device=/dev/example", "--from-this-stub", "--isc=x"] {
            assert!(parse_args(&["upgrade-stub", "--target=test", bad]).is_err());
        }
        for bad in ["", " test", "/dev/example", "-v", "a\nb"] {
            assert!(parse_args(&["upgrade-stub", "--target", bad]).is_err());
        }
    }

    #[test]
    fn automatic_upgrade_modes_do_not_mix_with_manual_writes() {
        assert!(parse_args(&["finish-upgrade"]).is_ok());
        assert!(parse_args(&["finish-upgrade", "--device=/dev/other"]).is_err());
        for cmd in ["upgrade-aura", "upgrade-stub"] {
            for flag in ["--commit", "--status", "--rollback", "--verify", "--finalize"] {
                assert!(parse_args(&[cmd, "--dry-run", flag]).is_err());
            }
            let mut a = parse_args(&[cmd, "--device=/dev/test", "--dry-run"]).unwrap();
            upgrade_host::configure(&mut a).unwrap();
            assert!(!a.commit && !a.interactive);
            let mut a = parse_args(&[cmd, "--isc=/dev/test"]).unwrap();
            assert!(upgrade_host::configure(&mut a).is_err());
        }
    }

    #[test]
    fn aura_flags_never_select_a_firmware_or_policy_change() {
        assert!(parse_args(&["upgrade-aura", "--list"]).unwrap().list_releases);
        for bad in ["--commit", "--verify", "--rollback", "--status", "--device=x", "--version=edge"] {
            assert!(parse_args(&["upgrade-aura", "--list", bad]).is_err());
        }
        for bad in ["--ipsw=media", "--full-main-policy", "--two-trip", "--firmware=27.2",
                    "--password-fd=0", "--dev-allow-unqualified", "--skip-power-check"] {
            assert!(parse_args(&["upgrade-aura", bad]).is_err());
        }
        for cmd in ["upgrade-stub", "upgrade-aura"] {
            let args = parse_args(&[cmd, "--version", "./build/", "--i-know-this-is-custom"]).unwrap();
            assert!(args.custom && !args.allow_downgrade);
            assert!(parse_args(&[cmd, "--version=edge", "--i-know-this-is-custom"]).is_err());
            assert!(parse_args(&[cmd, "--version=edge", "--version=beta"]).is_err());
            assert!(parse_args(&[cmd, "--version=edge", "--stage1=./build/aura.bin"]).is_err());
        }
    }

    #[test]
    fn parses_upgrade_stub_flags_and_rejects_mode_conflicts() {
        let a = parse_args(&[
            "upgrade-stub",
            "--device=/tmp/stub.img",
            "--container-uuid=11111111-2222-4333-8444-555555555555",
            "--isc=/tmp/isc.img",
            "--firmware=27.2",
            "--ipsw=/tmp/27.2.ipsw",
            "--stage1=/tmp/aura.bin",
            "--stage1-format=raw",
            "--fallback=Macintosh HD",
            "--from-this-stub",
            "--grow-stub",
            "--grow-target-mb=5722",
            "--dev-allow-unqualified",
            "--skip-power-check",
            "--commit",
        ])
        .unwrap();
        assert!(!a.allow_downgrade);
        for (flags, expected) in [
            (vec!["upgrade-stub"], upgrade_stub::PolicyMode::FullMainAndRecovery),
            (vec!["upgrade-stub", "--full-main-policy"], upgrade_stub::PolicyMode::FullMainAndRecovery),
            (vec!["upgrade-stub", "--two-trip"], upgrade_stub::PolicyMode::TwoTrip),
        ] {
            let opts = parse_args(&flags).unwrap();
            assert_eq!(upgrade_policy_mode(opts.two_trip, opts.full_main_policy).unwrap(), expected);
        }
        assert!(upgrade_policy_mode(true, true).is_err());
        let downgrade = parse_args(&["upgrade-stub", "--allow-downgrade"]).unwrap();
        assert!(downgrade.allow_downgrade && !downgrade.dev_allow_unqualified);
        assert!(parse_args(&["upgrade-stub", "--allow-downgrade", "--allow-downgrade"]).is_err());
        assert_eq!(a.command, "upgrade-stub");
        assert_eq!(a.firmware.as_deref(), Some("27.2"));
        assert!(a.dev_allow_unqualified);
        assert!(a.grow_stub);
        assert!(a.from_this_stub);
        assert!(a.commit);

        // --allow-missing-fwabi is an accepted alias for --dev-allow-unqualified.
        let alias = parse_args(&[
            "upgrade-stub",
            "--device=/tmp/stub.img",
            "--isc=/tmp/isc.img",
            "--allow-missing-fwabi",
        ])
        .unwrap();
        assert!(alias.dev_allow_unqualified);

        // Reject --status with --commit, and conflicting modes.
        let bad_status = parse_args(&[
            "upgrade-stub",
            "--device=/tmp/stub.img",
            "--isc=/tmp/isc.img",
            "--status",
            "--commit",
        ])
        .unwrap();
        assert!(run(bad_status).is_err());

        let bad_conflict = parse_args(&[
            "upgrade-stub",
            "--device=/tmp/stub.img",
            "--isc=/tmp/isc.img",
            "--status",
            "--rollback",
        ])
        .unwrap();
        assert!(run(bad_conflict).is_err());

        // Reject --firmware on unrelated commands.
        assert!(parse_args(&["inspect", "--device=/tmp/stub.img", "--firmware=27.2"]).is_err());
    }

    #[test]
    fn parses_live_relocate_and_no_grow_stub_flags_and_rejects_conflicts() {
        let live = parse_args(&[
            "relocate-grow",
            "--live",
            "--disk=/dev/nvme0n1",
            "--device=/dev/nvme0n1p10",
            "--target-mb=8192",
            "--token-only",
            "--recovery-image=/mnt/aurora-recovery/initramfs-aurora-relocate.img",
            "--dry-run",
        ])
        .unwrap();
        assert_eq!(live.command, "relocate-grow");
        assert!(live.relocate_live);
        assert!(live.token_only);
        assert_eq!(
            live.recovery_image.as_deref(),
            Some(std::path::Path::new("/mnt/aurora-recovery/initramfs-aurora-relocate.img"))
        );
        assert!(!live.allow_no_recovery_image);
        assert!(matches!(live.mode, Some(firmware::Mode::DryRun)));

        let no_grow = parse_args(&[
            "upgrade-stub",
            "--no-grow-stub",
            "--non-interactive",
            "--allow-no-recovery-image",
            "--dry-run",
        ])
        .unwrap();
        assert!(no_grow.no_grow_stub);
        assert!(no_grow.non_interactive);
        assert!(no_grow.allow_no_recovery_image);
        assert!(!no_grow.grow_stub);

        // --grow-stub and --no-grow-stub conflict.
        let both = parse_args(&[
            "upgrade-stub",
            "--grow-stub",
            "--no-grow-stub",
            "--device=/tmp/stub.img",
            "--isc=/tmp/isc.img",
        ])
        .unwrap();
        assert!(run(both).is_err());

        // --live conflicts with --resume, --rollback, --status, and --journal-file.
        for bad in [
            vec!["relocate-grow", "--live", "--resume", "--disk=/dev/vda", "--commit"],
            vec!["relocate-grow", "--live", "--rollback", "--disk=/dev/vda", "--commit"],
            vec!["relocate-grow", "--live", "--status", "--disk=/dev/vda"],
            vec![
                "relocate-grow",
                "--live",
                "--disk=/dev/vda",
                "--device=/dev/vda10",
                "--target-mb=8192",
                "--journal-file=/tmp/j.bin",
                "--dry-run",
            ],
        ] {
            let parsed = parse_args(&bad).unwrap();
            assert!(run(parsed).is_err(), "expected conflict for {bad:?}");
        }
    }
}
