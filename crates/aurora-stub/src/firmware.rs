// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! `update-firmware`: replace the stub's OS firmware from a restore image.
//!
//! The firmware a stub boots is the boot directory Apple's Bootability builds
//! in Preboot and Recovery from the stub's Restore bundle and the release's
//! global ticket, and the LocalPolicy's `nsih` must name that ticket. Linux
//! can build the bundle but cannot sign a policy, so this follows the design's
//! Mode M: Linux replaces the Restore bundle, the paired BaseSystem and the
//! version metadata and arms Finish Installation; the owner then runs
//! `bless --setBoot` from macOS, which personalizes the new firmware, and the
//! Finish Installation boot, which signs the stub's Permissive policy for it
//! and enrolls Stage 1 again. `--finalize` checks the result after that boot
//! and removes the previous generation.
//!
//! The bundle is what asahi-installer's `stub.py` writes: the build identity
//! for this Mac, reduced to that one identity, its firmware members at their
//! IPSW paths, the Bootability bundle, and the release's tickets.

use std::path::PathBuf;

use crate::boot::{self, short};
use crate::edit::{Content, Done, Fill, Op};
use crate::error::{Result, refuse};
use crate::hash::{hex_upper, sha384};
use crate::image4::{Im4p, Manifest};
use crate::plist::{self, Value};
use crate::session::Session;
use crate::source;
use crate::stage1;
use crate::stub::{Role, Stub};
use crate::system::{BOOTCACHES, Markers, NEXT, PLATFORM, SV, SystemState};
use crate::zip::{Archive, Entry};

/// OS firmware versions whose coprocessor interfaces the Asahi GPU driver
/// (`drivers/gpu/drm/asahi`, versions `V12_3` and `V13_5`) speaks. Staging
/// any other firmware would leave Linux without a working GPU.
const KERNEL_OS_FIRMWARE: [&str; 3] = ["12.3", "12.3.1", "13.5"];

/// Free space that must remain after staging.
const HEADROOM: u64 = 1 << 30;

/// Identity members the installer leaves out of the bundle: disk images and
/// what only a full restore uses.
const NOT_COPIED: [&str; 5] = [
    "BaseSystem",
    "OS",
    "Ap,SystemVolumeCanonicalMetadata",
    "RestoreRamDisk",
    "RestoreTrustCache",
];

const BASESYSTEM: &str = "usr/standalone/firmware/arm64eBaseSystem.dmg";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    DryRun,
    Stage,
    Finalize,
}

pub struct Args {
    pub ipsw: Option<String>,
    pub basesystem: Option<PathBuf>,
    pub mode: Mode,
}

/// The release a bundle was built from, read from its reduced manifest.
struct Release {
    version: String,
    build: String,
    board: String,
    chip: String,
    device_class: String,
}

fn identity_release(manifest: &Value, identity: &Value) -> Option<Release> {
    Some(Release {
        version: manifest.string_at(&["ProductVersion"])?.to_string(),
        build: manifest.string_at(&["ProductBuildVersion"])?.to_string(),
        board: identity.string_at(&["ApBoardID"])?.to_string(),
        chip: identity.string_at(&["ApChipID"])?.to_string(),
        device_class: identity.string_at(&["Info", "DeviceClass"])?.to_string(),
    })
}

/// The installed Restore bundle: its spelling in Preboot and its release.
struct Installed {
    bundle: String,
    release: Release,
    ticket: Vec<u8>,
}

fn installed(stub: &Stub) -> Result<Installed> {
    let vol = stub.volume(Role::Preboot)?;
    let vgid = stub.vgid_text();
    let Some(dir) = crate::stub::find(&vol, &vgid)? else {
        refuse!("Preboot has no {vgid}");
    };
    let bundles: Vec<String> = crate::stub::list(&vol, &dir)?
        .into_iter()
        .filter(|(name, n)| n.is_dir() && name.eq_ignore_ascii_case("restore"))
        .map(|(name, _)| name)
        .collect();
    let [bundle] = bundles.as_slice() else {
        refuse!("Preboot/{vgid} has no Restore bundle");
    };
    let manifest = plist::parse(&stub.read(
        Role::Preboot,
        &format!("{vgid}/{bundle}/BuildManifest.plist"),
        16 << 20,
    )?)?;
    let identities = manifest
        .get("BuildIdentities")
        .and_then(Value::as_array)
        .unwrap_or_default();
    let [identity] = identities else {
        refuse!(
            "the installed BuildManifest.plist has {} identities, not one",
            identities.len()
        );
    };
    let Some(release) = identity_release(&manifest, identity) else {
        refuse!("the installed BuildManifest.plist lacks version or board fields");
    };
    let ticket = stub.read(
        Role::Preboot,
        &format!("{vgid}/{bundle}/apticket.{}.im4m", release.device_class),
        1 << 20,
    )?;
    Ok(Installed {
        bundle: bundle.clone(),
        release,
        ticket,
    })
}

/// One file of the new bundle, relative to it.
enum Item {
    Dir(String),
    File(String, Vec<u8>),
    Link(String, String),
}

/// Everything the restore image provides, checked.
struct Plan {
    release: Release,
    ticket: Vec<u8>,
    nsih: String,
    bundle: Vec<Item>,
    system: Vec<(&'static str, Vec<u8>)>,
    /// A BaseSystem to install when the release changes: where it comes from
    /// and how long it is.
    basesystem: Option<(BaseSystem, u64)>,
}

enum BaseSystem {
    Member(Entry),
    File(PathBuf),
}

fn version_key(v: &str) -> Vec<u32> {
    v.split('.').map(|p| p.parse().unwrap_or(0)).collect()
}

/// The system firmware version (what macOS last installed), from iSCPreboot
/// or from the running system.
fn system_firmware(s: &Session) -> Result<Option<String>> {
    if let Some(isc) = &s.isc {
        let dev = crate::stub::open_device(isc, false)?;
        let cx = std::sync::Arc::new(apfuse_fs::Container::open(dev)?);
        for (_, oid) in cx.volume_slots() {
            let Ok(vol) = apfuse_fs::Volume::open(&cx, oid) else {
                continue;
            };
            if let Some(n) = crate::stub::find(&vol, "SFR/current/SystemVersion.plist")? {
                let v = plist::parse(&crate::stub::read(&vol, &n, 1 << 20)?)?;
                return Ok(v.string_at(&["ProductVersion"]).map(str::to_string));
            }
        }
    }
    Ok(boot::chosen(&s.stub.vgid_text()).and_then(|c| {
        c.into_iter()
            .find(|(k, _)| *k == "system-fw-version")
            .map(|(_, v)| v)
    }))
}

fn plan(s: &Session, current: &Installed, args: &Args) -> Result<Plan> {
    let Some(location) = &args.ipsw else {
        refuse!("name the restore image with --ipsw <file or https URL>");
    };
    println!("Reading {location}");
    let zip = Archive::open(source::open(location)?)?;
    let member = |name: &str| -> Result<Vec<u8>> {
        match zip.entry(name) {
            Some(e) => zip.read(e),
            None => refuse!("the restore image has no {name}"),
        }
    };
    if zip.entry("AssetData/boot/BuildManifest.plist").is_some() {
        refuse!("this is an OTA update archive; use a full IPSW");
    }
    let mut manifest = plist::parse(&member("BuildManifest.plist")?)?;
    let old = &current.release;
    let identities = manifest
        .get("BuildIdentities")
        .and_then(Value::as_array)
        .unwrap_or_default();
    let Some(identity) = identities
        .iter()
        .find(|i| {
            i.string_at(&["ApBoardID"]) == Some(&old.board)
                && i.string_at(&["ApChipID"]) == Some(&old.chip)
                && i.string_at(&["Info", "DeviceClass"]) == Some(&old.device_class)
                && i.string_at(&["Info", "RestoreBehavior"]) == Some("Erase")
                && i.string_at(&["Info", "Variant"]) == Some("macOS Customer")
        })
        .cloned()
    else {
        refuse!(
            "the restore image has no \"macOS Customer\" erase identity for {}",
            old.device_class
        );
    };
    let Some(release) = identity_release(&manifest, &identity) else {
        refuse!("the restore image's manifest lacks version fields");
    };
    println!(
        "  macOS {} ({}) for {} board {} chip {}; installed: {} ({})",
        release.version,
        release.build,
        release.device_class,
        release.board,
        release.chip,
        old.version,
        old.build
    );

    // Gates. Firmware newer than what macOS installed in the system firmware
    // cannot boot; firmware the kernel's drivers do not speak leaves Linux
    // without them.
    match system_firmware(s)? {
        Some(sfr) if version_key(&release.version) > version_key(&sfr) => {
            refuse!(
                "{} is newer than the system firmware {sfr}; update macOS first",
                release.version
            )
        }
        Some(sfr) => println!("  system firmware {sfr}: not older than the target"),
        None if args.mode == Mode::Stage => {
            refuse!("cannot read the system firmware version; pass --isc <iSCPreboot partition>")
        }
        None => println!("  system firmware version unknown (pass --isc)"),
    }
    if !KERNEL_OS_FIRMWARE.contains(&release.version.as_str()) {
        let msg = format!(
            "the kernel's GPU driver supports OS firmware {}, not {}",
            KERNEL_OS_FIRMWARE.join(", "),
            release.version
        );
        if args.mode == Mode::Stage {
            refuse!("{msg}");
        }
        println!("  {msg}: --stage would refuse");
    }

    // The ticket: the release's global one for this board, which signs every
    // member and binds to no particular Mac.
    let variant = "macOS Customer";
    let ticket_name = format!("apticket.{}.im4m", release.device_class);
    let ticket = member(&format!(
        "Firmware/Manifests/restore/{variant}/{ticket_name}"
    ))?;
    let signed = Manifest::parse(&ticket)?;
    let prop = |k: &str| signed.property(k).and_then(|v| v.int());
    let want = |hex: &str| u64::from_str_radix(hex.trim_start_matches("0x"), 16).ok();
    if prop("BORD") != want(&release.board) || prop("CHIP") != want(&release.chip) {
        refuse!(
            "{ticket_name} is not for board {} chip {}",
            release.board,
            release.chip
        );
    }
    if signed.property("ECID").is_some() {
        refuse!("{ticket_name} is personalized to one Mac; a stub needs the global ticket");
    }
    let nsih = hex_upper(&sha384(&ticket));

    let mut bundle = Vec::new();
    let mut paths = std::collections::BTreeSet::new();
    let Some(members) = identity.get("Manifest").and_then(Value::as_dict) else {
        refuse!("the identity has no Manifest");
    };
    let mut checked = 0;
    for (key, entry) in members {
        if NOT_COPIED.contains(&key.as_str()) || key.starts_with("Cryptex") {
            continue;
        }
        let Some(path) = entry.string_at(&["Info", "Path"]) else {
            refuse!("member {key} has no path");
        };
        let bytes = member(path)?;
        let im4p = Im4p::parse(&bytes)
            .map_err(|_| crate::Error::Refused(format!("{path} is not an Image4 payload")))?;
        let tag: [u8; 4] = match entry.string_at(&["Info", "Img4PayloadType"]) {
            Some(t) => t
                .as_bytes()
                .try_into()
                .map_err(|_| crate::Error::Refused(format!("{key}: bad payload type {t}")))?,
            None => im4p.kind,
        };
        let digest = im4p.digest_as(tag);
        let tag_text = String::from_utf8_lossy(&tag);
        if signed.digest(&tag_text) != Some(&digest[..]) {
            refuse!("{path}: the ticket does not sign it as {tag_text}");
        }
        if let Some(listed) = entry.get("Digest").and_then(Value::as_data)
            && listed != digest
        {
            refuse!("{path}: the manifest's digest for {key} differs from the ticket's");
        }
        checked += 1;
        if paths.insert(path.to_string()) {
            bundle.push(Item::File(path.to_string(), bytes));
        }
    }
    println!(
        "  {checked} members signed by {ticket_name}; new nsih {}",
        short(&nsih)
    );

    // The installer keeps only this identity in the bundle's manifest.
    if let Some(Value::Array(ids)) = manifest.get_mut("BuildIdentities") {
        *ids = vec![identity.clone()];
    }
    bundle.push(Item::File(
        "BuildManifest.plist".into(),
        plist::to_xml(&manifest),
    ));
    for name in ["SystemVersion.plist", "RestoreVersion.plist", BOOTCACHES] {
        bundle.push(Item::File(name.into(), member(name)?));
    }
    let boot_root = "BootabilityBundle/Restore/Bootability/";
    for e in zip.under(boot_root) {
        let rel = format!("Bootability/{}", &e.name[boot_root.len()..]);
        let rel = rel.trim_end_matches('/').to_string();
        if e.is_dir() {
            bundle.push(Item::Dir(rel));
        } else if e.is_symlink() {
            let target = String::from_utf8(zip.read(e)?)
                .map_err(|_| crate::Error::Zip("link target not UTF-8"))?;
            bundle.push(Item::Link(rel, target));
        } else {
            bundle.push(Item::File(rel, zip.read(e)?));
        }
    }
    bundle.push(Item::File(
        "Bootability/Bootability.trustcache".into(),
        member("BootabilityBundle/Restore/Firmware/Bootability.dmg.trustcache")?,
    ));
    let tickets = format!("Firmware/Manifests/restore/{variant}/");
    for e in zip.under(&tickets) {
        let rel = &e.name[tickets.len()..];
        if !e.is_dir() && !rel.contains('/') {
            bundle.push(Item::File(rel.to_string(), zip.read(e)?));
        }
    }

    let mut version = plist::parse(&member("SystemVersion.plist")?)?;
    if let Some(Value::String(v)) = version.get_mut("ProductUserVisibleVersion") {
        v.push_str(" (stub)");
    }
    let system = vec![
        (SV, plist::to_xml(&version)),
        (PLATFORM, member("PlatformSupport.plist")?),
        (BOOTCACHES, member(BOOTCACHES)?),
    ];

    let basesystem = if release.build == old.build {
        println!("  same build as installed: the paired BaseSystem stays");
        None
    } else {
        Some(match &args.basesystem {
            Some(file) => {
                let len = std::fs::metadata(file)?.len();
                check_udif(&read_tail(file)?)?;
                (BaseSystem::File(file.clone()), len)
            }
            None => {
                let Some(path) = identity.string_at(&["Manifest", "BaseSystem", "Info", "Path"])
                else {
                    refuse!("the identity names no BaseSystem");
                };
                if path.ends_with(".aea") {
                    refuse!(
                        "the BaseSystem {path} is encrypted (AEA); pass a decrypted one with --basesystem"
                    );
                }
                let Some(e) = zip.entry(path) else {
                    refuse!("the restore image has no {path}");
                };
                check_udif(&zip.tail(e, 512)?)?;
                (BaseSystem::Member(e.clone()), e.size)
            }
        })
    };
    Ok(Plan {
        release,
        ticket,
        nsih,
        bundle,
        system,
        basesystem,
    })
}

fn read_tail(file: &std::path::Path) -> std::io::Result<Vec<u8>> {
    use std::os::unix::fs::FileExt;
    let f = std::fs::File::open(file)?;
    let len = f.metadata()?.len();
    let n = len.min(512);
    let mut tail = vec![0; n as usize];
    f.read_exact_at(&mut tail, len - n)?;
    Ok(tail)
}

/// A UDIF disk image ends in a 512-byte `koly` trailer.
fn check_udif(tail: &[u8]) -> Result<()> {
    if tail.len() < 512 || !tail.starts_with(b"koly") {
        refuse!("the BaseSystem is not a UDIF disk image (no koly trailer)");
    }
    Ok(())
}

/// Bytes the plan adds to the container, rounded to blocks.
fn needed(plan: &Plan, block: u64) -> u64 {
    let blocks = |n: u64| n.div_ceil(block) * block + block;
    let bundle: u64 = plan
        .bundle
        .iter()
        .map(|i| match i {
            Item::File(_, b) => blocks(b.len() as u64),
            Item::Dir(_) | Item::Link(..) => block,
        })
        .sum();
    let system: u64 = plan
        .system
        .iter()
        .map(|(_, b)| blocks(b.len() as u64))
        .sum();
    bundle + system + plan.basesystem.as_ref().map_or(0, |(_, len)| blocks(*len))
}

pub fn run(s: &mut Session, args: &Args) -> Result<()> {
    match args.mode {
        Mode::Finalize => finalize(s),
        Mode::DryRun | Mode::Stage => stage(s, args),
    }
}

fn stage(s: &mut Session, args: &Args) -> Result<()> {
    let sys = SystemState::read(&s.stub)?;
    let current = installed(&s.stub)?;
    let vgid = s.stub.vgid_text();
    let bundle = format!("{vgid}/{}", current.bundle);
    let old = current.release.build.clone();
    if args.mode == Mode::Stage {
        s.check_open_update()?;
        if sys.markers() != Markers::Installed {
            refuse!(
                "stage firmware on an installed stub; this one is {:?}",
                sys.markers()
            );
        }
        sys.check_app(&s.stub)?;
        if !sys.staged.is_empty() {
            refuse!("version metadata is already staged; run `rollback` first");
        }
        let dmg = format!("{vgid}/{BASESYSTEM}");
        let mut taken = vec![
            (Role::Preboot, format!("{bundle}{NEXT}")),
            (Role::Preboot, format!("{bundle}.prev-{old}")),
            (Role::Recovery, format!("{dmg}{NEXT}")),
            (Role::Recovery, format!("{dmg}.prev-{old}")),
        ];
        taken.extend([SV, PLATFORM, BOOTCACHES].map(|f| (Role::System, format!("{f}.prev-{old}"))));
        for (role, path) in taken {
            if s.stub.find(role, &path)?.is_some() {
                refuse!(
                    "{}:/{path} exists from an earlier update; run `rollback` or `--finalize`",
                    role.name()
                );
            }
        }
    }
    let plan = plan(s, &current, args)?;

    let free = s.stub.free_bytes()?;
    let need = needed(&plan, s.stub.cx.block_size() as u64);
    println!(
        "  space: {} MB needed, {} MB free, {} MB must remain",
        need >> 20,
        free >> 20,
        HEADROOM >> 20
    );
    if args.mode == Mode::DryRun {
        println!("dry run: nothing written. --stage plans and, with --commit, writes:");
    }
    if free < need + HEADROOM {
        if args.mode == Mode::Stage {
            refuse!("not enough free space in the stub container");
        }
        println!("  not enough free space: --stage would refuse");
    }

    // Write everything new beside what it replaces, then swap it in.
    let next = format!("{bundle}{NEXT}");
    let mut c = vec![Op::Mkdir { path: next.clone() }];
    let mut dirs = std::collections::BTreeSet::new();
    let mut parent_dirs = |rel: &str, c: &mut Vec<Op>| {
        let mut at = 0;
        while let Some(i) = rel[at..].find('/') {
            let dir = &rel[..at + i];
            if dirs.insert(dir.to_lowercase()) {
                c.push(Op::Mkdir {
                    path: format!("{next}/{dir}"),
                });
            }
            at += i + 1;
        }
    };
    let mut items: Vec<&Item> = plan.bundle.iter().collect();
    items.sort_by_key(|i| match i {
        Item::Dir(p) | Item::File(p, _) | Item::Link(p, _) => p.to_lowercase(),
    });
    for item in items {
        match item {
            Item::Dir(rel) => {
                parent_dirs(&format!("{rel}/"), &mut c);
            }
            Item::File(rel, bytes) => {
                parent_dirs(rel, &mut c);
                c.push(Op::Write {
                    path: format!("{next}/{rel}"),
                    content: Content::Bytes(bytes.clone()),
                    mode: 0o644,
                });
            }
            Item::Link(rel, target) => {
                parent_dirs(rel, &mut c);
                c.push(Op::Symlink {
                    path: format!("{next}/{rel}"),
                    target: target.clone(),
                });
            }
        }
    }
    let e: Vec<Op> = plan
        .system
        .iter()
        .map(|(path, bytes)| Op::Write {
            path: format!("{path}{NEXT}"),
            content: Content::Bytes(bytes.clone()),
            mode: 0o644,
        })
        .collect();
    let d = vec![
        Op::Rename {
            from: bundle.clone(),
            to: format!("{bundle}.prev-{old}"),
        },
        Op::Rename {
            from: next,
            to: bundle.clone(),
        },
    ];
    let dmg = format!("{vgid}/{BASESYSTEM}");
    let recovery = plan.basesystem.as_ref().map(|(source, len)| {
        let fill = basesystem_fill(source, args.ipsw.clone().unwrap_or_default());
        (
            vec![Op::Write {
                path: format!("{dmg}{NEXT}"),
                content: Content::Stream { len: *len, fill },
                mode: 0o644,
            }],
            vec![
                Op::Rename {
                    from: dmg.clone(),
                    to: format!("{dmg}.prev-{old}"),
                },
                Op::Rename {
                    from: format!("{dmg}{NEXT}"),
                    to: dmg.clone(),
                },
            ],
        )
    });
    let stage1 = (sys.boot_bin_next.is_some(), sys.step2_next.is_some());
    let b = stage1::arm_ops(&sys, &[SV, PLATFORM, BOOTCACHES], stage1)?;

    if args.mode == Mode::DryRun {
        crate::edit::print_plan(Role::Preboot, "write the new Restore bundle", &c);
        if let Some((r1, _)) = &recovery {
            crate::edit::print_plan(Role::Recovery, "write the new BaseSystem", r1);
        }
        crate::edit::print_plan(Role::System, "write the new version metadata", &e);
        crate::edit::print_plan(Role::Preboot, "swap the Restore bundle", &d);
        if let Some((_, r2)) = &recovery {
            crate::edit::print_plan(Role::Recovery, "swap the BaseSystem", r2);
        }
        crate::edit::print_plan(Role::System, "arm-finish", &b);
        return Ok(());
    }
    s.step(Role::Preboot, "firmware-bundle", c)?;
    let recovery = match recovery {
        Some((r1, r2)) => {
            s.step(Role::Recovery, "firmware-basesystem", r1)?;
            Some(r2)
        }
        None => None,
    };
    s.step(Role::System, "firmware-metadata", e)?;
    s.step(Role::Preboot, "firmware-swap", d)?;
    if let Some(r2) = recovery {
        s.step(Role::Recovery, "basesystem-swap", r2)?;
    }
    s.step(Role::System, "arm-finish", b)?;
    if !s.commit {
        return Ok(());
    }
    check_bundle(&s.stub, &bundle, &plan)?;
    println!(
        "Staged macOS {} ({}); new nsih {}.",
        plan.release.version, plan.release.build, plan.nsih
    );
    let name = &s.stub.vol(Role::System).name;
    println!(
        "\nNext, in macOS (this signs the new firmware for this Mac and needs the network):\n  \
         sudo bless --setBoot --mount \"/Volumes/{name}\"\n\
         then shut down and finish as below. Until bless runs, Linux still boots as before\n\
         and `rollback` undoes all of this."
    );
    stage1::print_owner_steps(s);
    Ok(())
}

/// The swapped-in bundle holds exactly what was planned.
fn check_bundle(stub: &Stub, bundle: &str, plan: &Plan) -> Result<()> {
    let vol = stub.volume(Role::Preboot)?;
    let Some(root) = crate::stub::find(&vol, bundle)? else {
        refuse!("{bundle} is missing after the swap");
    };
    let found = crate::stub::walk(&vol, &root)?;
    let files = plan
        .bundle
        .iter()
        .filter(|i| matches!(i, Item::File(..)))
        .count();
    let found_files = found
        .iter()
        .filter(|(_, n)| n.kind == crate::stub::Kind::File)
        .count();
    if files != found_files {
        return Err(crate::Error::Verify(format!(
            "{bundle} holds {found_files} files, {files} planned"
        )));
    }
    for item in &plan.bundle {
        if let Item::File(rel, bytes) = item {
            let Some(n) = crate::stub::find(&vol, &format!("{bundle}/{rel}"))? else {
                return Err(crate::Error::Verify(format!("{bundle}/{rel} is missing")));
            };
            if crate::stub::sha256_of(&vol, &n)? != crate::hash::sha256(bytes) {
                return Err(crate::Error::Verify(format!("{bundle}/{rel} differs")));
            }
        }
    }
    if stub.read(
        Role::Preboot,
        &format!("{bundle}/apticket.{}.im4m", plan.release.device_class),
        1 << 20,
    )? != plan.ticket
    {
        return Err(crate::Error::Verify(
            "the bundle's ticket is not the planned one".into(),
        ));
    }
    Ok(())
}

fn basesystem_fill(source: &BaseSystem, ipsw: String) -> Fill {
    match source {
        BaseSystem::File(path) => {
            let path = path.clone();
            Box::new(move |sink| {
                use std::io::Read;
                let mut f = std::fs::File::open(&path)?;
                let mut buf = vec![0; 8 << 20];
                loop {
                    let n = f.read(&mut buf)?;
                    if n == 0 {
                        return Ok(());
                    }
                    sink(&buf[..n])?;
                }
            })
        }
        BaseSystem::Member(entry) => {
            let entry = entry.clone();
            Box::new(move |sink| {
                let zip = Archive::open(source::open(&ipsw)?)?;
                zip.copy(&entry, |chunk| sink(chunk))
            })
        }
    }
}

/// After the owner's Finish Installation boot: check that the stub now boots
/// what was staged, then remove what the update set aside.
fn finalize(s: &mut Session) -> Result<()> {
    if s.journal.is_empty() {
        refuse!(
            "no update in progress ({} is empty)",
            s.journal.path().display()
        );
    }
    if s.baseline_unchanged()? {
        refuse!(
            "Finish Installation has not run yet: the stub still boots what it booted before the update"
        );
    }
    let Some(isc) = s.isc.clone() else {
        refuse!("--finalize checks the LocalPolicy: pass --isc <iSCPreboot partition>");
    };
    let sys = SystemState::read(&s.stub)?;
    if sys.markers() != Markers::Installed {
        refuse!(
            "Finish Installation has not completed: the stub is {:?}",
            sys.markers()
        );
    }
    let vgid = s.stub.vgid_text();
    let fail = |what: String| -> Result<()> { refuse!("{what}") };

    let Some(active) = boot::active(&s.stub, Role::Preboot)? else {
        return fail("Preboot has no boot/active".into());
    };
    let Some(enrolled) = boot::enrolled(&s.stub)? else {
        return fail("no Stage 1 is enrolled".into());
    };
    if !enrolled.consistent()? {
        return fail("the enrolled object does not match its own manifest".into());
    }
    match &sys.boot_bin {
        Some(b) if crate::hash::sha256(b) == enrolled.payload_sha256 => {}
        _ => return fail("the enrolled Stage 1 is not boot.bin".into()),
    }
    let policies = boot::policies(&isc, &vgid)?;
    let Some((_, policy)) = &policies.boot else {
        return fail("no LocalPolicy for this volume group".into());
    };
    if boot::policy_hash(policy, "nsih").as_deref() != Some(&active) {
        return fail("the LocalPolicy's nsih is not Preboot's active boot directory".into());
    }
    if boot::policy_hash(policy, "coih").as_deref() != Some(&enrolled.coih) {
        return fail("the LocalPolicy's coih is not the enrolled object".into());
    }
    match &policies.fuos {
        Some((_, m)) if hex_upper(&sha384(m)) == enrolled.coih => {}
        _ => return fail("the policy's fuOS manifest does not hash to its coih".into()),
    }
    println!(
        "LocalPolicy: nsih {} and coih {} match Preboot",
        short(&active),
        short(&enrolled.coih)
    );

    let firmware = s.journal.steps.iter().any(|st| st.name == "firmware-swap");
    if firmware {
        let current = installed(&s.stub)?;
        if hex_upper(&sha384(&current.ticket)) != active {
            return fail("Preboot does not boot the staged Restore bundle's ticket".into());
        }
        for role in [Role::Preboot, Role::Recovery] {
            if boot::active(&s.stub, role)?.as_deref() != Some(&active) {
                return fail(format!(
                    "{}'s boot/active is not {}",
                    role.name(),
                    short(&active)
                ));
            }
            let check = boot::check_dir(&s.stub, role, &active)?;
            if !check.named_by_ticket
                || check.ticket != current.ticket
                || !check.mismatched.is_empty()
            {
                return fail(format!(
                    "{} boot/{} does not match the staged ticket",
                    role.name(),
                    short(&active)
                ));
            }
        }
        if let Some((_, rec)) = &policies.recovery
            && boot::policy_hash(rec, "nsih").as_deref() != Some(&active)
        {
            return fail("the recovery LocalPolicy does not name the new firmware".into());
        }
        if let Some(chosen) = boot::chosen(&vgid) {
            let os = chosen
                .iter()
                .find(|(k, _)| *k == "os-fw-version")
                .map(|(_, v)| v.as_str());
            if os != Some(current.release.version.as_str()) {
                return fail(format!(
                    "the running system booted OS firmware {os:?}, not {}",
                    current.release.version
                ));
            }
        }
        println!(
            "Firmware: Preboot and Recovery boot macOS {} ({})",
            current.release.version, current.release.build
        );
    }

    // What the update set aside: every `.prev-` name it renamed something to.
    let mut by_role: Vec<(Role, Vec<Op>)> = Vec::new();
    for st in &s.journal.steps {
        for op in &st.ops {
            if let Done::Rename { to, .. } = op
                && to.contains(".prev-")
                && s.stub.find(st.role, to)?.is_some()
            {
                match by_role.iter_mut().find(|(r, _)| *r == st.role) {
                    Some((_, ops)) => ops.push(Op::Remove { path: to.clone() }),
                    None => by_role.push((st.role, vec![Op::Remove { path: to.clone() }])),
                }
            }
        }
    }
    for (role, ops) in by_role {
        s.step(role, "finalize", ops)?;
    }
    if s.commit {
        let kept = s.journal.close()?;
        println!("Update complete; its journal is kept as {}", kept.display());
    }
    Ok(())
}
