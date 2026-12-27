// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! What the stub boots: the boot directories Apple's tools wrote into Preboot
//! and Recovery, the enrolled Stage 1, and the LocalPolicy in iSCPreboot that
//! names them. All of it is read only; the tool never writes any of it.
//!
//! The chain, as verified on an installed stub: the policy's `nsih` is the
//! SHA-384 of the boot directory's `apticket.der` (a copy of the Restore
//! bundle's global ticket), and the directory is named by that hash; its
//! `coih` is the SHA-384 of the `.fuos.im4m` manifest, which binds the IM4P
//! wrapping `boot.bin`, and kmutil stores that pair as
//! `kernelcache.custom.<coih>` in the boot directory.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use apfuse_fs::{Container, Device, Volume};

use crate::error::{Result, refuse};
use crate::hash::{hex, hex_upper, sha256, sha384};
use crate::image4::{Img4, Manifest};
use crate::stub::{self, Kind, Role, Stub};

/// Largest single boot object (the kernelcache is about 26 MB).
pub const OBJECT_LIMIT: u64 = 256 << 20;

const KERNELCACHES: &str = "System/Library/Caches/com.apple.kernelcaches";
const CUSTOM: &str = "kernelcache.custom.";

/// The `boot/active` marker: which boot directory is in use.
pub fn active(stub: &Stub, role: Role) -> Result<Option<String>> {
    let path = format!("{}/boot/active", stub.vgid_text());
    Ok(stub
        .read_optional(role, &path, 4096)?
        .map(|b| String::from_utf8_lossy(&b).trim().to_string()))
}

/// The boot directories present, by name.
pub fn dirs(stub: &Stub, role: Role) -> Result<Vec<String>> {
    let vol = stub.volume(role)?;
    let Some(boot) = stub::find(&vol, &format!("{}/boot", stub.vgid_text()))? else {
        return Ok(Vec::new());
    };
    Ok(stub::list(&vol, &boot)?
        .into_iter()
        .filter(|(_, n)| n.is_dir())
        .map(|(name, _)| name)
        .collect())
}

/// The Stage 1 object kmutil enrolled.
pub struct Enrolled {
    /// The `coih` its file name carries.
    pub coih: String,
    /// The `.fuos.im4m` bundled with it.
    pub manifest: Vec<u8>,
    /// SHA-384 of its IM4P, which the manifest's `fuos` digest must equal.
    pub im4p_sha384: [u8; 48],
    pub description: String,
    /// SHA-256 of the logical boot.bin bytes, after any IM4P decompression.
    pub payload_sha256: [u8; 32],
    pub payload_len: usize,
    /// Uncompressed payload length when the `fuos` IM4P carries compression
    /// info (for example `kmutil configure-boot --compress`).
    pub uncompressed_len: Option<u64>,
}

/// The enrolled object in Preboot's active boot directory, if there is one.
/// Whether the active boot directory holds a custom (Stage 1) object, from
/// the directory listing alone: the object itself is not read.
pub fn has_enrolled(stub: &Stub) -> Result<bool> {
    let Some(active) = active(stub, Role::Preboot)? else {
        return Ok(false);
    };
    let vol = stub.volume(Role::Preboot)?;
    let caches = format!("{}/boot/{active}/{KERNELCACHES}", stub.vgid_text());
    let Some(dir) = stub::find(&vol, &caches)? else {
        return Ok(false);
    };
    Ok(stub::list(&vol, &dir)?
        .iter()
        .any(|(name, n)| name.starts_with(CUSTOM) && n.kind == Kind::File))
}

pub fn enrolled(stub: &Stub) -> Result<Option<Enrolled>> {
    enrolled_for(stub, None)
}

/// Read the enrolled custom Stage 1 object from Preboot's active boot
/// directory.
///
/// Repeated `kmutil configure-boot` runs leave historical
/// `kernelcache.custom.<coih>` files behind in the same boot directory. When
/// `preferred_coih` (from a live `LocalPolicy`) is supplied and matches one of
/// those files, that exact object is selected; otherwise the most recently
/// created object (highest APFS inode ID) is selected.
pub fn enrolled_for(stub: &Stub, preferred_coih: Option<&str>) -> Result<Option<Enrolled>> {
    let Some(active) = active(stub, Role::Preboot)? else {
        return Ok(None);
    };
    let vol = stub.volume(Role::Preboot)?;
    let caches = format!("{}/boot/{active}/{KERNELCACHES}", stub.vgid_text());
    let Some(dir) = stub::find(&vol, &caches)? else {
        return Ok(None);
    };
    let customs: Vec<_> = stub::list(&vol, &dir)?
        .into_iter()
        .filter(|(name, n)| name.starts_with(CUSTOM) && n.kind == Kind::File)
        .collect();
    if customs.is_empty() {
        return Ok(None);
    }
    let (name, node) = preferred_coih
        .and_then(|want| {
            customs
                .iter()
                .find(|(n, _)| n[CUSTOM.len()..].eq_ignore_ascii_case(want))
        })
        .unwrap_or_else(|| {
            customs
                .iter()
                .max_by_key(|(_, n)| n.id)
                .expect("non-empty")
        });
    let bytes = stub::read(&vol, node, OBJECT_LIMIT)?;
    let img = Img4::parse(&bytes)?;
    if &img.im4p.kind != b"fuos" {
        refuse!("{name} is not a fuOS object");
    }
    Ok(Some(Enrolled {
        coih: name[CUSTOM.len()..].to_string(),
        manifest: img.im4m.to_vec(),
        im4p_sha384: sha384(img.im4p.raw),
        description: String::from_utf8_lossy(img.im4p.description).into_owned(),
        payload_sha256: logical_sha256(img.im4p.payload, img.im4p.compression)?,
        payload_len: img.im4p.payload.len(),
        uncompressed_len: img.im4p.compression.map(|c| c.uncompressed_size),
    }))
}

// The manifest binds the original, encoded IM4P. Only the comparison
// against the file on System uses the logical (uncompressed) contents.
fn logical_sha256(
    payload: &[u8],
    compression: Option<crate::image4::Compression>,
) -> Result<[u8; 32]> {
    Ok(sha256(&logical_bytes(payload, compression)?))
}

fn logical_bytes(
    payload: &[u8],
    compression: Option<crate::image4::Compression>,
) -> Result<std::borrow::Cow<'_, [u8]>> {
    use crate::error::Error;
    let Some(info) = compression else {
        return Ok(payload.into());
    };
    if info.algorithm != 1 || !(1..=OBJECT_LIMIT).contains(&info.uncompressed_size) {
        refuse!("unsupported fuOS compression or invalid expanded length");
    }
    let size = info.uncompressed_size as usize;
    let mut decoded = Vec::new();
    decoded
        .try_reserve_exact(size)
        .map_err(|_| Error::Image4("cannot allocate expanded fuOS"))?;
    decoded.resize(size, 0);
    apfuse_compress::lzfse::decompress_exact(payload, &mut decoded)
        .map_err(|_| Error::Image4("invalid compressed fuOS payload or length"))?;
    Ok(decoded.into())
}

/// The boot object `kmutil configure-boot` was given for the enrolled Stage 1
/// named by `coih`, unpacked if kmutil compressed it. These are the bytes to
/// give kmutil to enroll the same Stage 1 again.
pub fn enrolled_object(stub: &Stub, coih: &str) -> Result<Vec<u8>> {
    let Some(active) = active(stub, Role::Preboot)? else {
        refuse!("Preboot has no boot/active");
    };
    let path = format!(
        "{}/boot/{active}/{KERNELCACHES}/{CUSTOM}{coih}",
        stub.vgid_text()
    );
    let bytes = stub.read(Role::Preboot, &path, OBJECT_LIMIT)?;
    let img = Img4::parse(&bytes)?;
    if &img.im4p.kind != b"fuos" {
        refuse!("the enrolled Stage 1 is not a fuOS object");
    }
    if !matches_manifest(coih, img.im4m, &sha384(img.im4p.raw))? {
        refuse!("the selected Stage 1 does not match its manifest");
    }
    Ok(logical_bytes(img.im4p.payload, img.im4p.compression)?.into_owned())
}

fn matches_manifest(coih: &str, manifest: &[u8], digest: &[u8; 48]) -> Result<bool> {
    let m = Manifest::parse(manifest)?;
    Ok(m.digest("fuos") == Some(&digest[..]) && hex_upper(&sha384(manifest)) == coih)
}

impl Enrolled {
    /// Logical Stage 1 length (uncompressed size when compressed, raw payload length otherwise).
    pub fn effective_payload_len(&self) -> u64 {
        self.uncompressed_len
            .filter(|&n| n > 0)
            .unwrap_or(self.payload_len as u64)
    }

    /// The object is bound to its own manifest and named by it.
    pub fn consistent(&self) -> Result<bool> {
        matches_manifest(&self.coih, &self.manifest, &self.im4p_sha384)
    }
}

/// What a boot directory holds, checked against its own ticket.
pub struct DirCheck {
    pub objects: usize,
    /// Number of verified unstitched (`ManifestRule == 0`) BootObjects present
    /// in the boot directory (for example `Ap,ExclaveOS.dmg` or `ftab.bin`).
    pub raw_objects: usize,
    /// Directory name equals SHA-384 of its `apticket.der`.
    pub named_by_ticket: bool,
    pub ticket: Vec<u8>,
    /// Objects whose manifest is not the directory's ticket, or whose payload
    /// the ticket does not sign.
    pub mismatched: Vec<String>,
}

fn selected_identity(stub: &Stub) -> Option<crate::plist::Value> {
    let restore_path = crate::firmware::configured_restore_path(stub).ok()?;
    let manifest_path = format!("{}/{restore_path}/BuildManifest.plist", stub.vgid_text());
    let bytes = stub
        .read_optional(Role::Preboot, &manifest_path, 16 << 20)
        .ok()??;
    let doc = crate::plist::parse(&bytes).ok()?;
    let ids = doc.get("BuildIdentities")?.as_array()?;
    match ids {
        [only] => Some(only.clone()),
        _ => None,
    }
}

/// Check every Image4 object in a boot directory against its ticket, resolving
/// `bootcaches.plist` against the stub's installed single-identity
/// `BuildManifest.plist` when present. The enrolled Stage 1 carries its own
/// manifest and is checked by [`enrolled`].
pub fn check_dir(stub: &Stub, role: Role, name: &str) -> Result<DirCheck> {
    let identity = selected_identity(stub);
    let layout = match stub.read_optional(Role::System, crate::system::BOOTCACHES, 1 << 20)? {
        Some(bytes) => {
            crate::tss::boot_layout_for_identity(&bytes, identity.as_ref()).unwrap_or_default()
        }
        None => crate::tss::BootLayout::default(),
    };
    check_dir_with_layout(stub, role, name, &layout)
}

/// Check every Image4 object (and count every unstitched `ManifestRule == 0`
/// BootObject) in a boot directory using an explicit resolved `BootLayout`.
pub(crate) fn check_dir_with_layout(
    stub: &Stub,
    role: Role,
    name: &str,
    layout: &crate::tss::BootLayout,
) -> Result<DirCheck> {
    let vol = stub.volume(role)?;
    let root = format!("{}/boot/{name}", stub.vgid_text());
    let Some(dir) = stub::find(&vol, &root)? else {
        refuse!("{}:/{root} does not exist", role.name());
    };
    let ticket = stub.read(
        role,
        &format!("{root}/System/Library/Caches/apticket.der"),
        1 << 20,
    )?;
    let manifest = Manifest::parse(&ticket)?;
    let mut check = DirCheck {
        objects: 0,
        raw_objects: 0,
        named_by_ticket: hex_upper(&sha384(&ticket)) == name,
        ticket,
        mismatched: Vec::new(),
    };
    for (path, node) in stub::walk(&vol, &dir)? {
        let file = path.rsplit('/').next().unwrap_or(&path);
        if node.kind != Kind::File
            || file == "apticket.der"
            || file.starts_with(CUSTOM)
            || file.ends_with(".im4m")
        {
            continue;
        }
        if layout.is_raw_boot_object(&path) {
            if node.size == 0 {
                check.mismatched.push(path);
            } else {
                check.raw_objects += 1;
            }
            continue;
        }
        if layout.is_extra_path(&path) || file.ends_with(".dmg") || file == "ftab.bin" {
            continue;
        }
        check.objects += 1;
        let bytes = stub::read(&vol, &node, OBJECT_LIMIT)?;
        let ok = Img4::parse(&bytes).is_ok_and(|img| {
            img.im4m == check.ticket.as_slice()
                && manifest.digest(&String::from_utf8_lossy(&img.im4p.kind))
                    == Some(&sha384(img.im4p.raw)[..])
        });
        if !ok {
            check.mismatched.push(path);
        }
    }
    Ok(check)
}

/// One generation of the stub's LocalPolicy files in iSCPreboot, grouped by
/// `<lpnh>` prefix.
pub struct Policies {
    pub boot: Option<(String, Manifest)>,
    pub recovery: Option<(String, Manifest)>,
    /// The `.fuos.im4m` the policy's `coih` hashes.
    pub fuos: Option<(String, Vec<u8>)>,
}

fn split_policy_name(name: &str) -> Option<(String, PolicyKind)> {
    if let Some(stem) = name.strip_suffix(".fuos.im4m")
        && !stem.is_empty()
    {
        return Some((stem.to_ascii_uppercase(), PolicyKind::Fuos));
    }
    if let Some(stem) = name.strip_suffix(".recovery.img4")
        && !stem.is_empty()
    {
        return Some((stem.to_ascii_uppercase(), PolicyKind::Recovery));
    }
    if let Some(stem) = name.strip_suffix(".img4")
        && !stem.is_empty()
    {
        return Some((stem.to_ascii_uppercase(), PolicyKind::Boot));
    }
    None
}

enum PolicyKind {
    Boot,
    Recovery,
    Fuos,
}

/// Read every LocalPolicy generation for volume group `vgid` from an already
/// opened iSCPreboot container device, keyed by `<lpnh>` stem.
pub fn policy_generations_in_device(
    dev: Arc<dyn Device>,
    vgid: &str,
) -> Result<Option<BTreeMap<String, Policies>>> {
    let cx = Arc::new(Container::open(dev)?);
    let dir = format!("{vgid}/LocalPolicy");
    for (_, oid) in cx.volume_slots() {
        let Ok(vol) = Volume::open(&cx, oid) else {
            continue;
        };
        let Some(node) = stub::find(&vol, &dir)? else {
            continue;
        };
        let mut by_gen: BTreeMap<String, Policies> = BTreeMap::new();
        for (name, file) in stub::list(&vol, &node)? {
            if file.kind != Kind::File {
                continue;
            }
            let Some((lpnh, kind)) = split_policy_name(&name) else {
                continue;
            };
            let bytes = stub::read(&vol, &file, 1 << 20)?;
            let entry = by_gen.entry(lpnh).or_insert(Policies {
                boot: None,
                recovery: None,
                fuos: None,
            });
            match kind {
                PolicyKind::Fuos => entry.fuos = Some((name, bytes)),
                PolicyKind::Recovery => {
                    entry.recovery = Some((name, Manifest::parse(Img4::parse(&bytes)?.im4m)?));
                }
                PolicyKind::Boot => {
                    entry.boot = Some((name, Manifest::parse(Img4::parse(&bytes)?.im4m)?));
                }
            }
        }
        return Ok(Some(by_gen));
    }
    Ok(None)
}

/// Read the policies for volume group `vgid` from the iSCPreboot container at
/// `path`, which is opened read only. Returns `Ok(None)` if `vgid/LocalPolicy`
/// does not exist yet (e.g., on a newly created stub awaiting 1TR).
pub fn policies_opt(path: &Path, vgid: &str) -> Result<Option<Policies>> {
    let dev = stub::open_device(path, false)?;
    let cx = Arc::new(Container::open(dev)?);
    let dir = format!("{vgid}/LocalPolicy");
    for (_, oid) in cx.volume_slots() {
        let Ok(vol) = Volume::open(&cx, oid) else {
            continue;
        };
        let Some(node) = stub::find(&vol, &dir)? else {
            continue;
        };
        let mut out = Policies {
            boot: None,
            recovery: None,
            fuos: None,
        };
        for (name, file) in stub::list(&vol, &node)? {
            if file.kind != Kind::File {
                continue;
            }
            let bytes = stub::read(&vol, &file, 1 << 20)?;
            if name.ends_with(".fuos.im4m") {
                out.fuos = Some((name, bytes));
            } else if name.ends_with(".recovery.img4") {
                out.recovery = Some((name, Manifest::parse(Img4::parse(&bytes)?.im4m)?));
            } else if name.ends_with(".img4") {
                out.boot = Some((name, Manifest::parse(Img4::parse(&bytes)?.im4m)?));
            }
        }
        return Ok(Some(out));
    }
    Ok(None)
}

/// All LocalPolicy manifests present in `<vgid>/LocalPolicy`, across every
/// generation file in that directory.
pub struct AllPolicies {
    pub boots: Vec<(String, Manifest)>,
    pub recoveries: Vec<(String, Manifest)>,
}

/// Read every `.img4` and `.recovery.img4` policy manifest in `<vgid>/LocalPolicy`
/// from `path` (read only). Returns `Ok(None)` if `<vgid>/LocalPolicy` does not
/// exist.
pub fn all_policies_opt(path: &Path, vgid: &str) -> Result<Option<AllPolicies>> {
    let dev = stub::open_device(path, false)?;
    let cx = Arc::new(Container::open(dev)?);
    let dir = format!("{vgid}/LocalPolicy");
    for (_, oid) in cx.volume_slots() {
        let Ok(vol) = Volume::open(&cx, oid) else {
            continue;
        };
        let Some(node) = stub::find(&vol, &dir)? else {
            continue;
        };
        let mut out = AllPolicies {
            boots: Vec::new(),
            recoveries: Vec::new(),
        };
        for (name, file) in stub::list(&vol, &node)? {
            if file.kind != Kind::File {
                continue;
            }
            let bytes = stub::read(&vol, &file, 1 << 20)?;
            if name.ends_with(".recovery.img4") {
                out.recoveries
                    .push((name, Manifest::parse(Img4::parse(&bytes)?.im4m)?));
            } else if name.ends_with(".img4") {
                out.boots
                    .push((name, Manifest::parse(Img4::parse(&bytes)?.im4m)?));
            }
        }
        return Ok(Some(out));
    }
    Ok(None)
}

/// Whether `<vgid>/LocalPolicy.before-upgrade` exists in `path` (read only).
pub fn has_retired_policy(path: &Path, vgid: &str) -> Result<bool> {
    let dev = stub::open_device(path, false)?;
    let cx = Arc::new(Container::open(dev)?);
    let dir = format!("{vgid}/LocalPolicy{}", crate::iscp::RETIRED);
    for (_, oid) in cx.volume_slots() {
        let Ok(vol) = Volume::open(&cx, oid) else {
            continue;
        };
        if stub::find(&vol, &dir)?.is_some_and(|n| n.is_dir()) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Read every LocalPolicy generation for volume group `vgid` from `iSCPreboot`
/// grouped by generation stem (`<lpnh>`), keeping main (`.img4`), recovery
/// (`.recovery.img4`), and `.fuos.im4m` bound to the same generation.
/// Returns `Ok(None)` if `<vgid>/LocalPolicy` does not exist.
pub fn policy_generations_opt(
    path: &Path,
    vgid: &str,
) -> Result<Option<BTreeMap<String, Policies>>> {
    let dev = stub::open_device(path, false)?;
    policy_generations_in_device(dev, vgid)
}

/// Read the grouped LocalPolicy generations for `vgid`, refusing if absent.
pub fn policy_generations(path: &Path, vgid: &str) -> Result<BTreeMap<String, Policies>> {
    policy_generations_opt(path, vgid)?
        .ok_or_else(|| crate::Error::Refused(format!("no {vgid}/LocalPolicy in {}", path.display())))
}

/// Read the policies for volume group `vgid` from the iSCPreboot container at
/// `path`, refusing if `vgid/LocalPolicy` does not exist.
#[allow(dead_code)]
pub fn policies(path: &Path, vgid: &str) -> Result<Policies> {
    policies_opt(path, vgid)?
        .ok_or_else(|| crate::Error::Refused(format!("no {vgid}/LocalPolicy in {}", path.display())))
}

pub fn policy_hash(m: &Manifest, field: &str) -> Option<String> {
    m.property(field)?.bytes().map(hex_upper)
}

/// The `coih` of the boot LocalPolicy that names Preboot's `active` boot
/// directory, among `generations`. With `active` unknown every generation with
/// a boot policy counts. Returns `None` when none counts or when those that do
/// name different objects.
pub fn live_policy_coih(
    generations: &BTreeMap<String, Policies>,
    active: Option<&str>,
) -> Option<String> {
    let mut coihs = generations.values().filter_map(|p| {
        let (_, boot) = p.boot.as_ref()?;
        if let Some(active) = active
            && policy_hash(boot, "nsih").as_deref() != Some(active)
        {
            return None;
        }
        policy_hash(boot, "coih")
    });
    let first = coihs.next()?;
    coihs.all(|c| c == first).then_some(first)
}

/// Best-effort read of the live boot `LocalPolicy`'s `coih` hex string for
/// `vgid` from `iSCPreboot`, as [`live_policy_coih`] picks it. Returns `None`
/// if `iSCPreboot` has no such boot policy or no `coih` property.
pub fn boot_policy_coih(path: &Path, vgid: &str, active: Option<&str>) -> Option<String> {
    let generations = policy_generations_opt(path, vgid).ok()??;
    live_policy_coih(&generations, active)
}

/// The firmware the running system booted with, from `/proc/device-tree`,
/// when it booted from this stub.
pub fn chosen(vgid: &str) -> Option<Vec<(&'static str, String)>> {
    let read = |name: &str| {
        std::fs::read(format!("/proc/device-tree/chosen/{name}"))
            .ok()
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .trim_end_matches('\0')
                    .to_string()
            })
    };
    if !read("apfs-preboot-uuid")?.eq_ignore_ascii_case(vgid) {
        return None;
    }
    Some(
        [
            ("os-fw-version", "asahi,os-fw-version"),
            ("system-fw-version", "asahi,system-fw-version"),
            ("iboot2-version", "asahi,iboot2-version"),
            ("aura-stage1-version", "aurora,aura-stage1-version"),
            ("m1n1-stage1-version", "asahi,m1n1-stage1-version"),
            ("m1n1-stage2-version", "asahi,m1n1-stage2-version"),
        ]
        .into_iter()
        .filter_map(|(label, name)| Some((label, read(name)?)))
        .collect(),
    )
}

/// The volume group an NVRAM `boot-volume` value names: its last field.
pub fn startup_group(value: &str) -> Option<[u8; 16]> {
    let value = value.trim_end_matches(['\0', '\n']);
    let value = value.strip_prefix("system:boot-volume=").unwrap_or(value);
    let fields: Vec<_> = value.split(':').collect();
    let [_, _, group] = fields[..] else {
        return None;
    };
    crate::stub::parse_uuid(group)
}

/// The Mac's default startup volume group, from NVRAM.
pub fn startup_default() -> Result<[u8; 16]> {
    let out = std::process::Command::new("aurora-nvram")
        .args(["read", "system:boot-volume"])
        .output()?;
    let group = out
        .status
        .success()
        .then(|| startup_group(&String::from_utf8_lossy(&out.stdout)))
        .flatten();
    group.ok_or_else(|| {
        crate::Error::Refused("cannot tell which volume is the Mac's startup default".into())
    })
}

/// Refuse to set aside `vgid`'s policy unless the Mac's startup default is
/// another group with a LocalPolicy generation holding both its policies: a
/// default without one does not start.
pub fn check_retire(
    vgid: &[u8; 16],
    default: &[u8; 16],
    generations: Option<&BTreeMap<String, Policies>>,
    started_from_it: bool,
    from_this_stub: bool,
) -> Result<()> {
    if default == vgid {
        refuse!("this stub is the Mac's startup default; choose macOS or another stub first");
    }
    if !generations.is_some_and(|g| g.values().any(|p| p.boot.is_some() && p.recovery.is_some())) {
        refuse!("the Mac's startup default has no complete LocalPolicy to fall back on");
    }
    if started_from_it && !from_this_stub {
        refuse!(
            "this system was started from that stub, which cannot start Linux again until Stage 1 is enrolled; start another stub first, or pass --from-this-stub"
        );
    }
    Ok(())
}

pub fn short(h: &str) -> &str {
    let mut end = h.len().min(16);
    while !h.is_char_boundary(end) {
        end -= 1;
    }
    &h[..end]
}

pub fn sha8(bytes: &[u8]) -> String {
    hex(&sha256(bytes))[..8].to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn compressed_enrollment_matches_only_the_logical_object() {
        let src = b"bvx-\x03\0\0\0abcbvx$";
        let meta = |algorithm, uncompressed_size| {
            Some(crate::image4::Compression {
                algorithm,
                uncompressed_size,
            })
        };
        let got = logical_sha256(src, meta(1, 3)).unwrap();
        assert_eq!(got, logical_sha256(b"abc", None).unwrap());
        assert_ne!(got, sha256(src));
        assert_ne!(got, sha256(b"abd"));
        for size in [0, 2, 4, OBJECT_LIMIT + 1, u64::MAX] {
            assert!(logical_sha256(src, meta(1, size)).is_err());
        }
        assert!(logical_sha256(src, meta(2, 3)).is_err());
        assert!(logical_sha256(b"bad!", meta(1, 3)).is_err());
    }

    use super::*;
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};
    use std::io;
    use std::sync::Mutex;

    #[test]
    fn startup_group_is_the_last_field() {
        let g = "49CCA624-02AB-43EA-97CA-88353FCAAE43";
        let v = format!("EF57347C-0000-AA11-AA11-00306543ECAC:74916C72-8C58-4D5B-B832-E20FD0AA5BB6:{g}");
        let want = Some(crate::stub::parse_uuid(g).unwrap());
        assert_eq!(startup_group(&v), want);
        assert_eq!(startup_group(&format!("system:boot-volume={v}\n")), want);
        assert_eq!(startup_group(""), None);
        assert_eq!(startup_group(g), None);
        assert_eq!(startup_group("a:b:not-a-uuid"), None);
    }

    #[test]
    fn retire_needs_another_startable_default() {
        let empty = || Policies {
            boot: None,
            recovery: None,
            fuos: None,
        };
        let map = |items: Vec<(&str, Policies)>| -> BTreeMap<String, Policies> {
            items.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
        };
        let (me, other) = ([1; 16], [2; 16]);
        let err = |d: &[u8; 16], p: Option<&BTreeMap<String, Policies>>| {
            check_retire(&me, d, p, false, true)
                .unwrap_err()
                .to_string()
        };
        let none_map = map(vec![]);
        assert!(err(&me, None).contains("startup default; choose"));
        assert!(err(&other, None).contains("no complete LocalPolicy"));
        assert!(err(&other, Some(&none_map)).contains("no complete LocalPolicy"));
        let only_empty = map(vec![("A", empty())]);
        assert!(err(&other, Some(&only_empty)).contains("no complete LocalPolicy"));
        let m = || ("x".to_string(), Manifest::default());
        // A boot policy in one generation and a recovery policy in another do
        // not make a complete fallback.
        let mut a = empty();
        a.boot = Some(m());
        let mut b = empty();
        b.recovery = Some(m());
        let split = map(vec![("A", a), ("B", b)]);
        assert!(err(&other, Some(&split)).contains("no complete LocalPolicy"));
        let mut p = empty();
        p.boot = Some(m());
        p.recovery = Some(m());
        let gens = map(vec![("0", empty()), ("A", p)]);
        assert!(check_retire(&me, &other, Some(&gens), false, false).is_ok());
        assert!(check_retire(&me, &other, Some(&gens), true, false).is_err());
        assert!(check_retire(&me, &other, Some(&gens), true, true).is_ok());
    }

    #[test]
    fn live_coih_follows_the_generation_naming_active() {
        let generation = |lpnh: &str, nsih: u8, coih: u8| {
            let img = fake_policy_img4(&[nsih; 48], &[coih; 48]);
            (
                lpnh.to_string(),
                Policies {
                    boot: Some((
                        format!("{lpnh}.img4"),
                        Manifest::parse(Img4::parse(&img).unwrap().im4m).unwrap(),
                    )),
                    recovery: None,
                    fuos: None,
                },
            )
        };
        let active = hex_upper(&[0x11; 48]);
        let gens: BTreeMap<String, Policies> = [
            generation("0", 0x11, 0xAA),
            generation("F", 0xFF, 0xBB),
        ]
        .into_iter()
        .collect();
        assert_eq!(
            live_policy_coih(&gens, Some(&active)),
            Some(hex_upper(&[0xAA; 48]))
        );
        // Without a boot directory to match, two generations naming different
        // objects are ambiguous.
        assert_eq!(live_policy_coih(&gens, None), None);
        let single: BTreeMap<String, Policies> =
            [generation("F", 0xFF, 0xBB)].into_iter().collect();
        assert_eq!(
            live_policy_coih(&single, None),
            Some(hex_upper(&[0xBB; 48]))
        );
        // Two generations naming the active directory but different objects.
        let both: BTreeMap<String, Policies> = [
            generation("0", 0x11, 0xAA),
            generation("1", 0x11, 0xBB),
        ]
        .into_iter()
        .collect();
        assert_eq!(live_policy_coih(&both, Some(&active)), None);
        assert_eq!(live_policy_coih(&gens, Some(&hex_upper(&[0x22; 48]))), None);
    }

    struct Mem(Mutex<Vec<u8>>);
    impl Device for Mem {
        fn size(&self) -> Option<u64> {
            Some(self.0.lock().unwrap().len() as u64)
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> io::Result<()> {
            let g = self.0.lock().unwrap();
            buf.copy_from_slice(&g[offset as usize..offset as usize + buf.len()]);
            Ok(())
        }
        fn write_at(&self, offset: u64, buf: &[u8]) -> io::Result<()> {
            let mut g = self.0.lock().unwrap();
            g[offset as usize..offset as usize + buf.len()].copy_from_slice(buf);
            Ok(())
        }
        fn flush(&self) -> io::Result<()> {
            Ok(())
        }
    }

    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            out.push(body.len() as u8);
        } else if body.len() < 0x100 {
            out.push(0x81);
            out.push(body.len() as u8);
        } else {
            out.push(0x82);
            out.extend_from_slice(&(body.len() as u16).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn fake_policy_img4(nsih: &[u8], coih: &[u8]) -> Vec<u8> {
        let prop = |name: &str, val: &[u8]| {
            let mut seq = Vec::new();
            seq.extend_from_slice(&der(0x16, name.as_bytes()));
            seq.extend_from_slice(&der(0x04, val));
            der(0xe0, &der(0x30, &seq))
        };
        let mut manp_body = Vec::new();
        manp_body.extend_from_slice(&prop("nsih", nsih));
        manp_body.extend_from_slice(&prop("coih", coih));
        let mut manp_seq = Vec::new();
        manp_seq.extend_from_slice(&der(0x16, b"MANP"));
        manp_seq.extend_from_slice(&der(0x31, &manp_body));
        let manp_entry = der(0xe0, &der(0x30, &manp_seq));

        let mut manb_seq = Vec::new();
        manb_seq.extend_from_slice(&der(0x16, b"MANB"));
        manb_seq.extend_from_slice(&der(0x31, &manp_entry));
        let manb = der(0x31, &der(0xe0, &der(0x30, &manb_seq)));

        let mut im4m_body = Vec::new();
        im4m_body.extend_from_slice(&der(0x16, b"IM4M"));
        im4m_body.extend_from_slice(&der(0x02, &[0]));
        im4m_body.extend_from_slice(&manb);
        let im4m = der(0x30, &im4m_body);

        let mut im4p_body = Vec::new();
        im4p_body.extend_from_slice(&der(0x16, b"IM4P"));
        im4p_body.extend_from_slice(&der(0x16, b"lpol"));
        im4p_body.extend_from_slice(&der(0x16, b"desc"));
        im4p_body.extend_from_slice(&der(0x04, b"payload"));
        let im4p = der(0x30, &im4p_body);

        let mut img4_body = Vec::new();
        img4_body.extend_from_slice(&der(0x16, b"IMG4"));
        img4_body.extend_from_slice(&im4p);
        img4_body.extend_from_slice(&der(0xa0, &im4m));
        der(0x30, &img4_body)
    }

    #[test]
    fn short_never_panics_on_multibyte_utf8_at_byte_16() {
        let s = "\u{FFFD}".repeat(6); // 18 bytes, byte 16 is mid-char
        let out = short(&s);
        assert_eq!(out.len(), 15);
        assert_eq!(out, "\u{FFFD}".repeat(5));
        assert_eq!(short("0123456789ABCDEF0123"), "0123456789ABCDEF");
    }

    #[test]
    fn policy_generations_keep_each_lpnh_distinct_and_unmixed() {
        let dev: Arc<dyn Device> = Arc::new(Mem(Mutex::new(vec![0u8; 8 * 1024 * 1024])));
        let cx = Arc::new(
            format_container(
                Arc::clone(&dev),
                FormatOptions {
                    initial_volume: Some(VolumeOptions::new("iSCPreboot")),
                    ..FormatOptions::default()
                },
            )
            .expect("format"),
        );
        let oid = cx.volume_slots()[0].1;
        let vgid = "11111111-2222-3333-4444-555555555555";
        let gen_new = "0".repeat(96);
        let gen_old = "F".repeat(96);
        let fuos_new = b"new-fuos-manifest".to_vec();
        let coih_new = sha384(&fuos_new);
        let img_new = fake_policy_img4(&[0x11; 48], &coih_new);
        let img_old = fake_policy_img4(&[0xFF; 48], &[0xEE; 48]);

        let ops = vec![
            crate::edit::Op::Mkdir {
                path: vgid.to_string(),
            },
            crate::edit::Op::Mkdir {
                path: format!("{vgid}/LocalPolicy"),
            },
            crate::edit::Op::Write {
                path: format!("{vgid}/LocalPolicy/{gen_new}.img4"),
                content: crate::edit::Content::Bytes(img_new),
                mode: 0o644,
            },
            crate::edit::Op::Write {
                path: format!("{vgid}/LocalPolicy/{gen_new}.fuos.im4m"),
                content: crate::edit::Content::Bytes(fuos_new.clone()),
                mode: 0o644,
            },
            crate::edit::Op::Write {
                path: format!("{vgid}/LocalPolicy/{gen_old}.img4"),
                content: crate::edit::Content::Bytes(img_old),
                mode: 0o644,
            },
        ];
        crate::edit::apply_volume(&dev, &cx, Role::Preboot, oid, &ops).expect("seed policies");

        let gens = policy_generations_in_device(dev, vgid)
            .expect("read policies")
            .expect("LocalPolicy dir present");
        assert_eq!(gens.len(), 2);
        let p_new = gens.get(&gen_new).expect("new generation present");
        assert_eq!(
            policy_hash(&p_new.boot.as_ref().unwrap().1, "nsih").as_deref(),
            Some(hex_upper(&[0x11; 48]).as_str())
        );
        assert_eq!(p_new.fuos.as_ref().unwrap().1, fuos_new);

        // Old generation stays separate and does not inherit gen_new's fuos.
        let p_old = gens.get(&gen_old).expect("old generation present");
        assert_eq!(
            policy_hash(&p_old.boot.as_ref().unwrap().1, "nsih").as_deref(),
            Some(hex_upper(&[0xFF; 48]).as_str())
        );
        assert!(p_old.fuos.is_none());
    }
}
