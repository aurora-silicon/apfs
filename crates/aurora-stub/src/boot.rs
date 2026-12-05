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
    pub payload_sha256: [u8; 32],
    pub payload_len: usize,
}

/// The enrolled object in Preboot's active boot directory, if there is one.
pub fn enrolled(stub: &Stub) -> Result<Option<Enrolled>> {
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
    let [(name, node)] = customs.as_slice() else {
        if customs.is_empty() {
            return Ok(None);
        }
        refuse!("{} enrolled objects in {caches}", customs.len());
    };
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
        payload_sha256: sha256(img.im4p.payload),
        payload_len: img.im4p.payload.len(),
    }))
}

impl Enrolled {
    /// The object is bound to its own manifest and named by it.
    pub fn consistent(&self) -> Result<bool> {
        let m = Manifest::parse(&self.manifest)?;
        Ok(m.digest("fuos") == Some(&self.im4p_sha384[..])
            && hex_upper(&sha384(&self.manifest)) == self.coih)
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
    pub lpnh: String,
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
/// opened iSCPreboot container device.
pub fn policy_generations_in_device(
    dev: Arc<dyn Device>,
    vgid: &str,
) -> Result<Option<Vec<Policies>>> {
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
            let entry = by_gen.entry(lpnh.clone()).or_insert_with(|| Policies {
                lpnh,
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
        return Ok(Some(by_gen.into_values().collect()));
    }
    Ok(None)
}

/// Read all LocalPolicy generations for volume group `vgid` from the iSCPreboot
/// container at `path`, which is opened read only. Returns `Ok(None)` if
/// `vgid/LocalPolicy` does not exist yet (e.g., on a newly created stub
/// awaiting 1TR).
pub fn policy_generations_opt(path: &Path, vgid: &str) -> Result<Option<Vec<Policies>>> {
    let dev = stub::open_device(path, false)?;
    policy_generations_in_device(dev, vgid)
}

/// Read all LocalPolicy generations for volume group `vgid` from the iSCPreboot
/// container at `path`, refusing if `vgid/LocalPolicy` does not exist.
pub fn policy_generations(path: &Path, vgid: &str) -> Result<Vec<Policies>> {
    policy_generations_opt(path, vgid)?
        .ok_or_else(|| crate::Error::Refused(format!("no {vgid}/LocalPolicy in {}", path.display())))
}

pub fn policy_hash(m: &Manifest, field: &str) -> Option<String> {
    m.property(field)?.bytes().map(hex_upper)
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
            ("m1n1-stage1-version", "asahi,m1n1-stage1-version"),
            ("m1n1-stage2-version", "asahi,m1n1-stage2-version"),
        ]
        .into_iter()
        .filter_map(|(label, name)| Some((label, read(name)?)))
        .collect(),
    )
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
    use super::*;
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};
    use std::io;
    use std::sync::Mutex;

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
        assert_eq!(gens[0].lpnh, gen_new);
        assert_eq!(
            policy_hash(&gens[0].boot.as_ref().unwrap().1, "nsih").as_deref(),
            Some(hex_upper(&[0x11; 48]).as_str())
        );
        assert_eq!(gens[0].fuos.as_ref().unwrap().1, fuos_new);

        // Old generation stays separate and does not inherit gen_new's fuos.
        assert_eq!(gens[1].lpnh, gen_old);
        assert_eq!(
            policy_hash(&gens[1].boot.as_ref().unwrap().1, "nsih").as_deref(),
            Some(hex_upper(&[0xFF; 48]).as_str())
        );
        assert!(gens[1].fuos.is_none());
    }
}
