// SPDX-License-Identifier: MIT OR GPL-2.0-only
mod bench;
#[cfg(unix)]
mod scan;
mod walk;

use std::process::ExitCode;
use std::sync::Arc;

use apfuse_core::volume_select::{VolumeSelector, parse_uuid};
use apfuse_fs::{Container, Device};

struct ContainerSource {
    dev: Arc<dyn Device>,
    tier2: Option<Arc<dyn Device>>,
}

impl ContainerSource {
    fn open(&self) -> apfuse_core::Result<Container> {
        match &self.tier2 {
            Some(t2) => apfuse_fs::keybag::open_fusion(Arc::clone(&self.dev), Arc::clone(t2)),
            None => apfuse_fs::keybag::open(Arc::clone(&self.dev)),
        }
    }

    fn open_selected(
        &self,
        selector: VolumeSelector,
    ) -> apfuse_core::Result<(Container, usize)> {
        match &self.tier2 {
            Some(t2) => apfuse_fs::keybag::open_selected_fusion(
                Arc::clone(&self.dev),
                Arc::clone(t2),
                selector,
            ),
            None => apfuse_fs::keybag::open_selected(Arc::clone(&self.dev), selector),
        }
    }
}

struct VolumeTarget {
    device: Arc<dyn Device>,
    selector: VolumeSelector,
}

impl VolumeTarget {
    fn open(self) -> apfuse_core::Result<(Arc<Container>, u64)> {
        let (cx, slot) = apfuse_fs::keybag::open_selected(self.device, self.selector)?;
        let oid = cx.volume_oid(slot)?;
        Ok((Arc::new(cx), oid))
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: apfuse <command> <image>\n\n\
         commands:\n  \
         scan [--check-allocation] <disk|image>   list APFS containers and optionally verify allocation maps\n  \
         info <image>          container and volume summary\n  \
         xart-map <image>      validated device-mapper table for the gigalocker\n  \
         --password=<pass>     unlock an encrypted container\n  \
         --password_file=<p>   read it from a file, or from stdin as `-`\n  \
         --partition=<N>       select GPT entry N in a regular disk image (1-based)\n  \
         --tier2=<image>       secondary (tier-2) device/image of a Fusion container (read-only)\n  \
         --tier2-partition=<N> select GPT entry N in --tier2 (1-based)\n  \
         --volume_uuid=<uuid>  identify the APFS volume (may also pin a slot)\n  \
         --volume=<slot>       select an APFS volume slot for volume operations\n  \
         dump <image>          walk every filesystem tree record\n  \
         hashes <image>        directory entry hashes and hex-encoded names\n  \
         verify <image>        recompute every derived value and diff it\n  \
         walk <image>          recursive listing for diffing against macOS\n  \
         \x20 --no-content        skip file content digests\n  \
         \x20 --no-xattrs         skip extended attributes\n  \
         omap <image>          object map contents, container and per volume\n  \
         bench <workload> <image>   time one workload\n  \
         space [--check-allocation] <image>   report space use or verify allocation maps\n  \
         commit <image>        publish an empty checkpoint (write path check)\n  \
         chmod <mode> <path> <image>   change one inode's mode\n  \
         create <mode> <path> <image>  make a file\n  \
         mkdir <mode> <path> <image>   make a directory\n  \
         rm <path> <image>             remove a file or empty directory\n  \
         write <off> <path> <image>    write stdin at a byte offset\n  \
         cat <path> <image>            read a file; accepts --snapshot=<name> and --seal_sha256=<hex>\n  \
         truncate <size> <path> <image>  set a file's length\n  \
         ln <target> <path> <image>    add a name for an existing file\n  \
         symlink <target> <path> <image>  make a symbolic link\n  \
         mv <from> <to> <image>        move a name\n  \
         setxattr <name> <path> <image>   set an attribute from stdin\n  \
         rmxattr <name> <path> <image>    remove an attribute\n  \
         clone <src> <dst> <image>     copy a file by sharing its blocks\n  \
         snapshot list <image>            what the volume has been frozen as\n  \
         snapshot create <name> <image>   freeze the volume under a name\n  \
         snapshot delete <name> <image>   let a snapshot go\n  \
         format [--name=N] [--role=R] [--case-sensitive] [--block-size=B] [--blocks=N] [--max-volumes=M] [--uuid=U] [--force] <image>\n  \
         volume create <name> [--role=R] [--group=U|--group-with=S|U] [--case-sensitive] [--reserve=N] [--quota=N] [--uuid=U] <image>\n  \
         volume delete (--volume=SLOT|--volume_uuid=UUID) [--force] <image>\n  \
         resize <blocks> <image>          grow or shrink a container to <blocks> blocks\n"
    );
    ExitCode::from(2)
}

fn main() -> ExitCode {
    // A pipeline that stops reading — `| head` — should end the command, not
    // panic it.
    #[cfg(unix)]
    // SAFETY: restoring the default disposition of SIGPIPE, which Rust's
    // runtime ignores; the call takes integers only.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }

    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        return usage();
    };
    let mut flags: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();
    for a in args {
        match a.strip_prefix("--") {
            Some(f) => flags.push(f.to_string()),
            None => positional.push(a),
        }
    }
    let path = positional.last().cloned();
    let Some(path) = path else {
        return usage();
    };
    #[cfg(unix)]
    if cmd == "scan" {
        if flags.iter().any(|f| f != "check-allocation") || flags.len() > 1 || positional.len() != 1
        {
            return usage();
        }
        return match scan::scan(std::path::Path::new(&path), !flags.is_empty()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("apfuse: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let writable = matches!(
        cmd.as_str(),
        "commit"
            | "chmod"
            | "create"
            | "mkdir"
            | "rm"
            | "write"
            | "truncate"
            | "ln"
            | "symlink"
            | "mv"
            | "setxattr"
            | "rmxattr"
            | "stress"
            | "clone"
            | "format"
            | "resize"
    ) || (cmd == "snapshot"
        && matches!(
            positional.first().map(String::as_str),
            Some("create" | "delete" | "rm")
        ))
        || (cmd == "volume"
            && matches!(
                positional.first().map(String::as_str),
                Some("create" | "delete" | "rm")
            ));
    let volume_subcmd = (cmd == "volume").then(|| positional.first().map(String::as_str)).flatten();
    let volume_command = (writable
        && !matches!(cmd.as_str(), "commit" | "format" | "resize")
        && !(cmd == "volume" && volume_subcmd == Some("create")))
        || matches!(cmd.as_str(), "cat" | "dump" | "walk" | "snapshot");
    // A misspelled or duplicate selector must never redirect a mutation to
    // the default volume. Validate options before opening any writable fd.
    let mut seen = std::collections::BTreeSet::new();
    for flag in &flags {
        let (key, value) = flag
            .split_once('=')
            .map_or((flag.as_str(), None), |(k, v)| (k, Some(v)));
        let valid = match key {
            "check-allocation" => cmd == "space" && value.is_none() && positional.len() == 1,
            "no-content" | "no-xattrs" => cmd == "walk" && value.is_none(),
            "batch" => cmd == "stress" && value.is_some(),
            "iterations" => cmd == "bench" && value.is_some(),
            "under" => cmd == "walk" && value.is_some(),
            "snapshot" | "seal_sha256" => cmd == "cat" && value.is_some_and(|s| !s.is_empty()),
            "partition" => cmd != "xart-map" && value.is_some(),
            "tier2" | "tier2-partition" => {
                !writable
                    && !matches!(cmd.as_str(), "xart-map" | "bench" | "snapshot")
                    && value.is_some_and(|s| !s.is_empty())
            }
            "volume" | "volume_uuid" => volume_command && value.is_some(),
            "password" | "password_file" => value.is_some(),
            "block-size" | "blocks" | "max-volumes" | "name" => {
                cmd == "format" && value.is_some_and(|s| !s.is_empty())
            }
            "role" | "uuid" => {
                (cmd == "format" || (cmd == "volume" && volume_subcmd == Some("create")))
                    && value.is_some_and(|s| !s.is_empty())
            }
            "case-sensitive" => {
                (cmd == "format" || (cmd == "volume" && volume_subcmd == Some("create")))
                    && value.is_none()
            }
            "force" => {
                (cmd == "format"
                    || (cmd == "volume" && matches!(volume_subcmd, Some("delete" | "rm"))))
                    && value.is_none()
            }
            "group" | "group-with" | "reserve" | "quota" => {
                cmd == "volume"
                    && volume_subcmd == Some("create")
                    && value.is_some_and(|s| !s.is_empty())
            }
            _ => false,
        };
        if !valid || !seen.insert(key) {
            return usage();
        }
    }
    let has = |f: &str| flags.iter().any(|x| x == f);
    let flag_value = |name: &str| {
        let prefix = format!("{name}=");
        flags
            .iter()
            .find_map(|f| f.strip_prefix(&prefix).map(str::to_string))
    };
    let snapshot = flag_value("snapshot");
    let seal = flag_value("seal_sha256");
    let pin = match seal {
        Some(s) => match apfuse_core::integrity::parse_sha256_hex(s.as_bytes()) {
            Some(hash) => Some(hash),
            None => return usage(),
        },
        None => None,
    };
    let selected_volume = flag_value("volume");
    let slot = match selected_volume
        .as_deref()
        .map(str::parse::<usize>)
        .transpose()
    {
        Ok(v) => v,
        Err(_) => return usage(),
    };
    let uuid = match flag_value("volume_uuid") {
        Some(s) => match parse_uuid(s.as_bytes()) {
            Some(id) => Some(id),
            None => return usage(),
        },
        None => None,
    };
    let selector = VolumeSelector { slot, uuid };
    let expected_arity = match cmd.as_str() {
        "info" | "xart-map" | "dump" | "hashes" | "verify" | "walk" | "omap" | "space"
        | "commit" | "format" => 1..=1,
        "keybag" => 1..=2,
        "cat" | "bench" | "rm" | "resize" => 2..=2,
        "snapshot" => match positional.first().map(String::as_str) {
            Some("list") => 2..=2,
            Some("create" | "delete" | "rm") => 3..=3,
            _ => return usage(),
        },
        "volume" => match volume_subcmd {
            Some("delete" | "rm") => 2..=2,
            Some("create") => 3..=3,
            _ => return usage(),
        },
        "create" | "mkdir" | "chmod" | "write" | "truncate" | "ln" | "symlink" | "mv"
        | "setxattr" | "rmxattr" | "clone" | "stress" => 3..=3,
        _ => return usage(),
    };
    if !expected_arity.contains(&positional.len()) {
        return usage();
    }
    let password_file = flag_value("password_file");
    let password_arg = flag_value("password");
    if password_file.is_some() && password_arg.is_some() {
        return usage();
    }
    if password_file.as_deref() == Some("-") && matches!(cmd.as_str(), "write" | "setxattr") {
        return usage();
    }
    let partition = match flag_value("partition") {
        Some(value) => match value.parse::<std::num::NonZeroU32>() {
            Ok(n) => Some(n.get()),
            Err(_) => return usage(),
        },
        None => None,
    };
    let tier2_partition = match flag_value("tier2-partition") {
        Some(value) => match value.parse::<std::num::NonZeroU32>() {
            Ok(n) => Some(n.get()),
            Err(_) => return usage(),
        },
        None => None,
    };
    let tier2_path = flag_value("tier2");
    if tier2_partition.is_some() && tier2_path.is_none() {
        return usage();
    }
    let dev = match apfuse_fs::partition::open_target(
        std::path::Path::new(&path),
        !writable,
        partition,
    ) {
        Ok(dev) => dev,
        Err(e) => {
            eprintln!("apfuse: {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let tier2 = match tier2_path {
        Some(ref t2) => match apfuse_fs::partition::open_target(
            std::path::Path::new(t2),
            true,
            tier2_partition,
        ) {
            Ok(d) => Some(d),
            Err(e) => {
                eprintln!("apfuse: {t2}: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    let source = ContainerSource {
        dev: Arc::clone(&dev),
        tier2: tier2.clone(),
    };

    let target_volume = VolumeTarget {
        device: Arc::clone(&dev),
        selector,
    };

    // A password on the command line unlocks an encrypted container for
    // whatever the command then does with it.
    // A file keeps the password out of the process's own command line, where
    // anyone on the machine can read it.
    if let Some(pw_path) = password_file {
        match read_password(&pw_path) {
            Ok(mut password) => {
                apfuse_fs::keybag::set_password(&password);
                for b in &mut password {
                    // SAFETY: volatile write to owned element to scrub secret bytes before drop.
                    unsafe { std::ptr::write_volatile(b, 0) };
                }
                std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            }
            Err(e) => {
                eprintln!("apfuse: {pw_path}: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else if let Some(password) = password_arg {
        apfuse_fs::keybag::set_password(password.as_bytes());
    }

    let result = match cmd.as_str() {
        "info" => info(&source),
        "xart-map" => xart_map(dev, &path),
        "dump" => dump(&source, (slot.is_some() || uuid.is_some()).then_some(selector)),
        "hashes" => hashes(&source),
        "verify" => verify(&source),
        "walk" => walk::walk(
            dev,
            walk::Options {
                tier2,
                selector,
                xattrs: !has("no-xattrs"),
                content: !has("no-content"),
                under: flag_value("under"),
            },
        ),
        "omap" => omap(&source),
        "keybag" => keybag(&source, (positional.len() == 2).then(|| positional[0].clone())),
        "space" if has("check-allocation") => source.open().and_then(|cx| {
            let chunks = apfuse_fs::allocator::Allocator::check_allocation(&cx)?;
            println!(
                "allocation maps verified: {chunks} chunks at checkpoint {}",
                cx.xid()
            );
            Ok(())
        }),
        "space" => space(&source),
        "commit" => commit(dev),
        "create" | "mkdir" => {
            let (Some(mode), Some(target)) = (positional.first(), positional.get(1)) else {
                return usage();
            };
            let Ok(mode) = u16::from_str_radix(mode.trim_start_matches("0o"), 8) else {
                return usage();
            };
            let dir = cmd == "mkdir";
            make(target_volume, mode, target.clone(), dir)
        }
        "rm" => {
            let Some(target) = positional.first() else {
                return usage();
            };
            remove(target_volume, target.clone())
        }
        "snapshot" => match positional.first().map(String::as_str) {
            Some("list") | None => snapshot_list(target_volume),
            Some("create") => match positional.get(1) {
                Some(name) => snapshot_create(target_volume, name.clone()),
                None => return usage(),
            },
            Some("delete") | Some("rm") => match positional.get(1) {
                Some(name) => snapshot_delete(target_volume, name.clone()),
                None => return usage(),
            },
            _ => return usage(),
        },
        "format" => {
            let block_size = match flag_value("block-size") {
                Some(v) => match v.parse::<u32>() {
                    Ok(n) => n,
                    Err(_) => return usage(),
                },
                None => apfuse_core::nx::NX_DEFAULT_BLOCK_SIZE,
            };
            let block_count = match flag_value("blocks") {
                Some(v) => match v.parse::<u64>() {
                    Ok(n) => Some(n),
                    Err(_) => return usage(),
                },
                None => None,
            };
            let max_file_systems = match flag_value("max-volumes") {
                Some(v) => match v.parse::<u32>() {
                    Ok(n) => Some(n),
                    Err(_) => return usage(),
                },
                None => None,
            };
            let container_uuid = match flag_value("uuid") {
                Some(v) => match parse_uuid(v.as_bytes()) {
                    Some(id) => Some(id),
                    None => return usage(),
                },
                None => None,
            };
            let initial_volume = match flag_value("name") {
                Some(name) => {
                    let mut vopts = apfuse_fs::manage::VolumeOptions::new(name);
                    if let Some(r) = flag_value("role") {
                        let Some(role) = apfuse_fs::manage::parse_volume_role(&r) else {
                            return usage();
                        };
                        vopts.role = role;
                    }
                    vopts.case_sensitive = has("case-sensitive");
                    Some(vopts)
                }
                None => {
                    if flag_value("role").is_some() || has("case-sensitive") {
                        return usage();
                    }
                    None
                }
            };
            let opts = apfuse_fs::manage::FormatOptions {
                block_size,
                block_count,
                uuid: container_uuid,
                max_file_systems,
                initial_volume,
            };
            format_cmd(dev, opts, has("force"))
        }
        "volume" => match volume_subcmd {
            Some("create") => {
                let Some(name) = positional.get(1) else {
                    return usage();
                };
                let mut vopts = apfuse_fs::manage::VolumeOptions::new(name.clone());
                if let Some(r) = flag_value("role") {
                    let Some(role) = apfuse_fs::manage::parse_volume_role(&r) else {
                        return usage();
                    };
                    vopts.role = role;
                }
                if let Some(g) = flag_value("group") {
                    let Some(id) = parse_uuid(g.as_bytes()) else {
                        return usage();
                    };
                    vopts.volume_group_id = Some(id);
                }
                if let Some(gw) = flag_value("group-with") {
                    if let Some(id) = parse_uuid(gw.as_bytes()) {
                        vopts.group_with = Some(VolumeSelector {
                            slot: None,
                            uuid: Some(id),
                        });
                    } else if let Ok(s) = gw.parse::<usize>() {
                        vopts.group_with = Some(VolumeSelector {
                            slot: Some(s),
                            uuid: None,
                        });
                    } else {
                        return usage();
                    }
                }
                vopts.case_sensitive = has("case-sensitive");
                if let Some(r) = flag_value("reserve") {
                    let Ok(n) = r.parse::<u64>() else {
                        return usage();
                    };
                    vopts.reserve_blocks = n;
                }
                if let Some(q) = flag_value("quota") {
                    let Ok(n) = q.parse::<u64>() else {
                        return usage();
                    };
                    vopts.quota_blocks = n;
                }
                if let Some(u) = flag_value("uuid") {
                    let Some(id) = parse_uuid(u.as_bytes()) else {
                        return usage();
                    };
                    vopts.uuid = Some(id);
                }
                volume_create_cmd(dev, vopts)
            }
            Some("delete" | "rm") => {
                if slot.is_none() && uuid.is_none() {
                    return usage();
                }
                volume_delete_cmd(dev, selector, has("force"))
            }
            _ => return usage(),
        },
        "resize" => {
            let Some(blocks_arg) = positional.first() else {
                return usage();
            };
            let Ok(new_blocks) = blocks_arg.parse::<u64>() else {
                return usage();
            };
            resize_cmd(dev, new_blocks)
        }
        "chmod" => {
            let (Some(mode), Some(target)) = (positional.first(), positional.get(1)) else {
                return usage();
            };
            let Ok(mode) = u16::from_str_radix(mode.trim_start_matches("0o"), 8) else {
                return usage();
            };
            chmod(target_volume, mode, target.clone())
        }
        "write" => {
            let (Some(off), Some(target)) = (positional.first(), positional.get(1)) else {
                return usage();
            };
            let Ok(off) = off.parse::<u64>() else {
                return usage();
            };
            let mut data = Vec::new();
            if std::io::Read::read_to_end(&mut std::io::stdin(), &mut data).is_err() {
                return usage();
            }
            write_file(target_volume, target.clone(), off, data)
        }
        "cat" => {
            let Some(target) = positional.first() else {
                return usage();
            };
            cat(&source, target.clone(), selector, snapshot.as_deref(), pin)
        }
        "truncate" => {
            let (Some(size), Some(target)) = (positional.first(), positional.get(1)) else {
                return usage();
            };
            let Ok(size) = size.parse::<u64>() else {
                return usage();
            };
            edit(target_volume, move |w, txn| {
                let id = resolve(w, txn, target)?;
                w.truncate(txn, id, size)
            })
        }
        "ln" => {
            let (Some(target), Some(link)) = (positional.first(), positional.get(1)) else {
                return usage();
            };
            let (target, link) = (target.clone(), link.clone());
            edit(target_volume, move |w, txn| {
                let id = resolve(w, txn, &target)?;
                let (parts, name) =
                    split_path(&link).ok_or(apfuse_core::Error::Malformed("empty path"))?;
                let parent = resolve_dir(w, txn, &parts)?;
                w.link(txn, id, parent, name.as_bytes())
            })
        }
        "symlink" => {
            let (Some(target), Some(link)) = (positional.first(), positional.get(1)) else {
                return usage();
            };
            let (target, link) = (target.clone(), link.clone());
            edit(target_volume, move |w, txn| {
                let (parts, name) =
                    split_path(&link).ok_or(apfuse_core::Error::Malformed("empty path"))?;
                let parent = resolve_dir(w, txn, &parts)?;
                let file = apfuse_fs::ops::NewFile {
                    mode: 0o755,
                    uid: 0,
                    gid: 0,
                    rdev: 0,
                };
                w.symlink(txn, parent, name.as_bytes(), target.as_bytes(), file)
                    .map(|_| ())
            })
        }
        "mv" => {
            let (Some(from), Some(to)) = (positional.first(), positional.get(1)) else {
                return usage();
            };
            let (from, to) = (from.clone(), to.clone());
            edit(target_volume, move |w, txn| {
                let (from_parts, from_name) =
                    split_path(&from).ok_or(apfuse_core::Error::Malformed("empty path"))?;
                let (to_parts, to_name) =
                    split_path(&to).ok_or(apfuse_core::Error::Malformed("empty path"))?;
                let from_dir = resolve_dir(w, txn, &from_parts)?;
                let to_dir = resolve_dir(w, txn, &to_parts)?;
                w.rename(
                    txn,
                    from_dir,
                    from_name.as_bytes(),
                    to_dir,
                    to_name.as_bytes(),
                )
            })
        }
        "setxattr" => {
            let (Some(name), Some(target)) = (positional.first(), positional.get(1)) else {
                return usage();
            };
            let (name, target) = (name.clone(), target.clone());
            let mut data = Vec::new();
            if std::io::Read::read_to_end(&mut std::io::stdin(), &mut data).is_err() {
                return usage();
            }
            edit(target_volume, move |w, txn| {
                let id = resolve(w, txn, &target)?;
                w.set_xattr(txn, id, name.as_bytes(), &data, 0)
            })
        }
        "rmxattr" => {
            let (Some(name), Some(target)) = (positional.first(), positional.get(1)) else {
                return usage();
            };
            let (name, target) = (name.clone(), target.clone());
            edit(target_volume, move |w, txn| {
                let id = resolve(w, txn, &target)?;
                w.remove_xattr(txn, id, name.as_bytes())
            })
        }
        "clone" => {
            let (Some(src), Some(dst)) = (positional.first(), positional.get(1)) else {
                return usage();
            };
            let (src, dst) = (src.clone(), dst.clone());
            edit(target_volume, move |w, txn| {
                let id = resolve(w, txn, &src)?;
                let (parts, name) =
                    split_path(&dst).ok_or(apfuse_core::Error::Malformed("empty path"))?;
                let parent = resolve_dir(w, txn, &parts)?;
                w.clone_file(txn, id, parent, name.as_bytes()).map(|_| ())
            })
        }
        "stress" => {
            let (Some(count), Some(dir)) = (positional.first(), positional.get(1)) else {
                return usage();
            };
            let Ok(count) = count.parse::<u32>() else {
                return usage();
            };
            let batch = match flag_value("batch") {
                Some(v) => match v.parse::<std::num::NonZeroU32>() {
                    Ok(n) => n.get(),
                    Err(_) => return usage(),
                },
                None => 1,
            };
            stress(target_volume, count, dir.clone(), batch)
        }
        "bench" => {
            let Some(w) = positional.first().and_then(|s| bench::Workload::parse(s)) else {
                return usage();
            };
            let iters = match flag_value("iterations") {
                Some(v) => match v.parse::<std::num::NonZeroUsize>() {
                    Ok(n) => n.get(),
                    Err(_) => return usage(),
                },
                None => 1,
            };
            bench::run(dev, w, iters)
        }
        _ => return usage(),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("apfuse: {e}");
            ExitCode::FAILURE
        }
    }
}

fn info(source: &ContainerSource) -> apfuse_core::Result<()> {
    let cx = source.open()?;
    let sb = cx.superblock();
    println!("container");
    println!("  block size   {}", cx.block_size());
    println!("  blocks       {}", sb.block_count.get());
    if sb.is_fusion() {
        println!("  fusion uuid  {}", fmt_uuid(&sb.fusion_uuid));
        println!("  tier2 blocks {}", cx.tier2_block_count());
        println!("  fusion mt    {}", sb.fusion_mt_oid.get());
        println!("  fusion wbc   {}", sb.fusion_wbc_oid.get());
        println!("  redirects    {}", cx.fusion_redirect_count());
    }
    println!("  uuid         {}", fmt_uuid(&sb.uuid));
    println!("  xid          {}", cx.xid());
    println!("  features     {:#x}", sb.features.get());
    println!("  incompat     {:#x}", sb.incompatible_features.get());
    println!("  omap         {}", sb.omap_oid.get());
    println!("  spaceman     {}", sb.spaceman_oid.get());
    println!("  reaper       {}", sb.reaper_oid.get());
    println!("  max volumes  {}", sb.max_file_systems.get());
    if sb.keylocker.block_count.get() > 0 {
        println!(
            "  keybag       {} blocks at {}",
            sb.keylocker.block_count.get(),
            sb.keylocker.start_paddr.get()
        );
    }
    if sb.mkb_locker.block_count.get() > 0 {
        println!(
            "  media keybag {} blocks at {}",
            sb.mkb_locker.block_count.get(),
            sb.mkb_locker.start_paddr.get()
        );
    }

    for (slot, oid) in cx.volume_slots() {
        let sb = match apfuse_fs::Volume::superblock_in_slot(&cx, slot) {
            Ok(sb) => sb,
            Err(e) => {
                println!("volume slot {slot} (oid {oid}): {e}");
                continue;
            }
        };
        println!("volume slot {slot}: {}", String::from_utf8_lossy(sb.name()));
        println!("  uuid         {}", fmt_uuid(&sb.vol_uuid));
        if let Some(group) = sb.group_id() {
            println!("  group uuid   {}", fmt_uuid(group));
        }
        println!("  role         {:?}", sb.role());
        println!("  features     {:#x}", sb.features.get());
        println!("  incompat     {:#x}", sb.incompatible_features.get());
        println!("  fs flags     {:#x}", sb.fs_flags.get());
        let policy = sb.space_policy();
        if policy.reserve != 0 || policy.quota != 0 {
            println!("  reserve      {} blocks", policy.reserve);
            println!("  quota        {} blocks (0 = unlimited)", policy.quota);
            println!("  allocated    {} blocks", policy.used);
        }
        println!("  sealed       {}", sb.is_sealed());
        if sb.is_sealed() {
            match apfuse_fs::Volume::open(&cx, oid) {
                Ok(vol) => match vol.seal_status() {
                    Some(apfuse_core::integrity::SealStatus::Intact(hash)) => {
                        print!("  seal sha256  ");
                        for b in hash {
                            print!("{b:02x}");
                        }
                        println!();
                    }
                    Some(apfuse_core::integrity::SealStatus::Broken { broken_xid }) => {
                        if broken_xid != 0 {
                            println!(
                                "  seal status  broken at xid {broken_xid} (unverified: metadata/omap/fext checksums verified, catalog tree and file data hashes not checked)"
                            );
                        } else {
                            println!(
                                "  seal status  broken (unverified: metadata/omap/fext checksums verified, catalog tree and file data hashes not checked)"
                            );
                        }
                    }
                    None => {}
                },
                Err(e) => println!("  seal status  {e}"),
            }
        }
        println!("  encrypted    {}", sb.is_encrypted());
        println!(
            "  files/dirs   {} / {}",
            sb.num_files.get(),
            sb.num_directories.get()
        );
        println!("  snapshots    {}", sb.num_snapshots.get());
        println!("  snap meta    {}", sb.snap_meta_tree_oid.get());
        println!("  snap ext     {}", sb.snap_meta_ext_oid.get());
        println!("  root tree    {}", sb.root_tree_oid.get());
        println!("  omap         {}", sb.omap_oid.get());
        println!("  extentref    {}", sb.extentref_tree_oid.get());
        println!("  fext tree    {}", sb.fext_tree_oid.get());
        println!("  integrity    {}", sb.integrity_meta_oid.get());
        println!("  er state     {}", sb.er_state_oid.get());
    }
    Ok(())
}

const XART_ROLE: u16 = 0x0100;
/// Size consumed by the SEP driver's reviewed slot grid on this platform.
///
/// Do not accept a larger file and silently map whatever follows the known
/// record area. Supporting another platform size needs a matching driver
/// update and new reference-image tests.
const GIGALOCKER_SIZE: u64 = 0x600000;
const SECTOR_SIZE: u64 = 512;

fn gigalocker_name(name: &[u8]) -> bool {
    if name.len() != 39 || &name[36..] != b".gl" {
        return false;
    }
    name[..36].iter().enumerate().all(|(i, &b)| match i {
        8 | 13 | 18 | 23 => b == b'-',
        _ => b.is_ascii_digit() || (b'A'..=b'F').contains(&b),
    })
}

/// Print a `dmsetup --table` payload which maps the machine's gigalocker file.
///
/// This command is read-only. It emits a table only after proving the APFS
/// volume and file have the properties Apple's raw-device path requires.
fn xart_map(dev: Arc<dyn Device>, source: &str) -> apfuse_core::Result<()> {
    use apfuse_core::jrec::ino;
    use apfuse_fs::Volume;
    use apfuse_fs::dir::Cookie;

    if source.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(apfuse_core::Error::Malformed(
            "device path contains whitespace",
        ));
    }

    let cx = apfuse_fs::keybag::open(dev)?;
    let block_size = cx.block_size() as u64;
    if !block_size.is_multiple_of(SECTOR_SIZE) {
        return Err(apfuse_core::Error::Malformed(
            "APFS block size is not sector aligned",
        ));
    }

    let mut selected = None;
    for (slot, oid) in cx.volume_slots() {
        let sb = Volume::superblock_of(&cx, oid, cx.xid())?;
        if sb.role.get() == XART_ROLE && selected.replace((slot, oid)).is_some() {
            return Err(apfuse_core::Error::Malformed(
                "multiple xART volumes in one container",
            ));
        }
    }
    let (slot, oid) = selected.ok_or(apfuse_core::Error::Malformed("xART volume not found"))?;
    let vol = Volume::open(&cx, oid)?;
    if vol.superblock().is_encrypted() {
        return Err(apfuse_core::Error::Malformed("xART volume is encrypted"));
    }
    if vol.superblock().is_sealed() {
        return Err(apfuse_core::Error::Malformed("xART volume is sealed"));
    }
    if vol.superblock().num_snapshots.get() != 0 {
        return Err(apfuse_core::Error::Malformed("xART volume has snapshots"));
    }

    let mut found: Option<(Vec<u8>, u64)> = None;
    vol.readdir(ino::ROOT_DIR, Cookie::START, |name, value, _| {
        if gigalocker_name(name) {
            if found.is_some() {
                // `readdir` callbacks cannot return an error, so retain a
                // sentinel and report the ambiguity after the walk.
                found = Some((Vec::new(), 0));
                return false;
            }
            found = Some((name.to_vec(), value.file_id));
        }
        true
    })?;
    let (name, id) = found.ok_or(apfuse_core::Error::Malformed("gigalocker file not found"))?;
    if name.is_empty() {
        return Err(apfuse_core::Error::Malformed(
            "multiple gigalocker files in xART volume",
        ));
    }

    let file = vol
        .open_file(id)?
        .ok_or(apfuse_core::Error::Malformed("gigalocker inode missing"))?;
    let inode = &file.inode;
    let iv = inode.val();
    if iv.mode & 0o170000 != 0o100000 {
        return Err(apfuse_core::Error::Malformed(
            "gigalocker is not a regular file",
        ));
    }
    if iv.mode & 0o7777 != 0o600 || iv.owner != 0 {
        return Err(apfuse_core::Error::Malformed(
            "gigalocker ownership or mode is unsafe",
        ));
    }
    if iv.bsd_flags & apfuse_fs::decmpfs::UF_COMPRESSED != 0 {
        return Err(apfuse_core::Error::Malformed("gigalocker is compressed"));
    }
    let ds = inode.dstream().ok_or(apfuse_core::Error::Malformed(
        "gigalocker has no data stream",
    ))?;
    let size = ds.size.get();
    if size != GIGALOCKER_SIZE || size % block_size != 0 {
        return Err(apfuse_core::Error::Malformed(
            "gigalocker has an unsupported size",
        ));
    }
    if ds.alloced_size.get() < size {
        return Err(apfuse_core::Error::Malformed(
            "gigalocker is not fully allocated",
        ));
    }
    if ds.default_crypto_id.get() != 0 {
        return Err(apfuse_core::Error::Malformed(
            "gigalocker data stream is encrypted",
        ));
    }
    if vol.dstream_refcount(iv.private_id)? != 1 {
        return Err(apfuse_core::Error::Malformed(
            "gigalocker data stream is cloned",
        ));
    }

    let tree = vol.extentref_tree()?.ok_or(apfuse_core::Error::Malformed(
        "gigalocker volume has no extentref tree",
    ))?;
    let mut logical = 0u64;
    let mut table = Vec::new();
    for extent in &file.extents {
        if extent.logical != logical
            || extent.len == 0
            || extent.len % block_size != 0
            || extent.is_hole()
            || extent.crypto_id != 0
            || extent.flags != 0
        {
            return Err(apfuse_core::Error::Malformed(
                "gigalocker extent map is sparse, encrypted, or misaligned",
            ));
        }
        let len = extent.len.min(size - logical);
        if len == 0 {
            break;
        }
        let mut pos = extent.phys;
        let end_blk = extent
            .phys
            .checked_add(len / block_size)
            .ok_or(apfuse_core::Error::Malformed("gigalocker extent overflows"))?;
        while pos < end_blk {
            let cur = tree
                .seek(apfuse_fs::keys::fs_head(
                    pos,
                    apfuse_core::jrec::RecType::EXTENT,
                ))?
                .ok_or(apfuse_core::Error::Malformed(
                    "gigalocker extent missing from extentref tree",
                ))?;
            let (k, v) = cur.entry()?.ok_or(apfuse_core::Error::Malformed(
                "gigalocker extent missing from extentref tree",
            ))?;
            let start = apfuse_core::jrec::key_header(k)
                .filter(|h| h.rec_type() == apfuse_core::jrec::RecType::EXTENT)
                .map(|h| h.obj_id())
                .ok_or(apfuse_core::Error::Malformed(
                    "malformed extentref key for gigalocker",
                ))?;
            let run = apfuse_core::jrec::PhysExtVal::parse(v).ok_or(
                apfuse_core::Error::Malformed("malformed extentref value for gigalocker"),
            )?;
            let run_end = start
                .checked_add(run.len)
                .ok_or(apfuse_core::Error::Malformed("extentref run overflows"))?;
            if start > pos || run_end <= pos {
                return Err(apfuse_core::Error::Malformed(
                    "gigalocker extent uncovered in extentref tree",
                ));
            }
            if run.refcnt != 1 || run.kind != apfuse_core::jrec::pext_kind::NEW {
                return Err(apfuse_core::Error::Malformed(
                    "gigalocker physical extent is shared",
                ));
            }
            pos = run_end.min(end_blk);
        }
        let phys_sector = extent
            .phys
            .checked_mul(block_size / SECTOR_SIZE)
            .ok_or(apfuse_core::Error::Malformed(
                "gigalocker physical offset overflows",
            ))?;
        table.push((logical / SECTOR_SIZE, len / SECTOR_SIZE, phys_sector));
        logical += len;
        if logical == size {
            break;
        }
    }
    if logical != size {
        return Err(apfuse_core::Error::Malformed(
            "gigalocker extents do not cover its size",
        ));
    }

    eprintln!(
        "xART volume slot {slot}, file {}, inode {id}, size {size}, {} extent(s)",
        String::from_utf8_lossy(&name),
        table.len()
    );
    for (start, len, physical) in table {
        println!("{start} {len} linear {source} {physical}");
    }
    Ok(())
}

fn dump(source: &ContainerSource, selected: Option<VolumeSelector>) -> apfuse_core::Result<()> {
    use apfuse_core::jrec::{self, RecType};
    use apfuse_core::pod;
    use apfuse_fs::Volume;

    let (cx, volumes) = match selected {
        Some(selector) => {
            let (cx, slot) = source.open_selected(selector)?;
            let oid = cx.volume_oid(slot)?;
            (cx, vec![(slot, oid)])
        }
        None => {
            let cx = source.open()?;
            let slots = cx.volume_slots();
            (cx, slots)
        }
    };
    for (slot, oid) in volumes {
        let vol = Volume::open(&cx, oid)?;
        let sb = vol.superblock();
        println!(
            "volume {slot}: {} role={:?} incompat={:#x} files={} dirs={}",
            String::from_utf8_lossy(sb.name()),
            sb.role(),
            sb.incompatible_features.get(),
            sb.num_files.get(),
            sb.num_directories.get()
        );

        let tree = vol.fs_tree()?;
        let mut iter = tree.iter()?;
        let mut counts = [0u64; 16];
        while let Some(line) = iter.next_with(|k, v| {
            let hdr = jrec::key_header(k)?;
            let ty = hdr.rec_type();
            let id = hdr.obj_id();
            let text = match ty {
                RecType::INODE => {
                    let iv = jrec::InodeVal::parse(v)?;
                    let xf = iv.xfields()?;
                    let stream = xf
                        .get(apfuse_core::xfield::ino_ext::DSTREAM)
                        .and_then(apfuse_core::pod::get::<jrec::JDstream>)
                        .map(|d| format!(" dstream(size={} alloced={} crypto={})",
                            d.size.get(), d.alloced_size.get(), d.default_crypto_id.get()))
                        .unwrap_or_default();
                    format!(
                        "inode {id} parent={} private={} mode={:#o} n={} flags={:#x} uid={} gid={} usize={} xf=[{}]{stream}",
                        iv.parent_id,
                        iv.private_id,
                        iv.mode,
                        iv.nchildren_or_nlink,
                        iv.internal_flags,
                        iv.owner,
                        iv.group,
                        iv.uncompressed_size,
                        xf.iter()
                            .map(|(t, _, d)| format!("{t}:{}", d.len()))
                            .collect::<Vec<_>>()
                            .join(",")
                    )
                }
                RecType::DIR_REC => {
                    let dk = jrec::DrecKey::parse(k, sb.has_hashed_drec())?;
                    let dv = jrec::DrecVal::parse(v)?;
                    let hash = dk.hash().map(|h| format!(" hash={h:#08x}")).unwrap_or_default();
                    format!(
                        "drec {id}{hash} name={:?} -> {} type={}",
                        String::from_utf8_lossy(dk.name),
                        dv.file_id,
                        dv.file_type()
                    )
                }
                RecType::FILE_EXTENT => {
                    let fk = pod::get::<jrec::JFileExtentKey>(k)?;
                    let fv = pod::get::<jrec::JFileExtentVal>(v)?;
                    format!(
                        "extent {id} logical={} len={} phys={} crypto={} flags={:#x}",
                        fk.logical_addr.get(),
                        fv.len(),
                        fv.phys_block_num.get(),
                        fv.crypto_id.get(),
                        fv.flags()
                    )
                }
                RecType::XATTR => {
                    let xk = jrec::XattrKey::parse(k)?;
                    let xv = jrec::XattrVal::parse(v)?;
                    format!(
                        "xattr {id} name={:?} flags={:#x} len={}",
                        String::from_utf8_lossy(xk.name),
                        xv.flags,
                        xv.data.len()
                    )
                }
                RecType::DSTREAM_ID => format!("dstream_id {id} refcnt={}", pod::get::<jrec::JDstreamIdVal>(v)?.refcnt.get()),
                RecType::CRYPTO_STATE => match jrec::JCryptoStateVal::parse(v) {
                    Some(s) => format!(
                        "crypto_state {id} refs={} version={}.{} flags={:#x} class={} os={:#x} revision={} keylen={}",
                        s.refcnt,
                        s.major_version,
                        s.minor_version,
                        s.cpflags,
                        s.persistent_class,
                        s.key_os_version,
                        s.key_revision,
                        s.wrapped_ekwk.len() + s.wrapped_ek.len()
                    ),
                    None => format!(
                        "crypto_state {id} malformed vlen={} prefix={}",
                        v.len(),
                        v.iter()
                            .take(32)
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                    ),
                },
                RecType::SIBLING_LINK => {
                    let sk = pod::get::<jrec::JSiblingKey>(k)?;
                    let sv = jrec::SiblingVal::parse(v)?;
                    format!(
                        "sibling_link {id} sibling={} parent={} name={:?}",
                        sk.sibling_id.get(),
                        sv.parent_id,
                        String::from_utf8_lossy(sv.name)
                    )
                }
                RecType::SIBLING_MAP => format!(
                    "sibling_map {id} -> {}",
                    pod::get::<jrec::JSiblingMapVal>(v)?.file_id.get()
                ),
                RecType::DIR_STATS => {
                    let ds = pod::get::<jrec::JDirStatsVal>(v)?;
                    format!(
                        "dir_stats {id} children={} size={}",
                        ds.num_children.get(),
                        ds.total_size.get()
                    )
                }
                _ => format!("{} {id} klen={} vlen={}", ty.label(), k.len(), v.len()),
            };
            Some((ty.0 as usize, text))
        })? {
            if let Some((ty, text)) = line {
                counts[ty & 15] += 1;
                println!("  {text}");
            }
        }
        println!("  --- record counts ---");
        for (i, n) in counts.iter().enumerate() {
            if *n > 0 {
                println!("  {:>14}: {n}", RecType(i as u8).label());
            }
        }
    }
    Ok(())
}

/// Publish an empty checkpoint.
///
/// Nothing changes except the transaction id, which exercises the whole commit
/// path — ephemeral objects, checkpoint maps, superblock — against a container
/// that macOS can then be asked to check.
fn commit(dev: Arc<dyn Device>) -> apfuse_core::Result<()> {
    let cx = Arc::new(apfuse_fs::keybag::open(dev)?);
    let before = cx.xid();
    let (after, _) = cx.begin()?.commit()?;
    println!("checkpoint {before} -> {after}");
    Ok(())
}

/// Split a path into the directory holding it and the final component.
fn split_path(path: &str) -> Option<(Vec<&str>, &str)> {
    let mut parts: Vec<&str> = path.split('/').filter(|p| !p.is_empty()).collect();
    let name = parts.pop()?;
    Some((parts, name))
}

/// Walk a path to the directory that should hold `name`.
fn resolve_dir(
    writer: &apfuse_fs::write::VolumeWriter,
    txn: &apfuse_fs::txn::Transaction,
    parts: &[&str],
) -> apfuse_core::Result<u64> {
    let mut dir = apfuse_core::jrec::ino::ROOT_DIR;
    for part in parts {
        let (id, kind) = writer
            .lookup(txn, dir, part.as_bytes())?
            .ok_or(apfuse_core::Error::NotFound)?;
        if kind != apfuse_core::jrec::dt::DIR
            && !(kind == apfuse_core::jrec::dt::UNKNOWN
                && writer.reader(txn).inode_required(id)?.val().is_dir())
        {
            return Err(apfuse_core::Error::NotDir);
        }
        dir = id;
    }
    Ok(dir)
}

/// Create a file or a directory.
fn make(target: VolumeTarget, mode: u16, path: String, directory: bool) -> apfuse_core::Result<()> {
    use apfuse_fs::ops::NewFile;

    edit(target, move |w, txn| {
        let (parts, name) = split_path(&path).ok_or(apfuse_core::Error::Malformed("empty path"))?;
        let parent = resolve_dir(w, txn, &parts)?;
        let attrs = NewFile {
            mode: (if directory { 0o040000 } else { 0o100000 }) | (mode & 0o7777),
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        w.create(txn, parent, name.as_bytes(), attrs).map(|_| ())
    })
}

/// Remove a file or an empty directory.
fn remove(target: VolumeTarget, path: String) -> apfuse_core::Result<()> {
    edit(target, move |w, txn| {
        let (parts, name) = split_path(&path).ok_or(apfuse_core::Error::Malformed("empty path"))?;
        let parent = resolve_dir(w, txn, &parts)?;
        w.unlink(txn, parent, name.as_bytes())
    })
}

/// Create many files, each in its own transaction, reporting the rate.
///
/// One checkpoint per file is the worst case a write path can be asked for,
/// and it is what a mount does until writes are batched, so it is the number
/// worth watching.
fn stress(target: VolumeTarget, count: u32, dir: String, batch: u32) -> apfuse_core::Result<()> {
    use apfuse_fs::ops::NewFile;
    use apfuse_fs::write::VolumeWriter;

    let (mut cx, volume_oid) = target.open()?;
    let batch = batch.max(1);
    let started = std::time::Instant::now();
    let mut open: Option<(VolumeWriter, apfuse_fs::txn::Transaction)> = None;
    for i in 0..count {
        if open.is_none() {
            open = Some(VolumeWriter::begin(&cx, volume_oid)?);
        }
        let (writer, txn) = open.as_mut().expect("just opened");
        let parent = resolve(writer, txn, &dir)?;
        let name = format!("f{i}");
        let attrs = NewFile {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        let id = writer.create(txn, parent, name.as_bytes(), attrs)?;
        writer.write_at(txn, id, 0, b"stress test content\n")?;
        // As a mount does: leave a complete state after every operation, so a
        // reader can be pointed at it without waiting for the checkpoint.
        let (oid, paddr) = writer.finish(txn)?;
        txn.container_omap_put(oid, paddr)?;
        if (i + 1) % batch == 0 {
            let (_, txn) = open.take().expect("open");
            match txn.commit() {
                Ok((_, next)) => cx = next,
                Err(e) => {
                    eprintln!("failed after {i} files: {e}");
                    return Err(e);
                }
            }
        }
    }
    if let Some((_, txn)) = open.take() {
        txn.commit()?;
    }
    let elapsed = started.elapsed();
    println!(
        "{count} files in {:.3}s ({:.0} files/s, {:.0} us each)",
        elapsed.as_secs_f64(),
        count as f64 / elapsed.as_secs_f64(),
        elapsed.as_secs_f64() * 1e6 / count as f64,
    );
    Ok(())
}

/// A UUID in the usual dashed form.
fn uuid_string(uuid: &[u8; 16]) -> String {
    let hex: String = uuid.iter().map(|b| format!("{b:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Show what an encrypted container keeps in its keybags.
fn keybag(source: &ContainerSource, password: Option<String>) -> apfuse_core::Result<()> {
    use apfuse_fs::keybag::{Keybag, tag};

    let cx = source.open()?;
    let sb = cx.superblock();
    let range = sb.keylocker;
    if range.block_count.get() == 0 {
        println!("no keybag: the container is not encrypted");
        return Ok(());
    }
    let bag = Keybag::read(
        &cx,
        range.start_paddr.get(),
        range.block_count.get(),
        &sb.uuid,
    )?;
    println!("container keybag: {} entries", bag.entries.len());
    for entry in &bag.entries {
        println!(
            "  {} tag {} ({} bytes)",
            uuid_string(&entry.uuid),
            entry.tag,
            entry.data.len()
        );
    }

    for (_, oid) in cx.volume_slots().to_vec() {
        let vsb = apfuse_fs::Volume::superblock_of(&cx, oid, cx.xid())?;
        let Some(records) = bag.find(&vsb.vol_uuid, tag::VOLUME_UNLOCK_RECORDS) else {
            continue;
        };
        let Some(range) = apfuse_core::pod::get::<apfuse_core::nx::PRange>(&records.data) else {
            continue;
        };
        println!(
            "volume {} keybag at {} ({} blocks)",
            uuid_string(&vsb.vol_uuid),
            range.start_paddr.get(),
            range.block_count.get()
        );
        let vbag = Keybag::read(
            &cx,
            range.start_paddr.get(),
            range.block_count.get(),
            &vsb.vol_uuid,
        )?;
        for entry in &vbag.entries {
            println!(
                "  {} tag {} ({} bytes)",
                uuid_string(&entry.uuid),
                entry.tag,
                entry.data.len()
            );
            if entry.tag == tag::VOLUME_PASSPHRASE_HINT {
                println!("    hint: {}", String::from_utf8_lossy(&entry.data));
            }
        }
        if let Some(password) = &password {
            match apfuse_fs::keybag::VolumeKey::unlock(
                &bag,
                &vbag,
                &vsb.vol_uuid,
                password.as_bytes(),
            ) {
                Ok(_) => println!("  the password opens this volume"),
                Err(e) => println!("  the password does not open this volume: {e}"),
            }
        }
    }
    Ok(())
}

/// Run one change against the first volume and publish it.
fn edit(
    target: VolumeTarget,
    change: impl FnOnce(
        &mut apfuse_fs::write::VolumeWriter,
        &mut apfuse_fs::txn::Transaction,
    ) -> apfuse_core::Result<()>,
) -> apfuse_core::Result<()> {
    use apfuse_fs::write::VolumeWriter;

    let (cx, volume_oid) = target.open()?;
    let before = cx.xid();
    let (mut writer, mut txn) = VolumeWriter::begin(&cx, volume_oid)?;
    change(&mut writer, &mut txn)?;
    let (oid, paddr) = writer.finish(&mut txn)?;
    txn.container_omap_put(oid, paddr)?;
    let (after, _) = txn.commit()?;
    println!("checkpoint {before} -> {after}");
    Ok(())
}

/// Resolve a whole path to an inode.
fn resolve(
    writer: &apfuse_fs::write::VolumeWriter,
    txn: &apfuse_fs::txn::Transaction,
    path: &str,
) -> apfuse_core::Result<u64> {
    let (parts, name) = split_path(path).ok_or(apfuse_core::Error::Malformed("empty path"))?;
    let dir = resolve_dir(writer, txn, &parts)?;
    writer
        .lookup(txn, dir, name.as_bytes())?
        .map(|(id, _)| id)
        .ok_or(apfuse_core::Error::Malformed("no such path"))
}

/// Change one inode's permission bits.
fn chmod(target: VolumeTarget, mode: u16, path: String) -> apfuse_core::Result<()> {
    edit(target, move |w, txn| {
        let id = resolve(w, txn, &path)?;
        w.setattr(
            txn,
            id,
            &apfuse_fs::ops::SetAttr {
                mode: Some(mode),
                ..Default::default()
            },
        )
        .map(|_| ())
    })
}

/// Write bytes into a file.
fn write_file(
    target: VolumeTarget,
    path: String,
    offset: u64,
    data: Vec<u8>,
) -> apfuse_core::Result<()> {
    edit(target, move |w, txn| {
        let id = resolve(w, txn, &path)?;
        w.write_at(txn, id, offset, &data).map(|_| ())
    })
}

/// Print a file's contents.
fn cat(
    source: &ContainerSource,
    path: String,
    selector: VolumeSelector,
    snapshot: Option<&str>,
    pin: Option<[u8; 32]>,
) -> apfuse_core::Result<()> {
    use std::io::Write;

    let (cx, volume) = source.open_selected(selector)?;
    let volume_oid = cx.volume_oid(volume)?;
    let vol = match snapshot {
        Some(name) => {
            let snap = apfuse_fs::snapshot::named(&cx, volume_oid, name.as_bytes())?
                .ok_or(apfuse_core::Error::NotFound)?;
            apfuse_fs::snapshot::mount(
                apfuse_fs::container::CxRef::borrowed(&cx),
                volume_oid,
                &snap,
            )?
        }
        None => apfuse_fs::Volume::open(&cx, volume_oid)?,
    };
    if let Some(expected) = pin {
        if matches!(
            vol.seal_status(),
            Some(apfuse_core::integrity::SealStatus::Broken { .. })
        ) {
            return Err(apfuse_core::Error::Invalid(
                "volume seal is broken and cannot satisfy required seal_sha256",
            ));
        }
        if vol.seal_sha256() != Some(&expected) {
            return Err(apfuse_core::Error::Invalid(
                "required seal_sha256 does not match",
            ));
        }
    } else if let Some(apfuse_core::integrity::SealStatus::Broken { broken_xid }) =
        vol.seal_status()
    {
        if broken_xid != 0 {
            eprintln!(
                "apfuse: warning: volume seal broken at xid {broken_xid}; read-only without seal verification: metadata/omap/fext checksums verified, catalog tree and file data hashes NOT verified"
            );
        } else {
            eprintln!(
                "apfuse: warning: volume seal broken; read-only without seal verification: metadata/omap/fext checksums verified, catalog tree and file data hashes NOT verified"
            );
        }
    }
    let mut dir = apfuse_core::jrec::ino::ROOT_DIR;
    let mut id = dir;
    for part in path.split('/').filter(|p| !p.is_empty()) {
        id = vol
            .lookup(dir, part.as_bytes())?
            .ok_or(apfuse_core::Error::Malformed("no such path"))?
            .file_id();
        dir = id;
    }
    let inode = vol
        .inode(id)?
        .ok_or(apfuse_core::Error::Malformed("no such file"))?;
    if inode.val().is_dir() {
        return Err(apfuse_core::Error::IsDir);
    }
    let mut out = std::io::stdout().lock();
    let mut at = 0u64;
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = vol.read(&inode, at, &mut buf)?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n]).map_err(|_| apfuse_core::Error::Io)?;
        at += n as u64;
    }
    out.flush().map_err(|_| apfuse_core::Error::Io)?;
    Ok(())
}

/// Report the container's allocation state, cross-checking the summary counts
/// against the chunk table and the bitmaps themselves.
fn space(source: &ContainerSource) -> apfuse_core::Result<()> {
    use apfuse_core::spaceman::{SD_MAIN, SD_TIER2};
    use apfuse_fs::space::SpaceMap;

    let cx = source.open()?;
    let sm = cx.spaceman()?;
    println!("space manager");
    println!("  block size       {}", sm.block_size.get());
    println!("  blocks per chunk {}", sm.blocks_per_chunk.get());
    println!("  chunks per cib   {}", sm.chunks_per_cib.get());
    println!("  cibs per cab     {}", sm.cibs_per_cab.get());
    println!("  flags            {:#x}", sm.flags.get());
    println!("  version          {}", sm.version.get());
    println!(
        "  internal pool    {} blocks at {}",
        sm.ip_block_count.get(),
        sm.ip_base.get()
    );
    println!(
        "  ip bitmap        {} blocks at {}",
        sm.ip_bm_block_count.get(),
        sm.ip_bm_base.get()
    );
    println!(
        "  fs reserve       {} / {}",
        sm.fs_reserve_alloc_count.get(),
        sm.fs_reserve_block_count.get()
    );

    for (i, label) in [(SD_MAIN, "main"), (SD_TIER2, "tier2")] {
        let d = &sm.dev[i];
        if d.block_count.get() == 0 {
            continue;
        }
        println!("device {label}");
        println!("  blocks           {}", d.block_count.get());
        println!("  chunks           {}", d.chunk_count.get());
        println!(
            "  cib / cab count  {} / {}",
            d.cib_count.get(),
            d.cab_count.get()
        );
        println!("  free (summary)   {}", d.free_count.get());

        let map = SpaceMap::open(&cx, i)?;
        let chunks = map.counted_free()?;
        let bitmaps = map.counted_free_from_bitmaps()?;
        println!("  free (chunks)    {chunks}");
        println!("  free (bitmaps)   {bitmaps}");
        if chunks != d.free_count.get() || bitmaps != chunks {
            println!("  INCONSISTENT");
        }
    }

    for (i, q) in sm.fq.iter().enumerate() {
        if q.tree_oid.get() == 0 && q.count.get() == 0 {
            continue;
        }
        println!(
            "free queue {i}: {} blocks, tree {}, oldest xid {}, node limit {}",
            q.count.get(),
            q.tree_oid.get(),
            q.oldest_xid.get(),
            q.tree_node_limit.get()
        );
    }
    Ok(())
}

/// Dump object map entries, which is where a wrong tree descent shows up first.
fn omap(source: &ContainerSource) -> apfuse_core::Result<()> {
    use apfuse_core::omap::{OmapKey, OmapVal};
    use apfuse_core::pod;
    use apfuse_fs::container::TreeCtx;
    use apfuse_fs::tree::{ChildKind, Tree};

    let cx = source.open()?;
    let mut maps = vec![("container".to_string(), cx.omap().clone())];
    for (slot, oid) in cx.volume_slots() {
        match apfuse_fs::Volume::superblock_of(&cx, oid, cx.xid())
            .and_then(|sb| cx.load_omap(sb.omap_oid.get() as i64))
        {
            Ok(m) => maps.push((format!("volume {slot}"), m)),
            Err(e) => println!("volume {slot}: omap unavailable: {e}"),
        }
    }

    for (label, map) in maps {
        let ctx = TreeCtx::physical(&cx);
        let tree = Tree::new(
            &ctx,
            std::sync::Arc::clone(map.root_block()),
            ChildKind::Physical,
        )?;
        let info = *tree.info();
        println!(
            "{label}: root={} keys={} nodes={} flags={:#x} key/val={}/{} tree_type={:#x}",
            map.root_addr(),
            info.key_count.get(),
            info.node_count.get(),
            info.fixed.flags.get(),
            info.fixed.key_size.get(),
            info.fixed.val_size.get(),
            map.phys().tree_type.get(),
        );
        let mut n = 0u64;
        let mut shown = 0;
        let mut iter = tree.iter()?;
        loop {
            let row =
                iter.next_with(|k, v| Some((pod::get::<OmapKey>(k)?, pod::get::<OmapVal>(v)?)))?;
            let Some(row) = row else { break };
            n += 1;
            if let Some((k, v)) = row
                && shown < 6
            {
                println!(
                    "    oid={} xid={} paddr={} size={} flags={:#x}",
                    k.oid.get(),
                    k.xid.get(),
                    v.paddr.get(),
                    v.size.get(),
                    v.flags.get()
                );
                shown += 1;
            }
        }
        println!("    {n} entries walked");
    }
    Ok(())
}

/// Rebuild every node of a tree and check the result carries the same records.
///
/// The builder is what every write goes through, so proving it round-trips
/// Apple's own nodes is the cheapest way to know it lays them out correctly.
fn check_rebuild(
    cx: &Container,
    tree: &apfuse_fs::tree::Tree<'_, dyn apfuse_fs::tree::NodeSource + '_>,
) -> apfuse_core::Result<(usize, usize)> {
    use apfuse_core::btree::Node;
    use apfuse_core::btree_build::{Layout, NodeSpec, build};
    use apfuse_core::object::{ObjType, Storage};

    let bs = cx.block_size();
    let info = *tree.info();
    let mut checked = 0usize;
    let mut records = 0usize;

    // Walking the leaves is enough to exercise every shape the builder must
    // produce: fixed and variable layouts, ghosts, and full nodes.
    let mut cur = match tree.first()? {
        Some(c) => c,
        None => return Ok((0, 0)),
    };
    let mut seen: Vec<Vec<(Vec<u8>, Vec<u8>)>> = Vec::new();
    let mut leaf: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
    loop {
        if let Some((k, v)) = cur.entry()? {
            leaf.push((k.to_vec(), v.to_vec()));
            records += 1;
        }
        if !cur.next()? {
            break;
        }
        if leaf.len() >= 256 {
            seen.push(std::mem::take(&mut leaf));
        }
    }
    if !leaf.is_empty() {
        seen.push(leaf);
    }

    let layout = if info.fixed.key_size.get() > 0 {
        Layout::Fixed {
            key_size: info.fixed.key_size.get() as usize,
            val_size: info.fixed.val_size.get() as usize,
        }
    } else {
        Layout::Variable
    };

    let mut out = vec![0u8; bs];
    for group in &seen {
        // Fit as many records as the node takes, then verify they read back.
        let mut take = group.len();
        let spec = NodeSpec {
            oid: 1,
            xid: cx.xid(),
            storage: Storage::PHYSICAL,
            subtype: ObjType::FSTREE,
            level: 0,
            is_root: false,
            is_leaf: true,
            hashed: false,
            noheader: false,
            layout,
        };
        while take > 0 {
            let iter = group[..take].iter().map(|(k, v)| (&k[..], &v[..]));
            if build(&mut out, &spec, iter, None).is_some() {
                break;
            }
            take -= 1;
        }
        if take == 0 {
            return Err(apfuse_core::Error::Malformed("node builder fits nothing"));
        }
        let node = Node::new(
            &out,
            info.fixed.key_size.get() as usize,
            info.fixed.val_size.get() as usize,
        )
        .ok_or(apfuse_core::Error::Malformed("rebuilt node does not parse"))?;
        if node.len() != take {
            return Err(apfuse_core::Error::Malformed("rebuilt node lost records"));
        }
        for (i, (key, val)) in group[..take].iter().enumerate() {
            let (k, v) = node
                .entry(i)
                .ok_or(apfuse_core::Error::Malformed("rebuilt entry missing"))?;
            if k != key || v != val {
                return Err(apfuse_core::Error::Malformed("rebuilt record differs"));
            }
        }
        if !apfuse_core::checksum::verify(&out) {
            return Err(apfuse_core::Error::Malformed("rebuilt node checksum wrong"));
        }
        checked += 1;
    }
    Ok((checked, records))
}

/// Recompute everything this driver derives and compare it with what macOS
/// wrote. A clean run means the two agree on every record in the image.
fn verify(source: &ContainerSource) -> apfuse_core::Result<()> {
    use apfuse_core::jrec::{self, RecType};
    use apfuse_core::unicode;
    use apfuse_fs::Volume;

    let cx = source.open()?;
    let mut failures = 0usize;
    for (slot, oid) in cx.volume_slots() {
        let vol = Volume::open(&cx, oid)?;
        let fold = vol.superblock().is_case_insensitive();
        let hashed = vol.superblock().has_hashed_drec();
        let mut checked = 0usize;
        let mut bad = 0usize;

        let tree = vol.fs_tree()?;
        let mut iter = tree.iter()?;
        while let Some(row) = iter.next_with(|k, _| {
            let hdr = jrec::key_header(k)?;
            if hdr.rec_type() != RecType::DIR_REC {
                return None;
            }
            let dk = jrec::DrecKey::parse(k, hashed)?;
            let want = dk.hash()?;
            let got = unicode::name_hash(dk.name, fold)?;
            Some((want, got, dk.name.to_vec()))
        })? {
            let Some((want, got, name)) = row else {
                continue;
            };
            checked += 1;
            if want != got {
                bad += 1;
                if bad <= 10 {
                    println!(
                        "  hash mismatch: name={:?} macos={want:#08x} apfuse={got:#08x}",
                        String::from_utf8_lossy(&name)
                    );
                }
            }
        }
        println!(
            "volume {slot}: {checked} directory entries checked, {bad} hash mismatches (fold={fold})"
        );
        failures += bad;

        let (nodes, records) = check_rebuild(&cx, &vol.fs_tree()?)?;
        println!("volume {slot}: rebuilt {nodes} nodes covering {records} records");
    }
    if failures > 0 {
        return Err(apfuse_core::Error::Malformed(
            "derived values disagree with macOS",
        ));
    }
    Ok(())
}

/// Emit `hash<TAB>hex-name` for every directory entry, for offline analysis of
/// the name hashing rules against what macOS actually wrote.
fn hashes(source: &ContainerSource) -> apfuse_core::Result<()> {
    use apfuse_core::jrec::{self, RecType};
    use apfuse_fs::Volume;
    use std::fmt::Write as _;

    let cx = source.open()?;
    for (_, oid) in cx.volume_slots() {
        let vol = Volume::open(&cx, oid)?;
        if !vol.superblock().has_hashed_drec() {
            continue;
        }
        let tree = vol.fs_tree()?;
        let mut iter = tree.iter()?;
        while let Some(row) = iter.next_with(|k, _| {
            let hdr = jrec::key_header(k)?;
            if hdr.rec_type() != RecType::DIR_REC {
                return None;
            }
            let dk = jrec::DrecKey::parse(k, true)?;
            let mut hex = String::with_capacity(dk.name.len() * 2);
            for b in dk.name {
                let _ = write!(hex, "{b:02x}");
            }
            Some(format!("{:06x}\t{}", dk.hash()?, hex))
        })? {
            if let Some(row) = row {
                println!("{row}");
            }
        }
    }
    Ok(())
}

fn fmt_uuid(u: &[u8; 16]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(36);
    for (i, b) in u.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Read a password from a file, or from standard input when named `-`.
///
/// A trailing newline is the shell's, not the password's.
fn read_password(path: &str) -> std::io::Result<Vec<u8>> {
    use std::io::{BufRead as _, Read as _};
    const MAX_PASSWORD_BYTES: usize = 4096;
    let mut buf = Vec::new();
    if path == "-" {
        std::io::stdin()
            .lock()
            .take((MAX_PASSWORD_BYTES + 2) as u64)
            .read_until(b'\n', &mut buf)?;
    } else {
        std::fs::File::open(path)?
            .take((MAX_PASSWORD_BYTES + 2) as u64)
            .read_to_end(&mut buf)?;
    }
    while buf.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        buf.pop();
    }
    if buf.len() > MAX_PASSWORD_BYTES {
        for b in &mut buf {
            // SAFETY: volatile write to owned element to scrub secret bytes before drop.
            unsafe { std::ptr::write_volatile(b, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "password exceeds 4096-byte limit",
        ));
    }
    Ok(buf)
}

/// List the volume's snapshots, oldest first.
fn snapshot_list(target: VolumeTarget) -> apfuse_core::Result<()> {
    let (cx, oid) = target.open()?;
    for s in apfuse_fs::snapshot::list(&cx, oid)? {
        println!(
            "{}\txid={}\tsblock={}\textentref={}\tcreated={}",
            String::from_utf8_lossy(&s.name),
            s.xid,
            s.sblock_oid,
            s.extentref_tree_oid,
            apfuse_core::timestamp::decode(s.create_time).0,
        );
    }
    Ok(())
}

/// Freeze the volume under a name.
fn snapshot_create(target: VolumeTarget, name: String) -> apfuse_core::Result<()> {
    let mut xid = 0;
    edit(target, |w, txn| {
        xid = w.create_snapshot(txn, name.as_bytes())?;
        Ok(())
    })?;
    println!("snapshot {name} at xid {xid}");
    Ok(())
}

/// Let a snapshot go, freeing what it alone was holding.
fn snapshot_delete(target: VolumeTarget, name: String) -> apfuse_core::Result<()> {
    edit(target, |w, txn| w.delete_snapshot(txn, name.as_bytes()))?;
    println!("deleted snapshot {name}");
    Ok(())
}

/// What the start of a device already holds, if anything.
///
/// Partition tables, volume headers and file systems all keep something in the
/// first 128 KiB, the furthest being the btrfs superblock at 64 KiB.
fn contents(dev: &dyn Device) -> apfuse_core::Result<Option<&'static str>> {
    let len = dev.size().unwrap_or(0).min(128 * 1024) as usize;
    let mut head = vec![0u8; len];
    dev.read_at(0, &mut head)
        .map_err(|_| apfuse_core::Error::Io)?;
    let at = |offset: usize, magic: &[u8]| head.get(offset..offset + magic.len()) == Some(magic);
    Ok(if at(32, b"NXSB") {
        Some("an APFS container")
    } else if at(512, b"EFI PART") || at(4096, b"EFI PART") {
        Some("a partition table")
    } else if head.iter().any(|&b| b != 0) {
        Some("data")
    } else {
        None
    })
}

fn format_cmd(
    dev: Arc<dyn Device>,
    opts: apfuse_fs::manage::FormatOptions,
    force: bool,
) -> apfuse_core::Result<()> {
    if !force && let Some(what) = contents(&*dev)? {
        eprintln!(
            "apfuse: this device already holds {what}, and formatting it would destroy that; \
             pass --force if that is what you want"
        );
        return Err(apfuse_core::Error::Exists);
    }
    let cx = apfuse_fs::manage::format_container(dev, opts)?;
    println!(
        "formatted container {} ({} blocks of {} bytes, {} volumes)",
        fmt_uuid(&cx.superblock().uuid),
        cx.block_count(),
        cx.block_size(),
        cx.volume_slots().len(),
    );
    Ok(())
}

fn volume_create_cmd(
    dev: Arc<dyn Device>,
    opts: apfuse_fs::manage::VolumeOptions,
) -> apfuse_core::Result<()> {
    let cx = Arc::new(apfuse_fs::keybag::open(dev)?);
    let (oid, next) = apfuse_fs::manage::create_volume(&cx, opts)?;
    let vol = apfuse_fs::Volume::open(&next, oid)?;
    let sb = vol.superblock();
    println!(
        "created volume {} (oid={oid}, slot={}, uuid={}, role={})",
        String::from_utf8_lossy(sb.name()),
        sb.fs_index.get(),
        fmt_uuid(&sb.vol_uuid),
        sb.role().label(),
    );
    Ok(())
}

fn volume_delete_cmd(
    dev: Arc<dyn Device>,
    selector: VolumeSelector,
    force: bool,
) -> apfuse_core::Result<()> {
    use apfuse_core::volume_select::LookupError;
    let cx = Arc::new(apfuse_fs::keybag::open(dev)?);
    let (slot, _) = selector
        .resolve(cx.superblock(), |slot, _| {
            Ok(apfuse_fs::Volume::superblock_in_slot(&cx, slot)?.vol_uuid)
        })
        .map_err(|e| match e {
            LookupError::NotFound => apfuse_core::Error::NotFound,
            LookupError::DuplicateUuid => apfuse_core::Error::Malformed("duplicate volume UUID"),
            LookupError::Read(err) => err,
        })?;
    let sb = apfuse_fs::Volume::superblock_in_slot(&cx, slot)?;
    let what = format!(
        "volume {} (slot={slot}, uuid={}, role={})",
        String::from_utf8_lossy(sb.name()),
        fmt_uuid(&sb.vol_uuid),
        sb.role().label(),
    );
    // macOS gives its system volumes a role or puts them in a volume group. It
    // doesn't start without some of them, and a slot number is easy to mistype.
    if !force && (sb.role() != apfuse_core::volume::VolumeRole::NONE || sb.group_id().is_some()) {
        eprintln!(
            "apfuse: {what} may belong to macOS, and deleting it would destroy it; \
             pass --force if that is what you want"
        );
        return Err(apfuse_core::Error::NotPermitted);
    }
    let next = apfuse_fs::manage::delete_volume(&cx, selector)?;
    println!(
        "deleted {what} at xid {} ({} volumes remaining)",
        next.xid(),
        next.volume_slots().len(),
    );
    Ok(())
}

fn resize_cmd(dev: Arc<dyn Device>, new_blocks: u64) -> apfuse_core::Result<()> {
    let cx = Arc::new(apfuse_fs::keybag::open(dev)?);
    let old_blocks = cx.block_count();
    let next = apfuse_fs::manage::resize_container(&cx, new_blocks)?;
    println!(
        "resized container {} from {old_blocks} to {} blocks (xid {})",
        fmt_uuid(&next.superblock().uuid),
        next.block_count(),
        next.xid(),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use apfuse_core::jrec::ino;
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, format_container};
    use apfuse_fs::ops::NewFile;
    use apfuse_fs::session::{Edit, Session};
    use std::sync::Mutex;

    struct MemDev(Mutex<Vec<u8>>);

    impl Device for MemDev {
        fn size(&self) -> Option<u64> {
            Some(self.0.lock().unwrap().len() as u64)
        }
        fn read_at(&self, offset: u64, buf: &mut [u8]) -> std::io::Result<()> {
            let data = self.0.lock().unwrap();
            let off = offset as usize;
            let end = off
                .checked_add(buf.len())
                .ok_or_else(|| std::io::Error::other("overflow"))?;
            if end > data.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof",
                ));
            }
            buf.copy_from_slice(&data[off..end]);
            Ok(())
        }
        fn write_at(&self, offset: u64, buf: &[u8]) -> std::io::Result<()> {
            let mut data = self.0.lock().unwrap();
            let off = offset as usize;
            let end = off
                .checked_add(buf.len())
                .ok_or_else(|| std::io::Error::other("overflow"))?;
            if end > data.len() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "eof",
                ));
            }
            data[off..end].copy_from_slice(buf);
            Ok(())
        }
        fn flush(&self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn format_leaves_a_device_that_holds_something_alone() {
        let apfs = {
            let dev = Arc::new(MemDev(Mutex::new(vec![0u8; 4 << 20])));
            format_cmd(
                Arc::clone(&dev) as Arc<dyn Device>,
                FormatOptions::default(),
                false,
            )
            .expect("an empty device is formatted");
            dev.0.lock().unwrap().clone()
        };
        let with = |offset: usize, magic: &[u8]| {
            let mut image = vec![0u8; 4 << 20];
            image[offset..offset + magic.len()].copy_from_slice(magic);
            image
        };
        for (what, image) in [
            ("an APFS container", apfs),
            ("a partition table", with(512, b"EFI PART")),
            ("a partition table", with(4096, b"EFI PART")),
            ("data", with(0, b"LUKS\xba\xbe")),
            ("data", with(1080, &[0x53, 0xef])),
            ("data", with(65600, b"_BHRfS_M")),
        ] {
            let dev = Arc::new(MemDev(Mutex::new(image.clone())));
            assert_eq!(contents(&*dev).expect("readable"), Some(what));
            assert_eq!(
                format_cmd(
                    Arc::clone(&dev) as Arc<dyn Device>,
                    FormatOptions::default(),
                    false
                ),
                Err(apfuse_core::Error::Exists),
                "{what}"
            );
            assert!(
                *dev.0.lock().unwrap() == image,
                "{what}: a refusal writes nothing"
            );
            format_cmd(dev, FormatOptions::default(), true).expect("--force formats it");
        }
    }

    #[test]
    fn bench_zero_volume_container_returns_not_found_without_panic() {
        let dev = Arc::new(MemDev(Mutex::new(vec![0u8; 4 * 1024 * 1024])));
        format_container(
            Arc::clone(&dev) as Arc<dyn Device>,
            FormatOptions {
                initial_volume: None,
                ..FormatOptions::default()
            },
        )
        .expect("format empty container");
        let err = bench::run(dev, bench::Workload::Walk, 1).unwrap_err();
        assert_eq!(err, apfuse_core::Error::NotFound);
    }

    #[test]
    fn cat_rejects_directory_and_walk_under_rejects_non_dir() {
        let dev = Arc::new(MemDev(Mutex::new(vec![0u8; 4 * 1024 * 1024])));
        let cx = format_container(
            Arc::clone(&dev) as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(VolumeOptions::new("CliTest")),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let (_, oid) = cx.volume_slots()[0];
        let session = Session::open(cx, oid, None, false).expect("open");
        session
            .change(Edit::Create { attributes: 0 }, |w, txn| {
                let id = w.create(
                    txn,
                    ino::ROOT_DIR,
                    b"f.txt",
                    NewFile {
                        mode: 0o100644,
                        uid: 0,
                        gid: 0,
                        rdev: 0,
                    },
                )?;
                w.write_at(txn, id, 0, b"hello")
            })
            .expect("create file");
        session.sync().expect("sync");

        let source = ContainerSource {
            dev: Arc::clone(&dev) as Arc<dyn Device>,
            tier2: None,
        };
        let cat_err = cat(
            &source,
            "/".into(),
            VolumeSelector::default(),
            None,
            None,
        )
        .unwrap_err();
        assert_eq!(cat_err, apfuse_core::Error::IsDir);

        let walk_err = walk::walk(
            Arc::clone(&dev) as Arc<dyn Device>,
            walk::Options {
                tier2: None,
                selector: VolumeSelector::default(),
                xattrs: false,
                content: false,
                under: Some("/f.txt".into()),
            },
        )
        .unwrap_err();
        assert_eq!(walk_err, apfuse_core::Error::NotDir);
    }

    #[test]
    fn xart_map_rejects_snapshots_and_cloned_extents() {
        let dev = Arc::new(MemDev(Mutex::new(vec![0u8; 24 * 1024 * 1024])));
        let mut vopts = VolumeOptions::new("xART");
        vopts.role = apfuse_core::volume::VolumeRole(XART_ROLE);
        let cx = format_container(
            Arc::clone(&dev) as Arc<dyn Device>,
            FormatOptions {
                initial_volume: Some(vopts),
                ..FormatOptions::default()
            },
        )
        .expect("format");
        let (_, oid) = cx.volume_slots()[0];
        let session = Session::open(cx, oid, None, false).expect("open");
        let gl_name = b"00000000-0000-0000-0000-000000000000.gl";
        let file_id = session
            .change(Edit::Create { attributes: 0 }, |w, txn| {
                w.create(
                    txn,
                    ino::ROOT_DIR,
                    gl_name,
                    NewFile {
                        mode: 0o100600,
                        uid: 0,
                        gid: 0,
                        rdev: 0,
                    },
                )
            })
            .expect("create gl");
        let chunk = vec![0x11u8; 1024 * 1024];
        for i in 0..(GIGALOCKER_SIZE / (1024 * 1024)) {
            session
                .change(
                    Edit::Write {
                        offset: i * 1024 * 1024,
                        len: chunk.len(),
                    },
                    |w, txn| w.write_at(txn, file_id, i * 1024 * 1024, &chunk),
                )
                .expect("write gl");
        }
        session.sync().expect("sync gl");

        // Unshared, no snapshots: xart_map succeeds.
        xart_map(Arc::clone(&dev) as Arc<dyn Device>, "/dev/loop0").expect("clean xart_map");

        // Missing extentref_tree (`extentref_tree_oid == 0`) must also refuse
        // writable mapping instead of skipping physical exclusivity checks.
        {
            let cx_check = apfuse_fs::Container::open(Arc::clone(&dev) as Arc<dyn Device>)
                .expect("reopen container");
            let (_, vol_oid) = cx_check.volume_slots()[0];
            let vol_paddr = cx_check
                .resolve(cx_check.omap(), vol_oid)
                .expect("resolve volume");
            let bs = cx_check.block_size();
            let off = vol_paddr as usize * bs;
            let field_off = std::mem::offset_of!(
                apfuse_core::volume::ApfsSuperblock,
                extentref_tree_oid
            );
            let mut copy_bytes = dev.0.lock().unwrap().clone();
            let blk = &mut copy_bytes[off..off + bs];
            blk[field_off..field_off + 8].fill(0);
            apfuse_core::checksum::seal(blk);
            let no_extref_dev = Arc::new(MemDev(Mutex::new(copy_bytes)));
            let err = xart_map(no_extref_dev as Arc<dyn Device>, "/dev/loop0")
                .expect_err("xart_map must reject volume with missing extentref_tree");
            assert!(
                matches!(err, apfuse_core::Error::Malformed(_)),
                "expected Malformed, got {err:?}"
            );
        }

        // Snapshot present: xart_map must refuse.
        session.create_snapshot(b"snap0").expect("snapshot");
        assert!(xart_map(Arc::clone(&dev) as Arc<dyn Device>, "/dev/loop0").is_err());

        // Delete snapshot, then clone the file and detach the clone's stream by
        // modifying block 0: dstream_refcount returns to 1, while the remaining
        // physical extents stay shared in extentref_tree (refcnt == 2).
        session.delete_snapshot(b"snap0").expect("delete snap");
        session
            .change(Edit::Create { attributes: 0 }, |w, txn| {
                w.clone_file(txn, file_id, ino::ROOT_DIR, b"clone.bin")
                    .map(|_| ())
            })
            .expect("clone");
        session
            .change(
                Edit::Write {
                    offset: 0,
                    len: 4096,
                },
                |w, txn| {
                    let cid = w.lookup(txn, ino::ROOT_DIR, b"clone.bin")?.unwrap().0;
                    w.write_at(txn, cid, 0, &[0x22u8; 4096])
                },
            )
            .expect("detach clone");
        session.sync().expect("sync detached clone");
        assert!(
            xart_map(Arc::clone(&dev) as Arc<dyn Device>, "/dev/loop0").is_err(),
            "xart_map must reject physical extents shared in extentref_tree"
        );
    }

    #[test]
    fn deleting_a_macos_volume_needs_force() {
        let dev = || {
            let mem: Arc<dyn Device> = Arc::new(MemDev(Mutex::new(vec![0; 64 << 20])));
            let plain = VolumeOptions::new("Plain");
            let opts = FormatOptions {
                initial_volume: Some(plain),
                max_file_systems: Some(4),
                ..FormatOptions::default()
            };
            let cx = format_container(Arc::clone(&mem), opts).unwrap();
            let mut boot = VolumeOptions::new("Preboot");
            boot.role = apfuse_core::volume::VolumeRole::PREBOOT;
            let (_, cx) = apfuse_fs::manage::create_volume(&cx, boot).unwrap();
            let mut grouped = VolumeOptions::new("Grouped");
            grouped.volume_group_id = Some([7; 16]);
            apfuse_fs::manage::create_volume(&cx, grouped).unwrap();
            mem
        };
        let slots = |mem: &Arc<dyn Device>| Container::open(Arc::clone(mem)).unwrap().volume_slots().len();
        let at = |slot| VolumeSelector { slot: Some(slot), uuid: None };
        let mem = dev();
        for slot in [1, 2] {
            let err = volume_delete_cmd(Arc::clone(&mem), at(slot), false).unwrap_err();
            assert!(matches!(err, apfuse_core::Error::NotPermitted), "{err}");
        }
        assert_eq!(slots(&mem), 3);
        volume_delete_cmd(Arc::clone(&mem), at(0), false).unwrap();
        volume_delete_cmd(Arc::clone(&mem), at(1), true).unwrap();
        assert_eq!(slots(&mem), 1);
    }
}
