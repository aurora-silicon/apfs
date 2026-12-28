// SPDX-License-Identifier: MIT OR GPL-2.0-only
use super::*;
use crate::edit::{self, Content, Op};

fn read(env: &Env) -> Stub {
    Stub::open(stub::open_device(&env.stub_img, false).unwrap()).unwrap()
}

fn replace(env: &Env, name: &str, bytes: Option<Vec<u8>>) {
    let stub = Stub::open(stub::open_device(&env.stub_img, true).unwrap()).unwrap();
    let path = format!("{}/var/db/{name}", stub.vgid_text());
    let mut ops = Vec::new();
    if stub.find(Role::Preboot, &path).unwrap().is_some() {
        ops.push(Op::Remove { path: path.clone() });
    }
    if let Some(bytes) = bytes {
        ops.push(Op::Write {
            path,
            content: Content::Bytes(bytes),
            mode: 0o600,
        });
    }
    edit::apply_volume_as(
        &stub.dev,
        &stub.cx,
        Role::Preboot,
        stub.vol(Role::Preboot).oid,
        &ops,
        edit::ROOT_WHEEL,
    )
    .unwrap();
}

#[test]
fn automatic_two_trip_checks_owner_and_fallback_before_writes() {
    let env = build_env("auto-two-trip", "27.2", false);
    let user = [45; 16];
    let other = [46; 16];
    let owner_record = |name, id| owner::test_owner_plist(name, &[&uuid_text(&id)]);
    let reject = |reason: &str| {
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::TwoTrip;
        args.peers = Some(Vec::new());
        args.fallback = None;
        let mut startup = MockStartup::new(env.vgid, "Fallback", SIBLING_VGID);
        let before = read(&env).cx.xid();
        let isc = sha256(&fs::read(&env.isc_img).unwrap());
        for commit in [false, true] {
            args.commit = commit;
            let e = run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None)
                .unwrap_err()
                .to_string();
            assert!(e.contains(reason), "{e}");
            assert!(startup.history.is_empty());
            assert_eq!(before, read(&env).cx.xid());
            assert_eq!(isc, sha256(&fs::read(&env.isc_img).unwrap()));
            assert!(!args.state_path.as_ref().unwrap().exists());
            assert!(!args.backup_dir.as_ref().unwrap().exists());
            assert!(!args.journal.as_ref().unwrap().exists());
        }
    };
    reject("owner-sync");
    {
        let mut session = Session::open(
            Options {
                device: env.stub_img.clone(),
                container: Some(env.container_uuid),
                journal: Some(env.tmp.0.join("owner.journal")),
                isc: Some(env.isc_img.clone()),
                commit: true,
            },
            true,
        )
        .unwrap();
        let files = owner::OWNER_FILES
            .into_iter()
            .map(|name| (name, owner_record(name, user)))
            .collect();
        owner::sync(&mut session, &owner::OwnerFiles::new(user, files).unwrap()).unwrap();
    }
    let original = two_trip_owner_records(&read(&env), Some(user)).unwrap();
    assert!(two_trip_owner_records(&read(&env), Some(other)).is_err());
    for name in owner::OWNER_FILES {
        replace(&env, name, None);
        reject("owner-sync");
        replace(&env, name, Some(owner_record(name, other)));
        reject("no matching owner");
        replace(&env, name, Some(owner_record(name, user)));
        assert_eq!(two_trip_owner_records(&read(&env), None).unwrap(), original);
    }
    // Stale policies alone do not identify an owner source or a fallback.
    reject("no matching sealed macOS");
    Isc::open(&env.isc_img, true)
        .unwrap()
        .remove(&[format!("{}/LocalPolicy", uuid_text(&SIBLING_VGID))])
        .unwrap();
    refresh_inode(&env.isc_img);
    reject("no other volume group");
}
