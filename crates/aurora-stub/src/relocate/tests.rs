// SPDX-License-Identifier: MIT OR GPL-2.0-only
use super::*;
use std::cell::Cell;
use std::fs::OpenOptions;
use std::sync::atomic::{AtomicUsize, Ordering};

const OK: Conditions = Conditions {
    ac: true,
    battery: Some(51),
    offline: true,
    locked: true,
};

fn file() -> File {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "shift-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    std::fs::remove_file(path).unwrap();
    file
}
fn bytes(f: &File) -> Vec<u8> {
    let mut b = vec![0; f.metadata().unwrap().len() as usize];
    f.read_exact_at(&mut b, 0).unwrap();
    b
}
struct Fixture {
    d: File,
    j: File,
    p: Plan,
    original: Vec<u8>,
}
impl Fixture {
    fn new(sector: u64) -> Self {
        let p = Plan {
            layout: [19; 32],
            sector,
            first: sector * 3,
            boot: sector * 5,
            root: sector * 7,
            end: sector * 16,
            shift: 4 * sector,
            limit: 20 * sector,
            chunk: 3 * sector,
        };
        let d = file();
        let j = file();
        let original: Vec<_> = (0..(p.limit + 2 * sector))
            .map(|x| ((x * 7 + x / 4096) % 251) as u8)
            .collect();
        d.write_all_at(&original, 0).unwrap();
        j.set_len(p.journal_bytes().unwrap()).unwrap();
        Self { d, j, p, original }
    }
    fn mover(&self) -> Move<'_> {
        Move {
            plan: self.p,
            disk: &self.d,
            journal: &self.j,
            conditions: &|| OK,
            event: &|_| Ok(()),
        }
    }
    fn check(&self) {
        let mut expected = self.original.clone();
        expected.copy_within(
            self.p.first as usize..self.p.end as usize,
            (self.p.first + self.p.shift) as usize,
        );
        assert_eq!(sha256(&bytes(&self.d)), sha256(&expected));
    }
}

#[test]
fn resume_after_each_boundary_and_repeated_resume() {
    for sector in [512, 4096] {
        let n = Fixture::new(sector).p.count().unwrap();
        for cut in 0..(n * 7 + 1) {
            let f = Fixture::new(sector);
            let mut m = f.mover();
            let seal = m.prepare().unwrap();
            let seq = Cell::new(0);
            let trip = |_| {
                let i = seq.replace(seq.get() + 1);
                if i == cut {
                    Err(Error::other("power cut"))
                } else {
                    Ok(())
                }
            };
            m.event = &trip;
            assert!(m.resume(seal).is_err());
            let m = f.mover();
            m.resume(seal).unwrap();
            f.check();
            let done = bytes(&f.j);
            m.resume(seal).unwrap();
            assert_eq!(bytes(&f.j), done);
            f.check();
        }
    }
}
#[test]
fn partial_setup_never_mutates_the_source() {
    for stop in [
        Event::ManifestWritten,
        Event::ManifestSynced,
        Event::CheckpointWritten(0),
        Event::CheckpointSynced(0),
    ] {
        let f = Fixture::new(4096);
        let trip = |e| require(e != stop, "cut");
        let mut m = f.mover();
        m.event = &trip;
        assert!(m.prepare().is_err());
        assert_eq!(bytes(&f.d), f.original);
        assert!(f.mover().prepare().is_err());
    }
}
#[test]
fn replay_torn_data_and_torn_checkpoint() {
    for i in 0..5 {
        for damage_slot in [false, true] {
            let f = Fixture::new(4096);
            let mut m = f.mover();
            let seal = m.prepare().unwrap();
            let cut = if damage_slot {
                Event::CheckpointWritten(i + 1)
            } else {
                Event::DataWritten(i)
            };
            let trip = |e| require(e != cut, "cut");
            m.event = &trip;
            assert!(m.resume(seal).is_err());
            if damage_slot {
                f.j.write_all_at(&[0xff; 89], ((i + 1) % 2 * PAGE) as u64)
                    .unwrap();
            } else {
                let (off, _) = f.p.range(i);
                f.d.write_all_at(&[0xfd; 1031], off + f.p.shift).unwrap();
            }
            f.mover().resume(seal).unwrap();
            f.check();
        }
    }
}
#[test]
fn reject_damaged_manifest_disk_or_completed_extent() {
    for case in 0..7 {
        let f = Fixture::new(4096);
        let mut m = f.mover();
        let mut seal = m.prepare().unwrap();
        m.event = &|e| require(e != Event::CheckpointSynced(2), "cut");
        assert!(m.resume(seal).is_err());
        match case {
            0 => seal[0] ^= 1,
            1 => m.plan.layout[0] ^= 1,
            2 => f.j.write_all_at(&[0; 32], BODY).unwrap(),
            3 => f.j.write_all_at(&[0; BODY as usize], 0).unwrap(),
            4 => f.d.write_all_at(&[255; 20], f.p.first).unwrap(),
            5 => f.d.write_all_at(&[255; 20], f.p.limit - 100).unwrap(),
            _ => f.j.set_len(BODY).unwrap(),
        }
        let before = bytes(&f.d);
        m.event = &|_| Ok(());
        assert!(m.resume(seal).is_err());
        assert_eq!(bytes(&f.d), before);
    }
}
#[test]
fn power_mount_lock_and_resume_gates() {
    for bad in [
        Conditions {
            battery: None,
            ..OK
        },
        Conditions {
            battery: Some(0),
            ..OK
        },
        Conditions {
            battery: Some(50),
            ..OK
        },
        Conditions {
            battery: Some(101),
            ..OK
        },
        Conditions { ac: false, ..OK },
        Conditions {
            offline: false,
            ..OK
        },
        Conditions {
            locked: false,
            ..OK
        },
    ] {
        let f = Fixture::new(4096);
        let mut m = f.mover();
        let read = || bad;
        m.conditions = &read;
        assert!(m.prepare().is_err());
        let seal = f.mover().prepare().unwrap();
        assert!(m.resume(seal).is_err());
        assert_eq!(bytes(&f.d), f.original);
        let ready = Cell::new(true);
        let power = || if ready.get() { OK } else { bad };
        let monitor = |event| {
            if matches!(event, Event::Progress { .. }) {
                ready.set(false);
            }
            Ok(())
        };
        m.conditions = &power;
        m.event = &monitor;
        assert!(m.resume(seal).is_err());
        assert_eq!(m.cursor(seal, 5).unwrap(), 1);
        f.mover().resume(seal).unwrap();
        f.check();
    }
}
#[test]
fn geometry_overflow_capacity_and_alias_guards() {
    let f = Fixture::new(4096);
    let p = f.p;
    for bad in [
        Plan { shift: 0, ..p },
        Plan {
            shift: p.chunk - 1,
            ..p
        },
        Plan {
            limit: p.limit - 1,
            ..p
        },
        Plan { root: p.boot, ..p },
        Plan {
            first: u64::MAX,
            ..p
        },
        Plan { end: u64::MAX, ..p },
        Plan { chunk: 0, ..p },
        Plan { sector: 0, ..p },
        Plan {
            shift: u64::MAX,
            ..p
        },
    ] {
        assert!(bad.count().is_err());
    }
    let mut m = f.mover();
    m.journal = &f.d;
    assert!(m.prepare().is_err());
    f.j.set_len(p.journal_bytes().unwrap() - 1).unwrap();
    assert!(f.mover().prepare().is_err());
    assert_eq!(bytes(&f.d), f.original);
}

#[test]
fn progress_accounts_for_the_short_chunk_and_a_cold_restart() {
    let f = Fixture::new(4096);
    let mut m = f.mover();
    let seal = m.prepare().unwrap();
    m.event = &|e| require(e != Event::CheckpointSynced(2), "cut");
    assert!(m.resume(seal).is_err());
    let latest = Cell::new(2 * f.p.chunk);
    let collect = |e| {
        if let Event::Progress { done, total, eta } = e {
            assert_eq!(total, f.p.end - f.p.first);
            assert_eq!(done, (latest.get() + f.p.chunk).min(total));
            if done == total {
                assert_eq!(eta, Duration::ZERO);
            }
            latest.set(done);
        }
        Ok(())
    };
    let mut restarted = f.mover();
    restarted.event = &collect;
    restarted.resume(seal).unwrap();
    assert_eq!(latest.get(), f.p.end - f.p.first);
    f.check();
}

#[test]
fn stale_checkpoints_cannot_overwrite_verified_data() {
    let f = Fixture::new(4096);
    let m = f.mover();
    let seal = m.prepare().unwrap();
    let stale = bytes(&f.j);
    m.resume(seal).unwrap();
    // A complete rollback of journal storage must fail against the mixed image.
    f.j.write_all_at(&stale, 0).unwrap();
    assert!(m.resume(seal).is_err());
    f.check();
}

#[test]
fn all_capacity_bytes_require_external_power_and_a_valid_majority() {
    for ac in [false, true] {
        for battery in (0..=u8::MAX).map(Some).chain([None]) {
            let valid = Conditions { ac, battery, ..OK }.check().is_ok();
            assert_eq!(valid, ac && battery.is_some_and(|v| v > 50 && v <= 100));
        }
    }
}
