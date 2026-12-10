// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! One run against the stub: the opened container, its journal, and whether
//! this run writes.

use std::path::PathBuf;

use crate::boot;
use crate::edit::{self, Op};
use crate::error::{Result, refuse};
use crate::journal::{self, Baseline, Journal};
use crate::stub::{self, Role, Stub};

pub struct Options {
    pub device: PathBuf,
    pub container: Option<[u8; 16]>,
    pub journal: Option<PathBuf>,
    pub isc: Option<PathBuf>,
    pub commit: bool,
}

pub struct Session {
    pub stub: Stub,
    pub journal: Journal,
    pub commit: bool,
    pub isc: Option<PathBuf>,
}

impl Session {
    /// Open the stub. A run that writes opens the device exclusively and must
    /// name the container it expects.
    pub fn open(opts: Options, writes: bool) -> Result<Self> {
        if writes && opts.container.is_none() {
            refuse!("name the container with --container-uuid");
        }
        let commit = writes && opts.commit;
        let dev = stub::open_device(&opts.device, commit)?;
        let stub = Stub::open(dev)?;
        if let Some(want) = opts.container
            && want != stub.uuid
        {
            refuse!(
                "{} holds container {}, not {}",
                opts.device.display(),
                stub::uuid_text(&stub.uuid),
                stub::uuid_text(&want)
            );
        }
        let path = opts
            .journal
            .unwrap_or_else(|| journal::default_path(&stub.uuid));
        let mut journal = Journal::load(&path, stub.uuid)?;
        if commit {
            journal.settle(&stub)?;
        } else if journal.steps.last().is_some_and(|s| s.xid.is_none()) {
            println!("journal: the last step was interrupted; a run with --commit settles it");
        }
        Ok(Self {
            stub,
            journal,
            commit,
            isc: opts.isc,
        })
    }

    /// The boot directory and enrolled object the stub boots now.
    pub fn baseline(&self) -> Result<Baseline> {
        Ok(Baseline {
            active: boot::active(&self.stub, Role::Preboot)?.unwrap_or_default(),
            enrolled: boot::enrolled(&self.stub)?
                .map(|e| e.coih)
                .unwrap_or_default(),
        })
    }

    /// Whether the stub still boots what it booted when the update began.
    pub fn baseline_unchanged(&self) -> Result<bool> {
        match &self.journal.baseline {
            Some(b) => {
                let now = self.baseline()?;
                Ok(*b == now || self.is_staged_boot(&now))
            }
            None => Ok(true),
        }
    }

    /// Whether `now` is the boot directory this update's journal says Linux
    /// personalized, with no Stage 1 enrolled in it yet: the stub's policy
    /// still names the old one.
    fn is_staged_boot(&self, now: &Baseline) -> bool {
        let dir = format!("{}/boot/{}", self.stub.vgid_text(), now.active);
        now.enrolled.is_empty()
            && !now.active.is_empty()
            && self.journal.steps.iter().any(|st| {
                st.role == Role::Preboot
                    && st.name == crate::firmware::BOOT_STEP
                    && st
                        .ops
                        .iter()
                        .any(|op| matches!(op, edit::Done::Mkdir { path } if *path == dir))
            })
    }

    /// Refuse to add to an update whose 1TR step has already run.
    pub fn check_open_update(&self) -> Result<()> {
        if !self.baseline_unchanged()? {
            refuse!(
                "the stub's boot policy changed since this update began (Finish Installation ran); \
                 finish it with `update-firmware --finalize` first"
            );
        }
        Ok(())
    }

    /// Print a step and, when committing, carry it out and journal it.
    pub fn step(&mut self, role: Role, name: &str, ops: Vec<Op>) -> Result<()> {
        edit::print_plan(role, name, &ops);
        if !self.commit {
            return Ok(());
        }
        let baseline = self.baseline()?;
        let volume = self.stub.vol(role).uuid;
        let journal = &mut self.journal;
        let (xid, _) = edit::apply(&mut self.stub, role, &ops, |done| {
            journal.begin(volume, name, role, done, &baseline)
        })?;
        self.journal.committed(xid)?;
        println!("    committed as checkpoint {xid} and read back");
        Ok(())
    }
}
