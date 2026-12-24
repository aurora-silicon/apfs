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
    pub is_image: bool,
    pub stub: Stub,
    pub journal: Journal,
    pub commit: bool,
    pub isc: Option<PathBuf>,
}

impl Session {
    /// Open the stub. A run that writes opens the device exclusively and must
    /// name the container it expects.
    pub fn open(opts: Options, writes: bool) -> Result<Self> {
        Self::open_matching(opts, writes, None)
    }

    /// On rollback the read-only plan must still match before settle()
    /// gets a chance to update an interrupted journal.
    pub fn open_matching(opts: Options, writes: bool, expected: Option<&Journal>) -> Result<Self> {
        Self::open_tracked(opts, writes, expected, None)
    }

    pub fn open_tracked(
        opts: Options,
        writes: bool,
        expected: Option<&Journal>,
        staging: Option<(&std::path::Path, &crate::upgrade_stub::UpgradeState)>,
    ) -> Result<Self> {
        Self::open_tracked_with(opts, writes, expected, staging, |_, _| Ok(()))
    }

    pub fn open_checked(
        opts: Options,
        writes: bool,
        check: impl FnOnce(&Stub, &Journal) -> Result<()>,
    ) -> Result<Self> {
        Self::open_tracked_with(opts, writes, None, None, check)
    }

    fn open_tracked_with(
        opts: Options,
        writes: bool,
        expected: Option<&Journal>,
        staging: Option<(&std::path::Path, &crate::upgrade_stub::UpgradeState)>,
        check: impl FnOnce(&Stub, &Journal) -> Result<()>,
    ) -> Result<Self> {
        if writes && opts.container.is_none() {
            refuse!("name the container with --container-uuid");
        }
        let commit = writes && opts.commit;
        let dev = stub::open_file_device(&opts.device, commit)?;
        let is_image = dev.metadata()?.is_file();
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
        check(&stub, &journal)?;
        if expected.is_some_and(|old| old != &journal) {
            refuse!("rollback journal changed after planning");
        }
        if commit {
            if let Some((path, state)) = staging {
                journal.progress = Some(crate::upgrade_stub::StageProgress::attach(
                    path, state, &journal, stub.vgid,
                )?);
            }
            journal.settle(&stub)?;
        } else if journal.steps.last().is_some_and(|s| s.xid.is_none()) {
            println!("journal: the last step was interrupted. Keep the journal for recovery.");
        }
        Ok(Self {
            is_image,
            stub,
            journal,
            commit,
            isc: opts.isc,
        })
    }

    /// The boot directory and enrolled object the stub boots now.
    pub fn baseline(&self) -> Result<Baseline> {
        let vgid = self.stub.vgid_text();
        let active = boot::active(&self.stub, Role::Preboot)?;
        let policy_coih = self
            .isc
            .as_deref()
            .and_then(|isc| boot::boot_policy_coih(isc, &vgid, active.as_deref()));
        Ok(Baseline {
            active: active.unwrap_or_default(),
            enrolled: boot::enrolled_for(&self.stub, policy_coih.as_deref())?
                .map(|e| e.coih)
                .unwrap_or_default(),
        })
    }

    /// Whether the stub still boots what it booted when the update began.
    ///
    /// When Linux itself staged and activated a personalized boot directory
    /// (`firmware-boot`), an empty enrolled Stage 1 in that directory is not
    /// enough to prove the startup policy is unchanged: an interrupted 1TR
    /// Recovery visit may already have created a replacement LocalPolicy naming
    /// the staged directory before enrolling Stage 1. In that case we verify
    /// that every live LocalPolicy in `iSCPreboot` still matches the journal's
    /// pre-update baseline.
    pub fn baseline_unchanged(&self) -> Result<bool> {
        let reset = self.journal.progress.as_ref().is_some_and(|p| p.cancelling_reset());
        self.check_baseline(reset)
    }

    pub fn baseline_after_reset(&self) -> Result<bool> {
        self.check_baseline(true)
    }

    fn check_baseline(&self, reset: bool) -> Result<bool> {
        let Some(b) = &self.journal.baseline else {
            return Ok(true);
        };
        let now = self.baseline()?;
        if *b == now {
            return Ok(true);
        }
        if !self.staged_in(&now, reset) {
            return Ok(false);
        }
        let Some(isc) = &self.isc else {
            refuse!(
                "cannot verify whether LocalPolicy still names the pre-update firmware \
                 for a staged personalized boot directory: pass --isc <iSCPreboot partition>"
            );
        };
        self.policy_matches_baseline(isc, b)
    }

    /// Whether the current active boot directory is a Linux-staged personalized
    /// boot directory from this update's journal (different from baseline).
    pub fn is_staged_boot_now(&self) -> Result<bool> {
        let Some(b) = &self.journal.baseline else {
            return Ok(false);
        };
        let now = self.baseline()?;
        Ok(*b != now && self.is_staged_boot(&now))
    }

    /// Whether `now` is the boot directory this update's journal says Linux
    /// personalized, with no Stage 1 enrolled in it yet.
    fn is_staged_boot(&self, now: &Baseline) -> bool {
        self.staged_in(now, false)
    }

    fn staged_in(&self, now: &Baseline, reset: bool) -> bool {
        let dir = format!("{}/boot/{}", self.stub.vgid_text(), now.active);
        now.enrolled.is_empty()
            && !now.active.is_empty()
            && self.journal.steps.iter().any(|st| {
                st.role == Role::Preboot
                    && (st.name == crate::firmware::BOOT_STEP
                        || (reset && st.name == "restitch-boot" && st.xid.is_some()))
                    && st
                        .ops
                        .iter()
                        .any(|op| matches!(op, edit::Done::Mkdir { path } if *path == dir))
            })
    }

    /// Verify that the live LocalPolicy in `isc` for this volume group still
    /// matches `b` (pre-update `active` and, when present, `enrolled`), and
    /// that no replacement or extra generation policy names another boot dir.
    fn policy_matches_baseline(&self, isc: &std::path::Path, b: &Baseline) -> Result<bool> {
        let vgid = self.stub.vgid_text();
        let Some(all) = boot::all_policies_opt(isc, &vgid)? else {
            if boot::has_retired_policy(isc, &vgid)? {
                refuse!(
                    "LocalPolicy for {vgid} is currently set aside; \
                     run `policy-restore --commit` before rolling back"
                );
            }
            return Ok(false);
        };
        let boots_ok = !all.boots.is_empty()
            && all.boots.iter().all(|(_, m)| {
                boot::policy_hash(m, "nsih").as_deref() == Some(b.active.as_str())
                    && (b.enrolled.is_empty()
                        || boot::policy_hash(m, "coih").as_deref() == Some(b.enrolled.as_str()))
            });
        let recs_ok = !all.recoveries.is_empty()
            && all
                .recoveries
                .iter()
                .all(|(_, m)| boot::policy_hash(m, "nsih").as_deref() == Some(b.active.as_str()));
        Ok(boots_ok && recs_ok)
    }

    /// Replacement policies can be present before enrollment completes.
    pub fn check_open_update(&self) -> Result<()> {
        if !self.baseline_unchanged()? {
            let markers = crate::system::SystemState::read(&self.stub)?.markers();
            let enrolled = boot::enrolled(&self.stub)?.is_some();
            refuse!(
                "the stub's boot policy changed since this update began. {}",
                crate::inspect::changed_baseline_hint(markers, enrolled)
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
