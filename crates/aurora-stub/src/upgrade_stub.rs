// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! `aurora-stub upgrade-stub`: one-command in-place macOS stub firmware +
//! Stage 1 upgrade from Linux.
//!
//! Combines the proven pieces into one crash-safe, transactionally verified
//! state machine:
//! 1. **Preflight (read-only)**: SoC/board detection, system-firmware floor,
//!    data-driven schema v1 qualification gate (`qualify.rs`), AC power check,
//!    verified Stage 1 release resolution + anti-downgrade check
//!    (`stage1_release.rs`), container space / grow check, read-only owner
//!    record check, dirty-state & repeat-upgrade guard (refuses pre-existing
//!    `LocalPolicy.before-upgrade`), and verified fallback group check.
//! 2. **Verified backups**: streaming SHA-256 backups of `iSCPreboot`, the stub
//!    container, and (when `--disk` is given) the GPT header/table, verified on
//!    read-back with a JSON manifest.
//! 3. **In-place container growth (optional `--grow-stub`)**: grows the stub
//!    container in place (preserving partition number, PARTUUID, container UUID,
//!    and volume group UUID) via `apfuse_fs::manage::resize_container`.
//! 4. **Unified staging without cross-wiring**: stages personalized firmware
//!    (keeping every prior Recovery generation linked to its own BaseSystem)
//!    AND the verified replacement Stage 1 (`boot.bin` + optional `step2.sh`)
//!    in journaled transactions, then arms Finish Installation and verifies
//!    read-back before touching `iSCPreboot`.
//! 5. **One-trip policy transition (default)**:
//!    - Temporarily swaps the NVRAM default startup volume to a verified
//!      complete fallback group if the target stub is currently the default.
//!    - Retires the entire target `<vgid>/LocalPolicy` directory to
//!      `LocalPolicy.before-upgrade` (bringing the group into the proven
//!      no-live-policy state).
//!    - Prompts the Mac owner password once in memory (never written to disk,
//!      logs, or environment) and runs `policy::run(..., Phase::Commit)` through
//!      the Secure Enclave to commit paired Full main and Recovery policies and
//!      re-sign all sibling groups (preserving their `fuos.im4m`).
//!    - Fail-closed on ambiguous/post-commit verification failure: forbids
//!      reboot and permanently refuses blind pre-commit rollback.
//!    - Restores the target default (or keeps the fallback with
//!      `--fallback-default`) and prints the single hold-power user visit.
//!    - `--two-trip` keeps the proven two-visit Recovery fallback when SEP
//!      commit is skipped.
//! 6. **Companion modes**: `--status`, `--rollback` (strictly pre-commit only),
//!    `--verify` (read-only post-boot check), and `--finalize` (post-boot verify
//!    + cleanup `.prev-*` + close journal).

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use apfuse_fs::{Container, FileDevice};

use crate::boot;
use crate::error::{Error, Result, refuse};
use crate::firmware::{self, Mode as FwMode, Personalize, StagedBootObject};
use crate::hash::{Sha256, hex, sha256};
use crate::iscp::{Isc, Part};
use crate::json::{self, Value};
use crate::m1n1::{self, Format};
use crate::owner::{self, SecretBytes};
use crate::policy::{self, Enclave, PolicyKind};
use crate::qualify::{self, DEFAULT_TARGET_FIRMWARE, QualificationTable};
use crate::session::{Options, Session};
use crate::stage1;
use crate::stage1_release::{self, Stage1Spec};
use crate::stub::{self, Role, Stub, parse_uuid, uuid_text};
use crate::system::{Markers, SystemState};

const STATE_SCHEMA_VERSION: u64 = 1;
const RECORD_HINT: &str = "Keep the upgrade record and journal. Use the helper that started \
    this upgrade or a compatible newer version to check --status. Do not restart the upgrade \
    or retry a write.";
/// In-place grow target for the stub container: 5722 MiB is 5,999,951,872
/// bytes, the 6 GB stub aurora-installer creates for macOS 26 and later, so
/// fresh installs and upgraded stubs end up the same size and a fresh stub is
/// never grown. A 27.2 stub uses about 1.9 GB and an upgrade peaks near
/// 2.85 GB with both Recovery generations staged. Larger stubs are never shrunk.
pub(crate) const DEFAULT_GROW_TARGET_MB: u64 = 5722;
const BACKUP_CHUNK: usize = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Upgrade,
    Status,
    Rollback,
    Verify,
    Finalize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PolicyMode {
    /// Re-enroll Stage 1 without changing firmware or retiring a policy.
    Stage1Only,
    /// Full-Security (`mode = 1`) paired recovery (`0x52`) + main (`0x4E`)
    /// LocalPolicy commit from Linux using a `snuf`-bound personalized IM4M
    /// with pre-commit `boot/<nsih>` restitch inside the tracked staging journal.
    FullMainAndRecovery,
    /// Legacy one-trip: retire old target policy + Linux SEP recovery-policy
    /// commit (mode 2 Reduced) -> ONE Recovery visit (main policy left to iBoot/Recovery).
    OneTrip,
    /// Fallback: retire old target policy without SEP commit -> TWO Recovery
    /// trips (Startup Disk policy creation, then paired 1TR Stage 1 enroll).
    TwoTrip,
}

impl PolicyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FullMainAndRecovery => "full-main-and-recovery",
            Self::Stage1Only => "stage1-only",
            Self::OneTrip => "one-trip",
            Self::TwoTrip => "two-trip",
        }
    }

    pub fn uses_sep(self) -> bool {
        matches!(self, Self::FullMainAndRecovery | Self::OneTrip)
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "full-main-and-recovery" => Ok(Self::FullMainAndRecovery),
            "stage1-only" => Ok(Self::Stage1Only),
            "one-trip" => Ok(Self::OneTrip),
            "two-trip" => Ok(Self::TwoTrip),
            other => refuse!("invalid upgrade state policy_mode {other:?}. {RECORD_HINT}"),
        }
    }
}

fn policy_kind_str(kind: PolicyKind) -> &'static str {
    match kind {
        PolicyKind::RecoveryOnly => "recovery-only",
        PolicyKind::FullMainAndRecovery => "full-main-and-recovery",
    }
}

fn parse_policy_kind(s: &str) -> Result<PolicyKind> {
    match s {
        "recovery-only" => Ok(PolicyKind::RecoveryOnly),
        "full-main-and-recovery" => Ok(PolicyKind::FullMainAndRecovery),
        other => refuse!("invalid upgrade state policy_kind {other:?}. {RECORD_HINT}"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Preflight,
    BackedUp,
    Staged,
    DefaultSwapped,
    PolicyRetired,
    /// The boot file writer failed before any policy write. The proposal
    /// was reset. Only a separate, checked cancellation may use this record.
    PolicyReset,
    /// Persisted and synced immediately BEFORE sending the SEP nonce commit.
    /// A crash here is treated as ambiguous and refuses blind rollback.
    PolicyCommitSent,
    PolicyCommitted,
    /// Commit outcome unknown or post-commit verification failed: NEVER reboot
    /// and NEVER blindly restore pre-commit iSCPreboot policies.
    PolicyCommitAmbiguous,
    ReadyForRecovery,
    Closing,
    Finalized,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preflight => "preflight",
            Self::BackedUp => "backed-up",
            Self::Staged => "staged",
            Self::DefaultSwapped => "default-swapped",
            Self::PolicyRetired => "policy-retired",
            Self::PolicyReset => "policy-reset",
            Self::PolicyCommitSent => "policy-commit-sent",
            Self::PolicyCommitted => "policy-committed",
            Self::PolicyCommitAmbiguous => "policy-commit-ambiguous",
            Self::ReadyForRecovery => "ready-for-recovery",
            Self::Closing => "closing",
            Self::Finalized => "finalized",
        }
    }

    fn parse(s: &str) -> Result<Self> {
        match s {
            "preflight" => Ok(Self::Preflight),
            "backed-up" => Ok(Self::BackedUp),
            "staged" => Ok(Self::Staged),
            "default-swapped" => Ok(Self::DefaultSwapped),
            "policy-retired" => Ok(Self::PolicyRetired),
            "policy-reset" => Ok(Self::PolicyReset),
            "policy-commit-sent" => Ok(Self::PolicyCommitSent),
            "policy-committed" => Ok(Self::PolicyCommitted),
            "policy-commit-ambiguous" => Ok(Self::PolicyCommitAmbiguous),
            "ready-for-recovery" => Ok(Self::ReadyForRecovery),
            "closing" => Ok(Self::Closing),
            "finalized" => Ok(Self::Finalized),
            other => refuse!("unknown upgrade state phase {other:?}. {RECORD_HINT}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpgradeState {
    pub schema_version: u64,
    pub container_uuid: String,
    pub vgid: String,
    pub stub_name: String,
    pub target_firmware: String,
    pub policy_mode: PolicyMode,
    /// Distinguishes a Full-Security main+recovery pair from a legacy
    /// Recovery-only commit in persisted state and `--status` output, including
    /// when a run is interrupted before completion.
    pub policy_kind: Option<PolicyKind>,
    pub boot_restitched: bool,
    pub proposed_lpnh_sha256: Option<String>,
    pub phase: Phase,
    pub dev_allow_unqualified: bool,
    pub backup_dir: Option<String>,
    pub switched_default: bool,
    pub original_boot_volume_raw: Option<String>,
    pub handoff_boot_volume_raw: Option<String>,
    pub fallback_vgid: Option<String>,
    pub fallback_name: Option<String>,
    pub retired_policy: bool,
    pub policy_commit_sent: bool,
    pub policy_committed: bool,
    pub policy_commit_ambiguous: bool,
    pub input_stage1_sha256: Option<String>,
    pub staged_stage1_sha256: Option<String>,
    pub staged_stage1_version: Option<String>,
    pub auto_finalize: bool,
    pub source_sha256: Option<String>,
    pub staged_journal_sha256: Option<String>,
    pub closed_journal_sha256: Option<String>,
    pub rollback_prefixes: Vec<String>,
    pub staging_before: Option<String>,
    pub staging_after: Option<String>,
}

impl UpgradeState {
    pub fn default_path(container: &[u8; 16]) -> PathBuf {
        PathBuf::from(format!(
            "/var/lib/aurora-stub/{}.upgrade-state.json",
            uuid_text(container)
        ))
    }

    /// Whether rolling back this state is safe. Once a SEP nonce commit has
    /// been sent, completed, or left ambiguous, blind pre-commit rollback is
    /// permanently forbidden.
    pub fn rollback_permitted(&self) -> bool {
        !self.policy_commit_sent
            && !self.policy_committed
            && !self.policy_commit_ambiguous
            && !matches!(
                self.phase,
                Phase::PolicyCommitSent
                    | Phase::PolicyCommitted
                    | Phase::PolicyCommitAmbiguous
                    | Phase::Closing
                    | Phase::Finalized
            )
    }

    pub fn load(
        path: &Path,
        expected_container: &[u8; 16],
        expected_vgid: &[u8; 16],
    ) -> Result<Option<Self>> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let doc = json::parse(&text)?;
        let Some(ver) = doc.get("schema_version").and_then(Value::as_u64) else {
            refuse!("upgrade state {} missing schema_version", path.display());
        };
        if ver != STATE_SCHEMA_VERSION {
            refuse!(
                "upgrade state {} has unsupported schema_version {ver}. {RECORD_HINT}",
                path.display()
            );
        }
        let req = |k: &str| -> Result<String> {
            doc.str_field(k).map(str::to_string).ok_or_else(|| {
                Error::Refused(format!(
                    "upgrade state {} missing string field {k:?}",
                    path.display()
                ))
            })
        };
        let req_bool = |k: &str| -> Result<bool> {
            doc.get(k).and_then(Value::as_bool).ok_or_else(|| {
                Error::Refused(format!(
                    "upgrade state {} missing boolean field {k:?}",
                    path.display()
                ))
            })
        };
        let opt_str = |k: &str| -> Result<Option<String>> {
            match doc.get(k) {
                None | Some(Value::Null) => Ok(None),
                Some(Value::Str(s)) => Ok(Some(s.clone())),
                _ => refuse!("upgrade state {} field {k:?} must be string or null", path.display()),
            }
        };
        let container_uuid = req("container_uuid")?;
        if parse_uuid(&container_uuid) != Some(*expected_container) {
            refuse!(
                "upgrade state {} belongs to container {container_uuid}, not {}",
                path.display(),
                uuid_text(expected_container)
            );
        }
        let vgid = req("vgid")?;
        if parse_uuid(&vgid) != Some(*expected_vgid) {
            refuse!(
                "upgrade state {} belongs to volume group {vgid}, not {}",
                path.display(),
                uuid_text(expected_vgid)
            );
        }
        let policy_mode = PolicyMode::parse(&req("policy_mode")?)?;
        let policy_commit_sent = req_bool("policy_commit_sent")?;
        let policy_committed = req_bool("policy_committed")?;
        let policy_commit_ambiguous = req_bool("policy_commit_ambiguous")?;
        let policy_kind = match opt_str("policy_kind")? {
            Some(s) => Some(parse_policy_kind(&s)?),
            None => match policy_mode {
                PolicyMode::FullMainAndRecovery
                    if policy_commit_sent || policy_committed || policy_commit_ambiguous =>
                {
                    Some(PolicyKind::FullMainAndRecovery)
                }
                PolicyMode::OneTrip
                    if policy_commit_sent || policy_committed || policy_commit_ambiguous =>
                {
                    Some(PolicyKind::RecoveryOnly)
                }
                _ => None,
            },
        };
        let boot_restitched = match doc.get("boot_restitched") {
            None | Some(Value::Null) => false,
            Some(Value::Bool(b)) => *b,
            _ => refuse!(
                "upgrade state {} field \"boot_restitched\" must be boolean",
                path.display()
            ),
        };
        Ok(Some(Self {
            schema_version: ver,
            container_uuid,
            vgid,
            stub_name: req("stub_name")?,
            target_firmware: req("target_firmware")?,
            policy_mode,
            policy_kind,
            boot_restitched,
            proposed_lpnh_sha256: opt_str("proposed_lpnh_sha256")?,
            phase: Phase::parse(&req("phase")?)?,
            dev_allow_unqualified: req_bool("dev_allow_unqualified")?,
            backup_dir: opt_str("backup_dir")?,
            switched_default: req_bool("switched_default")?,
            original_boot_volume_raw: opt_str("original_boot_volume_raw")?,
            handoff_boot_volume_raw: opt_str("handoff_boot_volume_raw")?,
            fallback_vgid: opt_str("fallback_vgid")?,
            fallback_name: opt_str("fallback_name")?,
            retired_policy: req_bool("retired_policy")?,
            policy_commit_sent,
            policy_committed,
            policy_commit_ambiguous,
            input_stage1_sha256: opt_str("input_stage1_sha256")?,
            staged_stage1_sha256: opt_str("staged_stage1_sha256")?,
            staged_stage1_version: opt_str("staged_stage1_version")?,
            auto_finalize: doc.get("auto_finalize").is_some() && req_bool("auto_finalize")?,
            source_sha256: opt_str("source_sha256")?,
            staged_journal_sha256: opt_str("staged_journal_sha256")?,
            closed_journal_sha256: opt_str("closed_journal_sha256")?,
            staging_before: opt_str("staging_before")?,
            staging_after: opt_str("staging_after")?,
            rollback_prefixes: match doc.get("rollback_prefixes") {
                None => Vec::new(),
                Some(Value::Array(values)) => values.iter().map(|v| {
                    v.as_str().map(str::to_owned).ok_or_else(|| {
                        Error::Refused("invalid rollback digest".into())
                    })
                }).collect::<Result<_>>()?,
                _ => refuse!("invalid rollback digests"),
            },
        }))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let mut map = BTreeMap::new();
        map.insert("schema_version".into(), Value::Int(self.schema_version as i64));
        map.insert("container_uuid".into(), Value::Str(self.container_uuid.clone()));
        map.insert("vgid".into(), Value::Str(self.vgid.clone()));
        map.insert("stub_name".into(), Value::Str(self.stub_name.clone()));
        map.insert("target_firmware".into(), Value::Str(self.target_firmware.clone()));
        map.insert("policy_mode".into(), Value::Str(self.policy_mode.as_str().into()));
        map.insert(
            "policy_kind".into(),
            match self.policy_kind {
                Some(k) => Value::Str(policy_kind_str(k).into()),
                None => Value::Null,
            },
        );
        if self.auto_finalize {
            map.insert("auto_finalize".into(), Value::Bool(true));
        }
        map.insert("boot_restitched".into(), Value::Bool(self.boot_restitched));
        map.insert(
            "proposed_lpnh_sha256".into(),
            opt_val(&self.proposed_lpnh_sha256),
        );
        map.insert("phase".into(), Value::Str(self.phase.as_str().into()));
        map.insert("dev_allow_unqualified".into(), Value::Bool(self.dev_allow_unqualified));
        map.insert("backup_dir".into(), opt_val(&self.backup_dir));
        map.insert("switched_default".into(), Value::Bool(self.switched_default));
        map.insert(
            "original_boot_volume_raw".into(),
            opt_val(&self.original_boot_volume_raw),
        );
        map.insert("fallback_vgid".into(), opt_val(&self.fallback_vgid));
        map.insert("fallback_name".into(), opt_val(&self.fallback_name));
        map.insert("retired_policy".into(), Value::Bool(self.retired_policy));
        map.insert("policy_commit_sent".into(), Value::Bool(self.policy_commit_sent));
        map.insert("policy_committed".into(), Value::Bool(self.policy_committed));
        map.insert(
            "policy_commit_ambiguous".into(),
            Value::Bool(self.policy_commit_ambiguous),
        );
        if self.input_stage1_sha256.is_some() {
            map.insert("input_stage1_sha256".into(), opt_val(&self.input_stage1_sha256));
        }
        map.insert(
            "staged_stage1_sha256".into(),
            opt_val(&self.staged_stage1_sha256),
        );
        map.insert(
            "staged_stage1_version".into(),
            opt_val(&self.staged_stage1_version),
        );
        if self.handoff_boot_volume_raw.is_some() {
            map.insert("handoff_boot_volume_raw".into(), opt_val(&self.handoff_boot_volume_raw));
        }
        map.insert("source_sha256".into(), opt_val(&self.source_sha256));
        map.insert(
            "staged_journal_sha256".into(),
            opt_val(&self.staged_journal_sha256),
        );
        map.insert(
            "rollback_prefixes".into(),
            Value::Array(self.rollback_prefixes.iter().cloned().map(Value::Str).collect()),
        );
        map.insert("staging_before".into(), opt_val(&self.staging_before));
        map.insert("staging_after".into(), opt_val(&self.staging_after));
        map.insert("closed_journal_sha256".into(), opt_val(&self.closed_journal_sha256));
        let text = Value::Object(map).to_pretty_string();
        atomic_write(path, text.as_bytes())
    }
}

/// Staging has no final journal hash yet. Persist the two possible
/// outcomes of the next atomic journal replacement before publishing it.
/// A later operation using the standard journal path has neither digest.
#[derive(Debug, PartialEq, Eq)]
pub struct StageProgress {
    path: PathBuf,
    state: UpgradeState,
    published: Option<String>,
    container: [u8; 16],
    group: [u8; 16],
}

impl StageProgress {
    fn digest(path: &Path) -> Result<Option<String>> {
        match fs::read(path) {
            Ok(bytes) => Ok(Some(hex(&sha256(&bytes)))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    fn check(state: &UpgradeState, journal: &crate::journal::Journal) -> Result<Option<String>> {
        let digest = Self::digest(journal.path())?;
        let parsed = (!journal.is_empty()).then(|| {
            hex(&sha256(journal.encode_prefix(journal.steps.len()).as_bytes()))
        });
        if state.phase != Phase::BackedUp || !state.rollback_permitted()
            || state.retired_policy || state.staged_journal_sha256.is_some()
            || digest != parsed
            || (digest != state.staging_before && digest != state.staging_after)
        {
            refuse!("cannot identify the interrupted staging journal, keep the upgrade records");
        }
        Ok(digest)
    }

    // Only the Full policy hook may continue the exact, sealed staging
    // journal. It must never settle a pending step on this first open.
    fn start_restitch(
        state: &UpgradeState,
        journal: &crate::journal::Journal,
    ) -> Result<Option<String>> {
        if state.phase != Phase::PolicyRetired
            || state.policy_mode != PolicyMode::FullMainAndRecovery
            || state.policy_kind != Some(PolicyKind::FullMainAndRecovery)
            || !state.retired_policy
            || !state.rollback_permitted()
            || state.boot_restitched
            || state.proposed_lpnh_sha256.is_some()
            || state.staging_before.is_some()
            || state.staging_after.is_some()
            || state.closed_journal_sha256.is_some()
            || state.source_sha256.is_none()
            || !journal.steps.last().is_some_and(|s| s.name == "arm-finish" && s.role == Role::System)
        {
            refuse!("cannot start the policy update from this upgrade record, keep the fallback selected");
        }
        check_upgrade_journal(state, journal)?;
        Ok(state.staged_journal_sha256.clone())
    }

    // Capture the last state issued by this writer, never a replacement
    // read from disk. A failed rename may leave either exact journal.
    // `saved` is the record expected on disk: this writer's own, or the
    // commit intent built from it once the hook has finished.
    fn record_reset(&self, path: &Path, saved: &UpgradeState) -> Result<()> {
        let mut next = self.state.clone();
        if next.phase != Phase::PolicyRetired || !next.retired_policy {
            refuse!("cannot identify the interrupted policy update");
        }
        next.phase = Phase::PolicyReset;
        let journal = crate::journal::Journal::load(path, self.container)?;
        Self::check_reset(&next, &journal)?;
        if UpgradeState::load(&self.path, &self.container, &self.group)?.as_ref() != Some(saved) {
            refuse!("upgrade record changed while resetting the proposal");
        }
        next.save(&self.path)
    }

    fn check_reset(st: &UpgradeState, j: &crate::journal::Journal) -> Result<Option<String>> {
        let digest = Self::digest(j.path())?;
        let parsed = (!j.is_empty()).then(|| hex(&sha256(j.encode_prefix(j.steps.len()).as_bytes())));
        if st.phase != Phase::PolicyReset || !st.rollback_permitted()
            || st.policy_mode != PolicyMode::FullMainAndRecovery
            || st.policy_kind != Some(PolicyKind::FullMainAndRecovery)
            || st.boot_restitched || st.proposed_lpnh_sha256.is_some()
            || st.closed_journal_sha256.is_some() || st.source_sha256.is_none()
            || st.staged_journal_sha256.is_none()
            || digest != parsed || (digest != st.staging_before && digest != st.staging_after)
        {
            refuse!("cannot confirm the interrupted boot file update, keep the fallback selected");
        }
        if st.retired_policy {
            let count = st.rollback_prefixes.len() + 1;
            if j.steps.len() < count || j.baseline.is_none()
                || j.steps[count - 1].name != "arm-finish" || j.steps[count - 1].role != Role::System
                || st.staged_journal_sha256 != Some(hex(&sha256(j.encode_prefix(count).as_bytes())))
            {
                refuse!("cannot confirm the original staging journal before policy restoration");
            }
        }
        Ok(digest)
    }

    pub fn cancelling_reset(&self) -> bool {
        self.state.phase == Phase::PolicyReset
    }

    pub fn attach(
        path: &Path,
        state: &UpgradeState,
        journal: &crate::journal::Journal,
        group: [u8; 16],
    ) -> Result<Self> {
        let guard = Self {
            path: path.to_owned(),
            state: state.clone(),
            published: if state.phase == Phase::PolicyReset {
                Self::check_reset(state, journal)?
            } else if state.phase == Phase::PolicyRetired {
                Self::start_restitch(state, journal)?
            } else {
                Self::check(state, journal)?
            },
            container: journal.container,
            group,
        };
        guard.verify(journal.path())?;
        Ok(guard)
    }

    fn verify(&self, journal: &Path) -> Result<()> {
        if UpgradeState::load(&self.path, &self.container, &self.group)?.as_ref() != Some(&self.state)
            || Self::digest(journal)? != self.published
        {
            refuse!("staging state or journal changed, keep the upgrade records");
        }
        Ok(())
    }

    pub fn before_publish(&mut self, journal: &Path, bytes: Option<&[u8]>) -> Result<()> {
        self.verify(journal)?;
        let mut next = self.state.clone();
        next.staging_before = self.published.clone();
        next.staging_after = bytes.map(|data| hex(&sha256(data)));
        next.save(&self.path)?;
        self.published = next.staging_after.clone();
        self.state = next;
        Ok(())
    }
}

fn opt_val(s: &Option<String>) -> Value {
    match s {
        Some(v) => Value::Str(v.clone()),
        None => Value::Null,
    }
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    if let Some(dir) = path.parent()
        && !dir.as_os_str().is_empty()
    {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

/// Abstraction over NVRAM / `aurora-bless` startup default control so the full
/// default-swap, policy-retire, commit, and rollback state machine can be
/// exercised offline without touching host NVRAM.
pub trait StartupControl {
    fn read_boot_volume_raw(&self) -> Result<String>;
    fn verify_picker(&self, name: &str) -> Result<()>;
    fn check_name(&self, name: &str) -> Result<()>;
    fn current_default(&self) -> Result<[u8; 16]> {
        let raw = self.read_boot_volume_raw()?;
        boot::startup_group(&raw).ok_or_else(|| {
            Error::Refused("cannot parse system:boot-volume from NVRAM".into())
        })
    }
    fn set_default_by_name(&mut self, name: &str) -> Result<[u8; 16]>;
    fn restore_boot_volume_raw(&mut self, raw: &str) -> Result<()>;
}

fn check_picker(list: &str, name: &str, selected: bool) -> Result<()> {
    if name.is_empty() || name.trim() != name || name.chars().any(char::is_control)
        || name.starts_with('-') || name.bytes().all(|c| c.is_ascii_digit())
    {
        refuse!("invalid startup volume name");
    }
    let mut matching = 0;
    let mut stars = 0;
    let mut correct = false;
    for line in list.lines() {
        let (star, rest) = match line.as_bytes().first() {
            Some(b'*') => (true, &line[1..]),
            Some(b' ') => (false, &line[1..]),
            _ => refuse!("unexpected aurora-bless volume listing"),
        };
        let Some((index, label)) = rest.split_once(") ") else {
            refuse!("unexpected aurora-bless volume listing");
        };
        if index.parse::<usize>().ok().is_none_or(|n| n == 0) || label.is_empty() {
            refuse!("unexpected aurora-bless volume entry");
        }
        stars += usize::from(star);
        if label.to_lowercase() == name.to_lowercase() {
            matching += 1;
            correct = label == name && (!selected || star);
        }
    }
    if matching != 1 || !correct || stars != 1 {
        refuse!("cannot confirm a unique startup entry for {name:?}");
    }
    Ok(())
}

fn bless_read(option: &str) -> Result<String> {
    let out = Command::new("aurora-bless").arg(option).output()?;
    if !out.status.success() {
        refuse!("aurora-bless {option} failed");
    }
    String::from_utf8(out.stdout).map_err(|_| Error::Verify("invalid startup volume output".into()))
}

// Never signal readiness until all three observations identify the target.
// When the stub started out as the default, restore its exact NVRAM tuple.
fn select_for_recovery<S: StartupControl>(
    startup: &mut S,
    st: &mut UpgradeState,
) -> Result<()> {
    let target = parse_uuid(&st.vgid).ok_or_else(|| Error::Refused("invalid target group".into()))?;
    let changed = check_selection(st, startup)?;
    let Some(saved) = st.original_boot_volume_raw.as_deref() else {
        refuse!("missing original startup selection");
    };
    if boot::startup_group(saved) == Some(target) {
        if changed {
            startup.restore_boot_volume_raw(saved)?;
        }
    } else {
        if changed || startup.set_default_by_name(&st.stub_name)? != target {
            refuse!("startup volume did not resolve to the upgrade target");
        }
    }
    let raw = startup.read_boot_volume_raw()?;
    if boot::startup_group(&raw) != Some(target) {
        refuse!("startup readback does not name the upgrade target");
    }
    startup.verify_picker(&st.stub_name)?;
    st.switched_default = !saved.eq_ignore_ascii_case(&raw);
    st.handoff_boot_volume_raw = Some(raw);
    Ok(())
}

// Idempotent across a stop after restoration but before journal cleanup.
// A later user selection takes precedence over the saved upgrade intent.
fn restore_after_recovery<S: StartupControl>(startup: &mut S, st: &UpgradeState) -> Result<()> {
    let Some(handoff) = &st.handoff_boot_volume_raw else {
        return Ok(()); // older records never authorized post-boot NVRAM writes
    };
    let Some(original) = &st.original_boot_volume_raw else {
        refuse!("no saved startup volume for the Recovery handoff");
    };
    if boot::startup_group(original).is_none() || boot::startup_group(handoff).is_none()
        || boot::startup_group(handoff) != parse_uuid(&st.vgid)
    {
        refuse!("invalid startup volume in upgrade state");
    }
    let now = startup.read_boot_volume_raw()?;
    if now.eq_ignore_ascii_case(original) {
        return Ok(());
    }
    if !now.eq_ignore_ascii_case(handoff) {
        refuse!("startup selection changed since staging. Keeping the current default and backups");
    }
    startup.restore_boot_volume_raw(original)?;
    if !startup.read_boot_volume_raw()?.eq_ignore_ascii_case(original) {
        refuse!("startup restoration did not persist. Keep the upgrade records");
    }
    Ok(())
}

/// Real Linux host implementation backed by `aurora-nvram` and `aurora-bless`.
pub struct SystemStartupControl;

impl StartupControl for SystemStartupControl {
    fn check_name(&self, name: &str) -> Result<()> {
        check_picker(&bless_read("--list-volumes")?, name, false)
    }

    fn verify_picker(&self, name: &str) -> Result<()> {
        if bless_read("--get-boot")?.trim_end_matches(['\r', '\n']) != name {
            refuse!("aurora-bless --get-boot disagrees with the target name");
        }
        check_picker(&bless_read("--list-volumes")?, name, true)
    }

    fn read_boot_volume_raw(&self) -> Result<String> {
        let out = Command::new("aurora-nvram")
            .args(["read", "system:boot-volume"])
            .output()?;
        if !out.status.success() {
            refuse!("aurora-nvram read system:boot-volume failed");
        }
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if raw.is_empty() {
            refuse!("aurora-nvram returned an empty system:boot-volume");
        }
        Ok(raw)
    }

    fn set_default_by_name(&mut self, name: &str) -> Result<[u8; 16]> {
        let status = Command::new("aurora-bless")
            .args(["--set-boot", name, "-y"])
            .status()?;
        if !status.success() {
            refuse!("aurora-bless --set-boot {name:?} failed");
        }
        self.current_default()
    }

    fn restore_boot_volume_raw(&mut self, raw: &str) -> Result<()> {
        let val = raw.strip_prefix("system:boot-volume=").unwrap_or(raw);
        let status = Command::new("aurora-nvram")
            .args(["write", &format!("system:boot-volume={val}")])
            .status()?;
        if !status.success() {
            refuse!("aurora-nvram write system:boot-volume failed");
        }
        let readback = self.read_boot_volume_raw()?;
        let rb_val = readback
            .strip_prefix("system:boot-volume=")
            .unwrap_or(&readback);
        if !rb_val.eq_ignore_ascii_case(val) {
            return Err(Error::Verify(
                "system:boot-volume read back different after restore".into(),
            ));
        }
        Ok(())
    }
}

/// Complete CLI arguments for `aurora-stub upgrade-stub`.
pub struct Args {
    pub action: Action,
    pub device: PathBuf,
    pub container: Option<[u8; 16]>,
    pub isc: PathBuf,
    pub journal: Option<PathBuf>,
    pub state_path: Option<PathBuf>,
    pub commit: bool,
    pub interactive: bool,
    pub peers: Option<Vec<PathBuf>>,
    pub selection: Option<crate::upgrade_host::Selection>,
    pub automatic_handoff: Option<UpgradeState>,

    // Target firmware & qualification
    pub firmware: String,
    pub ipsw: Option<String>,
    pub basesystem: Option<PathBuf>,
    pub apticket: Option<PathBuf>,
    pub tss_url: Option<String>,
    pub tss_cacert: Option<PathBuf>,
    pub qualified_data: Option<PathBuf>,
    pub dev_allow_unqualified: bool,
    pub soc: Option<String>,
    pub board: Option<String>,

    // Stage 1 Aura release input
    pub aura_version: Option<String>,
    pub custom: bool,
    pub allow_downgrade: bool,
    pub stage1: Option<String>,
    pub stage1_format: Option<Format>,
    pub stage1_sha256: Option<String>,
    pub stage1_manifest: Option<PathBuf>,
    pub step2: Option<PathBuf>,
    pub launcher_files: Vec<PathBuf>,
    pub esp: Option<PathBuf>,
    pub stage2_bin: Option<PathBuf>,

    // Owner & one-trip SEP policy
    pub policy_mode: PolicyMode,
    pub owner_container: Option<PathBuf>,
    pub owner_mount: Option<PathBuf>,
    pub owner: Option<[u8; 16]>,
    pub owner_volume_group: Option<[u8; 16]>,
    pub allow_stub_owner: bool,
    pub uid: u32,
    pub password_fd: Option<i32>,
    pub fallback: Option<String>,
    pub fallback_default: bool,
    pub from_this_stub: bool,

    // Backups, growth & power
    pub backup_dir: Option<PathBuf>,
    pub disk: Option<PathBuf>,
    pub grow_stub: bool,
    pub grow_target_mb: u64,
    pub skip_power_check: bool,
    pub poweroff: bool,
    /// Test-only knob to avoid repeatedly hashing 272 MiB synthetic stub images
    /// in unoptimized debug builds for tests that focus on SEP/rollback/verify
    /// transitions (backup copy + read-back SHA-256 is tested directly).
    #[cfg(test)]
    pub skip_container_backup_for_test: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            action: Action::Upgrade,
            device: PathBuf::new(),
            container: None,
            isc: PathBuf::new(),
            journal: None,
            state_path: None,
            commit: false,
            interactive: false,
            peers: None,
            selection: None,
            automatic_handoff: None,
            firmware: DEFAULT_TARGET_FIRMWARE.into(),
            ipsw: None,
            basesystem: None,
            apticket: None,
            tss_url: None,
            tss_cacert: None,
            qualified_data: None,
            dev_allow_unqualified: false,
            soc: None,
            board: None,
            aura_version: None,
            custom: false,
            allow_downgrade: false,
            stage1: None,
            stage1_format: None,
            stage1_sha256: None,
            stage1_manifest: None,
            step2: None,
            launcher_files: Vec::new(),
            esp: None,
            stage2_bin: None,
            policy_mode: PolicyMode::FullMainAndRecovery,
            owner_container: None,
            owner_mount: None,
            owner: None,
            owner_volume_group: None,
            allow_stub_owner: false,
            uid: 501,
            password_fd: None,
            fallback: None,
            fallback_default: false,
            from_this_stub: false,
            backup_dir: None,
            disk: None,
            grow_stub: false,
            grow_target_mb: DEFAULT_GROW_TARGET_MB,
            skip_power_check: false,
            poweroff: false,
            #[cfg(test)]
            skip_container_backup_for_test: false,
        }
    }
}

/// Main production entry point invoked by `aurora-stub upgrade-stub`.
pub fn run(args: &Args) -> Result<()> {
    dispatch(args, crate::sepdev::SepPnon::open)
}

fn dispatch(
    args: &Args,
    open_sep: impl FnOnce() -> Result<crate::sepdev::SepPnon>,
) -> Result<()> {
    // Reject an unnamed commit before the one-trip path opens any transport.
    if args.commit && args.container.is_none() {
        refuse!("name the container with --container-uuid when passing --commit");
    }
    let mut startup = SystemStartupControl;
    match args.action {
        Action::Status => run_status(args),
        Action::Verify => run_verify(args),
        Action::Finalize => run_finalize(args),
        Action::Rollback => {
            if settle_interrupted(args, crate::sepdev::SepPnon::open)? {
                run_rollback(args, &mut startup)?;
            }
            Ok(())
        }
        Action::Upgrade if args.policy_mode == PolicyMode::Stage1Only => run_aura(args, &mut startup),
        Action::Upgrade => {
            if args.commit && args.policy_mode.uses_sep() {
                let mut sep = open_sep().map_err(|err| {
                    let hint = match &err {
                        Error::Io(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            "Check kernel support for the Secure Enclave device. Where supported, --two-trip requires two Recovery visits."
                        }
                        Error::Io(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                            "Check device access permissions."
                        }
                        _ => "Check the Secure Enclave device before retrying.",
                    };
                    Error::Refused(format!(
                        "one-visit upgrade could not open {} ({err}). {hint}",
                        crate::sepdev::DEVICE
                    ))
                })?;
                run_upgrade_with_backends(args, &mut startup, Some(&mut sep), None)
            } else {
                run_upgrade_with_backends::<_, crate::sepdev::SepPnon>(
                    args,
                    &mut startup,
                    None,
                    None,
                )
            }
        }
    }
}

fn new_upgrade_state(
    args: &Args, stub: &Stub, target_firmware: String, original_boot_raw: String,
    source: String, staged_sha: String, staged_version: Option<String>,
) -> UpgradeState {
    UpgradeState {
        schema_version: STATE_SCHEMA_VERSION,
        container_uuid: uuid_text(&stub.uuid),
        vgid: stub.vgid_text(),
        stub_name: stub.vol(Role::System).name.clone(),
        target_firmware,
        policy_mode: args.policy_mode,
        policy_kind: None,
        boot_restitched: false,
        proposed_lpnh_sha256: None,
        phase: Phase::Preflight,
        source_sha256: Some(source),
        staged_journal_sha256: None,
        closed_journal_sha256: None,
        rollback_prefixes: Vec::new(),
        staging_before: None,
        staging_after: None,
        dev_allow_unqualified: args.dev_allow_unqualified,
        backup_dir: None,
        switched_default: false,
        original_boot_volume_raw: Some(original_boot_raw),
        handoff_boot_volume_raw: None,
        fallback_vgid: None,
        fallback_name: args.fallback.clone(),
        retired_policy: false,
        policy_commit_sent: false,
        policy_committed: false,
        policy_commit_ambiguous: false,
        input_stage1_sha256: None,
        staged_stage1_sha256: Some(staged_sha),
        staged_stage1_version: staged_version,
        auto_finalize: args.interactive && !args.dev_allow_unqualified,
    }
}

fn seal_staging(journal: &crate::journal::Journal) -> Result<UpgradeState> {
    let progress = journal.progress.as_ref().expect("tracked staging");
    progress.verify(journal.path())?;
    let mut state = progress.state.clone();
    state.staging_before = None;
    state.staging_after = None;
    let full = journal.encode_prefix(journal.steps.len());
    if journal.is_empty() || fs::read(journal.path())? != full.as_bytes() {
        refuse!("cannot confirm staging journal before handoff");
    }
    state.staged_journal_sha256 = Some(hex(&sha256(full.as_bytes())));
    state.rollback_prefixes = (1..journal.steps.len())
        .map(|count| hex(&sha256(journal.encode_prefix(count).as_bytes())))
        .collect();
    Ok(state)
}

// A Stage 1-only update owns the same journal and startup handoff, but never
// opens a policy transport or writes Preboot, Recovery or iSCPreboot.
/// Whether the target's own non-empty journal is a leftover that must not
/// block a new upgrade (Ryan, 17 Dec: a stale journal never blocks). With no
/// unfinished upgrade record, it is stale when the stub is installed with
/// nothing staged, its last step landed and the stub no longer boots the
/// journal's recorded baseline: its undo steps can no longer apply.
fn stale_own_journal(ro: &Session, previous: Option<&UpgradeState>) -> Result<bool> {
    if ro.journal.is_empty()
        || previous.is_some_and(|s| s.phase != Phase::Finalized || s.policy_commit_ambiguous)
    {
        return Ok(false);
    }
    crate::upgrade_host::session_journal_is_stale(ro)
}

/// Keep a stale journal beside its path under a unique dated name. Only
/// called on a commit, after the preflight checks, just before the first write.
fn archive_stale_journal(path: &Path) -> Result<()> {
    let kept = crate::journal::archive_stale(path)?;
    println!(
        "  note: archived a stale journal from an earlier finished update to {}",
        kept.display()
    );
    Ok(())
}

/// A path that holds no journal, to plan around a stale one without moving it.
fn preview_journal(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".stale-preview");
    PathBuf::from(p)
}

fn note_stale_journal(path: &Path) {
    println!(
        "  note: journal {} is left over from an earlier finished update; it will be archived when the upgrade is committed",
        path.display()
    );
}

fn run_aura<S: StartupControl>(args: &Args, startup: &mut S) -> Result<()> {
    if args.commit && args.container.is_none() {
        refuse!("name the container with --container-uuid when passing --commit");
    }
    if args.commit {
        ignore_sigpipe();
    }
    let options = |commit| Options {
        device: args.device.clone(),
        container: args.container,
        journal: args.journal.clone(),
        isc: Some(args.isc.clone()),
        commit,
    };
    let mut ro = Session::open(options(false), false)?;
    let state_path = state_path_for(args, &ro.stub.uuid);
    let previous = UpgradeState::load(&state_path, &ro.stub.uuid, &ro.stub.vgid)?;
    let stale = stale_own_journal(&ro, previous.as_ref())?;
    let stale_path = stale.then(|| ro.journal.path().to_path_buf());
    if previous.as_ref().is_some_and(|s| s.phase != Phase::Finalized || s.policy_commit_ambiguous)
        || (!ro.journal.is_empty() && !stale)
    {
        refuse!("an upgrade is already in progress. Check --status before staging Stage 1");
    }
    if let Some(path) = &stale_path {
        note_stale_journal(path);
        // Plan as if it were archived; it is moved only on the commit.
        ro.journal = crate::journal::Journal::load(&preview_journal(path), ro.stub.uuid)?;
    }
    if !args.skip_power_check || !ro.is_image {
        check_upgrade_power(false)?;
    }
    let source = source_digest(&ro)?;
    let sys = SystemState::read(&ro.stub)?;
    sys.check_app(&ro.stub)?;
    let Some(current) = sys.active_stage1() else {
        refuse!("no installed Stage 1 to back up");
    };
    let installed = firmware::installed_release(&ro.stub)?;
    let Some(sfr) = firmware::system_firmware_from_isc_only(&args.isc)? else {
        refuse!("cannot confirm the system firmware floor");
    };
    let sfr = firmware::validate_version(&sfr)?;
    if !ro.is_image {
        let facts = crate::sysfw::gather(Some(&args.isc), Path::new("/proc/device-tree/chosen"), Path::new("/sys/class/mtd"));
        if !facts.running_firmware_meets("27.2") {
            refuse!("cannot confirm running system firmware and iBoot1 for Stage 1");
        }
    }
    if firmware::version_gt(&installed.version, &sfr) || firmware::version_gt("27.2", &sfr) {
        refuse!("the system firmware is below the required floor");
    }
    let Some(active) = boot::active(&ro.stub, Role::Preboot)? else {
        refuse!("no active boot directory");
    };
    firmware::verify_paired_stage1(&ro, &sys, &active, true)?;
    let name = &ro.stub.vol(Role::System).name;
    startup.check_name(name)?;
    let original = startup.read_boot_volume_raw()?;
    if boot::startup_group(&original).is_none() {
        refuse!("cannot identify the original startup volume");
    }
    if args.interactive && !crate::upgrade_host::confirm(&format!(
        "Replace Stage 1 on {name:?} and select it for Finish Installation?"
    ))? {
        refuse!("Stage 1 upgrade cancelled");
    }
    let (incoming, digest, version, input_sha) = prepare_stage1_replacement(&ro, &sys, args)?;
    let already_installed = match &incoming.native_recovery {
        Some(nr) => sys.boot_macho.as_deref() == Some(nr.boot_macho.as_slice()),
        None => incoming.boot_bin.as_slice() == current,
    };
    if already_installed {
        refuse!("the requested Stage 1 is already installed");
    }
    if version.is_none() {
        refuse!("the requested Stage 1 does not report a version");
    }
    let native_extra = incoming.native_recovery.as_ref().map_or(0u64, |nr| {
        nr.boot_macho.len() as u64
            + nr.manifest_json.len() as u64
            + nr.install_config_json
                .as_ref()
                .map_or(0, |c| c.len() as u64)
            + nr.expanded_bytes.unwrap_or(0)
    });
    let needed = incoming.boot_bin.len()
        + incoming.step2.as_ref().map_or(0, String::len)
        + incoming.companions.iter().map(|f| f.bytes.len()).sum::<usize>();
    if ro.stub.free_bytes()? < needed as u64 + native_extra + (16 << 20) {
        refuse!("insufficient free space for Stage 1 and transaction metadata");
    }
    let (stage, arm) = firmware::stage1_operations(&ro, &sys, Some(&incoming), &[])?;
    let stage = stage.ok_or_else(|| Error::Refused("missing Stage 1 operations".into()))?;
    let mut expected_swaps: Vec<(String, String, Vec<u8>, Vec<u8>)> = Vec::new();
    if let Some(nr) = &incoming.native_recovery {
        let mut push_swap = |path: &str, new_bytes: &[u8], limit: u64| -> Result<()> {
            let Some(old_bytes) = ro.stub.read_optional(Role::System, path, limit)? else {
                refuse!("{path} is missing on the stub System volume");
            };
            let backup = format!("{path}.prev-{}", boot::sha8(&old_bytes));
            if ro.stub.find(Role::System, &backup)?.is_some() {
                refuse!("the previous Stage 1 backup is still present");
            }
            expected_swaps.push((path.into(), backup, old_bytes, new_bytes.to_vec()));
            Ok(())
        };
        push_swap(
            crate::system::NATIVE_RAW_STAGE1,
            &incoming.boot_bin,
            boot::OBJECT_LIMIT,
        )?;
        push_swap(
            crate::system::NATIVE_MACHO_STAGE1,
            &nr.boot_macho,
            boot::OBJECT_LIMIT,
        )?;
        push_swap(crate::system::NATIVE_MANIFEST, &nr.manifest_json, 1 << 20)?;
        if let Some(cfg) = &nr.install_config_json {
            push_swap(crate::system::NATIVE_INSTALL_CONFIG, cfg, 65_536)?;
        }
    } else {
        let backup = format!("{}.prev-{}", crate::system::BOOT_BIN, boot::sha8(current));
        if ro.stub.find(Role::System, &backup)?.is_some() {
            refuse!("the previous Stage 1 backup is still present");
        }
        expected_swaps.push((
            crate::system::BOOT_BIN.into(),
            backup,
            current.to_vec(),
            incoming.boot_bin.clone(),
        ));
    }
    if !args.commit {
        crate::edit::print_plan(Role::System, "stage-stage1", &stage);
        crate::edit::print_plan(Role::System, "arm-finish", &arm);
        return Ok(());
    }
    let mut state = new_upgrade_state(args, &ro.stub, installed.version, original, source, digest, version);
    state.input_stage1_sha256 = Some(input_sha);
    state.policy_mode = PolicyMode::Stage1Only;
    let planned = match &stale_path {
        Some(path) => {
            archive_stale_journal(path)?;
            crate::journal::Journal::load(path, ro.stub.uuid)?
        }
        None => ro.journal,
    };
    drop(ro.stub);
    // Recheck under the exclusive device open, before publishing any intent.
    let mut s = Session::open_matching(options(true), true, Some(&planned))?;
    if Some(source_digest(&s)?) != state.source_sha256
        || UpgradeState::load(&state_path, &s.stub.uuid, &s.stub.vgid)? != previous
        || !s.journal.is_empty()
    {
        refuse!("the installed stub or upgrade record changed during preflight");
    }
    // Confirmation and preparing the replacement can take time. Sample
    // again under the exclusive open, before saving any recovery state.
    if !args.skip_power_check || !s.is_image {
        check_upgrade_power(false)?;
    }
    state.phase = Phase::BackedUp;
    state.save(&state_path)?;
    s.journal.progress = Some(StageProgress::attach(&state_path, &state, &s.journal, s.stub.vgid)?);
    s.step(Role::System, "stage-stage1", stage)?;
    s.step(Role::System, "arm-finish", arm)?;
    let armed = SystemState::read(&s.stub)?;
    let swaps_ok = expected_swaps.iter().try_fold(true, |acc, (path, backup, old_b, new_b)| -> Result<bool> {
        if !acc {
            return Ok(false);
        }
        let got_new = s.stub.read_optional(Role::System, path, boot::OBJECT_LIMIT)?;
        let got_old = s.stub.read_optional(Role::System, backup, boot::OBJECT_LIMIT)?;
        Ok(got_new.as_ref() == Some(new_b) && got_old.as_ref() == Some(old_b))
    })?;
    if armed.markers() != Markers::Armed || !swaps_ok || !s.baseline_unchanged()? {
        refuse!("Stage 1, its backup, the installation markers or the original policy failed verification");
    }
    state = seal_staging(&s.journal)?;
    state.phase = Phase::Staged;
    state.save(&state_path)?;
    drop(s);
    select_for_recovery(startup, &mut state)?;
    state.phase = Phase::ReadyForRecovery;
    state.save(&state_path)?;
    finish_handoff(&state, args)
}

fn state_path_for(args: &Args, container: &[u8; 16]) -> PathBuf {
    args.state_path
        .clone()
        .unwrap_or_else(|| UpgradeState::default_path(container))
}

/// A saved intent is not evidence of the current startup selection. A lost
/// reply can leave either volume selected while the same phase is on disk.
fn handoff_warning(st: &UpgradeState) -> Option<&'static str> {
    if st.phase == Phase::PolicyCommitSent
        && !st.policy_commit_ambiguous
        && st.policy_mode == PolicyMode::FullMainAndRecovery
    {
        return Some("Policy commit outcome unknown. Do not restore old policies by hand. Run --rollback without --commit: it asks the Secure Enclave and changes nothing.");
    }
    if st.policy_commit_ambiguous
        || matches!(st.phase, Phase::PolicyCommitSent | Phase::PolicyCommitAmbiguous)
        || (st.policy_commit_sent && !st.policy_committed)
    {
        return Some("Policy commit outcome unknown. Do not reboot or restore old policies. Check policy status first.");
    }
    if st.policy_mode == PolicyMode::TwoTrip && st.phase == Phase::PolicyRetired {
        return Some("Two-visit Recovery handoff incomplete. Check the current startup selection and policy status before rebooting. Keep the journal and upgrade record.");
    }
    if st.phase == Phase::PolicyCommitted {
        return Some("Policy committed. Recovery handoff incomplete. Check the actual startup selection against your intended default before rebooting. Keep the upgrade records. Do not roll back or repeat the policy commit.");
    }
    None
}

/// Recovery can change the installation markers without updating Linux's
/// saved phase. The marker alone cannot establish a verified boot.
fn post_visit_guidance(st: &UpgradeState, markers: Markers) -> Option<&'static str> {
    if st.phase != Phase::ReadyForRecovery
        || (!st.policy_committed && st.policy_mode != PolicyMode::Stage1Only)
        || handoff_warning(st).is_some() {
        return None;
    }
    match markers {
        Markers::Armed => None,
        Markers::Installed if st.policy_mode == PolicyMode::Stage1Only => Some(
            "Check the running Stage 1 with `upgrade-aura --verify` before `--finalize --commit`.",
        ),
        Markers::Installed => Some(
            "Check that Linux booted from the upgraded stub. Run `upgrade-stub --verify` before cleanup.",
        ),
        Markers::Inconsistent => Some(
            "Installation markers disagree. Keep the upgrade records and check the stub before rebooting.",
        ),
    }
}

/// The saved phase can lag the policy rename, or still describe the earlier
/// startup switch. Report observed state without claiming which write landed.
fn interrupted_handoff(
    st: &UpgradeState,
    markers: Markers,
    retired: bool,
    live: bool,
    retry_checked: bool,
) -> Option<&'static str> {
    if st.policy_mode == PolicyMode::Stage1Only {
        return (!live && st.phase == Phase::ReadyForRecovery).then_some(
            "The live policy is missing. Keep the upgrade records and check the policy before rebooting.",
        );
    }
    // The saved journal spans an interrupted update to the final boot files.
    // Only offer a preview if the same checks as explicit rollback passed.
    if matches!(st.phase, Phase::PolicyRetired | Phase::PolicyReset)
        && st.policy_mode == PolicyMode::FullMainAndRecovery
        && st.rollback_permitted()
        && (st.staging_before.is_some() || st.staging_after.is_some())
    {
        return Some(if retry_checked {
            "The boot file update stopped. Do not start Recovery. Review the --rollback plan without --commit using the original paths."
        } else {
            "The boot file update stopped. Rollback checks failed. Keep the fallback selected and save the upgrade record and journal. Do not reboot or retry a write."
        });
    }
    if markers != Markers::Armed || retired || !live || !st.rollback_permitted()
        || !matches!(st.phase, Phase::DefaultSwapped | Phase::PolicyRetired | Phase::ReadyForRecovery)
    {
        return None;
    }
    Some(if retry_checked {
        "The stub is still armed with a live policy and no saved policy directory. Do not reboot into the installer. Review the --rollback plan with the original paths before resuming cancellation."
    } else {
        "The stub is still armed with a live policy and no saved policy directory. Do not reboot into the installer. Rollback checks failed. Keep the upgrade records and check the journal and startup selection."
    })
}

/// `--status`: read-only report of the stub, qualification status, policies,
/// upgrade state file, and whether rollback or finalization is permitted.
pub fn run_status(args: &Args) -> Result<()> {
    status_with_startup(args, &SystemStartupControl)
}

fn status_selection<S: StartupControl>(
    s: &Session, st: &UpgradeState, archived: bool, live: bool, startup: &S,
) -> Result<bool> {
    // Only a firmware transaction owns a retired policy directory.
    check_undo(s, st, archived && st.policy_mode != PolicyMode::Stage1Only, live)?;
    check_selection(st, startup)
}

/// Only explain the first tracked save, after the ordinary rollback checks.
/// A temporary copy never participates in the decision to allow rollback.
fn unpublished_first_journal(
    state: &UpgradeState,
    journal: &crate::journal::Journal,
) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt;

    let expected = state.staging_after.as_deref()?;
    if state.phase != Phase::BackedUp
        || state.staging_before.is_some()
        || !journal.is_empty()
        || !matches!(fs::symlink_metadata(journal.path()), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return None;
    }

    // This optional diagnostic must not block cancellation on unusual files
    // or read an arbitrarily large file at the temporary path.
    const LIMIT: u64 = 1 << 20;
    let tmp = journal.temporary_path();
    if !fs::symlink_metadata(&tmp).ok()?.is_file() {
        return None;
    }
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&tmp)
        .ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes).ok()?;
    if bytes.is_empty() || bytes.len() as u64 > LIMIT || hex(&sha256(&bytes)) != expected {
        return None;
    }
    Some(format!(
        "The first journal was never published. Its temporary copy at {} stays in place.",
        tmp.display()
    ))
}

fn status_with_startup<S: StartupControl>(args: &Args, startup: &S) -> Result<()> {
    let s = Session::open(
        Options {
            device: args.device.clone(),
            container: args.container,
            journal: args.journal.clone(),
            isc: Some(args.isc.clone()),
            commit: false,
        },
        false,
    )?;
    let vgid = s.stub.vgid_text();
    let stub_name = &s.stub.vol(Role::System).name;
    let state_path = state_path_for(args, &s.stub.uuid);
    let state = UpgradeState::load(&state_path, &s.stub.uuid, &s.stub.vgid)?;
    let sys = SystemState::read(&s.stub)?;
    let inst = firmware::installed_release(&s.stub).ok();
    let sfr = firmware::system_firmware_from_isc(Some(&args.isc))?;
    let isc_ro = Isc::open(&args.isc, false)?;
    let listing = isc_ro.listing()?;
    let live_policy = listing.contains_key(&s.stub.vgid);
    let retired_policy = boot::has_retired_policy(&args.isc, &vgid)?;

    println!("upgrade-stub status:");
    println!(
        "  stub:            {stub_name:?} (container {}, group {vgid})",
        uuid_text(&s.stub.uuid)
    );
    println!(
        "  container space: {} MB total, {} MB free",
        s.stub.size_bytes() >> 20,
        s.stub.free_bytes()? >> 20
    );
    println!("  markers:         {:?}", sys.markers());
    if let Some(r) = &inst {
        println!(
            "  installed fw:    macOS {} ({}) [{} {} {}]",
            r.version, r.build, r.device_class, r.board, r.chip
        );
    }
    println!(
        "  system fw:       {}",
        sfr.as_deref().unwrap_or("unknown")
    );
    println!(
        "  iSCPreboot:      live policy={}, retired (.before-upgrade)={}, total live groups={}",
        yes(live_policy),
        yes(retired_policy),
        listing.len()
    );
    println!(
        "  journal:         {} ({} step(s))",
        s.journal.path().display(),
        s.journal.steps.len()
    );

    if let Ok((soc, board)) = qualify::detect_soc_board(
        args.soc.as_deref(),
        args.board.as_deref(),
        inst.as_ref().map(|r| r.chip.as_str()),
        inst.as_ref().map(|r| r.device_class.as_str()),
    ) {
        let table = QualificationTable::load(args.qualified_data.as_deref())?;
        let eval = table.evaluate(&soc, &board, &args.firmware, None);
        println!(
            "  qualification:   {soc}/{board} -> {} qualified={} (fwabi_ok={}, hardware_ok={})",
            args.firmware,
            yes(eval.qualified),
            yes(eval.fwabi_ok),
            yes(eval.hardware_ok)
        );
        for reason in &eval.reasons {
            println!("    note: {reason}");
        }
        if !eval.open_points.is_empty() {
            println!("    not recorded as working yet: {}", eval.open_points.join(", "));
        }
    }

    match state {
        None => {
            println!("  upgrade state:   none ({})", state_path.display());
            println!("  rollback safe:   {}", yes(false));
        }
        Some(st) => {
            // --rollback first records the reset of a stopped boot file update.
            let stopped = (st.phase == Phase::PolicyRetired)
                .then(|| reset_record(&st, &s.journal).ok().flatten())
                .flatten();
            let selection = status_selection(
                &s, stopped.as_ref().unwrap_or(&st), retired_policy, live_policy, startup,
            );
            let interrupted = interrupted_handoff(
                &st, sys.markers(), retired_policy, live_policy, selection.is_ok(),
            );
            let post_visit = post_visit_guidance(&st, sys.markers());
            if interrupted.is_some() {
                println!("  upgrade state:   incomplete, do not start Recovery");
                println!("  saved phase:     {} ({})", st.phase.as_str(), state_path.display());
            } else if post_visit.is_some() {
                println!("  saved phase:     {} ({})", st.phase.as_str(), state_path.display());
            } else {
                println!("  upgrade state:   {} ({})", st.phase.as_str(), state_path.display());
            }
            println!("  policy mode:     {}", st.policy_mode.as_str());
            println!(
                "  policy kind:     {}",
                st.policy_kind.map(policy_kind_str).unwrap_or("none")
            );
            println!("  boot restitched: {}", yes(st.boot_restitched));
            println!("  target fw:       {}", st.target_firmware);
            if st.dev_allow_unqualified {
                println!("  development:     qualification override recorded, manual verification and cleanup required");
            }
            println!(
                "  saved flags:     retired={}, commit_sent={}, committed={}, ambiguous={}",
                yes(st.retired_policy),
                yes(st.policy_commit_sent),
                yes(st.policy_committed),
                yes(st.policy_commit_ambiguous)
            );
            println!("  rollback safe:   {}", yes(selection.is_ok()));
            if selection.is_ok()
                && let Some(note) = unpublished_first_journal(&st, &s.journal)
            {
                println!("  {note}");
            }
            if interrupted.is_some() || (st.policy_mode == PolicyMode::TwoTrip
                && matches!(st.phase, Phase::PolicyRetired | Phase::ReadyForRecovery))
            {
                match selection {
                    Ok(true) => println!("  startup volume:  recorded fallback currently selected"),
                    Ok(false) => println!("  startup volume:  original selection confirmed"),
                    Err(_) => println!("  startup volume:  not confirmed by the rollback checks"),
                }
            }
            if let Some(bdir) = &st.backup_dir {
                println!("  backup dir:      {bdir}");
            }
            if let Some(warning) = interrupted.or_else(|| handoff_warning(&st)) {
                println!("  ACTION REQUIRED: {warning}");
            } else if let Some(note) = post_visit {
                println!("  next step:       {note}");
            } else if st.phase == Phase::Closing {
                println!("  next step:       cleanup finished. Check the saved journal with `upgrade-stub --verify`.");
                println!("                   Retry `--finalize --commit` with the original arguments to save completion.");
            } else if st.policy_mode == PolicyMode::Stage1Only && st.phase == Phase::ReadyForRecovery {
                if selection.is_ok() {
                    println!("  next step:       Hold power, pick {:?}, then Continue. Finish Installation will enroll Stage 1. Check `upgrade-aura --verify` on return to Linux.", st.stub_name);
                } else {
                    println!("  ACTION REQUIRED: Check the journal and startup selection before starting Recovery.");
                }
            } else if st.policy_committed && st.phase != Phase::Finalized {
                match st.policy_kind {
                    Some(PolicyKind::FullMainAndRecovery) => println!(
                        "  next step:       Full-Security main+recovery policy pair committed; \
                         complete the single Recovery visit (hold power -> pick {:?}), then run \
                         `upgrade-stub --verify` and `--finalize --commit`.",
                        st.stub_name
                    ),
                    _ => println!(
                        "  next step:       legacy Recovery-only policy committed; complete the \
                         Recovery visit (hold power -> pick {:?}), then run \
                         `upgrade-stub --verify` and `--finalize --commit`.",
                        st.stub_name
                    ),
                }
            }
        }
    }
    Ok(())
}

// boot::chosen returns None when Linux booted from a different volume group.
// A correct on-disk policy alone cannot establish which OS just booted.
fn check_running_boot(st: &UpgradeState, chosen: Option<&[(&str, String)]>) -> Result<()> {
    let Some(props) = chosen else {
        refuse!("boot Linux from the upgraded stub before verification or cleanup");
    };
    let value = |key: &str| props.iter().find(|(k, _)| *k == key).map(|(_, v)| v.as_str());
    if value("os-fw-version") != Some(st.target_firmware.as_str()) {
        refuse!("the running OS firmware does not match the upgrade record");
    }
    let Some(expected) = st.staged_stage1_version.as_deref().filter(|v| !v.is_empty()) else {
        refuse!("cannot verify the running Stage 1 without a recorded version");
    };
    let Some(running) = value("aura-stage1-version").or_else(|| value("m1n1-stage1-version")) else {
        refuse!("the running Stage 1 did not report a version");
    };
    if running.strip_prefix('v').unwrap_or(running) != expected.strip_prefix('v').unwrap_or(expected) {
        refuse!("the running Stage 1 does not match the upgrade record");
    }
    if st.staged_stage1_sha256.is_none() {
        refuse!("missing Stage 1 digest in the upgrade record");
    }
    Ok(())
}

/// Validate the recorded upgrade state against the post-boot stub and
/// `iSCPreboot` state (installer #421): refuses unresolved/ambiguous SEP
/// commits, mismatched target firmware, or mismatched staged Stage 1 SHA-256
/// in both `--verify` and `--finalize`.
fn check_state_matches_postboot(s: &Session, st: &UpgradeState) -> Result<()> {
    if st.policy_commit_ambiguous || st.phase == Phase::PolicyCommitAmbiguous {
        refuse!(
            "upgrade state records an ambiguous SEP commit; resolve SEP nonces before verifying or finalizing"
        );
    }
    if st.phase == Phase::PolicyCommitSent || (st.policy_commit_sent && !st.policy_committed) {
        refuse!(
            "upgrade state records an unresolved SEP commit (phase {}); inspect SEP nonces before verifying or finalizing",
            st.phase.as_str()
        );
    }
    if st.policy_mode.uses_sep() && !st.policy_committed {
        refuse!(
            "{} upgrade state has policy_committed=false (phase {}); refusing to verify or finalize an incomplete commit",
            st.policy_mode.as_str(),
            st.phase.as_str()
        );
    }
    if st.policy_mode == PolicyMode::Stage1Only {
        let sys = SystemState::read(&s.stub)?;
        let Some(active) = boot::active(&s.stub, Role::Preboot)? else {
            refuse!("missing active boot directory");
        };
        if s.journal.baseline.as_ref().is_none_or(|base| base.active != active)
            || boot::active(&s.stub, Role::Recovery)?.as_ref() != Some(&active)
            || s.journal.steps.iter().any(|step| step.role != Role::System)
        {
            refuse!("firmware changed during the Stage 1 update");
        }
        firmware::verify_paired_stage1(s, &sys, &active, true)?;
    }
    let inst = firmware::installed_release(&s.stub)?;
    if inst.version != st.target_firmware {
        refuse!(
            "stub installed firmware is {}, which does not match upgrade state target_firmware {}",
            inst.version,
            st.target_firmware
        );
    }
    if let Some(want_sha) = &st.staged_stage1_sha256 {
        let sys = SystemState::read(&s.stub)?;
        let matched_sys: Option<&[u8]> = if let Some(b) = sys.boot_bin.as_deref()
            && hex(&sha256(b)).eq_ignore_ascii_case(want_sha)
        {
            Some(b)
        } else if let Some(m) = sys.boot_macho.as_deref()
            && (hex(&sha256(m)).eq_ignore_ascii_case(want_sha)
                || crate::window::expanded_sha256(m)
                    .is_some_and(|d| hex(&d).eq_ignore_ascii_case(want_sha)))
        {
            Some(m)
        } else {
            None
        };
        let Some(stage1_bytes) = matched_sys else {
            if sys.boot_bin.is_none() && sys.boot_macho.is_none() {
                refuse!("boot.bin missing while upgrade state expects staged Stage 1 {want_sha}");
            }
            let got_boot_sha = sys
                .active_stage1()
                .map(|b| hex(&sha256(b)))
                .unwrap_or_default();
            let label = if sys.boot_macho.is_some() {
                "Stage 1 (boot.bin/boot.macho)"
            } else {
                "boot.bin"
            };
            refuse!(
                "{label} SHA-256 {got_boot_sha} does not match upgrade state staged_stage1_sha256 {want_sha}"
            );
        };
        if let Some(want) = st.staged_stage1_version.as_deref()
            && let Some(actual) = m1n1::version(stage1_bytes)
            && actual.strip_prefix('v').unwrap_or(&actual) != want.strip_prefix('v').unwrap_or(want)
        {
            refuse!("boot.bin version does not match the staged Stage 1 version");
        }
        let vgid = s.stub.vgid_text();
        let active = boot::active(&s.stub, Role::Preboot)?;
        let policy_coih = s
            .isc
            .as_deref()
            .and_then(|isc| boot::policy_generations_opt(isc, &vgid).ok().flatten())
            .and_then(|gens| {
                gens.values().find_map(|group| {
                    let (_, boot_m) = group.boot.as_ref()?;
                    if let Some(act) = active.as_deref()
                        && boot::policy_hash(boot_m, "nsih").as_deref() != Some(act)
                    {
                        return None;
                    }
                    let coih = boot::policy_hash(boot_m, "coih")?;
                    let (_, fuos) = group.fuos.as_ref()?;
                    if crate::hash::hex_upper(&crate::hash::sha384(fuos)) != coih {
                        return None;
                    }
                    Some(coih)
                })
            });
        let Some(enrolled) = boot::enrolled_for(&s.stub, policy_coih.as_deref())? else {
            refuse!("no enrolled Stage 1 found to match upgrade state staged_stage1_sha256 {want_sha}");
        };
        let got_enrolled_sha = hex(&enrolled.payload_sha256);
        if !got_enrolled_sha.eq_ignore_ascii_case(want_sha) {
            refuse!(
                "enrolled Stage 1 SHA-256 {got_enrolled_sha} does not match upgrade state staged_stage1_sha256 {want_sha}"
            );
        }
    }
    Ok(())
}

/// An interrupted finalize can append cleanup steps. Only the complete
/// staging prefix is covered by the original staging receipt.
fn check_upgrade_journal(st: &UpgradeState, j: &crate::journal::Journal) -> Result<()> {
    let Some(expected) = &st.staged_journal_sha256 else {
        refuse!("missing staging journal digest, keep the upgrade records");
    };
    let staged = j.steps.iter().position(|s| s.name == "finalize").unwrap_or(j.steps.len());
    let bytes = j.encode_prefix(j.steps.len());
    if staged == 0 || j.baseline.is_none()
        || j.steps[..staged].iter().any(|s| s.xid.is_none())
        || &hex(&sha256(j.encode_prefix(staged).as_bytes())) != expected
        || fs::read(j.path())? != bytes.as_bytes()
    {
        refuse!("staging journal does not match this upgrade, keep the upgrade records");
    }
    for (index, step) in j.steps.iter().enumerate().skip(staged) {
        if step.name != "finalize" || step.ops.is_empty()
            || !step.ops.iter().all(|op| matches!(op, crate::edit::Done::Remove { .. }))
            || (step.xid.is_none() && (index + 1 != j.steps.len() || matches!(st.phase, Phase::Closing | Phase::Finalized)))
        {
            refuse!("unexpected operation after firmware staging");
        }
    }
    if st.phase == Phase::Closing && st.closed_journal_sha256.is_none() {
        refuse!("missing closing digest");
    }
    if matches!(st.phase, Phase::Closing | Phase::Finalized)
        && let Some(digest) = &st.closed_journal_sha256
        && &hex(&sha256(bytes.as_bytes())) != digest
    {
        refuse!("closed journal does not match the finalized upgrade");
    }
    Ok(())
}

/// Use the selected container and state as the authority. Never select the
/// newest file, and never scan past an active transaction.
fn find_closed_journal(st: &UpgradeState, j: &crate::journal::Journal) -> Result<crate::journal::Journal> {
    let active = j.path();
    if active.try_exists()? || !j.is_empty() || !matches!(st.phase, Phase::Closing | Phase::Finalized) {
        refuse!("cannot select archived history while a journal is active");
    }
    let Some(path) = matching_archive(st, active)? else {
        refuse!("no matching closed journal found, keep the finalized upgrade record");
    };
    let closed = crate::journal::Journal::load(&path, j.container)?;
    check_upgrade_journal(st, &closed)?;
    if active.try_exists()? {
        refuse!("an update began while checking upgrade history");
    }
    Ok(closed)
}

fn matching_archive(st: &UpgradeState, active: &Path) -> Result<Option<PathBuf>> {
    let Some(expected) = &st.closed_journal_sha256 else {
        refuse!("no closed journal digest in this older record, supply the verified archived journal explicitly");
    };
    let directory = active.parent().filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let stem = active.with_extension("journal.done-");
    let Some(prefix) = stem.file_name().and_then(|f| f.to_str()) else {
        refuse!("cannot determine the journal archive name");
    };
    let mut found = None;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|n| n.strip_prefix(prefix)) else {
            continue;
        };
        if suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit())
            || !entry.file_type()?.is_file() || &hex(&sha256(&fs::read(entry.path())?)) != expected
        {
            continue;
        }
        if found.replace(entry.path()).is_some() {
            refuse!("multiple closed journals match, supply the verified archive explicitly");
        }
    }
    Ok(found)
}

/// Only the named upgrade can authorize finalization. Keep --status available
/// when the record is lost or this was a standalone firmware operation.
fn postboot_record(path: &Path, stub: &Stub) -> Result<UpgradeState> {
    let Some(st) = UpgradeState::load(path, &stub.uuid, &stub.vgid)? else {
        refuse!(
            "no upgrade record at {}. Use --status to inspect this stub or supply the original --state and --journal paths",
            path.display()
        );
    };
    if !matches!(st.phase, Phase::ReadyForRecovery | Phase::Closing | Phase::Finalized) {
        refuse!("upgrade record is still at {}. Check --status before completing the upgrade", st.phase.as_str());
    }
    Ok(st)
}

/// `--verify`: read-only post-boot verification without deleting `.prev-*` or
/// closing the journal.
pub fn run_verify(args: &Args) -> Result<()> {
    let mut s = Session::open(
        Options {
            device: args.device.clone(),
            container: args.container,
            journal: args.journal.clone(),
            isc: Some(args.isc.clone()),
            commit: false,
        },
        false,
    )?;
    let state_path = state_path_for(args, &s.stub.uuid);
    let st = postboot_record(&state_path, &s.stub)?;
    if st.phase == Phase::Closing && !s.journal.is_empty()
        && matching_archive(&st, s.journal.path())?.is_some()
    {
        refuse!("both active and archived journals match, keep both records");
    }
    if matches!(st.phase, Phase::Closing | Phase::Finalized) && s.journal.is_empty() {
        s.journal = find_closed_journal(&st, &s.journal)?;
    }
    check_upgrade_journal(&st, &s.journal)?;
    check_state_matches_postboot(&s, &st)?;
    if is_block_device(&args.device) {
        check_running_boot(&st, boot::chosen(&s.stub.vgid_text()).as_deref())?;
    }
    let active = firmware::verify_post_boot(&s)?;
    println!(
        "upgrade-stub --verify: PASS (active boot {}, markers Installed, LocalPolicy + enrolled Stage 1 verified).",
        boot::short(&active)
    );
    Ok(())
}

/// Ignore `SIGPIPE` before mutating disk, NVRAM, or Secure Enclave policy so a
/// closed stdout/stderr pipe (e.g. disconnected SSH or `| head`) never kills
/// `upgrade-stub` mid-transaction.
pub(crate) fn ignore_sigpipe() {
    // Nested calls through session, journal, stage1, edit and firmware also log.
    crate::BEST_EFFORT.store(true, std::sync::atomic::Ordering::Relaxed);
    // SAFETY: setting a signal disposition takes integer arguments only.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

/// Write a line best-effort without panicking on `EPIPE` / closed pipes.
fn emit_line(mut out: impl Write, args: std::fmt::Arguments<'_>) {
    let _ = out.write_fmt(args);
    let _ = out.write_all(b"\n");
    let _ = out.flush();
}

macro_rules! say {
    ($($arg:tt)*) => {{
        emit_line(std::io::stdout().lock(), format_args!($($arg)*));
    }};
}

macro_rules! warn_line {
    ($($arg:tt)*) => {{
        emit_line(std::io::stderr().lock(), format_args!($($arg)*));
    }};
}

/// `--finalize`: post-boot verification + cleanup of `.prev-*` + close journal
/// + mark upgrade state `Finalized`.
pub fn run_finalize(args: &Args) -> Result<()> {
    if args.commit {
        if args.container.is_none() {
            refuse!("name the container with --container-uuid when passing --commit");
        }
        ignore_sigpipe();
    }
    let mut s = Session::open_checked(
        Options {
            device: args.device.clone(),
            container: args.container,
            journal: args.journal.clone(),
            isc: Some(args.isc.clone()),
            commit: args.commit,
        },
        true,
        |stub, journal| {
            let path = state_path_for(args, &stub.uuid);
            let st = postboot_record(&path, stub)?;
            if st.phase == Phase::Finalized {
                refuse!("upgrade is already finalized, use --verify to inspect it");
            }
            if journal.path().file_name().is_some_and(|n| n.to_string_lossy().contains(".journal.done-")) {
                refuse!("cannot finalize an archived journal, use the active journal path");
            }
            if st.phase == Phase::Closing && journal.is_empty() {
                find_closed_journal(&st, journal)?;
            } else {
                check_upgrade_journal(&st, journal)?;
            }
            Ok(())
        },
    )?;
    let state_path = state_path_for(args, &s.stub.uuid);
    let mut st = postboot_record(&state_path, &s.stub)?;
    if let Some(expected) = &args.automatic_handoff
        && &st != expected
    {
        refuse!("the upgrade record changed during boot verification");
    }
    let archived = st.phase == Phase::Closing && s.journal.is_empty();
    if archived {
        s.journal = find_closed_journal(&st, &s.journal)?;
    }
    check_upgrade_journal(&st, &s.journal)?;
    check_state_matches_postboot(&s, &st)?;
    if is_block_device(&args.device) {
        check_running_boot(&st, boot::chosen(&s.stub.vgid_text()).as_deref())?;
    }
    if st.phase != Phase::Closing {
        if args.commit && is_block_device(&args.device) && st.handoff_boot_volume_raw.is_some() {
            firmware::verify_post_boot(&s)?;
            restore_after_recovery(&mut SystemStartupControl, &st)?;
        }
        firmware::finalize_steps(&mut s)?;
        if !args.commit {
            return Ok(());
        }
        prepare_close(&s, &mut st, &state_path)?;
    }
    complete_close(&mut s, st, &state_path, archived)
}

// A durable receipt must exist before removing the active journal name.
fn prepare_close(s: &Session, st: &mut UpgradeState, state_path: &Path) -> Result<()> {
    check_upgrade_journal(st, &s.journal)?;
    let active = firmware::verify_post_boot(s)?;
    if !firmware::finalize_ops(s, &active)?.is_empty()
        || s.journal.steps.iter().any(|step| step.xid.is_none())
    {
        refuse!("cleanup is still incomplete");
    }
    st.phase = Phase::Closing;
    st.closed_journal_sha256 = Some(hex(&sha256(s.journal.encode_prefix(s.journal.steps.len()).as_bytes())));
    st.save(state_path)
}

fn complete_close(s: &mut Session, mut st: UpgradeState, state_path: &Path, archived: bool) -> Result<()> {
    if st.phase != Phase::Closing || st.closed_journal_sha256.is_none() {
        refuse!("cannot finish without a complete journal digest");
    }
    check_upgrade_journal(&st, &s.journal)?;
    check_state_matches_postboot(s, &st)?;
    let active = firmware::verify_post_boot(s)?;
    if !firmware::finalize_ops(s, &active)?.is_empty() {
        refuse!("previous boot objects remain, cannot record completion");
    }
    if !archived && matching_archive(&st, s.journal.path())?.is_some() {
        refuse!("both active and archived journals match, keep both records");
    }
    if !s.commit {
        say!("Verified cleanup. Only the completion record remains.");
        return Ok(());
    }
    if !archived {
        s.journal.close()?;
        if s.journal.closed_sha256 != st.closed_journal_sha256 {
            refuse!("the journal changed while closing the update");
        }
    } else {
        // The earlier rename may have reached disk before the directory sync.
        crate::journal::sync_dir(s.journal.path())?;
    }
    st.phase = Phase::Finalized;
    if let Err(e) = st.save(state_path) {
        warn_line!("Cleanup is complete. Keep the upgrade records and check `--status` before retrying `--finalize --commit`.");
        return Err(e);
    }
    say!(
        "upgrade-stub: finalized. Check which Wi-Fi and Bluetooth firmware loaded this boot.\n\
         On systems with Aurora's radio firmware service, check the current boot log.\n  \
         sudo journalctl -b -u aurora-wifi-firmware.service --no-pager\n\
         If new files are staged for the next boot, confirm the startup volume is safe to boot,\n\
         save your work, restart normally and check again.\n\
         If the drivers and files are current, leave the files in place and test both radios.\n\
         If the update failed, was deferred or restored older files, keep the log and backups.\n\
         If the service or log is missing, use your distribution's firmware checks."
    );
    Ok(())
}

// Persist the original selection independently of the undo journal. The journal
// disappears on the last undo, possibly before the caller receives its reply.
fn source_digest(s: &Session) -> Result<String> {
    let sys = SystemState::read(&s.stub)?;
    if sys.markers() != Markers::Installed
        || sys.has_staged_stage1()
        || !sys.staged.is_empty()
    {
        refuse!("original installed markers or app files have not been restored");
    }
    let b = s.baseline()?;
    if b.active.is_empty() || boot::active(&s.stub, Role::Recovery)?.as_ref() != Some(&b.active) {
        refuse!("Preboot and Recovery do not agree on the original boot directory");
    }
    let isc = s
        .isc
        .as_ref()
        .ok_or_else(|| Error::Refused("missing policy partition".into()))?;
    let Some(all) = boot::all_policies_opt(isc, &s.stub.vgid_text())? else {
        refuse!("original startup policies are absent");
    };
    if all.boots.is_empty()
        || all.recoveries.is_empty()
        || all
            .boots
            .iter()
            .chain(&all.recoveries)
            .any(|(_, m)| boot::policy_hash(m, "nsih").as_ref() != Some(&b.active))
    {
        refuse!("startup policies disagree with the installed boot directory");
    }
    let rel = firmware::installed_release(&s.stub)?;
    let mut hash = Sha256::new();
    for part in [
        b.active.as_bytes(),
        b.enrolled.as_bytes(),
        rel.version.as_bytes(),
        rel.build.as_bytes(),
        sys.boot_bin.as_deref().unwrap_or_default(),
        sys.boot_macho.as_deref().unwrap_or_default(),
        sys.step2.as_deref().unwrap_or_default().as_bytes(),
    ] {
        hash.update(&(part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    if sys.is_native_installer_app() {
        for path in crate::system::NATIVE_STAGED_FILES {
            let bytes = s
                .stub
                .read_optional(Role::System, path, boot::OBJECT_LIMIT)?
                .unwrap_or_default();
            hash.update(&(bytes.len() as u64).to_be_bytes());
            hash.update(&bytes);
        }
    }
    Ok(hex(&hash.finish()))
}

fn check_restore(s: &Session, st: &UpgradeState) -> Result<()> {
    let Some(expected) = &st.source_sha256 else {
        refuse!("no original startup record, keep the fallback selected");
    };
    if !s.journal.is_empty() || &source_digest(s)? != expected {
        refuse!("the original startup files have not been verified, keep the fallback selected");
    }
    Ok(())
}

fn check_undo(s: &Session, st: &UpgradeState, retired: bool, live: bool) -> Result<()> {
    if st.policy_mode == PolicyMode::Stage1Only && s.journal.steps.iter().any(|step| step.role != Role::System) {
        refuse!("Stage 1 cancellation cannot modify firmware or policy volumes");
    }
    if !st.rollback_permitted() || retired == live || st.source_sha256.is_none() {
        refuse!("cannot confirm the original policy and pre-commit state");
    }
    if st.phase == Phase::PolicyReset {
        StageProgress::check_reset(st, &s.journal)?;
        if retired {
            if !st.retired_policy {
                refuse!("unexpected retired policy during cancellation");
            }
        } else if s.journal.is_empty() {
            check_restore(s, st)?;
        } else if s.journal.baseline.is_none() || !s.baseline_after_reset()? {
            refuse!("cannot verify the original policy during cancellation");
        }
        return Ok(());
    }
    if st.phase == Phase::BackedUp {
        StageProgress::check(st, &s.journal)?;
    }
    if retired {
        // No firmware undo can legitimately have started before policy restore.
        if !st.retired_policy
            || s.journal.is_empty()
            || s.journal.baseline.is_none()
            || st.staged_journal_sha256 != Some(hex(&sha256(&fs::read(s.journal.path())?)))
        {
            refuse!("the completed staging journal is missing or changed, keep the fallback selected");
        }
    } else if s.journal.is_empty() {
        check_restore(s, st)?;
    } else if s.journal.baseline.is_none() || !s.baseline_unchanged()? {
        refuse!("cannot confirm the original firmware journal");
    } else if st.phase != Phase::BackedUp {
        let journal = &s.journal;
        let count = journal.undo_prefix_len()?;
        let digest = hex(&sha256(journal.encode_prefix(count).as_bytes()));
        if fs::read(journal.path())? != journal.encode_prefix(journal.steps.len()).as_bytes()
            || st.staged_journal_sha256.is_none()
            || (st.staged_journal_sha256.as_ref() != Some(&digest)
                && st.rollback_prefixes.get(count - 1) != Some(&digest))
        {
            refuse!("remaining journal does not match this upgrade, keep the fallback selected");
        }
    }
    Ok(())
}

fn check_selection<S: StartupControl>(st: &UpgradeState, startup: &S) -> Result<bool> {
    let Some(original) = &st.original_boot_volume_raw else {
        refuse!("missing original startup selection");
    };
    let current = startup.read_boot_volume_raw()?;
    if current.eq_ignore_ascii_case(original) {
        return Ok(false);
    }
    if st.policy_mode == PolicyMode::Stage1Only && st.switched_default
        && st.handoff_boot_volume_raw.as_ref().is_some_and(|raw| raw.eq_ignore_ascii_case(&current))
        && boot::startup_group(&current) == parse_uuid(&st.vgid)
    {
        return Ok(true);
    }
    if st.switched_default
        && let Some(fallback) = st.fallback_vgid.as_deref().and_then(parse_uuid)
        && boot::startup_group(&current) == Some(fallback)
    {
        return Ok(true);
    }
    refuse!("startup selection has changed, keeping the current selection and upgrade records");
}

/// The record of a policy update that a power cut or a kill stopped, as
/// [`StageProgress::record_reset`] would have left it. `None`: no such stop.
/// Only the enclave can say that a sent commit did not happen; the caller asks.
fn reset_record(
    st: &UpgradeState,
    journal: &crate::journal::Journal,
) -> Result<Option<UpgradeState>> {
    if st.policy_mode != PolicyMode::FullMainAndRecovery
        || st.policy_kind != Some(PolicyKind::FullMainAndRecovery)
    {
        return Ok(None);
    }
    let mut next = st.clone();
    match st.phase {
        // Stopped while the boot files were rewritten.
        Phase::PolicyRetired if st.staging_before.is_some() || st.staging_after.is_some() => {}
        // Stopped after the intent to commit was saved. The saved digest covers
        // the rewritten boot files: go back to the one of the staging alone.
        Phase::PolicyCommitSent if !st.policy_committed && !st.policy_commit_ambiguous => {
            let Some(count) = journal
                .steps
                .iter()
                .rposition(|s| s.name == "arm-finish" && s.role == Role::System)
                .map(|at| at + 1)
            else {
                refuse!("the staging journal is incomplete, keep the upgrade records");
            };
            let prefix = |n: usize| hex(&sha256(journal.encode_prefix(n).as_bytes()));
            let all = prefix(journal.steps.len());
            let recorded = if count == journal.steps.len() {
                st.staged_journal_sha256.as_ref()
            } else {
                st.rollback_prefixes.get(count - 1)
            };
            if st.staged_journal_sha256.as_ref() != Some(&all) || recorded != Some(&prefix(count)) {
                refuse!("the staging journal does not match this upgrade, keep the upgrade records");
            }
            next.staged_journal_sha256 = Some(prefix(count));
            next.rollback_prefixes.truncate(count - 1);
            next.staging_before = Some(all);
            next.staging_after = None;
            next.boot_restitched = false;
            next.proposed_lpnh_sha256 = None;
            next.policy_commit_sent = false;
        }
        _ => return Ok(None),
    }
    next.phase = Phase::PolicyReset;
    StageProgress::check_reset(&next, journal)?;
    Ok(Some(next))
}

/// Before `--rollback`: a run that was cut off around the policy commit left a
/// record that no rollback accepts. Show that the commit did not happen, take
/// away the policies it wrote for a nonce that never came into force, and
/// record the reset. `false`: this was a plan, there is nothing to roll back yet.
fn settle_interrupted<T: crate::bootpolicy::Transport>(
    args: &Args,
    open_sep: impl FnOnce() -> Result<T>,
) -> Result<bool> {
    let ro = Session::open(
        Options {
            device: args.device.clone(),
            container: args.container,
            journal: args.journal.clone(),
            isc: Some(args.isc.clone()),
            commit: false,
        },
        false,
    )?;
    let (container, vgid) = (ro.stub.uuid, ro.stub.vgid);
    let state_path = state_path_for(args, &container);
    let Some(st) = UpgradeState::load(&state_path, &container, &vgid)? else {
        return Ok(true);
    };
    let Some(next) = reset_record(&st, &ro.journal)? else {
        return Ok(true);
    };
    let old_boot = ro.journal.baseline.as_ref().map_or_else(String::new, |b| b.active.clone());
    drop(ro);
    // Opened for writing it is exclusive: an upgrade that still runs holds it.
    let mut isc = Isc::open(&args.isc, args.commit)?;
    if st.phase == Phase::PolicyCommitSent {
        let mut sep = open_sep().map_err(|err| {
            Error::Refused(format!(
                "cannot ask the Secure Enclave whether the new policy is in force ({err}). \
                 Nothing was changed. Keep the upgrade records"
            ))
        })?;
        let left = policy::uncommitted(
            &mut sep, &isc, &vgid, st.proposed_lpnh_sha256.as_deref(), &old_boot,
        )?;
        say!("The Secure Enclave still uses the old policy: the commit did not happen.");
        if args.commit {
            policy::drop_uncommitted(&mut sep, &mut isc, &left)?;
        }
    } else {
        say!("The upgrade stopped while it rewrote the boot files, before the policy commit.");
    }
    if !args.commit {
        say!("--rollback --commit can undo this upgrade. Plan only: nothing was written.");
        return Ok(false);
    }
    drop(isc);
    if UpgradeState::load(&state_path, &container, &vgid)?.as_ref() != Some(&st) {
        refuse!("upgrade record changed during the check, keep the upgrade records");
    }
    next.save(&state_path)?;
    Ok(true)
}

/// `--rollback`: strictly pre-commit rollback. Permanently refuses if a SEP
/// nonce commit was sent, completed, or left ambiguous.
pub fn run_rollback<S: StartupControl>(args: &Args, startup: &mut S) -> Result<()> {
    if args.commit {
        if args.container.is_none() {
            refuse!("name the container with --container-uuid when passing --commit");
        }
        ignore_sigpipe();
    }
    let ro = Session::open(
        Options {
            device: args.device.clone(),
            container: args.container,
            journal: args.journal.clone(),
            isc: Some(args.isc.clone()),
            commit: false,
        },
        false,
    )?;
    let container_uuid = ro.stub.uuid;
    let vgid = ro.stub.vgid;
    let vgid_str = ro.stub.vgid_text();
    let state_path = state_path_for(args, &container_uuid);
    let state = UpgradeState::load(&state_path, &container_uuid, &vgid)?;

    if let Some(st) = &state {
        if !st.rollback_permitted() {
            // A failed reset can leave the outcome uncertain even if the
            // commit was never sent. Keep the same guidance as --status.
            let guidance = handoff_warning(st).unwrap_or(
                "Do not attempt a blind rollback. Keep the upgrade records and check --status for the next step.",
            );
            refuse!("rollback is unavailable in phase {}. {guidance}", st.phase.as_str());
        }
    }

    // Even without a state file, check that no Recovery-only replacement
    // policy exists on iSCPreboot beside a retired directory (post-commit),
    // and refuse rolling back a retired directory when no upgrade state file
    // proves that SEP commit was never sent!
    // A completed firmware upgrade may leave an archived policy directory.
    // A Stage 1-only journal has no authority to rename that directory.
    let stage1_only = state.as_ref().is_some_and(|st| st.policy_mode == PolicyMode::Stage1Only);
    let archived = boot::has_retired_policy(&args.isc, &vgid_str)?;
    let has_retired = !stage1_only && archived;
    let has_live = boot::policies_opt(&args.isc, &vgid_str)?.is_some();
    if has_retired && has_live {
        refuse!(
            "iSCPreboot holds BOTH a live LocalPolicy and LocalPolicy.before-upgrade for {vgid_str}: \
             a new policy generation was already committed; refusing blind rollback"
        );
    }
    if has_retired && state.is_none() {
        refuse!(
            "iSCPreboot has {vgid_str}/LocalPolicy.before-upgrade without an upgrade state file ({}); \
             cannot verify that no Secure Enclave nonce commit occurred; refusing blind rollback",
            state_path.display()
        );
    }
    let Some(st) = &state else {
        refuse!("cannot confirm the original boot without an upgrade state file");
    };
    check_undo(&ro, st, has_retired, has_live)?;
    let restore_default = check_selection(st, startup)?;
    let planned = ro.journal;
    drop(ro.stub);

    say!("upgrade-stub rollback plan:");
    let mut step_no = 1usize;
    if has_retired {
        say!(
            "  {step_no}. restore iSCPreboot {vgid_str}/LocalPolicy.before-upgrade -> LocalPolicy"
        );
        step_no += 1;
    }
    say!("  {step_no}. roll back staged stub container transactions via journal");
    step_no += 1;
    if restore_default {
        say!("  {step_no}. restore original NVRAM startup default");
    }

    if !args.commit {
        say!("plan only: nothing is written without --commit");
        return Ok(());
    }

    let mut undo = st.clone();
    if undo.phase == Phase::PolicyReset {
        if UpgradeState::load(&state_path, &container_uuid, &vgid)?.as_ref() != Some(st) {
            refuse!("upgrade record changed after the rollback check");
        }
        StageProgress::check_reset(st, &planned)?;
    }
    // 1. Restore retired policy directory first (only safe because no SEP commit occurred).
    if has_retired {
        Isc::open(&args.isc, true)?.rename_policies(&vgid, false)?;
        say!("  restored iSCPreboot LocalPolicy for {vgid_str}");
        if undo.phase != Phase::PolicyReset {
            undo.retired_policy = false;
            undo.phase = Phase::DefaultSwapped;
            undo.save(&state_path)?;
        }
    }
    if undo.phase == Phase::PolicyReset && undo.retired_policy {
        // Also handles a restart immediately after the rename.
        if UpgradeState::load(&state_path, &container_uuid, &vgid)?.as_ref() != Some(st) {
            refuse!("upgrade record changed during policy restoration");
        }
        undo.retired_policy = false;
        undo.save(&state_path)?;
    }

    // 2. Roll back stub container transactions BEFORE restoring NVRAM default
    //    so a failed container rollback leaves the working fallback default!
    let mut s = Session::open_tracked(
        Options {
            device: args.device.clone(),
            container: args.container,
            journal: args.journal.clone(),
            isc: Some(args.isc.clone()),
            commit: true,
        },
        true,
        Some(&planned),
        matches!(undo.phase, Phase::BackedUp | Phase::PolicyReset)
            .then_some((state_path.as_path(), &undo)),
    )?;
    if !s.journal.is_empty() {
        stage1::rollback(&mut s)?;
    }

    let completed = s.journal.progress.take();
    drop(s);
    let after = Session::open(
        Options {
            device: args.device.clone(),
            container: Some(container_uuid),
            journal: args.journal.clone(),
            isc: Some(args.isc.clone()),
            commit: false,
        },
        false,
    )?;
    if after.stub.vgid != vgid
        || boot::has_retired_policy(&args.isc, &vgid_str)? != (stage1_only && archived)
    {
        refuse!("could not verify the restored volume group");
    }
    check_restore(&after, st)?;
    let check_completion = || -> Result<()> {
        if undo.phase == Phase::PolicyReset {
            let Some(progress) = &completed else {
                refuse!("missing cancellation progress, keep the upgrade record");
            };
            progress.verify(after.journal.path())?;
        }
        Ok(())
    };
    check_completion()?;
    if check_selection(st, startup)? {
        let raw = st
            .original_boot_volume_raw
            .as_deref()
            .ok_or_else(|| Error::Refused("missing original startup selection".into()))?;
        startup.restore_boot_volume_raw(raw)?;
        if check_selection(st, startup)? {
            refuse!("original startup selection was not restored");
        }
        say!("  restored original NVRAM startup default");
    }
    check_completion()?;
    if let Some(note) = unpublished_first_journal(st, &planned) {
        say!("  {note}");
    }
    fs::remove_file(&state_path)?;
    say!("upgrade-stub rollback complete. Original startup files and policies verified.");
    if !stage1_only {
        say!(
            "  Container size is now {} MiB. Cancellation keeps any completed growth.",
            after.stub.size_bytes() >> 20
        );
    }
    Ok(())
}

/// Core upgrade-stub orchestration, parameterized over `StartupControl` and
/// `policy::Enclave` for full offline and simulated-enclave verification.
pub fn run_upgrade_with_backends<S: StartupControl, E: Enclave>(
    args: &Args,
    startup: &mut S,
    enclave: Option<&mut E>,
    injected_owner_secret: Option<(SecretBytes, Vec<u8>, Vec<u8>)>,
) -> Result<()> {
    run_upgrade_with_hooks(
        args,
        startup,
        enclave,
        injected_owner_secret,
        None::<fn([u8; 48]) -> Result<Vec<u8>>>,
        None::<fn() -> Result<()>>,
    )
}

/// Internal entry point allowing offline tests to inject a synthetic `snuf`
/// ticket personalizer and/or a pre-commit fault hook after restitching.
fn run_upgrade_with_hooks<S, E, F, H>(
    args: &Args,
    startup: &mut S,
    mut enclave: Option<&mut E>,
    injected_owner_secret: Option<(SecretBytes, Vec<u8>, Vec<u8>)>,
    mut custom_personalize: Option<F>,
    mut precommit_fault_hook: Option<H>,
) -> Result<()>
where
    S: StartupControl,
    E: Enclave,
    F: FnMut([u8; 48]) -> Result<Vec<u8>>,
    H: FnMut() -> Result<()>,
{
    if args.commit {
        if args.container.is_none() {
            refuse!("name the container with --container-uuid when passing --commit");
        }
        ignore_sigpipe();
    }
    let Some(ipsw_loc) = args.ipsw.as_deref() else {
        refuse!("upgrade-stub needs --ipsw <file or https URL>");
    };
    let is_partition = is_block_device(&args.device);

    // ---- 1. Read-only preflight ----
    let mut ro = Session::open(
        Options {
            device: args.device.clone(),
            container: args.container,
            journal: args.journal.clone(),
            isc: Some(args.isc.clone()),
            commit: false,
        },
        false,
    )?;
    let container_uuid = ro.stub.uuid;
    let vgid = ro.stub.vgid;
    let vgid_str = ro.stub.vgid_text();
    let stub_name = ro.stub.vol(Role::System).name.clone();
    let state_path = state_path_for(args, &container_uuid);

    if let Some(selection) = &args.selection {
        selection.recheck(&ro.stub, false)?;
    }
    // Check existing state file (refuse running a new upgrade over an active/ambiguous one).
    if let Some(existing) = UpgradeState::load(&state_path, &container_uuid, &vgid)? {
        if existing.policy_commit_ambiguous {
            refuse!(
                "previous upgrade left an ambiguous SEP commit ({}); inspect SEP nonces before retrying",
                state_path.display()
            );
        }
        if existing.phase != Phase::Finalized {
            refuse!(
                "an upgrade is already recorded in {} (phase {}); run `--status`, `--rollback`, or `--finalize`",
                state_path.display(),
                existing.phase.as_str()
            );
        }
    }

    // Require encrypted Data volume on real partitions (rehearsal images warned).
    if !ro.stub.vol(Role::Data).encrypted {
        if is_partition {
            refuse!(
                "stub Data volume is unencrypted; iBoot will not boot it — recreate with `create --data encrypted`"
            );
        }
        println!("  note: image has an unencrypted Data volume (offline rehearsal only)");
    }

    // Refuse open journal, armed markers, or boot.bin != enrolled Stage 1.
    // A provably stale journal from an earlier finished update never blocks.
    let stale_journal = stale_own_journal(
        &ro,
        UpgradeState::load(&state_path, &container_uuid, &vgid)?.as_ref(),
    )?
    .then(|| ro.journal.path().to_path_buf());
    if let Some(path) = &stale_journal {
        note_stale_journal(path);
        // Plan as if it were archived; it is moved only on the commit.
        ro.journal = crate::journal::Journal::load(&preview_journal(path), ro.stub.uuid)?;
    } else if !ro.journal.is_empty() {
        refuse!(
            "journal {} is not empty ({} step(s)); run `--rollback` or `--finalize` first",
            ro.journal.path().display(),
            ro.journal.steps.len()
        );
    }
    let sys = SystemState::read(&ro.stub)?;
    if sys.markers() != Markers::Installed {
        refuse!(
            "upgrade-stub requires an installed stub; this one is {:?}",
            sys.markers()
        );
    }
    sys.check_app(&ro.stub)?;
    if sys.has_staged_stage1() || !sys.staged.is_empty() {
        refuse!("staged .next files already exist on this stub; run `--rollback` first");
    }

    // Issue #419 guard: refuse repeat upgrade if `<vgid>/LocalPolicy.before-upgrade`
    // already exists (even if empty), without touching unrelated groups.
    if boot::has_retired_policy(&args.isc, &vgid_str)? {
        refuse!(
            "iSCPreboot already has {vgid_str}/LocalPolicy.before-upgrade from a previous upgrade; \
             refusing to overwrite or archive over it (issue #419 guard)"
        );
    }

    // Read installed firmware metadata & detect SoC/board.
    let installed_rel = firmware::installed_release(&ro.stub)?;
    let (soc, board) = qualify::detect_soc_board(
        args.soc.as_deref(),
        args.board.as_deref(),
        Some(&installed_rel.chip),
        Some(&installed_rel.device_class),
    )?;

    // Check system firmware floor (HARD refuse, never overridable).
    let Some(sfr) = firmware::system_firmware_from_isc_only(&args.isc)? else {
        refuse!(
            "cannot read system firmware version from {} (SFR/current/SystemVersion.plist)",
            args.isc.display()
        );
    };
    let sfr = firmware::validate_version(&sfr)?;
    if firmware::version_gt(&args.firmware, &sfr) {
        refuse!(
            "target firmware {target} is newer than system firmware {sfr}. Start up macOS, update it \
             to {target} or later in System Settings > General > Software Update, then run this again",
            target = args.firmware
        );
    }

    // Keep the stricter policy until staging, even after the resize has succeeded.
    let grow_target_bytes = args.grow_target_mb.saturating_mul(1 << 20);
    let needs_grow = args.grow_stub && ro.stub.size_bytes() < grow_target_bytes;
    let require_power = || {
        if args.skip_power_check && !is_partition {
            return Ok(());
        }
        check_upgrade_power(needs_grow)
    };
    require_power()?;

    // Require exact (ProductVersion, ProductBuildVersion) from the IPSW
    // BuildManifest so qualification always checks the exact build (never
    // falling back to an unconstrained build lookup).
    let (ipsw_ver, ipsw_build) = peek_ipsw_build(ipsw_loc, &installed_rel)?.ok_or_else(|| {
        Error::Refused(
            "IPSW BuildManifest.plist lacks ProductVersion/ProductBuildVersion; cannot qualify build"
                .into(),
        )
    })?;
    if ipsw_ver != args.firmware {
        refuse!(
            "IPSW ProductVersion is {ipsw_ver}, which does not match requested --firmware {}",
            args.firmware
        );
    }

    // Evaluate data-driven schema v1 qualification table against the EXACT build.
    let qual_table = QualificationTable::load(args.qualified_data.as_deref())?;
    println!(
        "Preflight: stub {stub_name:?} ({soc}/{board}), installed macOS {} ({}), \
         target macOS {} ({ipsw_build}), system fw {sfr}",
        installed_rel.version, installed_rel.build, args.firmware
    );
    match qual_table.require_build(&soc, &board, &args.firmware, &ipsw_build) {
        Ok(()) => println!(
            "  qualification: PASS ({soc}/{board} {} build {ipsw_build})",
            args.firmware
        ),
        Err(err) if args.dev_allow_unqualified => {
            println!("WARNING: --dev-allow-unqualified bypasses firmware qualification gate!");
            println!("  WARNING: {err}");
        }
        Err(message) => return Err(Error::Refused(message)),
    }

    // Read-only owner record check on stub Preboot.
    let missing_owner_files = check_stub_owner_files(&ro.stub)?;
    if missing_owner_files.is_empty() {
        println!("  owner records: present on stub Preboot");
    } else {
        println!(
            "  owner records: missing {} on stub Preboot{}",
            missing_owner_files.join(", "),
            if args.peers.is_some() || (args.owner_container.is_some() && args.owner_mount.is_some()) {
                " (will refresh via owner-sync)"
            } else {
                ""
            }
        );
    }

    // Verify iSCPreboot has at least one OTHER complete paired fallback group.
    let paired_groups = || -> Result<Vec<[u8; 16]>> {
        let isc_ro = Isc::open(&args.isc, false)?;
        let listing = isc_ro.listing()?;
        Ok(listing
            .iter()
            .filter(|(g, gens)| {
                **g != vgid
                    && gens
                        .values()
                        .any(|parts| parts.contains(&Part::Main) && parts.contains(&Part::Recovery))
            })
            .map(|(g, _)| *g)
            .collect())
    };
    let other_complete = paired_groups()?;
    if other_complete.is_empty() {
        refuse!(
            "iSCPreboot has no other volume group with a complete LocalPolicy (Main + Recovery) \
             to serve as a bootable fallback during upgrade"
        );
    }
    println!(
        "  fallback check: {} other complete policy group(s) on iSCPreboot",
        other_complete.len()
    );

    // Check current NVRAM startup default & --from-this-stub rule.
    let original_boot_raw = startup.read_boot_volume_raw()?;
    let current_default = boot::startup_group(&original_boot_raw).ok_or_else(|| {
        Error::Refused("cannot parse system:boot-volume from NVRAM".into())
    })?;
    if args.policy_mode == PolicyMode::FullMainAndRecovery && !args.fallback_default {
        startup.check_name(&stub_name)?;
    }
    let need_default_swap = current_default == vgid;
    let resolve = |paired: &[[u8; 16]]| args.peers.as_ref().map(|peers| {
        let plan = crate::upgrade_source::resolve(
            peers, args, paired, vgid, &stub_name, current_default,
        )?;
        startup.verify_picker(if need_default_swap { &stub_name } else { &plan.fallback })?;
        startup.check_name(&plan.fallback)?;
        let policies = boot::policy_generations_opt(&args.isc, &uuid_text(&plan.group))?;
        boot::check_retire(&vgid, &plan.group, policies.as_ref(), boot::chosen(&vgid_str).is_some(), args.from_this_stub)?;
        println!("  fallback:        {:?} ({})", plan.fallback,
            if need_default_swap { "temporary startup selection" } else { "current default" });
        Ok::<_, Error>(plan)
    }).transpose();
    let automatic = resolve(&other_complete)?;
    let fallback = automatic.as_ref().map(|p| p.fallback.as_str()).or(args.fallback.as_deref());
    if need_default_swap && fallback.is_none() {
        refuse!(
            "stub {stub_name:?} is the current startup default; pass --fallback <volume-name> \
             (for example \"Macintosh HD\") for the temporary NVRAM default swap"
        );
    }
    if boot::chosen(&vgid_str).is_some() && !args.from_this_stub {
        refuse!(
            "this Linux session booted from the target stub; pass --from-this-stub to confirm \
             upgrading the active boot stub"
        );
    }

    if args.interactive && args.dev_allow_unqualified {
        println!("DEVELOPMENT ONLY. Firmware qualification override enabled. You must verify and finalize this upgrade manually after enrollment.");
    }
    if args.interactive && !crate::upgrade_host::confirm(&format!(
        "BREAKING CHANGE. Upgrade {stub_name:?} to firmware {} and replace Stage 1? Your files stay, but the boot policies of every system on this Mac, macOS included, are signed again. After that you must finish in Recovery and cannot go back. If nothing starts any more, the Mac needs a revive from a second Mac. Older kernels in the start menu, such as Asahi's, may not work afterwards.",
        args.firmware
    ))? {
        refuse!("stub upgrade cancelled");
    }
    // Every new upgrade includes a verified channel release or an explicit override.
    let (staged_boot_obj, staged_sha, staged_version, input_sha) =
        prepare_stage1_replacement(&ro, &sys, args)?;

    // Legacy stubs may have a different enrolled object. The new object replaces both.
    let preboot_active = boot::active(&ro.stub, Role::Preboot)?;
    let policy_coih = boot::boot_policy_coih(&args.isc, &vgid_str, preboot_active.as_deref());
    if let Some(enrolled) = boot::enrolled_for(&ro.stub, policy_coih.as_deref())?
        && (sys.boot_bin.is_some() || sys.boot_macho.is_some())
        && !sys.matches_enrolled(&enrolled)
    {
        println!(
            "  Stage 1 migration: legacy boot.bin differs from enrolled Stage 1 ({}); replacing boot.bin with incoming Stage 1",
            boot::short(&enrolled.coih)
        );
    }

    // Validate SEP-commit owner inputs early (before any disk write!).
    if args.policy_mode.uses_sep() && args.commit {
        if enclave.is_none() {
            refuse!(
                "{} mode needs a Secure Enclave transport (/dev/sep-pnon); use --two-trip for the two-visit Recovery fallback",
                args.policy_mode.as_str()
            );
        }
        if injected_owner_secret.is_none() && automatic.is_none()
            && (args.owner_container.is_none() || args.owner_mount.is_none())
        {
            refuse!(
                "{} mode needs --owner-container and --owner-mount to obtain the Mac owner's \
                 keybag records for the Secure Enclave (or pass --two-trip)",
                args.policy_mode.as_str()
            );
        }
    }

    // Check container free space vs growth requirement.
    let free_bytes = ro.stub.free_bytes()?;
    let size_bytes = ro.stub.size_bytes();
    println!(
        "  container:       {} MB total, {} MB free{}",
        size_bytes >> 20,
        free_bytes >> 20,
        if needs_grow {
            format!(" (will grow in place to {} MB after backup)", args.grow_target_mb)
        } else {
            String::new()
        }
    );

    let backup_dir = args.backup_dir.clone().unwrap_or_else(|| {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        PathBuf::from(format!("/var/lib/aurora-stub/backups/{vgid_str}-{ts}"))
    });
    // The journal keeps paths in here, one per tab-separated field, and
    // --rollback may run from another folder.
    let backup_dir = std::path::absolute(backup_dir)?;
    if backup_dir.to_string_lossy().contains(['\t', '\n']) || backup_dir.to_str().is_none() {
        refuse!("the backup folder's name can't be used: {}", backup_dir.display());
    }

    check_backup_destination(&backup_dir)?;

    // Read the required Restore bundle before any owner prompt, backup,
    // container growth or owner sync. A failed transfer needs no rollback.
    let mut media = firmware::UpgradeMedia::prepare(
        &ro,
        firmware::Args {
            ipsw: Some(ipsw_loc.to_string()),
            basesystem: args.basesystem.clone(),
            mode: if args.commit { FwMode::Stage } else { FwMode::DryRun },
            personalize: Some(Personalize {
                apticket: args.apticket.clone(),
                tss_url: args.tss_url.clone(),
                tss_cacert: args.tss_cacert.clone(),
            }),
        },
        &args.firmware,
        &ipsw_build,
        &sfr,
    ).map_err(|e| Error::Refused(format!(
        "restore media preflight failed before backup. No upgrade started. {e}"
    )))?;

    let gain = if needs_grow { grow_target_bytes - ro.stub.size_bytes() } else { 0 };
    media.check_room(&ro, gain)?;
    let kept_bytes = media.kept_bytes(&ro)?;

    // Dry-run stops after preflight + firmware dry-run plan.
    if !args.commit {
        if args.policy_mode.uses_sep() && let Some(plan) = &automatic {
            // The commit needs this before it writes, so a preview must too.
            plan.owner.read(args.owner)?;
        }
        println!("  backup plan:     {}", backup_dir.display());
        println!(
            "  policy plan:     {} (retire target policy{}; {})",
            args.policy_mode.as_str(),
            if need_default_swap {
                format!(
                    " with temporary default swap to {:?}",
                    fallback.unwrap_or("?")
                )
            } else {
                String::new()
            },
            match args.policy_mode {
                PolicyMode::FullMainAndRecovery => {
                    "Linux SEP Full-Security main (0x4E) + recovery (0x52) commit with pre-commit boot restitch -> 1 Recovery visit"
                }
                PolicyMode::Stage1Only => refuse!("Stage 1 only cannot stage firmware"),
                PolicyMode::OneTrip => "Linux SEP recovery-policy commit (legacy) -> 1 Recovery visit",
                PolicyMode::TwoTrip => "2-trip Recovery fallback (no SEP commit)",
            }
        );
        drop(ro);
        let mut dry_session = Session::open(
            Options {
                device: args.device.clone(),
                container: Some(container_uuid),
                journal: match &stale_journal {
                    Some(path) => Some(preview_journal(path)),
                    None => args.journal.clone(),
                },
                isc: Some(args.isc.clone()),
                commit: false,
            },
            false,
        )?;
        media.stage(&mut dry_session, staged_boot_obj)?;
        println!("plan only: nothing was written without --commit.");
        return Ok(());
    }

    // Media preparation and owner interaction can each outlast a charger connection.
    require_power()?;
    // Collect owner password in memory BEFORE writing to disk if a SEP commit
    // mode is selected, so a bad fd or canceled TTY prompt leaves disk untouched!
    let mut owner_files = None;
    let owner_auth = if args.policy_mode.uses_sep() {
        match injected_owner_secret {
            Some(pair) => Some(pair),
            None => {
                let (unlock, vkey) = if let Some(plan) = &automatic {
                    let (files, unlock, key) = plan.owner.read(args.owner)?;
                    if owner_refresh_needed(&ro.stub, &files.user)? {
                        println!("  owner records: refreshing the selected owner on stub Preboot");
                        owner_files = Some(files);
                    }
                    (unlock, key)
                } else {
                    let cont = args.owner_container.as_ref().expect("checked above");
                    let mnt = args.owner_mount.as_ref().expect("checked above");
                    let (vol, grp) =
                        owner::owner_data_volume(cont, args.owner_volume_group, args.allow_stub_owner)?;
                    let user = owner::choose_owner(mnt, &grp, args.owner)?;
                    owner::records(mnt, &vol, &grp, &user)?
                };
                let pw = match args.password_fd {
                    Some(fd) => owner::password_from_fd(fd)?,
                    None => prompt_password_no_echo(&format!(
                        "Password for Mac owner to authorise the Aurora {} stub update: ",
                        args.firmware
                    ))?,
                };
                Some((pw, unlock, vkey))
            }
        }
    } else {
        None
    };

    let mut state = new_upgrade_state(
        args, &ro.stub, args.firmware.clone(), original_boot_raw.clone(),
        source_digest(&ro)?, staged_sha, staged_version,
    );
    if let Some(selection) = &args.selection {
        selection.recheck(&ro.stub, true)?;
    }
    if let Some(path) = &stale_journal {
        archive_stale_journal(path)?;
    }
    drop(ro);
    if let Some(plan) = &automatic {
        if startup.read_boot_volume_raw()? != original_boot_raw {
            refuse!("startup selection changed during preflight");
        }
        state.fallback_name = Some(plan.fallback.clone());
        state.fallback_vgid = Some(uuid_text(&plan.group));
    }
    state.input_stage1_sha256 = Some(input_sha);
    require_power()?;
    state.save(&state_path)?;

    // ---- 2. Verified backups (iSCPreboot, stub container, optional GPT) ----
    #[cfg(test)]
    let skip_dev_backup = args.skip_container_backup_for_test;
    #[cfg(not(test))]
    let skip_dev_backup = false;
    create_verified_backups(
        &backup_dir,
        &args.device,
        &args.isc,
        args.disk.as_deref(),
        &state,
        skip_dev_backup,
        kept_bytes,
    )?;
    media.keep_in(&backup_dir);
    state.backup_dir = Some(backup_dir.display().to_string());
    state.phase = Phase::BackedUp;
    state.save(&state_path)?;

    // Backup verification can take minutes. Leave the verified backups and
    // the BackedUp record available to checked rollback on refusal.
    let verify_before_staging = |grown: bool| {
        require_power().map_err(|e| {
            let reason = match e {
                Error::Refused(reason) => reason,
                other => other.to_string(),
            };
            let size_note = if grown {
                " The larger container stays in place after cancellation."
            } else {
                ""
            };
            Error::Refused(format!(
                "{reason}. Staging has not started.{size_note} Keep the verified backups. Check --status and cancel with --rollback --commit using the original device and state options before retrying."
            ))
        })
    };
    verify_before_staging(false)?;
    // ---- 3. Optional in-place container growth (after verified backup!) ----
    if needs_grow {
        grow_stub_in_place(
            &args.device,
            args.disk.as_deref(),
            container_uuid,
            grow_target_bytes,
        )?;
        verify_before_staging(true)?;
    }

    // ---- 4. Journal missing or stale owner records on the stub only. ----
    if !missing_owner_files.is_empty() && owner_files.is_none()
        && let (Some(cont), Some(mnt)) = (&args.owner_container, &args.owner_mount)
    {
        owner_files = Some(owner::OwnerFiles::from_container(
            cont, mnt, args.owner, args.owner_volume_group, args.allow_stub_owner,
        )?);
    }
    if let Some(files) = owner_files {
        let mut sync_sess = Session::open_tracked(
            Options {
                device: args.device.clone(),
                container: args.container,
                journal: args.journal.clone(),
                isc: Some(args.isc.clone()),
                commit: true,
            },
            true,
            None,
            Some((&state_path, &state)),
        )?;
        owner::sync(&mut sync_sess, &files)?;
        if owner_refresh_needed(&sync_sess.stub, &files.user)? {
            refuse!("could not verify the selected owner on stub Preboot after synchronization");
        }
        let progress = sync_sess.journal.progress.as_ref().expect("tracked owner sync");
        progress.verify(sync_sess.journal.path())?;
        state = progress.state.clone();
    }

    // ---- 5. Unified personalized firmware + Stage 1 staging (no cross-wire) ----
    {
        let mut stage_sess = Session::open_tracked(
            Options {
                device: args.device.clone(),
                container: args.container,
                journal: args.journal.clone(),
                isc: Some(args.isc.clone()),
                commit: true,
            },
            true,
            None,
            Some((&state_path, &state)),
        )?;
        media.stage(&mut stage_sess, staged_boot_obj)?;
        // Verify staged personalized boot objects before touching iSCPreboot.
        firmware::check_staged_for_retire(&stage_sess)?;
        firmware::verify_staged_boot(&stage_sess.stub)?;
        state = seal_staging(&stage_sess.journal)?;
    }
    state.phase = Phase::Staged;
    state.save(&state_path)?;

    // Read the newly staged personalized manifest for SEP policy creation
    // (before touching iSCPreboot).
    let staged_manifest = {
        let ro_after = Session::open(
            Options {
                device: args.device.clone(),
                container: Some(container_uuid),
                journal: args.journal.clone(),
                isc: Some(args.isc.clone()),
                commit: false,
            },
            false,
        )?;
        firmware::policy_preflight(&ro_after.stub, &args.isc)?
    };

    // ---- 6. Temporary NVRAM default swap (if target stub is default) ----
    if let Some(plan) = &automatic {
        // Recheck selection, name and policy after the potentially lengthy media writes.
        let recheck = (|| -> Result<()> {
            if resolve(&paired_groups()?)?.as_ref() != Some(plan)
                || startup.read_boot_volume_raw()? != original_boot_raw
            {
                refuse!("owner or startup selection changed while staging. Keep the upgrade records");
            }
            Ok(())
        })();
        if let Err(e) = recheck {
            unwind_precommit(args, startup, &mut state, &state_path, &e);
            return Err(e);
        }
    }
    if need_default_swap {
        let fb_name = fallback.expect("checked in preflight");
        say!("Switching NVRAM default temporarily to fallback {fb_name:?} ...");
        // Persist intent before writing NVRAM so interruption knows to restore.
        state.switched_default = true;
        state.phase = Phase::DefaultSwapped;
        state.save(&state_path)?;
        let fb_vgid = match startup.set_default_by_name(fb_name) {
            Ok(g) => g,
            Err(e) => {
                unwind_precommit(args, startup, &mut state, &state_path, &e);
                return Err(e);
            }
        };
        if let Some(plan) = &automatic {
            if fb_vgid != plan.group {
                refuse!("the selected fallback group differs from the verified group. Check the startup volume before rebooting and keep all upgrade records");
            }
            if let Err(e) = startup.verify_picker(fb_name) {
                unwind_precommit(args, startup, &mut state, &state_path, &e);
                return Err(e);
            }
        }
        // Persist the resolved fallback group immediately after NVRAM changes so
        // unwind_precommit / run_rollback recognizes the active fallback default
        // if any subsequent check (policies_opt / check_retire) fails.
        state.fallback_vgid = Some(uuid_text(&fb_vgid));
        state.save(&state_path)?;
        if fb_vgid == vgid {
            let e = Error::Refused(format!(
                "fallback {fb_name:?} resolved to the target stub itself; refusing policy-retire"
            ));
            unwind_precommit(args, startup, &mut state, &state_path, &e);
            return Err(e);
        }
        let fb_policies = match boot::policy_generations_opt(&args.isc, &uuid_text(&fb_vgid)) {
            Ok(p) => p,
            Err(e) => {
                unwind_precommit(args, startup, &mut state, &state_path, &e);
                return Err(e);
            }
        };
        if let Err(e) = boot::check_retire(
            &vgid,
            &fb_vgid,
            fb_policies.as_ref(),
            boot::chosen(&vgid_str).is_some(),
            args.from_this_stub,
        ) {
            unwind_precommit(args, startup, &mut state, &state_path, &e);
            return Err(e);
        }
    } else {
        // Record and verify the current non-target default as complete fallback.
        state.fallback_vgid = Some(uuid_text(&current_default));
        state.save(&state_path)?;
        let fb_policies = match boot::policy_generations_opt(&args.isc, &uuid_text(&current_default)) {
            Ok(p) => p,
            Err(e) => {
                unwind_precommit(args, startup, &mut state, &state_path, &e);
                return Err(e);
            }
        };
        if let Err(e) = boot::check_retire(
            &vgid,
            &current_default,
            fb_policies.as_ref(),
            boot::chosen(&vgid_str).is_some(),
            args.from_this_stub,
        ) {
            unwind_precommit(args, startup, &mut state, &state_path, &e);
            return Err(e);
        }
    }

    if let Some(plan) = &automatic {
        if startup.current_default()? != plan.group {
            refuse!("startup group changed before policy retirement. Check the startup volume and keep the upgrade records");
        }
        startup.verify_picker(&plan.fallback)?;
    }

    // ---- 7. Retire entire target LocalPolicy directory ----
    // Record retirement intent BEFORE renaming so an interrupted or lost reply
    // still informs unwind/rollback to check live iSCPreboot state safely.
    // A Full commit writes the new pair beside the old one and sets the old one
    // aside only after the nonce moved: a power cut before that must leave the
    // stub with the policy in force.
    let retire_first = args.policy_mode != PolicyMode::FullMainAndRecovery;
    if retire_first {
        say!("Retiring old LocalPolicy directory for {vgid_str} -> LocalPolicy.before-upgrade ...");
    }
    state.retired_policy = true;
    state.phase = Phase::PolicyRetired;
    state.save(&state_path)?;
    if retire_first
        && let Err(e) = Isc::open(&args.isc, true).and_then(|mut isc| isc.rename_policies(&vgid, true))
    {
        unwind_precommit(args, startup, &mut state, &state_path, &e);
        return Err(e);
    }

    // ---- 8. Linux SEP policy commit (Full main+recovery or legacy recovery-only) ----
    if args.policy_mode == PolicyMode::FullMainAndRecovery {
        let sep = enclave.as_deref_mut().expect("checked in preflight");
        let (pw, unlock, volume_key) = owner_auth.as_ref().expect("checked in preflight");
        let installed_id = match Session::open(
            Options {
                device: args.device.clone(),
                container: Some(container_uuid),
                journal: args.journal.clone(),
                isc: Some(args.isc.clone()),
                commit: false,
            },
            false,
        )
        .and_then(|ro_id| firmware::installed_identity(&ro_id.stub))
        {
            Ok(id) => id,
            Err(e) => {
                unwind_precommit(args, startup, &mut state, &state_path, &e);
                return Err(e);
            }
        };
        let isc_id = match crate::tss::identity_from_isc(&args.isc) {
            Ok(id) => id,
            Err(e) => {
                unwind_precommit(args, startup, &mut state, &state_path, &e);
                return Err(e);
            }
        };
        let mut isc = match Isc::open(&args.isc, true) {
            Ok(i) => i,
            Err(e) => {
                unwind_precommit(args, startup, &mut state, &state_path, &e);
                return Err(e);
            }
        };

        // Record the intended policy kind before entering the SEP transaction
        // so an interrupted run stays clearly distinct from legacy OneTrip.
        state.policy_kind = Some(PolicyKind::FullMainAndRecovery);
        state.save(&state_path)?;

        let tss_url = args
            .tss_url
            .as_deref()
            .unwrap_or(crate::tss::DEFAULT_TSS_URL);
        let tss_cacert = args.tss_cacert.as_deref();
        let mut hook_marked_commit_sent = false;
        let mut interrupted_writer = None;

        let commit_res = policy::run_main_full_with_hook(
            sep,
            &mut isc,
            &policy::Inputs {
                vgid,
                manifest: &staged_manifest,
                unlock,
                volume_key,
                password: pw,
                uid: args.uid,
            },
            policy::Phase::Commit,
            true,
            |proposed| {
                if let Some(ref mut f) = custom_personalize {
                    return f(proposed);
                }
                let target = crate::tss::TargetIdentity {
                    ecid: isc_id.ecid,
                    board_id: Some(isc_id.board_id),
                    chip_id: Some(isc_id.chip_id),
                    security_domain: Some(isc_id.security_domain),
                    production_mode: isc_id.production_mode,
                    security_mode: isc_id.security_mode,
                    ap_nonce: crate::tss::random_bytes()?,
                    sep_nonce: crate::tss::random_bytes()?,
                    snuf: Some(proposed),
                };
                crate::tss::personalize_ticket(&installed_id, &target, tss_url, tss_cacert)
            },
            |manifest_bytes, proposed| {
                // Restitch Preboot/Recovery boot/<nsih> + boot/active inside the
                // tracked staging journal while the SEP transaction is still
                // reversible via 0x04 reset, and refresh staged_journal_sha256.
                // Pass the already-read `isc_id` so we never reopen `iSCPreboot`
                // while `run_main_full_with_hook` holds an exclusive handle.
                let mut restitch_sess = Session::open_tracked(
                    Options {
                        device: args.device.clone(),
                        container: Some(container_uuid),
                        journal: args.journal.clone(),
                        isc: None,
                        commit: true,
                    },
                    true,
                    None,
                    Some((&state_path, &state)),
                )?;
                let restitch = firmware::restitch_boot_bytes(
                    &mut restitch_sess, &isc_id, manifest_bytes,
                );
                // No further journal writes occur in this hook. Retain the writer
                // before propagating any error, including verification and saving
                // commit intent. Only the policy transaction can confirm a reset.
                let journal = &mut restitch_sess.journal;
                interrupted_writer = journal.progress.take().map(|p| (p, journal.path().to_owned()));
                restitch?;
                firmware::check_restitched_for_commit(&restitch_sess)?;
                let journal = &restitch_sess.journal;
                let (progress, _) = interrupted_writer.as_ref().expect("tracked pre-commit restitch");
                progress.verify(journal.path())?;
                state = progress.state.clone();
                state.staging_before = None;
                state.staging_after = None;
                let full = journal.encode_prefix(journal.steps.len());
                if journal.is_empty() || fs::read(journal.path())? != full.as_bytes() {
                    refuse!("cannot confirm restitched staging journal before policy commit");
                }
                state.staged_journal_sha256 = Some(hex(&sha256(full.as_bytes())));
                state.rollback_prefixes = (1..journal.steps.len())
                    .map(|count| hex(&sha256(journal.encode_prefix(count).as_bytes())))
                    .collect();
                state.policy_kind = Some(PolicyKind::FullMainAndRecovery);
                state.boot_restitched = true;
                state.proposed_lpnh_sha256 = Some(hex(&sha256(&proposed)));
                if let Some(ref mut fault) = precommit_fault_hook {
                    fault()?;
                }
                // Close the gap between preparing the final digest and
                // publishing commit intent. Keep a newer record untouched.
                progress.verify(journal.path())?;
                // Persist commit-sent immediately before returning Ok(()) so
                // sudden power loss during iSCPreboot writes or 0x03 commit
                // is never mistaken for safe pre-commit rollback.
                state.policy_commit_sent = true;
                state.phase = Phase::PolicyCommitSent;
                state.save(&state_path)?;
                hook_marked_commit_sent = true;
                Ok(())
            },
            &mut |line| {
                say!("  policy: {line}");
            },
        );
        drop(isc);
        drop(owner_auth);

        match commit_res {
            Ok(Some(outcome)) if outcome.committed => {
                state.policy_kind = Some(outcome.kind);
                state.policy_committed = true;
                state.phase = Phase::PolicyCommitted;
                state.save(&state_path)?;
                // The old generation is no longer in force. Leaving it there is
                // untidy, not unsafe, so the handoff goes on.
                if let Err(e) = Isc::open(&args.isc, true)
                    .and_then(|mut isc| isc.retire_older(&vgid, &crate::hash::hex_upper(&outcome.proposed_lpnh)))
                {
                    warn_line!("Could not set the old policies aside ({e}). The new ones are in force.");
                }
            }
            Ok(_) => {
                state.policy_commit_ambiguous = true;
                state.phase = Phase::PolicyCommitAmbiguous;
                let _ = state.save(&state_path);
                return Err(Error::Verify(
                    "Full-Security policy commit returned without committed confirmation; do not reboot or restore old policies".into(),
                ));
            }
            Err(err)
                if matches!(err, Error::Refused(_))
                    || (matches!(err, Error::Io(_)) && !hook_marked_commit_sent) =>
            {
                // The policy transaction preserves these error types only after
                // a confirmed cleanup and reset, and for a declined commit only
                // with the old nonce still in force. Anything else is Verify and
                // remains ambiguous. So does I/O after the hook: a failed write
                // may have left the new generation behind.
                let err = match err {
                    Error::Refused(why) => Error::Refused(policy::redact(&why)),
                    other => other,
                };
                if let Some((progress, path)) = interrupted_writer
                    && (progress.state.staging_before.is_some() || progress.state.staging_after.is_some())
                {
                    // Never fall back to automatic unwind after a tracked write.
                    // record_reset checks the saved state and both possible digests.
                    let saved = if hook_marked_commit_sent { &state } else { &progress.state };
                    if progress.record_reset(&path, saved).is_ok() {
                        warn_line!("Boot file update stopped. Keep the fallback selected. Review --rollback without --commit.");
                    } else {
                        warn_line!("Could not save the reset record. Keep the fallback and upgrade records.");
                    }
                } else if matches!(err, Error::Refused(_)) {
                    unwind_precommit(args, startup, &mut state, &state_path, &err);
                } else {
                    warn_line!("Pre-commit I/O error. Keep the fallback and upgrade records.");
                }
                return Err(err);
            }
            Err(e) => {
                // Refused 0x04 reset (Error::Verify) or unknown commit outcome
                // after PolicyCommitSent: FAIL CLOSED.
                state.policy_commit_ambiguous = true;
                state.phase = Phase::PolicyCommitAmbiguous;
                let _ = state.save(&state_path);
                let redacted = match e {
                    Error::Verify(m) => Error::Verify(policy::redact(&m)),
                    Error::Refused(m) => Error::Refused(policy::redact(&m)),
                    other => other,
                };
                warn_line!(
                    "CRITICAL: Secure Enclave Full-Security policy commit outcome is unknown or \
                     post-commit verification failed. DO NOT reboot and DO NOT blindly restore \
                     pre-commit iSCPreboot backups. Inspect SEP nonces and iSCPreboot first."
                );
                return Err(redacted);
            }
        }

        if !args.fallback_default
            && let Err(error) = select_for_recovery(startup, &mut state)
        {
            warn_line!("Policy committed. Startup verification failed. Do not reboot or restore old policies.");
            return Err(error);
        }
    } else if args.policy_mode == PolicyMode::OneTrip {
        let sep = enclave.as_deref_mut().expect("checked in preflight");
        let (pw, unlock, volume_key) = owner_auth.as_ref().expect("checked in preflight");
        let mut isc = match Isc::open(&args.isc, true) {
            Ok(i) => i,
            Err(e) => {
                unwind_precommit(args, startup, &mut state, &state_path, &e);
                return Err(e);
            }
        };

        // Mark commit-sent BEFORE invoking SEP commit so sudden power loss is
        // never mistakenly treated as safe for blind pre-commit rollback.
        state.policy_kind = Some(PolicyKind::RecoveryOnly);
        state.policy_commit_sent = true;
        state.phase = Phase::PolicyCommitSent;
        state.save(&state_path)?;

        let commit_res = policy::run(
            sep,
            &mut isc,
            &policy::Inputs {
                vgid,
                manifest: &staged_manifest,
                unlock,
                volume_key,
                password: pw,
                uid: args.uid,
            },
            policy::Phase::Commit,
            &mut |line| {
                say!("  policy: {line}");
            },
        );
        drop(isc);
        drop(owner_auth);

        match commit_res {
            Ok(()) => {
                state.policy_committed = true;
                state.phase = Phase::PolicyCommitted;
                state.save(&state_path)?;
            }
            Err(Error::Refused(why)) => {
                // Definite refusal before/at commit: `policy::run` removed any
                // new files and reset the nonce transaction. Safe to unwind!
                state.policy_commit_sent = false;
                state.phase = Phase::PolicyRetired;
                state.save(&state_path)?;
                let err = Error::Refused(policy::redact(&why));
                unwind_precommit(args, startup, &mut state, &state_path, &err);
                return Err(err);
            }
            Err(e) => {
                // Unknown commit outcome or post-commit verification failure:
                // FAIL CLOSED. Forbid reboot AND forbid blind rollback!
                state.policy_commit_ambiguous = true;
                state.phase = Phase::PolicyCommitAmbiguous;
                state.save(&state_path)?;
                let redacted = match e {
                    Error::Verify(m) => Error::Verify(policy::redact(&m)),
                    other => other,
                };
                warn_line!(
                    "CRITICAL: Secure Enclave policy commit outcome is unknown or post-commit \
                     verification failed. DO NOT reboot and DO NOT blindly restore pre-commit \
                     iSCPreboot backups. Inspect SEP nonces and iSCPreboot first."
                );
                return Err(redacted);
            }
        }

        // Restore target stub as NVRAM default unless --fallback-default was requested.
        if state.switched_default && !args.fallback_default {
            if let Some(raw) = &state.original_boot_volume_raw {
                say!("Restoring {stub_name:?} as NVRAM startup default ...");
                if let Err(error) = startup.restore_boot_volume_raw(raw) {
                    if let Some(warning) = handoff_warning(&state) {
                        warn_line!("{warning}");
                    }
                    return Err(error);
                }
                state.switched_default = false;
            }
        }
    } else if state.switched_default && !args.fallback_default {
        // Two-trip mode (Neo step 8): restore target stub default if requested.
        if let Some(raw) = &state.original_boot_volume_raw {
            say!("Restoring {stub_name:?} as NVRAM startup default (two-trip Neo step 8) ...");
            if let Err(error) = startup.restore_boot_volume_raw(raw) {
                if let Some(warning) = handoff_warning(&state) {
                    warn_line!("{warning}");
                }
                return Err(error);
            }
            state.switched_default = false;
        }
    }

    state.phase = Phase::ReadyForRecovery;
    state.save(&state_path)?;

    finish_handoff(&state, args)
}

fn finish_handoff(state: &UpgradeState, args: &Args) -> Result<()> {
    print_user_steps(state, args);
    if args.poweroff || (args.interactive && crate::upgrade_host::confirm("Power off now?")?) {
        say!("Powering off now ...");
        let status = Command::new("systemctl").arg("poweroff").status()?;
        if !status.success() {
            refuse!("systemctl poweroff exited with status {status}");
        }
    }
    Ok(())
}

/// Best-effort clean pre-commit unwind when a step fails BEFORE any SEP commit.
///
/// Fail-closed: if ANY step (policy restore or container rollback) fails or
/// cannot verify live state, keeps the fallback NVRAM default and preserves
/// the state file rather than restoring the target default over an un-rolled
/// stub.
fn unwind_precommit<S: StartupControl>(
    args: &Args,
    startup: &mut S,
    state: &mut UpgradeState,
    state_path: &Path,
    cause: &Error,
) {
    if !state.rollback_permitted() {
        return;
    }
    warn_line!("upgrade-stub: step failed ({cause}); unwinding pre-commit changes ...");
    // Use exactly the same checks as an explicit rollback. Never undo a
    // different transaction if the recorded state changed or went missing.
    let (Some(cid), Some(group)) = (
        parse_uuid(&state.container_uuid),
        parse_uuid(&state.vgid),
    ) else {
        warn_line!("  cannot confirm the original volume group, keeping upgrade records");
        return;
    };
    if !matches!(
        UpgradeState::load(state_path, &cid, &group),
        Ok(Some(ref current)) if current == state
    ) || args.container != Some(cid)
        || !args.commit
    {
        warn_line!("  upgrade state changed, keeping the fallback and upgrade records");
        return;
    }
    if let Err(e) = run_rollback(args, startup) {
        warn_line!("  rollback stopped ({e}), keeping upgrade records");
    }
}

fn print_user_steps(state: &UpgradeState, args: &Args) {
    match state.policy_mode {
        PolicyMode::FullMainAndRecovery | PolicyMode::Stage1Only => {
            say!(
                "\nREADY FOR RECOVERY\n  \
                 1. Shut down and wait for the Mac to power off.\n  \
                 2. Hold the power button until Startup Options loads.\n  \
                 3. Select {:?}, then Continue. Leave the Options icon alone.\n  \
                 4. Enter the Mac owner's password when Finish Installation asks. It will enroll Stage 1 and restart.\n  \
                 If you see \"not paired\", power off and repeat the same selection once.\n  \
                 If it happens again, stop and keep the upgrade records. Do not restore old policies.",
                state.stub_name
            );
        }
        PolicyMode::OneTrip => {
            say!(
                "\nREADY FOR RECOVERY (one-trip upgrade staged and Recovery policy committed):\n  \
                 1. Shut down this Mac (`sudo poweroff`) and wait 25 seconds.\n  \
                 2. Press and hold the power button until \"Loading startup options...\" appears,\n     \
                    then select {:?}.\n  \
                 3. Enter the Mac owner's password in the paired macOS {} 1TR window.\n     \
                    Finish Installation will create the main LocalPolicy, enroll Stage 1,\n     \
                    and restart directly into Linux on macOS {} firmware.\n  \
                 4. Back in Linux, run:\n     \
                    sudo aurora-stub upgrade-stub --verify --device <stub> --isc <isc>\n     \
                    sudo aurora-stub upgrade-stub --finalize --commit --device <stub> --container-uuid {} --isc <isc>\n     \
                    Then check the running radio firmware as described by --finalize.\n\n  \
                 Note: the new Secure Enclave policy generation is already committed;\n  \
                 do NOT restore pre-commit iSCPreboot backups.",
                state.stub_name, state.target_firmware, state.target_firmware, state.container_uuid
            );
        }
        PolicyMode::TwoTrip => {
            say!(
                "\nREADY FOR RECOVERY (two-trip fallback staged, old policy retired):\n  \
                 1. Shut down this Mac (`sudo poweroff`) and wait 25 seconds.\n  \
                 2. Hold the power button until \"Loading startup options...\" appears and select {:?}.\n     \
                    In Fallback Recovery, authorize {:?} in Apple Startup Disk (owner password once)\n     \
                    to create its macOS {} LocalPolicy, then shut down.\n  \
                 3. Hold the power button again and select {:?} to enter paired macOS {} 1TR.\n     \
                    Finish Installation will enroll Stage 1 and restart into Linux.\n  \
                 4. To undo before entering Recovery (while still in Linux):\n     \
                    sudo aurora-stub upgrade-stub --rollback --commit --device <stub> --container-uuid {} --isc <isc>",
                state.stub_name,
                state.stub_name,
                state.target_firmware,
                state.stub_name,
                state.target_firmware,
                state.container_uuid
            );
        }
    }
    if args.interactive && state.dev_allow_unqualified {
        say!("Development upgrade. After Linux boots through the upgraded stub, run these in order. Stop if verification fails.");
        say!("  sudo aurora-stub upgrade-stub --target {} --verify", state.vgid);
        say!("  sudo aurora-stub upgrade-stub --target {} --finalize --commit", state.vgid);
    }
    if args.state_path.is_some() || args.journal.is_some() {
        say!("For verification, finalization or rollback, add the original overrides to each command.");
        if let Some(p) = &args.state_path {
            say!("  State file (--state) {p:?}");
        }
        if let Some(p) = &args.journal {
            say!("  Journal (--journal) {p:?}");
        }
        say!("Resolve relative paths from the original working directory.");
    }
}

/// Prepare optional replacement Stage 1 (verifying digest, 16 KiB alignment,
/// anti-downgrade, ESP Stage 2 chainload, and `step2.sh` format compatibility).
fn prepare_stage1_replacement(
    session: &Session,
    sys: &SystemState,
    args: &Args,
) -> Result<(StagedBootObject, String, Option<String>, String)> {
    let stub = &session.stub;
    let installed = firmware::installed_release(stub)?;
    let resolved = if args.aura_version.is_some() || (args.stage1.is_none() && args.stage1_manifest.is_none()) {
        let soc = qualify::soc_from_chip_id(&installed.chip)?;
        // An offline image may belong to a different Mac. Use the type
        // of the open file, even if the path has since changed.
        if !session.is_image {
            let (host, _) = qualify::detect_soc_board(
                None, None, Some(&installed.chip), Some(&installed.device_class),
            )?;
            if host != soc {
                refuse!("installed stub and running SoC disagree");
            }
        }
        match args.aura_version.as_deref() {
            Some(path) if stage1_release::custom_path(path) => {
                stage1_release::resolve_custom(path, &soc, args.custom)?
            }
            selector => {
                let target = if args.policy_mode == PolicyMode::Stage1Only {
                    &installed.version
                } else {
                    &args.firmware
                };
                crate::stage1_catalog::resolve(selector, &soc, target, args.commit)?
            }
        }
    } else {
        let resolved = stage1_release::resolve(&Stage1Spec {
            spec: args.stage1.clone().unwrap_or_else(|| "latest".into()),
            format: args.stage1_format,
            expected_sha256: args.stage1_sha256.clone(),
            manifest: args.stage1_manifest.clone(),
            allow_unqualified: args.dev_allow_unqualified,
        })?;
        stage1_release::check_chip(&resolved.bytes, &qualify::soc_from_chip_id(&installed.chip)?)?;
        resolved
    };
    let Some(current_stage1) = sys.active_stage1() else {
        refuse!("current Finish Installation boot.bin is missing");
    };
    let chosen_ver = boot::chosen(&stub.vgid_text()).and_then(|props| {
        props
            .into_iter()
            .find(|(k, _)| matches!(*k, "aura-stage1-version" | "m1n1-stage1-version"))
            .map(|(_, v)| v)
    });
    let current_ver = m1n1::version(current_stage1).or(chosen_ver);
    let current_id = stage1_release::classify_stage1_bytes(
        current_stage1,
        current_ver.as_deref(),
    );
    let candidate_id = stage1_release::classify_stage1_bytes(
        &resolved.bytes,
        resolved.version.as_deref(),
    );
    stage1_release::check_no_downgrade_identity(
        &current_id,
        current_ver.as_deref(),
        &candidate_id,
        resolved.version.as_deref(),
        args.allow_downgrade,
    )?;
    let Some(vars) = m1n1::variables(current_stage1).filter(|v| !v.is_empty()) else {
        refuse!("current boot.bin carries no chainload variables to preserve");
    };
    if sys.is_native_installer_app() && args.step2.is_none() {
        return prepare_native_recovery_stage1(stub, sys, args, &installed, resolved, &vars);
    }
    let prepared = m1n1::prepare(&resolved.bytes, resolved.format, &vars)?;
    firmware::check_fuos_alignment(
        prepared.len(),
        None,
        &args.firmware,
        "incoming Stage 1 boot.bin",
    )?;
    stage1::check_stage2_pair(
        &vars,
        &stage1::Stage2Check {
            esp: args.esp.as_deref(),
            expected_version: resolved.version.as_deref(),
            installed_stage2: args.stage2_bin.as_deref(),
            allow_downgrade: args.allow_downgrade,
        },
    )?;

    let vgid_text = stub.vgid_text();
    let preboot_uuid = uuid_text(&stub.vol(Role::Preboot).uuid);
    let current_step2 = sys.step2.as_deref().unwrap_or_default();
    let distro = crate::system::step2_value(current_step2, "DISTRO").unwrap_or("Aurora Linux");
    let step2 = match &args.step2 {
        Some(template) => {
            let text = fs::read_to_string(template)?;
            Some(
                text.replace("##DISTRO##", distro)
                    .replace("##VGID##", &vgid_text)
                    .replace("##PREBOOT##", &preboot_uuid),
            )
        }
        None => None,
    };

    // Load optional companion launcher files (e.g. aurora-stage1-enrol.sh,
    // aurora-auth-pty.sh) placed beside step2.sh in Finish Installation.app.
    let mut companions = Vec::with_capacity(args.launcher_files.len());
    let mut seen_names = std::collections::BTreeSet::new();
    for path in &args.launcher_files {
        let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
            refuse!("--launcher-file {} has no valid file name", path.display());
        };
        if fname.is_empty()
            || fname == "."
            || fname == ".."
            || fname == "boot.bin"
            || fname == "step2.sh"
            || fname.contains('/')
            || fname.contains('\\')
        {
            refuse!("invalid --launcher-file name {fname:?}");
        }
        if !seen_names.insert(fname.to_string()) {
            refuse!("duplicate --launcher-file name {fname:?}");
        }
        let bytes = fs::read(path)?;
        if bytes.len() > (8 << 20) {
            refuse!("--launcher-file {} exceeds 8 MiB limit", path.display());
        }
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            let raw = fs::metadata(path)?.permissions().mode() & 0o777;
            if raw & 0o111 != 0 { 0o755 } else { 0o644 }
        };
        #[cfg(not(unix))]
        let mode = 0o755;
        companions.push(firmware::LauncherFile {
            name: fname.to_string(),
            bytes,
            mode: mode as u16,
        });
    }

    // Validate that the launcher bundle (step2.sh + companion scripts) enrolls
    // `resolved.format`, supplies every referenced helper script (e.g. PTY
    // helper), and binds its enrolled Stage 1 object to `prepared` (installer #410).
    let enrolling = step2
        .as_deref()
        .or(sys.step2.as_deref())
        .unwrap_or_default();
    crate::window::check(&installed.chip, &prepared, enrolling)?;
    validate_launcher_bundle(stub, enrolling, &companions, resolved.format, &prepared)?;
    let prepared_sha = hex(&sha256(&prepared));
    println!(
        "  Stage 1:         {} ({:?}, {} bytes, version {}, digest verified={}{})",
        resolved.source_label,
        resolved.format,
        prepared.len(),
        resolved.version.as_deref().unwrap_or("unknown"),
        yes(resolved.verified_digest),
        if companions.is_empty() {
            String::new()
        } else {
            format!(", {} launcher companion(s)", companions.len())
        }
    );
    Ok((
        StagedBootObject {
            boot_bin: prepared,
            step2,
            companions,
            native_recovery: None,
        },
        prepared_sha,
        resolved.version,
        hex(&resolved.sha256),
    ))
}

/// Prepare a Stage 1 update for a native macOS Aurora Installer stub
/// (`AppName = "Aurora Installer.app"`).
///
/// `Aurora Installer.app` does not run `Finish Installation.app/.../step2.sh`
/// or enroll `Finish Installation.app/.../boot.bin`; instead it verifies and
/// enrolls `Aurora/Recovery/InstallData/AuraPayloads/macho/aura-boot.macho`
/// (expanding it for the execute window on M4/M5/Neo) against
/// `manifest.json`, `install-config.json`, and `installation.json`, and then
/// writes `boot.bin` and `boot.macho` once `kmutil configure-boot` succeeds.
fn prepare_native_recovery_stage1(
    stub: &Stub,
    sys: &SystemState,
    args: &Args,
    installed: &firmware::Release,
    resolved: stage1_release::ResolvedStage1,
    vars: &[String],
) -> Result<(StagedBootObject, String, Option<String>, String)> {
    use crate::json::{self, Value};
    use crate::system::{
        NATIVE_INSTALL_CONFIG, NATIVE_MACHO_STAGE1, NATIVE_MANIFEST, NATIVE_PENDING,
        NATIVE_RAW_STAGE1, NATIVE_RECEIPT,
    };

    if !args.launcher_files.is_empty() {
        refuse!("--launcher-file applies only to shell step2.sh stubs, not Aurora Installer.app");
    }
    if sys.boot_macho.is_none() {
        refuse!("native Aurora Installer stub is missing Finish Installation boot.macho");
    }
    if stub.find(Role::System, NATIVE_PENDING)?.is_some() {
        refuse!("native Aurora Installer setup is unfinished (installation.pending.json exists)");
    }

    let read_json = |path: &str, limit: u64| -> Result<Value> {
        let Some(bytes) = stub.read_optional(Role::System, path, limit)? else {
            refuse!("native Aurora Installer metadata {path} is missing");
        };
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| Error::Refused(format!("{path} is not valid UTF-8")))?;
        json::parse(text)
    };

    let receipt = read_json(NATIVE_RECEIPT, 65_536)?;
    if receipt.str_field("status") != Some("installed") {
        refuse!("native Aurora Installer receipt {NATIVE_RECEIPT} is not in installed state");
    }
    let mut config = read_json(NATIVE_INSTALL_CONFIG, 65_536)?;
    if config.get("schema").and_then(Value::as_u64) != Some(2) {
        refuse!("unsupported schema in {NATIVE_INSTALL_CONFIG}");
    }
    let system_uuid = uuid_text(&stub.vol(Role::System).uuid);
    let group_uuid = stub.vgid_text();
    let preboot_uuid = uuid_text(&stub.vol(Role::Preboot).uuid);
    let Some((esp_uuid, vars_stage2_path)) = m1n1::chainload(vars) else {
        refuse!("current Stage 1 carries no chainload variable");
    };
    let uuid_eq = |field: &str, want: &str| {
        config
            .str_field(field)
            .is_some_and(|got| got.eq_ignore_ascii_case(want))
    };
    if !uuid_eq("systemUUID", &system_uuid)
        || !uuid_eq("groupUUID", &group_uuid)
        || !uuid_eq("prebootUUID", &preboot_uuid)
        || !uuid_eq("espUUID", &esp_uuid)
    {
        refuse!("{NATIVE_INSTALL_CONFIG} UUIDs do not match this stub or ESP");
    }

    let execute_window = crate::window::uses_execute_window(&installed.chip)?;
    let target_boot_mode = if execute_window {
        "macho"
    } else {
        "macho-standard"
    };
    let expected_stage2_path = if execute_window {
        "m1n1/boot-ctxr.bin"
    } else {
        "m1n1/boot.bin"
    };
    let recorded_boot_mode = config.str_field("bootMode").unwrap_or_default().to_string();
    let mode_matches = if execute_window {
        recorded_boot_mode == "macho"
    } else {
        matches!(recorded_boot_mode.as_str(), "macho-standard" | "raw")
    };
    if !mode_matches {
        refuse!(
            "{NATIVE_INSTALL_CONFIG} bootMode {recorded_boot_mode:?} does not match chip {} (expected {target_boot_mode:?})",
            installed.chip
        );
    }
    if config.str_field("stage2Path") != Some(expected_stage2_path)
        || vars_stage2_path != expected_stage2_path
    {
        refuse!(
            "native Stage 1 Stage 2 path does not match {expected_stage2_path:?} for chip {}",
            installed.chip
        );
    }

    let mut manifest = read_json(NATIVE_MANIFEST, 1 << 20)?;
    if manifest.get("schema").and_then(Value::as_u64) != Some(2) {
        refuse!("unsupported schema in {NATIVE_MANIFEST}");
    }
    {
        let Some(files) = manifest.get("files").and_then(Value::as_object) else {
            refuse!("{NATIVE_MANIFEST} has no files inventory");
        };
        for req in ["raw/aura-raw.bin", "macho/aura-boot.macho", "raw/boot.bin"] {
            if !files.contains_key(req) {
                refuse!("{NATIVE_MANIFEST} is missing required entry {req:?}");
            }
        }
    }
    if stub.find(Role::System, NATIVE_RAW_STAGE1)?.is_none()
        || stub.find(Role::System, NATIVE_MACHO_STAGE1)?.is_none()
    {
        refuse!("native Aurora Installer payload Stage 1 files are missing");
    }

    let (prepared_raw, prepared_macho) = match resolved.format {
        Format::Raw => {
            let Some(macho_src) = &resolved.macho_bytes else {
                refuse!(
                    "native Aurora Installer.app stubs require a Mach-O Stage 1 boot object \
                     (aura-boot.macho) alongside raw aura.bin"
                );
            };
            let raw = m1n1::prepare(&resolved.bytes, Format::Raw, vars)?;
            let macho = crate::window::fill_macho(macho_src, &resolved.bytes, &raw)?;
            (raw, macho)
        }
        Format::MachO => {
            let extracted_raw = crate::window::extract_macho_raw(&resolved.bytes)?;
            let raw = m1n1::prepare(&extracted_raw, Format::Raw, vars)?;
            let macho = if m1n1::variables(&extracted_raw).is_some_and(|v| v.is_empty()) {
                crate::window::fill_macho(&resolved.bytes, &extracted_raw, &raw)?
            } else {
                m1n1::prepare(&resolved.bytes, Format::MachO, vars)?
            };
            (raw, macho)
        }
    };

    crate::window::validate_unpadded_macho(&prepared_macho)?;
    if let Some(owner_choice) = receipt.str_field("startupKeys")
        && owner_choice != "aurora"
    {
        refuse!(
            "this native installation uses a custom Stage 2 owner key ({owner_choice}); \
             update Stage 1 from macOS Aurora Installer"
        );
    }
    if config.get("secureBootLabKey").and_then(Value::as_bool) == Some(true)
        && prepared_macho
            .windows(16)
            .any(|w| w == b"AURORA-S1-KEY01\0")
    {
        refuse!(
            "this native lab-key installation modifies Stage 1's key block during Recovery; \
             update Stage 1 from macOS Aurora Installer"
        );
    }

    let target_fw = if args.policy_mode == PolicyMode::Stage1Only {
        installed.version.as_str()
    } else {
        args.firmware.as_str()
    };
    firmware::check_fuos_alignment(
        prepared_raw.len(),
        None,
        target_fw,
        "incoming Stage 1 boot.bin",
    )?;
    firmware::check_fuos_alignment(
        prepared_macho.len(),
        None,
        target_fw,
        "incoming Stage 1 boot.macho",
    )?;
    stage1::check_stage2_pair(
        vars,
        &stage1::Stage2Check {
            esp: args.esp.as_deref(),
            expected_version: resolved.version.as_deref(),
            installed_stage2: args.stage2_bin.as_deref(),
            allow_downgrade: args.allow_downgrade,
        },
    )?;

    let (expected_enrolled_sha256, expanded_bytes) = if execute_window {
        let Some((sha, sz)) = crate::window::expanded_sha256_and_size(&prepared_macho) else {
            refuse!("incoming Mach-O Stage 1 cannot be expanded for this chip's execute window");
        };
        (sha, Some(sz))
    } else {
        (sha256(&prepared_macho), None)
    };

    let new_macho_sha = hex(&sha256(&prepared_macho));
    let new_raw_sha = hex(&sha256(&prepared_raw));
    let receipt_window = receipt.get("executeWindowSize").and_then(Value::as_u64);
    let expected_window = execute_window.then_some(crate::window::EXECUTE_WINDOW_SIZE);
    let cleanup_pending = receipt
        .get("stage1CleanupPending")
        .and_then(Value::as_bool)
        == Some(true);
    if args.policy_mode == PolicyMode::Stage1Only
        && !cleanup_pending
        && receipt.str_field("stage1SHA256") == Some(new_macho_sha.as_str())
        && receipt.str_field("stage2Path") == Some(expected_stage2_path)
        && receipt.str_field("mode") == Some(target_boot_mode)
        && receipt_window == expected_window
    {
        refuse!("the requested Stage 1 is already installed");
    }

    let install_config_json = if recorded_boot_mode != target_boot_mode {
        if let Some(obj) = config.as_object_mut() {
            obj.insert("bootMode".into(), Value::Str(target_boot_mode.into()));
        }
        Some(config.to_pretty_string().into_bytes())
    } else {
        None
    };

    {
        let obj = manifest
            .as_object_mut()
            .ok_or_else(|| Error::Refused(format!("{NATIVE_MANIFEST} is not a JSON object")))?;
        obj.insert("defaultMode".into(), Value::Str(target_boot_mode.into()));
        let mut mode_entry = std::collections::BTreeMap::new();
        mode_entry.insert("espPath".into(), Value::Str(expected_stage2_path.into()));
        let mut modes = std::collections::BTreeMap::new();
        modes.insert(target_boot_mode.into(), Value::Object(mode_entry));
        obj.insert("modes".into(), Value::Object(modes));
        let files = obj
            .get_mut("files")
            .and_then(Value::as_object_mut)
            .ok_or_else(|| Error::Refused(format!("{NATIVE_MANIFEST} files is not an object")))?;
        files.remove("macho/aura-secure-boot.macho");
        let make_entry = |bytes_len: usize, sha: String| {
            let mut m = std::collections::BTreeMap::new();
            m.insert("bytes".into(), Value::Int(bytes_len as i64));
            m.insert("sha256".into(), Value::Str(sha));
            Value::Object(m)
        };
        files.insert(
            "raw/aura-raw.bin".into(),
            make_entry(prepared_raw.len(), new_raw_sha),
        );
        files.insert(
            "macho/aura-boot.macho".into(),
            make_entry(prepared_macho.len(), new_macho_sha),
        );
    }
    let manifest_json = manifest.to_pretty_string().into_bytes();

    println!(
        "  Stage 1:         {} (native Aurora Installer Mach-O {}, {} bytes, version {}, digest verified={})",
        resolved.source_label,
        target_boot_mode,
        prepared_macho.len(),
        resolved.version.as_deref().unwrap_or("unknown"),
        yes(resolved.verified_digest),
    );
    let staged_sha = hex(&expected_enrolled_sha256);
    Ok((
        StagedBootObject {
            boot_bin: prepared_raw,
            step2: None,
            companions: Vec::new(),
            native_recovery: Some(firmware::NativeRecoveryStage1 {
                boot_macho: prepared_macho,
                manifest_json,
                install_config_json,
                expanded_bytes,
            }),
        },
        staged_sha,
        resolved.version,
        hex(&resolved.sha256),
    ))
}

fn script_enrolls_format(text: &str, format: Format) -> bool {
    m1n1::step2_enrolls(text, format)
        || (text.contains("kmutil")
            && text.contains("configure-boot")
            && match format {
                Format::Raw => text.contains("--raw"),
                Format::MachO => text.contains("macho") || !text.contains("--raw"),
            })
}

/// Drop the shell expansions that only cut or replace text, such as Asahi's
/// `${self%%step2.sh}`. Their pattern isn't a file the script uses.
fn without_pattern_expansions(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while let Some(start) = rest.find("${") {
        let body = &rest[start + 2..];
        let name = body
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(body.len());
        let end = body.find('}');
        out.push_str(&rest[..start]);
        match end {
            Some(end) if name > 0 && name < end && body[name..].starts_with(['%', '#', '/']) => {
                out.push(' ');
                rest = &body[end + 1..];
            }
            _ => {
                out.push_str("${");
                rest = body;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Extract referenced resource filenames ending with any of `suffixes` from
/// non-comment lines of a launcher shell script.
fn extract_script_file_refs(text: &str, suffixes: &[&str]) -> std::collections::BTreeSet<String> {
    let mut out = std::collections::BTreeSet::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = without_pattern_expansions(line);
        // Strip inline `# ...` comments outside quotes simply by splitting tokens.
        for tok in line.split(|c: char| {
            c.is_ascii_whitespace()
                || matches!(c, '"' | '\'' | ';' | '(' | ')' | '{' | '}' | '&' | '|' | '=' | ',' | '`')
        }) {
            if tok.starts_with('#') {
                break;
            }
            let base = tok.rsplit('/').next().unwrap_or(tok);
            if base.is_empty() || base.contains('$') || base.contains('*') {
                continue;
            }
            if suffixes.iter().any(|s| base.ends_with(s)) {
                out.insert(base.to_string());
            }
        }
    }
    out
}

/// Validate a launcher bundle (`step2.sh` plus optional companion scripts) for
/// completeness and Stage 1 object binding (installer #410):
/// 1. Either `step2.sh` enrolls `format`, or `step2.sh` invokes a staged
///    companion script that enrolls `format`.
/// 2. Every local helper script (`*.sh`, `*.py`, `*.exp`, `*.pl`, `*.rb`)
///    referenced by `step2.sh` or any staged companion exists either in
///    `companions` or already in `Finish Installation.app/Contents/Resources/`.
/// 3. The enrolling launcher references `boot.bin` OR references a companion
///    Stage 1 object file (`*.macho` / `*.bin`) whose bytes match `prepared`
///    byte-for-byte.
fn validate_launcher_bundle(
    stub: &Stub,
    enrolling: &str,
    companions: &[firmware::LauncherFile],
    format: Format,
    prepared: &[u8],
) -> Result<()> {
    let step2_enrolls = m1n1::step2_enrolls(enrolling, format);
    let mut enrolling_companions = Vec::new();
    for c in companions {
        let Ok(text) = std::str::from_utf8(&c.bytes) else {
            continue;
        };
        if script_enrolls_format(text, format) && enrolling.contains(&c.name) {
            enrolling_companions.push((c.name.as_str(), text));
        }
    }
    if !step2_enrolls && enrolling_companions.is_empty() {
        refuse!(
            "step2.sh (and invoked companion launchers) do not enroll a {:?} Stage 1 object; \
             pass --step2 / --launcher-file with a matching script",
            format
        );
    }

    // 2. Check all referenced helper scripts exist in companions or on the stub.
    let companion_names: std::collections::BTreeSet<&str> =
        companions.iter().map(|c| c.name.as_str()).collect();
    let mut all_scripts: Vec<&str> = vec![enrolling];
    for c in companions {
        if let Ok(text) = std::str::from_utf8(&c.bytes) {
            all_scripts.push(text);
        }
    }
    let helper_suffixes = [".sh", ".py", ".exp", ".pl", ".rb"];
    for script in &all_scripts {
        for dep in extract_script_file_refs(script, &helper_suffixes) {
            if dep == "step2.sh" || companion_names.contains(dep.as_str()) {
                continue;
            }
            let rel = format!("Finish Installation.app/Contents/Resources/{dep}");
            if stub.find(Role::System, &rel)?.is_none() {
                refuse!(
                    "launcher script references helper {dep:?}, which is neither passed via \
                     --launcher-file nor present in Finish Installation.app/Contents/Resources"
                );
            }
        }
    }

    // 3. Verify Stage 1 payload binding: enrolling scripts must reference
    //    `boot.bin` or a companion `.macho`/`.bin` identical to `prepared`.
    let mut obj_refs = extract_script_file_refs(enrolling, &[".bin", ".macho"]);
    for (_, text) in &enrolling_companions {
        obj_refs.extend(extract_script_file_refs(text, &[".bin", ".macho"]));
    }
    let refs_boot_bin = obj_refs.contains("boot.bin");
    let mut bound_companion = false;
    for obj in &obj_refs {
        if obj == "boot.bin" {
            continue;
        }
        if let Some(comp) = companions.iter().find(|c| c.name == *obj) {
            if comp.bytes == prepared {
                bound_companion = true;
            } else {
                refuse!(
                    "launcher references Stage 1 file {obj:?}, whose contents do not match the \
                     prepared boot.bin"
                );
            }
        } else if !refs_boot_bin {
            refuse!(
                "launcher references Stage 1 file {obj:?}, which is not bound to the prepared \
                 boot.bin"
            );
        }
    }
    if !refs_boot_bin && !bound_companion {
        refuse!(
            "launcher does not reference boot.bin (or a companion Stage 1 object matching the \
             prepared boot.bin)"
        );
    }
    Ok(())
}

fn owner_refresh_needed(stub: &Stub, user: &[u8; 16]) -> Result<bool> {
    let group = stub.vgid_text();
    for name in owner::OWNER_FILES {
        let path = format!("{group}/var/db/{name}");
        let Some(bytes) = stub.read_optional(Role::Preboot, &path, 1 << 20)? else {
            return Ok(true);
        };
        if owner::check_owner_record(name, &bytes, user).is_err() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn check_stub_owner_files(stub: &Stub) -> Result<Vec<&'static str>> {
    let vgid = stub.vgid_text();
    let mut missing = Vec::new();
    for name in owner::OWNER_FILES {
        if !stub
            .find(Role::Preboot, &format!("{vgid}/var/db/{name}"))?
            .is_some_and(|n| n.kind == stub::Kind::File)
        {
            missing.push(name);
        }
    }
    Ok(missing)
}

fn check_upgrade_power(growing: bool) -> Result<()> {
    use crate::growth_power::{check_growth_power_in, detect_chassis_requires_battery};

    let sample_power = |root: &Path, chassis: Option<&str>| {
        let require_battery = detect_chassis_requires_battery(chassis);
        if growing {
            check_growth_power_in(root, require_battery)
        } else {
            check_ac_power_in(root, require_battery)
        }
    };
    #[cfg(test)]
    if let Some(sample) = tests::sample_test_power(&sample_power) {
        return sample;
    }
    sample_power(Path::new("/sys/class/power_supply"), None)
}

fn check_ac_power_in(root: &Path, require_battery: bool) -> Result<()> {
    use crate::growth_power::read_supply;

    fn optional(path: &Path) -> std::io::Result<Option<String>> {
        match read_supply(path) {
            Ok(value) => Ok(Some(value)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }

    let unreadable = |err| {
        Error::Refused(format!(
            "Cannot check external power. Check the power adapter and try again. {err}"
        ))
    };
    let mut has_battery = false;
    let mut ac_online = false;
    for entry in fs::read_dir(root).map_err(unreadable)? {
        let p = entry.map_err(unreadable)?.path();
        // Older drivers can omit scope. A read error cannot identify a host supply.
        if optional(&p.join("scope"))
            .map_err(unreadable)?
            .is_some_and(|scope| scope.trim() == "Device")
        {
            continue;
        }
        let kind = read_supply(&p.join("type")).map_err(unreadable)?;
        match kind.trim() {
            "Battery" => {
                if optional(&p.join("present"))
                    .map_err(unreadable)?
                    .is_some_and(|present| present.trim() != "1")
                {
                    refuse!(
                        "Cannot confirm the host battery is present. Check the battery driver before retrying"
                    );
                }
                has_battery = true;
            }
            "Mains" | "USB" => {
                if optional(&p.join("online"))
                    .map_err(unreadable)?
                    .is_some_and(|s| s.trim() == "1")
                {
                    ac_online = true;
                }
            }
            _ => {}
        }
    }
    if require_battery && !has_battery {
        refuse!(
            "Cannot confirm external power without a host battery reading. Check the battery driver before retrying"
        );
    }
    if has_battery && !ac_online {
        refuse!("AC power adapter is not connected; plug in power and run the same command again");
    }
    Ok(())
}

/// Peek `(ProductVersion, ProductBuildVersion)` from the target IPSW's
/// `BuildManifest.plist` so qualification checks verify exact build identity
/// (e.g. K114s `26B8125` vs `26B123`) before anything is staged.
fn peek_ipsw_build(
    location: &str,
    installed: &firmware::Release,
) -> Result<Option<(String, String)>> {
    let zip = crate::zip::Archive::open(crate::source::open(location)?)?;
    let Some(entry) = zip.entry("BuildManifest.plist") else {
        return Ok(None);
    };
    let bytes = zip.read(entry)?;
    let doc = crate::plist::parse(&bytes)?;
    let ver = doc.string_at(&["ProductVersion"]).map(str::to_string);
    let build = doc.string_at(&["ProductBuildVersion"]).map(str::to_string);
    let _ = installed;
    Ok(match (ver, build) {
        (Some(v), Some(b)) => Some((v, b)),
        _ => None,
    })
}

const BACKUP_NAMES: &[&str] = &[
    "iscpreboot.img",
    "iscpreboot.img.sha256",
    "stub-container.img",
    "stub-container.img.sha256",
    "gpt-primary.bin",
    "gpt-primary.bin.sha256",
    "manifest.json",
];

/// Check even partial backups before creating upgrade state or touching a device.
fn check_backup_destination(dir: &Path) -> Result<()> {
    for name in BACKUP_NAMES {
        let path = dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(_) => refuse!(
                "backup file {} already exists, keep that backup and choose a fresh --backup-dir",
                path.display()
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

// A concurrent writer can win after preflight. Never replace its receipts.
// An interrupted file also reserves this destination for inspection.
fn write_backup_metadata(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        File::open(dir)?.sync_all()?;
    }
    Ok(())
}

fn create_verified_backups(
    dir: &Path,
    device: &Path,
    isc: &Path,
    disk: Option<&Path>,
    state: &UpgradeState,
    skip_device_copy: bool,
    extra: u64,
) -> Result<()> {
    fs::create_dir_all(dir)?;
    check_backup_destination(dir)?;
    let isc_len = file_or_block_size(isc)?;
    let dev_len = if skip_device_copy {
        0
    } else {
        file_or_block_size(device)?
    };
    let gpt_len = if disk.is_some() { 1u64 << 20 } else { 0 };
    let need = isc_len
        .saturating_add(dev_len)
        .saturating_add(gpt_len)
        .saturating_add(extra)
        .saturating_add(16 << 20);
    let avail = available_bytes(dir)?;
    if avail < need {
        refuse!(
            "backup directory {} has {} MB free, needs at least {} MB",
            dir.display(),
            avail >> 20,
            need >> 20
        );
    }

    say!("Creating SHA-256 verified backups in {} ...", dir.display());
    let (isc_size, isc_sha) = copy_and_verify(isc, &dir.join("iscpreboot.img"), None)?;
    say!("  iscpreboot.img:     {} MB, sha256 {}", isc_size >> 20, &isc_sha[..16]);

    let mut files = BTreeMap::new();
    files.insert("iscpreboot.img".into(), backup_entry(isc_size, &isc_sha));

    if !skip_device_copy {
        let (dev_size, dev_sha) = copy_and_verify(device, &dir.join("stub-container.img"), None)?;
        say!(
            "  stub-container.img: {} MB, sha256 {}",
            dev_size >> 20,
            &dev_sha[..16]
        );
        files.insert("stub-container.img".into(), backup_entry(dev_size, &dev_sha));
    }

    if let Some(disk_path) = disk {
        let (gpt_size, gpt_sha) =
            copy_and_verify(disk_path, &dir.join("gpt-primary.bin"), Some(1 << 20))?;
        say!("  gpt-primary.bin:    {} KB, sha256 {}", gpt_size >> 10, &gpt_sha[..16]);
        files.insert("gpt-primary.bin".into(), backup_entry(gpt_size, &gpt_sha));
    }

    let mut manifest = BTreeMap::new();
    manifest.insert("schema_version".into(), Value::Int(1));
    manifest.insert("container_uuid".into(), Value::Str(state.container_uuid.clone()));
    manifest.insert("vgid".into(), Value::Str(state.vgid.clone()));
    manifest.insert("stub_name".into(), Value::Str(state.stub_name.clone()));
    manifest.insert("target_firmware".into(), Value::Str(state.target_firmware.clone()));
    manifest.insert("files".into(), Value::Object(files));
    write_backup_metadata(
        &dir.join("manifest.json"),
        Value::Object(manifest).to_pretty_string().as_bytes(),
    )?;
    Ok(())
}

fn backup_entry(size: u64, sha: &str) -> Value {
    let mut m = BTreeMap::new();
    m.insert("size".into(), Value::Int(size as i64));
    m.insert("sha256".into(), Value::Str(sha.to_string()));
    Value::Object(m)
}

fn create_private_new_file(path: &Path) -> Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    Ok(opts.open(path)?)
}

fn copy_and_verify(src: &Path, dst: &Path, limit: Option<u64>) -> Result<(u64, String)> {
    let mut inp = File::open(src)?;
    let mut out = create_private_new_file(dst)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BACKUP_CHUNK];
    let mut total = 0u64;
    loop {
        let max_read = match limit {
            Some(lim) => {
                if total >= lim {
                    break;
                }
                (lim - total).min(buf.len() as u64) as usize
            }
            None => buf.len(),
        };
        let n = inp.read(&mut buf[..max_read])?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        out.write_all(&buf[..n])?;
        total += n as u64;
    }
    out.sync_all()?;
    drop(out);
    let src_digest = hex(&hasher.finish());

    // Read back destination file and confirm SHA-256 matches byte-for-byte.
    let mut rb = File::open(dst)?;
    let mut rb_hasher = Sha256::new();
    let mut rb_total = 0u64;
    loop {
        let n = rb.read(&mut buf)?;
        if n == 0 {
            break;
        }
        rb_hasher.update(&buf[..n]);
        rb_total += n as u64;
    }
    let rb_digest = hex(&rb_hasher.finish());
    if rb_total != total || rb_digest != src_digest {
        return Err(Error::Verify(format!(
            "backup {} read-back mismatch (expected {total} B / {src_digest}, got {rb_total} B / {rb_digest})",
            dst.display()
        )));
    }
    let sha_path = PathBuf::from(format!("{}.sha256", dst.display()));
    let name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("backup.img");
    write_backup_metadata(&sha_path, format!("{rb_digest}  {name}\n").as_bytes())?;
    Ok((total, rb_digest))
}

/// Grow the stub APFS container in place to `target_bytes`, preserving
/// container UUID, volume group UUID, and all volumes.
pub fn grow_stub_in_place(
    device: &Path,
    disk: Option<&Path>,
    expected_container: [u8; 16],
    target_bytes: u64,
) -> Result<u64> {
    if is_block_device(device) {
        let cur_dev_size = file_or_block_size(device)?;
        if cur_dev_size < target_bytes {
            let Some(disk_path) = disk else {
                refuse!(
                    "stub partition {} is {} MB (< {} MB target); pass --disk <whole-disk> to \
                     extend the GPT partition in place before resizing the APFS container",
                    device.display(),
                    cur_dev_size >> 20,
                    target_bytes >> 20
                );
            };
            extend_gpt_partition_in_place(disk_path, device, target_bytes)?;
        }
    } else {
        let meta = fs::metadata(device)?;
        if meta.len() < target_bytes {
            let f = fs::OpenOptions::new().write(true).open(device)?;
            f.set_len(target_bytes)?;
            f.sync_all()?;
        }
    }

    let dev = stub::open_device(device, true)?;
    let cx = Arc::new(Container::open(dev)?);
    if cx.superblock().uuid != expected_container {
        refuse!("container UUID mismatch during grow-in-place");
    }
    let bs = cx.block_size() as u64;
    let new_blocks = target_bytes / bs;
    if new_blocks <= cx.block_count() {
        return Ok(cx.block_count() * bs);
    }
    let next_cx = apfuse_fs::manage::resize_container(&cx, new_blocks)?;
    let grown_bytes = next_cx.block_count() * bs;
    say!(
        "  grew stub container in place to {} MB (checkpoint {})",
        grown_bytes >> 20,
        next_cx.xid()
    );
    Ok(grown_bytes)
}

fn extend_gpt_partition_in_place(disk: &Path, partition: &Path, target_bytes: u64) -> Result<()> {
    let out = Command::new("sfdisk")
        .args(["--json", &disk.to_string_lossy()])
        .output()?;
    if !out.status.success() {
        refuse!("sfdisk --json {} failed", disk.display());
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let doc = json::parse(&text)?;
    let Some(pt) = doc.get("partitiontable") else {
        refuse!("sfdisk JSON missing partitiontable");
    };
    let sector_size = pt
        .get("sectorsize")
        .and_then(Value::as_u64)
        .unwrap_or(4096);
    let last_lba = pt
        .get("lastlba")
        .and_then(Value::as_u64)
        .ok_or_else(|| Error::Refused("sfdisk JSON missing lastlba".into()))?;
    let Some(parts) = pt.get("partitions").and_then(Value::as_array) else {
        refuse!("sfdisk JSON missing partitions");
    };
    let target_sectors = target_bytes.div_ceil(sector_size);
    let dev_str = partition.to_string_lossy();
    let mut part_start = None;
    let mut part_size = None;
    let mut part_num = None;
    let mut all_ranges = Vec::new();
    for (idx, p) in parts.iter().enumerate() {
        let start = p.get("start").and_then(Value::as_u64).unwrap_or(0);
        let size = p.get("size").and_then(Value::as_u64).unwrap_or(0);
        let node = p.str_field("node").unwrap_or("");
        all_ranges.push((start, start.saturating_add(size), node.to_string()));
        if node == dev_str {
            part_start = Some(start);
            part_size = Some(size);
            let suffix_num = node
                .rsplit_once('p')
                .and_then(|(_, n)| n.parse::<usize>().ok())
                .unwrap_or(idx + 1);
            part_num = Some(suffix_num);
        }
    }
    let (Some(start), Some(cur_size), Some(pnum)) = (part_start, part_size, part_num) else {
        refuse!("cannot locate {} in GPT of {}", partition.display(), disk.display());
    };
    let next_start = all_ranges
        .iter()
        .filter(|(s, _, _)| *s > start)
        .map(|(s, _, _)| *s)
        .min()
        .unwrap_or(last_lba + 1);
    let max_contiguous = next_start.saturating_sub(start);
    if max_contiguous < target_sectors {
        refuse!(
            "only {} MB contiguous unallocated space follows {} (need {} MB); \
             refusing to shrink Linux or relocate automatically",
            (max_contiguous * sector_size) >> 20,
            partition.display(),
            target_bytes >> 20
        );
    }
    if cur_size >= target_sectors {
        return Ok(());
    }
    let add_sectors = target_sectors - cur_size;
    let mut child = Command::new("sfdisk")
        .args(["--no-reread", "-N", &pnum.to_string(), &disk.to_string_lossy()])
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, ",+{add_sectors}")?;
    }
    let st = child.wait()?;
    if !st.success() {
        refuse!("sfdisk failed extending partition {pnum} on {}", disk.display());
    }
    let px = Command::new("partx")
        .args(["-u", "-n", &pnum.to_string(), &disk.to_string_lossy()])
        .status()?;
    if !px.success() {
        refuse!("partx -u failed refreshing partition {pnum} on {}", disk.display());
    }
    Ok(())
}

fn is_block_device(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    fs::metadata(path).is_ok_and(|m| m.file_type().is_block_device())
}

fn file_or_block_size(path: &Path) -> Result<u64> {
    let dev = FileDevice::open(path, true)?;
    use apfuse_fs::Device;
    dev.size()
        .ok_or_else(|| Error::Refused(format!("cannot determine size of {}", path.display())))
}

fn available_bytes(dir: &Path) -> Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| Error::Refused("backup path contains NUL".into()))?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c` is a valid NUL-terminated path and `st` is valid writable storage.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

/// Read the Mac owner's password interactively from `/dev/tty` with terminal
/// echo disabled and restored unconditionally via RAII drop guard.
fn prompt_password_no_echo(prompt: &str) -> Result<SecretBytes> {
    let tty = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|e| {
            Error::Refused(format!(
                "cannot open /dev/tty for interactive owner password ({e}); pass --password-fd <n>"
            ))
        })?;
    prompt_password_from_tty(&tty, prompt)
}

fn prompt_password_from_tty(tty: &File, prompt: &str) -> Result<SecretBytes> {
    let fd = tty.as_raw_fd();
    let mut orig: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `tty` is a live open descriptor and `orig` is valid writable storage.
    if unsafe { libc::tcgetattr(fd, &mut orig) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // Borrowing `&File` ensures `tty` remains open until after `EchoGuard::drop`
    // restores the saved termios flags (preventing `EBADF`).
    struct EchoGuard<'a> {
        tty: &'a File,
        orig: libc::termios,
    }
    impl Drop for EchoGuard<'_> {
        fn drop(&mut self) {
            // SAFETY: `self.tty` is still open while borrowed by `EchoGuard`.
            unsafe {
                let _ = libc::tcsetattr(self.tty.as_raw_fd(), libc::TCSANOW, &self.orig);
            }
        }
    }
    let mut no_echo = orig;
    no_echo.c_lflag &= !libc::ECHO;
    // SAFETY: `tty` is a live open descriptor and `no_echo` is initialized.
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &no_echo) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let _guard = EchoGuard { tty, orig };

    (&*tty).write_all(prompt.as_bytes())?;
    (&*tty).flush()?;

    // Pre-allocate full capacity inside `SecretBytes` so secret bytes never
    // reallocate onto abandoned heap buffers and are zeroized on every exit path.
    let mut raw = SecretBytes::with_capacity(owner::PASSWORD_MAX + 1);
    let mut byte = [0u8; 1];
    let mut too_long = false;
    loop {
        match (&*tty).read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                let b = byte[0];
                // SAFETY: `byte[0]` is a valid local stack byte.
                unsafe { core::ptr::write_volatile(&mut byte[0], 0) };
                if b == b'\n' || b == b'\r' {
                    break;
                }
                if raw.len() >= owner::PASSWORD_MAX || !raw.push_byte(b) {
                    too_long = true;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                // SAFETY: zeroize scratch byte before returning error.
                unsafe { core::ptr::write_volatile(&mut byte[0], 0) };
                return Err(e.into());
            }
        }
    }
    let _ = (&*tty).write_all(b"\n");
    let _ = (&*tty).flush();
    if too_long {
        refuse!("owner password exceeds {} bytes", owner::PASSWORD_MAX);
    }
    if raw.is_empty() {
        refuse!("empty owner password");
    }
    Ok(raw)
}

fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "NO" }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootpolicy::{HEADER_LEN, REPLY_MAGIC, REQUEST_MAGIC, Transport};
    use crate::hash::{hex_upper, sha384};
    use crate::iscp;
    use crate::plist::{self, Value as PVal};
    use apfuse_core::jrec::ino;
    use apfuse_core::nx::NX_DEFAULT_BLOCK_SIZE;
    use apfuse_core::volume::VolumeRole;
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};
    use apfuse_fs::ops::NewFile;
    use apfuse_fs::write::VolumeWriter;
    use std::sync::atomic::{AtomicU64, Ordering};

    const TEST_ECID: u64 = 0x1122_3344_5566_7788;
    const TEST_BOARD_ID: u64 = 0x28;
    const TEST_CHIP_ID: u64 = 0x8112;
    const TEST_SDOM: u64 = 1;
    const SIBLING_VGID: [u8; 16] = [0xAA; 16];
    const ESP_UUID: &str = "99999999-8888-7777-6666-555555555555";

    static NEXT_DIR: AtomicU64 = AtomicU64::new(0);

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            let n = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "aurora-upgrade-stub-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn power_check_malformed_readings() {
        use crate::growth_power::{check_growth_power_in, detect_chassis_requires_battery};
        let dir = TestDir::new("power-invalid");
        let root = &dir.0;
        let battery = root.join("battery");
        let usb = root.join("usb");
        fs::create_dir(&battery).unwrap();
        fs::create_dir(&usb).unwrap();
        fs::write(usb.join("type"), "USB\n").unwrap();
        fs::write(battery.join("type"), "Battery\n").unwrap();
        fs::write(battery.join("capacity"), "51\n").unwrap();
        for value in ["1\u{1c}", "1\u{a0}", "1\0"] {
            fs::write(usb.join("online"), value).unwrap();
            assert!(check_ac_power_in(root, true).is_err());
            assert!(check_growth_power_in(root, true).is_err());
        }
        fs::write(usb.join("online"), "1\n").unwrap();
        fs::write(battery.join("present"), "0").unwrap();
        assert!(check_ac_power_in(root, false).is_err());
        fs::write(battery.join("present"), "1").unwrap();
        for value in ["+51", "0051", "51\u{1c}", "51\0"] {
            fs::write(battery.join("capacity"), value).unwrap();
            assert!(check_growth_power_in(root, true).is_err());
        }
        fs::write(battery.join("capacity"), " 51\n").unwrap();
        fs::write(battery.join("status"), "Discharging\0").unwrap();
        assert!(check_growth_power_in(root, true).is_err());
        fs::write(battery.join("status"), "Not charging\n").unwrap();
        check_ac_power_in(root, true).unwrap();
        check_growth_power_in(root, true).unwrap();
        for raw in [
            "DESKTOP",
            "desktop\0\0",
            "\0desktop",
            " desktop",
            "desktop\n",
        ] {
            assert!(detect_chassis_requires_battery(Some(raw)));
        }
        assert!(!detect_chassis_requires_battery(Some("desktop\0")));
    }

    #[test]
    fn power_check_laptop_missing_battery_after_growth() {
        use crate::growth_power::detect_chassis_requires_battery;
        let dir = TestDir::new("missing-battery");
        let root = &dir.0;
        let check = |name| check_ac_power_in(root, detect_chassis_requires_battery(Some(name)));
        for (supply, kind) in [("usb", "USB"), ("mouse", "Battery")] {
            fs::create_dir(root.join(supply)).unwrap();
            fs::write(root.join(supply).join("type"), kind).unwrap();
        }
        fs::write(root.join("mouse/scope"), "Device").unwrap();
        for online in ["0", "1"] {
            fs::write(root.join("usb/online"), online).unwrap();
            for laptop in ["laptop", "tablet", "unknown", ""] {
                assert!(check(laptop).is_err());
            }
            for desktop in ["desktop\0", "all-in-one", "server"] {
                assert!(check(desktop).is_ok());
            }
        }
        fs::create_dir(root.join("battery")).unwrap();
        fs::write(root.join("battery/type"), "Battery").unwrap();
        fs::write(root.join("battery/present"), "0").unwrap();
        assert!(check("laptop").is_err());
        fs::write(root.join("battery/present"), "1").unwrap();
        assert!(check("laptop").is_ok());
    }

    #[test]
    fn power_check_refuses_unknown_supply_data() {
        let dir = TestDir::new("power-errors");
        let check = || check_ac_power_in(&dir.0, false);
        let supply = dir.0.join("supply");
        fs::create_dir(&supply).unwrap();
        assert!(matches!(check(), Err(Error::Refused(_))));
        fs::create_dir(supply.join("type")).unwrap();
        assert!(matches!(check(), Err(Error::Refused(_))));
        fs::write(supply.join("scope"), "Device\n").unwrap();
        assert!(check().is_ok());

        let host = dir.0.join("battery");
        fs::create_dir(&host).unwrap();
        fs::write(host.join("type"), "Battery\n").unwrap();
        fs::remove_dir(supply.join("type")).unwrap();
        fs::write(supply.join("type"), "USB\n").unwrap();
        fs::write(supply.join("online"), "1\n").unwrap();
        fs::remove_file(supply.join("scope")).unwrap();
        fs::create_dir(supply.join("scope")).unwrap();
        assert!(matches!(check(), Err(Error::Refused(_))));
        fs::remove_dir(supply.join("scope")).unwrap();
        assert!(check().is_ok());
        fs::remove_file(supply.join("online")).unwrap();
        assert!(matches!(check(), Err(Error::Refused(_))));
        fs::create_dir(supply.join("online")).unwrap();
        assert!(matches!(check(), Err(Error::Refused(_))));
    }

    #[test]
    fn power_check_distinguishes_host_from_peripheral_supplies() {
        let dir = TestDir::new("power-scope");
        let supply = |name: &str, kind: &str, scope: Option<&str>| {
            let path = dir.0.join(name);
            fs::create_dir(&path).unwrap();
            fs::write(path.join("type"), format!("{kind}\n")).unwrap();
            if let Some(scope) = scope {
                fs::write(path.join("scope"), format!("{scope}\n")).unwrap();
            }
            path
        };
        let check = || check_ac_power_in(&dir.0, false);
        assert!(check().is_ok());
        supply("peripheral", "Battery", Some("Device"));
        assert!(check().is_ok());

        let battery = supply("battery", "Battery", Some("System"));
        assert!(matches!(check(), Err(Error::Refused(_))));
        let usb = supply("usb", "USB", Some("Device"));
        fs::write(usb.join("online"), "1\n").unwrap();
        assert!(matches!(check(), Err(Error::Refused(_))));
        fs::write(usb.join("scope"), "System\n").unwrap();
        assert!(check().is_ok());

        fs::write(usb.join("online"), "0\n").unwrap();
        fs::write(battery.join("scope"), "Unknown\n").unwrap();
        assert!(matches!(check(), Err(Error::Refused(_))));
        fs::remove_file(battery.join("scope")).unwrap();
        let ac = supply("ac", "Mains", None);
        fs::write(ac.join("online"), "0\n").unwrap();
        assert!(matches!(check(), Err(Error::Refused(_))));
        fs::write(ac.join("online"), "1\n").unwrap();
        assert!(check().is_ok());
    }

    // ---- Minimal DER / Image4 / ZIP helpers for offline synthetic fixtures ----

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len < 0x100 {
            out.push(0x81);
            out.push(len as u8);
        } else if len < 0x1_0000 {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push(len as u8);
        } else if len < 0x100_0000 {
            out.push(0x83);
            out.push((len >> 16) as u8);
            out.push((len >> 8) as u8);
            out.push(len as u8);
        } else {
            out.push(0x84);
            out.extend_from_slice(&(len as u32).to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x30, &body)
    }

    fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
        let mut body = Vec::new();
        for p in parts {
            body.extend_from_slice(p);
        }
        der_tlv(0x31, &body)
    }

    fn der_ia5(s: &[u8]) -> Vec<u8> {
        der_tlv(0x16, s)
    }

    fn der_oct(b: &[u8]) -> Vec<u8> {
        der_tlv(0x04, b)
    }

    fn der_bool(b: bool) -> Vec<u8> {
        der_tlv(0x01, &[if b { 0xff } else { 0x00 }])
    }

    fn der_u64(v: u64) -> Vec<u8> {
        let bytes = v.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(7);
        let mut slice = bytes[first..].to_vec();
        if slice[0] & 0x80 != 0 {
            slice.insert(0, 0);
        }
        der_tlv(0x02, &slice)
    }

    fn der_ctx_private(tag_bytes: &[u8; 4], inner: Vec<u8>) -> Vec<u8> {
        let val = u32::from_be_bytes(*tag_bytes);
        let mut out = vec![0xff];
        let mut chunks = Vec::new();
        let mut x = val;
        chunks.push((x & 0x7f) as u8);
        x >>= 7;
        while x > 0 {
            chunks.push(((x & 0x7f) as u8) | 0x80);
            x >>= 7;
        }
        chunks.reverse();
        out.extend_from_slice(&chunks);
        let len = inner.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len < 0x100 {
            out.push(0x81);
            out.push(len as u8);
        } else if len < 0x1_0000 {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push(len as u8);
        } else if len < 0x100_0000 {
            out.push(0x83);
            out.push((len >> 16) as u8);
            out.push((len >> 8) as u8);
            out.push(len as u8);
        } else {
            out.push(0x84);
            out.extend_from_slice(&(len as u32).to_be_bytes());
        }
        out.extend_from_slice(&inner);
        out
    }

    fn im4p(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        der_seq(&[
            der_ia5(b"IM4P"),
            der_ia5(kind),
            der_ia5(b"synthetic-desc"),
            der_oct(payload),
        ])
    }

    #[test]
    fn upgrade_fixture_round_trips_large_payloads() {
        for len in [65_535, 65_536] {
            let payload = vec![0xa5; len];
            let encoded = im4p(b"fuos", &payload);
            let parsed = crate::image4::Im4p::parse(&encoded).unwrap();
            assert_eq!(parsed.payload, payload.as_slice());
        }
    }

    fn im4m(props: &[(&[u8; 4], Vec<u8>)], objs: &[(&[u8; 4], [u8; 48])]) -> Vec<u8> {
        let mut manp_items = Vec::new();
        for (k, v) in props {
            manp_items.push(der_ctx_private(k, der_seq(&[der_ia5(*k), v.clone()])));
        }
        let mut manb_items = vec![der_ctx_private(
            b"MANP",
            der_seq(&[der_ia5(b"MANP"), der_set(&manp_items)]),
        )];
        for (tag, dg) in objs {
            let dgst = der_ctx_private(b"DGST", der_seq(&[der_ia5(b"DGST"), der_oct(dg)]));
            manb_items.push(der_ctx_private(
                tag,
                der_seq(&[der_ia5(*tag), der_set(&[dgst])]),
            ));
        }
        let manb = der_ctx_private(
            b"MANB",
            der_seq(&[der_ia5(b"MANB"), der_set(&manb_items)]),
        );
        der_seq(&[
            der_ia5(b"IM4M"),
            der_u64(0),
            der_set(&[manb]),
            der_oct(b"sig"),
            der_seq(&[]),
        ])
    }

    fn img4_wrap(im4p_bytes: &[u8], im4m_bytes: &[u8]) -> Vec<u8> {
        der_seq(&[
            der_ia5(b"IMG4"),
            im4p_bytes.to_vec(),
            der_tlv(0xa0, im4m_bytes),
        ])
    }

    fn make_policy_img4(kind: u8, nonce: u8, group_tag: u8, nsih: &[u8; 48]) -> Vec<u8> {
        let p = im4p(b"lpol", &[kind, b':', nonce, b':', group_tag]);
        let m = im4m(&[(b"nsih", der_oct(nsih))], &[]);
        img4_wrap(&p, &m)
    }

    fn udif_bytes(size: usize, fill: u8) -> Vec<u8> {
        let mut v = vec![fill; size.max(1024)];
        let start = v.len() - 512;
        v[start..start + 4].copy_from_slice(b"koly");
        v
    }

    fn crc32(data: &[u8]) -> u32 {
        let mut c = 0xffff_ffffu32;
        for &b in data {
            c ^= u32::from(b);
            for _ in 0..8 {
                c = if c & 1 != 0 {
                    (c >> 1) ^ 0xedb8_8320
                } else {
                    c >> 1
                };
            }
        }
        !c
    }

    fn write_stored_zip(path: &Path, entries: &[(&str, Vec<u8>)]) {
        let mut buf = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let offset = buf.len() as u32;
            let crc = crc32(data);
            let nb = name.as_bytes();
            let sz = data.len() as u32;
            buf.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
            buf.extend_from_slice(&20u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(&crc.to_le_bytes());
            buf.extend_from_slice(&sz.to_le_bytes());
            buf.extend_from_slice(&sz.to_le_bytes());
            buf.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            buf.extend_from_slice(&0u16.to_le_bytes());
            buf.extend_from_slice(nb);
            buf.extend_from_slice(data);

            central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&sz.to_le_bytes());
            central.extend_from_slice(&sz.to_le_bytes());
            central.extend_from_slice(&(nb.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&offset.to_le_bytes());
            central.extend_from_slice(nb);
        }
        let cd_offset = buf.len() as u32;
        let cd_size = central.len() as u32;
        buf.extend_from_slice(&central);
        buf.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        buf.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        buf.extend_from_slice(&cd_size.to_le_bytes());
        buf.extend_from_slice(&cd_offset.to_le_bytes());
        buf.extend_from_slice(&0u16.to_le_bytes());
        fs::write(path, buf).unwrap();
    }

    fn write_test_ipsw(
        path: &Path,
        product_version: &str,
        build_version: &str,
        basesystem_fill: u8,
        salt: &[u8],
    ) -> Vec<u8> {
        let ibss = im4p(b"ibss", &[b"ibss-".as_slice(), salt].concat());
        let ibot = im4p(b"ibot", &[b"ibot-".as_slice(), salt].concat());
        let ibss_d = sha384(&ibss);
        let ibot_d = sha384(&ibot);
        let global_ticket = im4m(
            &[
                (b"BORD", der_u64(TEST_BOARD_ID)),
                (b"CHIP", der_u64(TEST_CHIP_ID)),
                (b"SDOM", der_u64(TEST_SDOM)),
            ],
            &[(b"ibss", ibss_d), (b"ibot", ibot_d)],
        );
        let ecid_ticket = im4m(
            &[
                (b"ECID", der_u64(TEST_ECID)),
                (b"BORD", der_u64(TEST_BOARD_ID)),
                (b"CHIP", der_u64(TEST_CHIP_ID)),
                (b"SDOM", der_u64(TEST_SDOM)),
            ],
            &[(b"ibss", ibss_d), (b"ibot", ibot_d)],
        );

        let manifest = PVal::Dict(vec![
            ("ProductVersion".into(), PVal::String(product_version.into())),
            (
                "ProductBuildVersion".into(),
                PVal::String(build_version.into()),
            ),
            (
                "BuildIdentities".into(),
                PVal::Array(vec![PVal::Dict(vec![
                    ("ApBoardID".into(), PVal::String(format!("0x{TEST_BOARD_ID:x}"))),
                    ("ApChipID".into(), PVal::String(format!("0x{TEST_CHIP_ID:x}"))),
                    (
                        "ApSecurityDomain".into(),
                        PVal::String(format!("0x{TEST_SDOM:x}")),
                    ),
                    (
                        "Info".into(),
                        PVal::Dict(vec![
                            ("DeviceClass".into(), PVal::String("j413ap".into())),
                            ("RestoreBehavior".into(), PVal::String("Erase".into())),
                            ("Variant".into(), PVal::String("macOS Customer".into())),
                        ]),
                    ),
                    (
                        "Manifest".into(),
                        PVal::Dict(vec![
                            (
                                "iBSS".into(),
                                PVal::Dict(vec![
                                    ("Digest".into(), PVal::Data(ibss_d.to_vec())),
                                    ("Trusted".into(), PVal::Bool(true)),
                                    (
                                        "Info".into(),
                                        PVal::Dict(vec![(
                                            "Path".into(),
                                            PVal::String("Firmware/dfu/iBSS.im4p".into()),
                                        )]),
                                    ),
                                ]),
                            ),
                            (
                                "iBoot".into(),
                                PVal::Dict(vec![
                                    ("Digest".into(), PVal::Data(ibot_d.to_vec())),
                                    ("Trusted".into(), PVal::Bool(true)),
                                    (
                                        "Info".into(),
                                        PVal::Dict(vec![(
                                            "Path".into(),
                                            PVal::String(
                                                "Firmware/all_flash/iBoot.j413.RELEASE.im4p".into(),
                                            ),
                                        )]),
                                    ),
                                ]),
                            ),
                            (
                                "BaseSystem".into(),
                                PVal::Dict(vec![(
                                    "Info".into(),
                                    PVal::Dict(vec![(
                                        "Path".into(),
                                        PVal::String("012-34567-001.dmg".into()),
                                    )]),
                                )]),
                            ),
                        ]),
                    ),
                ])]),
            ),
        ]);
        let bootcaches = PVal::Dict(vec![(
            "bless2".into(),
            PVal::Dict(vec![
                ("RestoreBundlePath".into(), PVal::String("Restore".into())),
                (
                    "BootObjects".into(),
                    PVal::Dict(vec![
                        (
                            "iBSS".into(),
                            PVal::Dict(vec![
                                (
                                    "DestinationPath".into(),
                                    PVal::String("./usr/standalone/firmware/iBSS.img4".into()),
                                ),
                                ("ManifestRule".into(), PVal::Integer(1)),
                            ]),
                        ),
                        (
                            "iBoot".into(),
                            PVal::Dict(vec![
                                (
                                    "DestinationPath".into(),
                                    PVal::String("./usr/standalone/firmware/iBoot.img4".into()),
                                ),
                                ("ManifestRule".into(), PVal::Integer(1)),
                            ]),
                        ),
                    ]),
                ),
            ]),
        )]);
        let sys_ver = PVal::Dict(vec![
            ("ProductBuildVersion".into(), PVal::String(build_version.into())),
            ("ProductName".into(), PVal::String("macOS".into())),
            ("ProductUserVisibleVersion".into(), PVal::String(product_version.into())),
            ("ProductVersion".into(), PVal::String(product_version.into())),
        ]);
        let restore_ver = PVal::Dict(vec![(
            "ProductBuildVersion".into(),
            PVal::String(build_version.into()),
        )]);
        let platform_support = PVal::Dict(vec![(
            "SupportedModelProperties".into(),
            PVal::Array(vec![PVal::String("j413ap".into())]),
        )]);
        let entries = vec![
            ("BuildManifest.plist", plist::to_xml(&manifest)),
            ("SystemVersion.plist", plist::to_xml(&sys_ver)),
            ("RestoreVersion.plist", plist::to_xml(&restore_ver)),
            ("PlatformSupport.plist", plist::to_xml(&platform_support)),
            (
                "usr/standalone/bootcaches.plist",
                plist::to_xml(&bootcaches),
            ),
            (
                "Firmware/Manifests/restore/macOS Customer/apticket.j413ap.im4m",
                global_ticket,
            ),
            ("Firmware/dfu/iBSS.im4p", ibss),
            ("Firmware/all_flash/iBoot.j413.RELEASE.im4p", ibot),
            (
                "BootabilityBundle/Restore/Firmware/Bootability.dmg.trustcache",
                b"synthetic-trustcache".to_vec(),
            ),
            (
                "BootabilityBundle/Restore/Bootability.dmg",
                b"synthetic-bootability-dmg".to_vec(),
            ),
            (
                "012-34567-001.dmg",
                udif_bytes(32 * 1024, basesystem_fill),
            ),
        ];
        write_stored_zip(path, &entries);
        ecid_ticket
    }

    fn make_slim_stage1(ver: &str) -> Vec<u8> {
        let mut buf = vec![0u8; m1n1::PAGE * 2];
        let tag = format!("chosen.aurora,aura-stage1-version={ver}\0");
        buf[64..64 + tag.len()].copy_from_slice(tag.as_bytes());
        // Embed an empty valid factory AURORA-S1-CFG01 block (uuid=0, path=0, crc=0)
        // followed by a trailing STACKBOT marker (matching factory raw aura.bin).
        let off = 256;
        buf[off..off + 16].copy_from_slice(b"AURORA-S1-CFG01\0");
        buf[off + 16..off + 20].copy_from_slice(&1u32.to_le_bytes()); // version = 1
        buf[off + 20..off + 24].copy_from_slice(&0u32.to_le_bytes()); // window_ms = 0
        let end = buf.len() - b"STACKBOT".len();
        buf[end..].copy_from_slice(b"STACKBOT");
        buf
    }

    fn make_legacy_stage1(ver: &str) -> Vec<u8> {
        let mut buf = vec![0u8; m1n1::PAGE];
        let v = format!("##m1n1_ver##{ver}\0");
        buf[64..64 + v.len()].copy_from_slice(v.as_bytes());
        let marker = b"STACKBOT";
        let end = buf.len() - marker.len();
        buf[end..].copy_from_slice(marker);
        buf
    }

    /// Build a realistic `iSCPreboot` container with `iSCPreboot` + `xART`,
    /// `SFR/current/{apticket.der,SystemVersion.plist}`, a complete sibling
    /// group (`SIBLING_VGID`: main + recovery + fuos), and optionally the
    /// target stub's pre-upgrade policies.
    fn write_test_isc(
        path: &Path,
        sfr_ver: &str,
        target_vgid: Option<[u8; 16]>,
        target_nsih: [u8; 48],
        sibling_fuos: &[u8],
        add_retired_dir: bool,
    ) {
        let f = File::create(path).unwrap();
        f.set_len(8 << 20).unwrap();
        drop(f);
        let dev: Arc<dyn apfuse_fs::Device> = Arc::new(FileDevice::open(path, false).unwrap());
        let mut isc_opts = VolumeOptions::new("iSCPreboot");
        isc_opts.role = VolumeRole::PREBOOT;
        let cx = format_container(
            dev,
            FormatOptions {
                block_size: NX_DEFAULT_BLOCK_SIZE,
                block_count: None,
                uuid: None,
                max_file_systems: Some(4),
                initial_volume: Some(isc_opts),
            },
        )
        .unwrap();
        let mut xart = VolumeOptions::new("xART");
        xart.role = VolumeRole::XART;
        let (_, cx) = create_volume(&cx, xart).unwrap();
        let oid = cx.volume_slots()[0].1;
        let (mut w, mut txn) = VolumeWriter::begin(&cx, oid).unwrap();
        let dir = NewFile {
            mode: 0o040755,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        let file = NewFile {
            mode: 0o100644,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        let sfr_id = w.create(&mut txn, ino::ROOT_DIR, b"SFR", dir).unwrap();
        let cur_id = w.create(&mut txn, sfr_id, b"current", dir).unwrap();
        let sfr_ticket = im4m(
            &[
                (b"ECID", der_u64(TEST_ECID)),
                (b"BORD", der_u64(TEST_BOARD_ID)),
                (b"CHIP", der_u64(TEST_CHIP_ID)),
                (b"SDOM", der_u64(TEST_SDOM)),
                (b"CPRO", der_bool(true)),
                (b"CSEC", der_bool(true)),
            ],
            &[],
        );
        let tid = w
            .create(&mut txn, cur_id, b"apticket.der", file)
            .unwrap();
        w.write_at(&mut txn, tid, 0, &sfr_ticket).unwrap();
        let sv_xml = plist::to_xml(&PVal::Dict(vec![(
            "ProductVersion".into(),
            PVal::String(sfr_ver.into()),
        )]));
        let sid = w
            .create(&mut txn, cur_id, b"SystemVersion.plist", file)
            .unwrap();
        w.write_at(&mut txn, sid, 0, &sv_xml).unwrap();

        let nonce1 = hex_upper(&[1u8; 48]);
        // Sibling group (Macintosh HD) with Main + Recovery + fuos.im4m.
        let sib_name = uuid_text(&SIBLING_VGID);
        let sib_dir = w
            .create(&mut txn, ino::ROOT_DIR, sib_name.as_bytes(), dir)
            .unwrap();
        let sib_lp = w.create(&mut txn, sib_dir, b"LocalPolicy", dir).unwrap();
        let sm = w
            .create(&mut txn, sib_lp, format!("{nonce1}.img4").as_bytes(), file)
            .unwrap();
        w.write_at(
            &mut txn,
            sm,
            0,
            &make_policy_img4(b'M', 1, 0x11, &[0x55; 48]),
        )
        .unwrap();
        let sr = w
            .create(
                &mut txn,
                sib_lp,
                format!("{nonce1}.recovery.img4").as_bytes(),
                file,
            )
            .unwrap();
        w.write_at(
            &mut txn,
            sr,
            0,
            &make_policy_img4(b'R', 1, 0x11, &[0x55; 48]),
        )
        .unwrap();
        let sf = w
            .create(
                &mut txn,
                sib_lp,
                format!("{nonce1}.fuos.im4m").as_bytes(),
                file,
            )
            .unwrap();
        w.write_at(&mut txn, sf, 0, sibling_fuos).unwrap();

        if let Some(tg) = target_vgid {
            let tname = uuid_text(&tg);
            let tdir = w
                .create(&mut txn, ino::ROOT_DIR, tname.as_bytes(), dir)
                .unwrap();
            let tlp = w.create(&mut txn, tdir, b"LocalPolicy", dir).unwrap();
            let tm = w
                .create(&mut txn, tlp, format!("{nonce1}.img4").as_bytes(), file)
                .unwrap();
            w.write_at(
                &mut txn,
                tm,
                0,
                &make_policy_img4(b'M', 1, 0x22, &target_nsih),
            )
            .unwrap();
            let tr = w
                .create(
                    &mut txn,
                    tlp,
                    format!("{nonce1}.recovery.img4").as_bytes(),
                    file,
                )
                .unwrap();
            w.write_at(
                &mut txn,
                tr,
                0,
                &make_policy_img4(b'R', 1, 0x22, &target_nsih),
            )
            .unwrap();
            if add_retired_dir {
                let _ = w
                    .create(&mut txn, tdir, b"LocalPolicy.before-upgrade", dir)
                    .unwrap();
            }
        }
        let (vo, paddr) = w.finish(&mut txn).unwrap();
        txn.container_omap_put(vo, paddr).unwrap();
        txn.commit().unwrap();
    }

    /// Simulated Secure Enclave matching `policy.rs`'s protocol framing,
    /// handling full IMG4 policy payloads (`lpol` payload `<kind>:<nonce>:<tag>`).
    struct SimEnclave {
        blessed: u8,
        proposed: Option<u8>,
        owner_ok: bool,
        decline_commit: bool,
        /// The nonce moves although the reply to 0x03 is an error.
        decline_but_move: bool,
        /// (iSCPreboot, copy): what a power cut just before 0x03 would leave.
        copy_at_commit: Option<(PathBuf, PathBuf)>,
        fail_after_commit: bool,
        fail_reset: bool,
        committed: bool,
        ops: Vec<u32>,
    }

    impl SimEnclave {
        fn new() -> Self {
            Self {
                blessed: 1,
                proposed: None,
                owner_ok: false,
                decline_commit: false,
                decline_but_move: false,
                copy_at_commit: None,
                fail_after_commit: false,
                fail_reset: false,
                committed: false,
                ops: Vec::new(),
            }
        }

        fn reply(result: u32, body: &[u8]) -> Vec<u8> {
            let mut r = vec![0; HEADER_LEN];
            r[..4].copy_from_slice(REPLY_MAGIC);
            r[4..8].copy_from_slice(&result.to_le_bytes());
            r.extend_from_slice(body);
            r
        }

        fn extract_payload(policy: &[u8]) -> [u8; 5] {
            if let Ok(img) = crate::image4::Img4::parse(policy)
                && img.im4p.payload.len() == 5
            {
                let mut out = [0u8; 5];
                out.copy_from_slice(img.im4p.payload);
                return out;
            }
            let mut out = [0u8; 5];
            out.copy_from_slice(&policy[..5]);
            out
        }
    }

    impl Transport for SimEnclave {
        fn exchange(&mut self, req: &[u8]) -> Result<Vec<u8>> {
            assert_eq!(&req[..4], REQUEST_MAGIC);
            let op = u32::from_le_bytes(req[4..8].try_into().unwrap());
            self.ops.push(op);
            if op == 0x03
                && let Some((from, to)) = &self.copy_at_commit
            {
                if from.is_dir() { copy_tree(from, to) } else { fs::copy(from, to).map(drop).unwrap() }
            }
            let slot = |at: usize| -> Vec<u8> {
                let n = u64::from_le_bytes(req[at..at + 8].try_into().unwrap()) as usize;
                req[at + 8..at + 8 + n].to_vec()
            };
            Ok(match op {
                0x3E => Self::reply(0, &[0]), // normal boot mode
                0x0E if self.committed && self.fail_after_commit => {
                    return Err(Error::Verify("simulated lost commit verification".into()));
                }
                0x0E => Self::reply(0, &[self.blessed; 48]),
                0x0B => Self::reply(0, &[self.proposed.unwrap_or(self.blessed); 48]),
                0x02 => {
                    assert!(self.owner_ok);
                    self.proposed = Some(self.blessed + 1);
                    Self::reply(0, &[])
                }
                0x04 if self.fail_reset => Self::reply(99, &[]),
                0x04 => {
                    self.proposed = None;
                    Self::reply(0, &[])
                }
                0x03 if self.decline_but_move => {
                    self.blessed = self.proposed.take().unwrap();
                    Self::reply(11, &[])
                }
                0x03 if self.decline_commit => Self::reply(11, &[]),
                0x03 => {
                    self.blessed = self.proposed.take().unwrap();
                    self.committed = true;
                    Self::reply(0, &[])
                }
                0x52 => {
                    let mut fields = vec![0x86, 48];
                    fields.extend_from_slice(&[9; 48]);
                    fields.push(0x87);
                    let short_pol = [b'R', b':', self.blessed, b':', 0x22];
                    fields.push(short_pol.len() as u8);
                    fields.extend_from_slice(&short_pol);
                    let mut b = (fields.len() as u32).to_le_bytes().to_vec();
                    b.extend_from_slice(&fields);
                    Self::reply(0, &b)
                }
                0x4E => {
                    let mut fields = vec![0x86, 48];
                    fields.extend_from_slice(&[9; 48]);
                    fields.push(0x87);
                    let short_pol = [b'M', b':', self.blessed, b':', 0x22];
                    fields.push(short_pol.len() as u8);
                    fields.extend_from_slice(&short_pol);
                    let mut b = (fields.len() as u32).to_le_bytes().to_vec();
                    b.extend_from_slice(&fields);
                    Self::reply(0, &b)
                }
                0x13 => {
                    let n = u16::from_le_bytes(req[0x20..0x22].try_into().unwrap()) as usize;
                    let mut raw = Self::extract_payload(&req[0x28..0x28 + n]);
                    raw[2] = self.proposed.unwrap();
                    let new_pol = make_policy_img4(raw[0], raw[2], raw[4], &[0x77; 48]);
                    let mut b = (new_pol.len() as u16).to_le_bytes().to_vec();
                    b.extend_from_slice(&new_pol);
                    Self::reply(0, &b)
                }
                0x50 => Self::reply(0, &[]),
                0x44 => {
                    let (m, r) = (slot(0x20), slot(0x4028));
                    let mp = Self::extract_payload(&m);
                    let rp = Self::extract_payload(&r);
                    let ok = mp[0] == b'M' && rp[0] == b'R' && mp[2..] == rp[2..];
                    Self::reply(0, &[ok as u8])
                }
                other => panic!("unexpected bootpolicy op {other:#x}"),
            })
        }
    }

    impl Enclave for SimEnclave {
        fn owner_proof(&mut self, password: &[u8], _: &[u8], _: &[u8], _: u32) -> Result<i32> {
            self.owner_ok = password == b"test-owner-pw";
            Ok(if self.owner_ok { 0 } else { 5 })
        }
    }

    struct MockStartup {
        cut: Option<&'static str>,
        current_raw: String,
        history: Vec<String>,
        by_name: BTreeMap<String, [u8; 16]>,
    }

    impl MockStartup {
        fn new(initial_vgid: [u8; 16], fallback_name: &str, fallback_vgid: [u8; 16]) -> Self {
            let mut by_name = BTreeMap::new();
            by_name.insert(fallback_name.to_string(), fallback_vgid);
            Self {
                current_raw: format!(
                    "EF57347C-0000-AA11-AA11-00306543ECAC:11111111-1111-4111-8111-111111111111:{}",
                    uuid_text(&initial_vgid)
                ),
                cut: None,
                history: Vec::new(),
                by_name,
            }
        }
    }

    impl StartupControl for MockStartup {
        fn check_name(&self, _name: &str) -> Result<()> { Ok(()) }
        fn verify_picker(&self, _name: &str) -> Result<()> {
            if self.cut == Some("picker") { refuse!("picker mismatch"); }
            Ok(())
        }

        fn read_boot_volume_raw(&self) -> Result<String> {
            Ok(self.current_raw.clone())
        }

        fn set_default_by_name(&mut self, name: &str) -> Result<[u8; 16]> {
            let Some(&g) = self.by_name.get(name) else {
                refuse!("mock startup has no volume {name:?}");
            };
            self.current_raw = format!(
                "EF57347C-0000-AA11-AA11-00306543ECAC:22222222-2222-4222-8222-222222222222:{}",
                uuid_text(&g)
            );
            self.history.push(format!("set:{name}"));
            Ok(g)
        }

        fn restore_boot_volume_raw(&mut self, raw: &str) -> Result<()> {
            if self.cut == Some("before") { refuse!("lost restore before"); }
            self.current_raw = raw.to_string();
            self.history.push("restore".into());
            if self.cut == Some("after") { refuse!("lost restore after"); }
            Ok(())
        }
    }

    struct Env {
        tmp: TestDir,
        stub_img: PathBuf,
        isc_img: PathBuf,
        ipsw_new: PathBuf,
        ticket_new: PathBuf,
        esp_dir: PathBuf,
        qual_file: PathBuf,
        container_uuid: [u8; 16],
        vgid: [u8; 16],
        old_active: String,
    }

    fn refresh_inode(path: &Path) {
        let tmp = path.with_extension("inode-tmp");
        fs::copy(path, &tmp).unwrap();
        fs::rename(&tmp, path).unwrap();
    }

    fn build_env(label: &str, sfr_ver: &str, add_retired_dir: bool) -> Env {
        let tmp = TestDir::new(label);
        let ipsw_old = tmp.0.join("old-13.5.ipsw");
        let ticket_old_bytes = write_test_ipsw(&ipsw_old, "13.5", "22G74", 0x35, b"135");
        let ticket_old = tmp.0.join("old.im4m");
        fs::write(&ticket_old, &ticket_old_bytes).unwrap();
        let old_nsih = sha384(&ticket_old_bytes);

        let ipsw_new = tmp.0.join("new-27.2.ipsw");
        let ticket_new_bytes = write_test_ipsw(&ipsw_new, "27.2", "26B123", 0x72, b"272");
        let ticket_new = tmp.0.join("new.im4m");
        fs::write(&ticket_new, &ticket_new_bytes).unwrap();

        let esp_dir = tmp.0.join("esp");
        fs::create_dir_all(esp_dir.join("m1n1")).unwrap();
        fs::write(
            esp_dir.join("m1n1/boot.bin"),
            b"stage2-payload##aura_ver##v1.0.0b99\0",
        )
        .unwrap();

        let old_s1 = tmp.0.join("old-m1n1.bin");
        fs::write(&old_s1, make_legacy_stage1("1.0.0b18")).unwrap();
        let step2 = tmp.0.join("step2.sh");
        fs::write(
            &step2,
            "#!/bin/sh\nDISTRO=\"##DISTRO##\"\nVGID=\"##VGID##\"\nPREBOOT=\"##PREBOOT##\"\nkmutil configure-boot --raw -c boot.bin -v /Volumes/System\n",
        )
        .unwrap();
        let app_dir = tmp.0.join("Finish Installation.app");
        fs::create_dir_all(app_dir.join("Contents/MacOS")).unwrap();
        fs::write(app_dir.join("Contents/MacOS/run"), b"#!/bin/sh\n").unwrap();

        let stub_img = tmp.0.join("stub.img");
        let f = File::create(&stub_img).unwrap();
        f.set_len(272 << 20).unwrap();
        drop(f);

        let isc_img = tmp.0.join("isc.img");
        write_test_isc(&isc_img, sfr_ver, None, old_nsih, b"sibling-fuos-im4m", false);
        // A concurrent test spawning a child can briefly inherit the writer's
        // file lock. Give create its own inode before it reads the fixture.
        refresh_inode(&isc_img);

        // Create the 13.5 stub using real `create::run`.
        crate::create::run(&crate::create::CreateArgs {
            device: stub_img.clone(),
            container_uuid: None,
            replace_container: None,
            vgid: None,
            data: crate::create::DataMode::Plain,
            name: "Aurora".into(),
            ipsw: ipsw_old.to_string_lossy().into_owned(),
            basesystem: None,
            device_class: Some("j413ap".into()),
            board_id: Some(format!("0x{TEST_BOARD_ID:x}")),
            chip_id: Some(format!("0x{TEST_CHIP_ID:x}")),
            ecid: Some(format!("0x{TEST_ECID:x}")),
            security_domain: Some(format!("0x{TEST_SDOM:x}")),
            ap_nonce: None,
            sep_nonce: None,
            apticket: Some(ticket_old),
            tss_url: None,
            tss_cacert: None,
            no_personalize: false,
            system_firmware: Some(sfr_ver.into()),
            isc: Some(isc_img.clone()),
            object: Some(old_s1),
            format: Format::Raw,
            esp_uuid: Some(ESP_UUID.into()),
            chainload: Some("m1n1/boot.bin".into()),
            esp: Some(esp_dir.clone()),
            step2: Some(step2),
            app_name: "Finish Installation.app".into(),
            app_dir: Some(app_dir),
            force: true,
            commit: true,
            owner: None,
        })
        .unwrap();

        // Disarm the newly created stub into Installed state (simulating an existing user stub).
        refresh_inode(&stub_img);
        let stub_ro = Stub::open(Arc::new(FileDevice::open(&stub_img, true).unwrap())).unwrap();
        let container_uuid = stub_ro.uuid;
        let vgid = stub_ro.vgid;
        let old_active = boot::active(&stub_ro, Role::Preboot).unwrap().unwrap();
        drop(stub_ro);
        // Likewise isolate the exclusive disarm from the preceding reader.
        refresh_inode(&stub_img);

        let mut disarm_s = Session::open(
            Options {
                device: stub_img.clone(),
                container: Some(container_uuid),
                journal: Some(tmp.0.join("disarm.journal")),
                isc: Some(isc_img.clone()),
                commit: true,
            },
            true,
        )
        .unwrap();
        stage1::disarm(&mut disarm_s).unwrap();
        drop(disarm_s);
        refresh_inode(&stub_img);

        // Rebuild iSCPreboot with BOTH sibling fallback group and the target stub's live policy.
        write_test_isc(
            &isc_img,
            sfr_ver,
            Some(vgid),
            old_nsih,
            b"sibling-fuos-im4m",
            add_retired_dir,
        );
        refresh_inode(&isc_img);

        let qual_file = tmp.0.join("qualified-firmware.json");
        fs::write(
            &qual_file,
            r#"{
              "schema_version": 1,
              "expected_blocks": ["gpu", "dcp"],
              "expected_checks": ["boot", "gpu"],
              "rows": [
                {
                  "soc": "t8112",
                  "board": "j413",
                  "firmware": "27.2",
                  "build": "26B123",
                  "kernel_sha": "acc5677327eb",
                  "aura_sha": "b8c198bdd3c1",
                  "fwabi": { "gpu": "merged", "dcp": "merged" },
                  "hardware": { "boot": "pass", "gpu": "pass" },
                  "evidence": ["https://github.com/aurora-silicon/hardware-validation/blob/main/status/j413.yml"],
                  "qualified": true
                }
              ]
            }"#,
        )
        .unwrap();

        Env {
            tmp,
            stub_img,
            isc_img,
            ipsw_new,
            ticket_new,
            esp_dir,
            qual_file,
            container_uuid,
            vgid,
            old_active,
        }
    }

    #[test]
    fn default_grow_target_matches_installer_6gb_stub() {
        // Ryan's 20 Dec decision: one 6 GB stub size for upgrades and fresh
        // installs, matching aurora-installer's 5,999,951,872-byte stub.
        assert_eq!(DEFAULT_GROW_TARGET_MB << 20, 5_999_951_872);
        assert_eq!(Args::default().grow_target_mb, DEFAULT_GROW_TARGET_MB);
    }

    fn base_upgrade_args(env: &Env) -> Args {
        upgrade_args_with_stage1(env, "1.0.0b20-179-gb8c198bd")
    }

    fn upgrade_args_with_stage1(env: &Env, version: &str) -> Args {
        let new_s1_path = env.tmp.0.join("aura-slim.bin");
        let new_s1_bytes = make_slim_stage1(version);
        fs::write(&new_s1_path, &new_s1_bytes).unwrap();
        let s1_sha = hex(&sha256(&new_s1_bytes));

        let manifest_path = env.tmp.0.join("stage1-manifest.json");
        fs::write(
            &manifest_path,
            format!(
                r#"{{
                  "latest": "v{version}",
                  "releases": [{{
                    "tag": "v{version}",
                    "url": "aura-slim.bin",
                    "sha256": "{s1_sha}",
                    "size": {}
                  }}]
                }}"#,
                new_s1_bytes.len()
            ),
        )
        .unwrap();
        Args {
            action: Action::Upgrade,
            device: env.stub_img.clone(),
            container: Some(env.container_uuid),
            isc: env.isc_img.clone(),
            journal: Some(env.tmp.0.join("upgrade.journal")),
            state_path: Some(env.tmp.0.join("upgrade-state.json")),
            commit: true,
            firmware: "27.2".into(),
            ipsw: Some(env.ipsw_new.to_string_lossy().into_owned()),
            apticket: Some(env.ticket_new.clone()),
            qualified_data: Some(env.qual_file.clone()),
            stage1_manifest: Some(manifest_path),
            soc: Some("t8112".into()),
            board: Some("j413".into()),
            esp: Some(env.esp_dir.clone()),
            fallback: Some("Macintosh HD".into()),
            from_this_stub: true,
            backup_dir: Some(env.tmp.0.join("backups")),
            skip_power_check: true,
            // Keep the legacy recovery-only transaction covered explicitly.
            policy_mode: PolicyMode::OneTrip,
            skip_container_backup_for_test: true,
            ..Default::default()
        }
    }

    #[test]
    fn one_visit_dispatch_checks_container_before_opening_device() {
        let args = Args { commit: true, ..Args::default() };
        let err = dispatch(&args, || panic!("unexpected device open")).unwrap_err();
        assert!(err.to_string().contains("--container-uuid"), "{err}");
    }

    #[test]
    fn one_visit_dispatch_explains_device_open_failure() {
        let mut args = Args {
            commit: true,
            container: Some([1; 16]),
            ..Args::default()
        };
        for (code, expected) in [
            (libc::ENOENT, "--two-trip"),
            (libc::EACCES, "access permissions"),
            (libc::EIO, "before retrying"),
        ] {
            let cause = std::io::Error::from_raw_os_error(code);
            let original = cause.to_string();
            let err = dispatch(&args, || Err(Error::Io(cause))).unwrap_err();
            let message = err.to_string();
            for part in ["one-visit", "open", crate::sepdev::DEVICE, &original, expected] {
                assert!(message.contains(part), "{message}");
            }
            assert_eq!(message.contains("--two-trip"), code == libc::ENOENT);
        }
        args.policy_mode = PolicyMode::OneTrip;
        let err = dispatch(&args, || Err(Error::Io(std::io::Error::from_raw_os_error(libc::ENOENT))));
        assert!(err.unwrap_err().to_string().contains(crate::sepdev::DEVICE));
    }

    #[test]
    fn closed_stdout_during_staged_cancellation() {
        // Isolate process-wide changes. Run the child serially so its test
        // harness never writes a timeout notification into the closed pipe.
        const CHILD: &str = "AURORA_UPGRADE_OUTPUT_TEST";
        if std::env::var_os(CHILD).is_none() {
            let name = "upgrade_stub::tests::closed_stdout_during_staged_cancellation";
            let status = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", name, "--nocapture", "--test-threads=1"])
                .env(CHILD, "1").status().unwrap();
            assert!(status.success(), "child exit {status}");
            return;
        }
        let (_env, args, mut startup) = staged_pair("closed-cancel", true);
        let (read_end, write_end) = std::io::pipe().unwrap();
        drop(read_end);
        // SAFETY: This isolated child has valid stdout and stderr descriptors.
        let saved = unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            libc::dup(1)
        };
        assert!(saved >= 0);
        // SAFETY: pin a pipe with no reader to stdout in this isolated child.
        unsafe {
            assert_eq!(libc::dup2(write_end.as_raw_fd(), 1), 1);
        }
        run_rollback(&args, &mut startup).unwrap();
        // SAFETY: restore the original stdout for the test runner.
        unsafe {
            assert_eq!(libc::dup2(saved, 1), 1);
            libc::close(saved);
        }
        assert_eq!(startup.current_default().unwrap(), _env.vgid);
        assert!(!args.state_path.as_ref().unwrap().exists());
    }

    #[test]
    fn lost_handoff_after_commit() {
        for cut in ["before","after"] {
            let env = build_env("lost-handoff","27.2",false);
            let mut args=base_upgrade_args(&env);
            args.fallback = Some("Test fallback".into());
            let mut startup=MockStartup::new(env.vgid,"Test fallback",SIBLING_VGID);
            startup.cut = Some(cut);
            let mut sep=SimEnclave::new();
            let auth=(SecretBytes::from_vec(b"test-owner-pw".to_vec()),vec![1],vec![2]);
            let err=run_upgrade_with_backends(&args,&mut startup,Some(&mut sep),Some(auth)).unwrap_err();
            assert!(err.to_string().contains("lost restore"));
            let state=args.state_path.as_ref().unwrap();
            let st=UpgradeState::load(state,&env.container_uuid,&env.vgid).unwrap().unwrap();
            assert!(sep.committed && st.policy_committed && st.switched_default);
            assert_eq!(st.phase,Phase::PolicyCommitted);
            assert!(!st.rollback_permitted());
            assert!(handoff_warning(&st).unwrap().contains("startup selection"));
            let mut test = st.clone();
            test.phase = Phase::ReadyForRecovery;
            assert!(handoff_warning(&test).is_none());
            test.phase = Phase::PolicyCommitSent;
            test.policy_committed = false;
            assert!(handoff_warning(&test).unwrap().contains("unknown"));
            let fallback=boot::startup_group(&startup.current_raw)==Some(SIBLING_VGID);
            assert_eq!(fallback,cut=="before");
            let capture=|| (fs::read(state).unwrap(),fs::read(args.journal.as_ref().unwrap()).unwrap(),
               sha256(&fs::read(&env.isc_img).unwrap()),
               Stub::open(Arc::new(FileDevice::open(&env.stub_img,true).unwrap())).unwrap().cx.xid());
            let before=capture();
            let history=startup.history.clone();
            println!("CUT {cut} fallback={fallback} disk_phase={}",st.phase.as_str());
            let mut inspect=base_upgrade_args(&env);
            inspect.action=Action::Status;
            inspect.commit=false;
            run_status(&inspect).unwrap();
            inspect.action=Action::Verify;
            assert!(run_verify(&inspect).is_err());
            inspect.action=Action::Finalize;
            assert!(run_finalize(&inspect).is_err());
            inspect.commit=true;
            assert!(run_finalize(&inspect).is_err());
            inspect.action=Action::Rollback;
            assert!(run_rollback(&inspect,&mut startup).is_err());
            assert_eq!(capture(),before);
            assert_eq!(startup.history,history);
            println!("CUT {cut} unchanged, verify, preview, commit and rollback refused");
        }
    }

    #[test]
    fn unpinned_stage1_channel_refuses_before_writes() {
        let env = build_env("channel-preflight", "27.2", false);
        let mut args = base_upgrade_args(&env);
        let manifest = args.stage1_manifest.take();
        // Do not depend on the build host's configured release channel.
        args.aura_version = Some("stable".into());
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        let before = sha256(&fs::read(&env.isc_img).unwrap());
        let xid = || Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap()))
            .unwrap().cx.xid();
        let start = xid();
        for expected in ["no packaged signing key pin", "SHA-256 mismatch"] {
            let err = run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), None)
                .unwrap_err().to_string();
            assert!(err.contains(expected), "{err}");
            assert!(!args.backup_dir.as_ref().unwrap().exists());
            assert!(!args.state_path.as_ref().unwrap().exists());
            assert!(!args.journal.as_ref().unwrap().exists());
            assert!(!sep.committed);
            assert_eq!(xid(), start);
            assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()), before);
            args.aura_version = None;
            args.stage1_manifest = manifest.clone();
            fs::write(env.tmp.0.join("aura-slim.bin"), b"wrong release").unwrap();
        }
    }

    #[test]
    fn stale_archives_preserve_serialized_history() {
        let tmp = TestDir::new("stale-history");
        let path = tmp.0.join("upgrade.journal");
        for history in ["first", "second", "third"] {
            fs::write(&path, history).unwrap();
            archive_stale_journal(&path).unwrap();
            assert!(!path.exists());
        }
        let mut saved: Vec<_> = fs::read_dir(&tmp.0)
            .unwrap()
            .map(|entry| fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect();
        saved.sort();
        assert_eq!(saved, ["first", "second", "third"]);
    }

    #[test]
    fn stale_own_journal_never_blocks_and_is_archived_only_on_commit() {
        let env = build_env("stale-own-journal", "27.2", false);
        let mut args = base_upgrade_args(&env);
        let journal = args.journal.clone().unwrap();
        let system = {
            let stub = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
            stub.vol(Role::System).uuid
        };
        // Left over from an earlier, manually finished update: every step
        // landed and the recorded boot directory is no longer the active one.
        let stale = format!(
            "aurora-stub journal 1\ncontainer\t{}\nbaseline\t{}\t\nstep\tstage-stage1\tSystem\t{}\t42\n",
            uuid_text(&env.container_uuid),
            "00".repeat(48),
            uuid_text(&system),
        );
        // Not stale: the recorded baseline is what the stub boots now.
        let live = stale.replace(&"00".repeat(48), &env.old_active);
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        let archived = || {
            fs::read_dir(journal.parent().unwrap()).unwrap()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_name().to_string_lossy().starts_with("upgrade.journal.stale-"))
                .count()
        };

        fs::write(&journal, &live).unwrap();
        args.commit = false;
        let err = run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), None).unwrap_err();
        assert!(err.to_string().contains("is not empty"), "{err}");
        let mut aura = base_upgrade_args(&env);
        aura.policy_mode = PolicyMode::Stage1Only;
        aura.commit = false;
        let err = run_aura(&aura, &mut startup).unwrap_err();
        assert!(err.to_string().contains("already in progress"), "{err}");
        assert_eq!(fs::read_to_string(&journal).unwrap(), live);

        // A dry run of either command accepts the stale journal and moves nothing.
        fs::write(&journal, &stale).unwrap();
        run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), None).unwrap();
        assert_eq!(fs::read_to_string(&journal).unwrap(), stale);
        assert_eq!(archived(), 0);
        assert!(startup.history.is_empty());

        // The commit archives it beside its path and completes the upgrade.
        args.commit = true;
        let auth = (SecretBytes::from_vec(b"test-owner-pw".to_vec()), vec![1, 2, 3], vec![4, 5, 6]);
        run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), Some(auth)).unwrap();
        assert_eq!(archived(), 1);
        let st = UpgradeState::load(args.state_path.as_ref().unwrap(), &env.container_uuid, &env.vgid)
            .unwrap()
            .unwrap();
        assert_eq!(st.phase, Phase::ReadyForRecovery);
        assert!(!fs::read_to_string(&journal).unwrap_or_default().contains(&"00".repeat(48)));

        // upgrade-aura: a dry run plans around a stale journal and keeps it.
        let env = build_env("stale-own-journal-aura", "27.2", false);
        let mut aura = base_upgrade_args(&env);
        aura.policy_mode = PolicyMode::Stage1Only;
        aura.ipsw = None;
        aura.apticket = None;
        aura.commit = false;
        let journal = aura.journal.clone().unwrap();
        let stale = stale.replace(&uuid_text(&system), &uuid_text(&{
            let stub = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
            stub.vol(Role::System).uuid
        })).replace(&uuid_text(&{
            let stub = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
            stub.uuid
        }), &uuid_text(&env.container_uuid));
        fs::write(&journal, &stale).unwrap();
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let err = run_aura(&aura, &mut startup).map_err(|e| e.to_string());
        assert!(!err.as_ref().is_err_and(|e| e.contains("already in progress")), "{err:?}");
        assert_eq!(fs::read_to_string(&journal).unwrap(), stale);
    }

    #[test]
    fn one_trip_end_to_end_with_simulated_enclave_and_stage1_upgrade() {
        let env = build_env("e2e-onetrip", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.skip_container_backup_for_test = false; // exercise full stub+iSC backup verification
        assert!(args.stage1.is_none());

        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();

        // Dry run must leave both stub image and iSCPreboot untouched (xid + iSC hash).
        let before_xid = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap()))
            .unwrap()
            .cx
            .xid();
        let before_isc_sha = sha256(&fs::read(&env.isc_img).unwrap());
        args.commit = false;
        run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), None).unwrap();
        assert_eq!(
            Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap()))
                .unwrap()
                .cx
                .xid(),
            before_xid
        );
        assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()), before_isc_sha);
        assert!(startup.history.is_empty());

        // Real one-trip commit with simulated enclave + verified backups.
        args.commit = true;
        let auth = (
            SecretBytes::from_vec(b"test-owner-pw".to_vec()),
            vec![1, 2, 3],
            vec![4, 5, 6],
        );
        run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), Some(auth)).unwrap();

        // 1. Verified backups exist, manifest records SHA-256, and iSC backup matches pre-upgrade!
        let bdir = args.backup_dir.as_ref().unwrap();
        assert!(bdir.join("manifest.json").is_file());
        assert!(bdir.join("stub-container.img").is_file());
        assert!(bdir.join("stub-container.img.sha256").is_file());
        assert_eq!(
            sha256(&fs::read(bdir.join("iscpreboot.img")).unwrap()),
            before_isc_sha
        );

        // 2. Temporary NVRAM swap to fallback then restore to target stub.
        assert_eq!(startup.history, vec!["set:Macintosh HD", "restore"]);
        assert_eq!(startup.current_default().unwrap(), env.vgid);

        // 3. No Recovery cross-wiring: old Recovery generation points to .prev-22G74!
        let stub = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
        let new_active = boot::active(&stub, Role::Recovery).unwrap().unwrap();
        assert_ne!(new_active, env.old_active);
        let rec_vol = stub.volume(Role::Recovery).unwrap();
        let vgid_s = stub.vgid_text();
        let old_link_node = stub::find(
            &rec_vol,
            &format!("{vgid_s}/boot/{}/{}", env.old_active, firmware::BASESYSTEM),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            stub::readlink(&rec_vol, &old_link_node).unwrap(),
            format!("{}.prev-22G74", crate::tss::RECOVERY_BASESYSTEM_LINK)
        );
        let new_link_node = stub::find(
            &rec_vol,
            &format!("{vgid_s}/boot/{new_active}/{}", firmware::BASESYSTEM),
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            stub::readlink(&rec_vol, &new_link_node).unwrap(),
            crate::tss::RECOVERY_BASESYSTEM_LINK
        );

        // 4. Slim Stage 1 replaced boot.bin with preserved chainload variables.
        let sys = SystemState::read(&stub).unwrap();
        assert_eq!(sys.markers(), Markers::Armed);
        let new_boot_bin = sys.boot_bin.unwrap();
        assert_eq!(
            m1n1::version(&new_boot_bin).as_deref(),
            Some("1.0.0b20-179-gb8c198bd")
        );
        let vars = m1n1::variables(&new_boot_bin).unwrap();
        assert_eq!(
            m1n1::chainload(&vars),
            Some((ESP_UUID.to_string(), "m1n1/boot.bin".to_string()))
        );
        drop(stub);

        // 5. iSCPreboot has retired old target dir, new Recovery-only policy for
        //    target at nonce 2, and sibling Main+Recovery+fuos preserved at nonce 2!
        assert!(sep.committed);
        assert_eq!(sep.blessed, 2);
        let isc = Isc::open(&env.isc_img, false).unwrap();
        let listing = isc.listing().unwrap();
        let nonce2 = hex_upper(&[2u8; 48]);
        assert_eq!(
            listing.get(&env.vgid).and_then(|g| g.get(&nonce2)),
            Some(&vec![Part::Recovery])
        );
        assert_eq!(
            listing.get(&SIBLING_VGID).and_then(|g| g.get(&nonce2)),
            Some(&vec![Part::Main, Part::Recovery, Part::Fuos])
        );
        assert_eq!(
            isc.read(&iscp::path(&SIBLING_VGID, &nonce2, Part::Fuos))
                .unwrap(),
            b"sibling-fuos-im4m"
        );
        assert!(boot::has_retired_policy(&env.isc_img, &vgid_s).unwrap());

        // 6. State file is ReadyForRecovery, policy_committed=true, rollback FORBIDDEN!
        let st = UpgradeState::load(
            args.state_path.as_ref().unwrap(),
            &env.container_uuid,
            &env.vgid,
        )
        .unwrap()
        .unwrap();
        assert_eq!(st.phase, Phase::ReadyForRecovery);
        assert_eq!(st.staged_stage1_sha256, Some(hex(&sha256(&new_boot_bin))));
        assert_eq!(st.staged_stage1_version, m1n1::version(&new_boot_bin));
        assert!(st.policy_committed);
        assert!(!st.rollback_permitted());

        assert!(post_visit_guidance(&st, Markers::Armed).is_none());
        let installed = post_visit_guidance(&st, Markers::Installed).unwrap();
        assert!(installed.contains("--verify"));
        assert!(!installed.contains("Recovery") && !installed.contains("--finalize"));
        let mixed = post_visit_guidance(&st, Markers::Inconsistent).unwrap();
        assert!(mixed.contains("disagree") && !mixed.contains("--finalize"));
        let mut other = st.clone();
        other.policy_commit_ambiguous = true;
        assert!(post_visit_guidance(&other, Markers::Installed).is_none());
        other.policy_commit_ambiguous = false;
        for phase in [Phase::PolicyCommitted, Phase::Closing, Phase::Finalized] {
            other.phase = phase;
            assert!(post_visit_guidance(&other, Markers::Installed).is_none());
        }
        other.phase = Phase::ReadyForRecovery;
        other.policy_committed = false;
        other.policy_commit_sent = false;
        other.policy_mode = PolicyMode::TwoTrip;
        assert!(post_visit_guidance(&other, Markers::Installed).is_none());

        // 7. --status works; --rollback --commit MUST REFUSE post-commit!
        let mut status_args = base_upgrade_args(&env);
        status_args.action = Action::Status;
        status_args.commit = false;
        run_status(&status_args).unwrap();

        let mut rb_args = base_upgrade_args(&env);
        rb_args.action = Action::Rollback;
        rb_args.commit = true;
        let rb_err = run_rollback(&rb_args, &mut startup).unwrap_err().to_string();
        assert!(
            rb_err.contains("Secure Enclave nonce commit") || rb_err.contains("blind rollback"),
            "{rb_err}"
        );
    }

    #[test]
    fn one_trip_ambiguous_commit_forbids_reboot_and_blind_rollback() {
        let env = build_env("ambig", "27.2", false);
        let args = base_upgrade_args(&env);
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        sep.fail_after_commit = true;
        let auth = (
            SecretBytes::from_vec(b"test-owner-pw".to_vec()),
            vec![1],
            vec![2],
        );

        let err = run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), Some(auth))
            .unwrap_err();
        assert!(matches!(err, Error::Verify(_)), "expected Verify, got {err}");

        let st = UpgradeState::load(
            args.state_path.as_ref().unwrap(),
            &env.container_uuid,
            &env.vgid,
        )
        .unwrap()
        .unwrap();
        assert_eq!(st.phase, Phase::PolicyCommitAmbiguous);
        assert!(st.policy_commit_ambiguous);
        assert!(!st.rollback_permitted());

        // Default must remain on the safe fallback (not restored on ambiguous commit).
        assert_eq!(startup.current_default().unwrap(), SIBLING_VGID);

        // Rollback and fresh upgrade attempts must both refuse!
        let mut rb_args = base_upgrade_args(&env);
        rb_args.action = Action::Rollback;
        let err = run_rollback(&rb_args, &mut startup).unwrap_err().to_string();
        assert!(err.contains("Do not reboot or restore old policies"), "{err}");
        assert!(!err.contains("Complete the paired Recovery"), "{err}");

        let mut sep2 = SimEnclave::new();
        assert!(run_upgrade_with_backends(&args, &mut startup, Some(&mut sep2), None).is_err());
    }

    #[test]
    fn one_trip_declined_sep_unwinds_cleanly_to_exact_baseline() {
        let env = build_env("declined", "27.2", false);
        let args = base_upgrade_args(&env);
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        sep.decline_commit = true;
        let auth = (
            SecretBytes::from_vec(b"test-owner-pw".to_vec()),
            vec![1],
            vec![2],
        );

        let err = run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), Some(auth))
            .unwrap_err();
        assert!(matches!(err, Error::Refused(_)), "expected Refused, got {err}");
        assert!(!sep.committed);

        // Policy restored, stub rolled back to Installed on old_active, NVRAM restored, state removed!
        let vgid_s = uuid_text(&env.vgid);
        assert!(!boot::has_retired_policy(&env.isc_img, &vgid_s).unwrap());
        assert!(boot::policies_opt(&env.isc_img, &vgid_s).unwrap().is_some());
        assert_eq!(startup.current_default().unwrap(), env.vgid);
        assert!(!args.state_path.as_ref().unwrap().exists());

        let stub = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
        assert_eq!(
            boot::active(&stub, Role::Preboot).unwrap().as_deref(),
            Some(env.old_active.as_str())
        );
        assert_eq!(SystemState::read(&stub).unwrap().markers(), Markers::Installed);
    }

    #[test]
    fn two_trip_handoff_selection_and_cancel() {
        for case in ["before", "after", "keep", "restore"] {
            let env = build_env("handoff-two", "27.2", false);
            let mut args = base_upgrade_args(&env);
            args.policy_mode = PolicyMode::TwoTrip;
            args.fallback_default = case == "keep";
            args.fallback = Some("Test fallback".into());
            let mut startup = MockStartup::new(env.vgid, "Test fallback", SIBLING_VGID);
            let original = startup.current_raw.clone();
            let lost = matches!(case, "before" | "after");
            startup.cut = lost.then_some(case);
            let result = run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None);
            if lost {
                assert!(result.unwrap_err().to_string().contains("lost restore"));
            } else {
                result.unwrap();
            }
            startup.cut = None;
            let state = args.state_path.as_ref().unwrap();
            let journal = args.journal.as_ref().unwrap();
            let st = UpgradeState::load(state, &env.container_uuid, &env.vgid).unwrap().unwrap();
            assert_eq!(st.phase, if lost { Phase::PolicyRetired } else { Phase::ReadyForRecovery });
            assert!(st.retired_policy && !st.policy_commit_sent && !st.policy_committed);
            assert!(st.rollback_permitted());
            let fallback = startup.current_default().unwrap() == SIBLING_VGID;
            assert_eq!(fallback, matches!(case, "before" | "keep"));
            assert_eq!(st.switched_default, case != "restore");
            assert_eq!(handoff_warning(&st).is_some(), lost);
            assert_eq!(check_selection(&st, &startup).unwrap(), fallback);
            let snapshot = || (
                Stub::open(Arc::new(FileDevice::open(&env.stub_img,true).unwrap())).unwrap().cx.xid(),
                sha256(&fs::read(&env.isc_img).unwrap()), fs::read(state).unwrap(), fs::read(journal).unwrap()
            );
            let pre = snapshot();
            let history = startup.history.clone();
            let selected = startup.current_raw.clone();
            println!("TWO {case} fallback={fallback} phase={} saved_switch={}", st.phase.as_str(), st.switched_default);
            args.action = Action::Status;
            args.commit = false;
            status_with_startup(&args, &startup).unwrap();
            args.action = Action::Verify;
            assert!(run_verify(&args).is_err());
            args.action = Action::Finalize;
            assert!(run_finalize(&args).is_err());
            args.commit = true;
            assert!(run_finalize(&args).is_err());
            args.action = Action::Rollback;
            args.commit = false;
            run_rollback(&args, &mut startup).unwrap();
            assert_eq!(startup.history, history);
            assert_eq!(startup.current_raw, selected);
            assert_eq!(snapshot(), pre);
            startup.current_raw = format!("EF57347C-0000-AA11-AA11-00306543ECAC:22222222-2222-4222-8222-222222222222:{}",uuid_text(&[0x57;16]));
            let external = startup.current_raw.clone();
            assert!(check_selection(&st, &startup).is_err());
            status_with_startup(&args, &startup).unwrap();
            args.commit = true;
            assert!(run_rollback(&args, &mut startup).is_err());
            assert_eq!(startup.current_raw, external);
            assert_eq!(startup.history, history);
            assert_eq!(snapshot(), pre);
            startup.current_raw = selected;
            run_rollback(&args, &mut startup).unwrap();
            assert_eq!(startup.current_raw, original);
            assert_eq!(startup.history.len(),history.len()+usize::from(fallback));
            assert!(!state.exists() && !journal.exists());
            let group = uuid_text(&env.vgid);
            assert!(!boot::has_retired_policy(&env.isc_img,&group).unwrap());
            assert!(boot::policies_opt(&env.isc_img,&group).unwrap().is_some());
            let stub = Stub::open(Arc::new(FileDevice::open(&env.stub_img,true).unwrap())).unwrap();
            assert_eq!(boot::active(&stub,Role::Preboot).unwrap().as_deref(),Some(env.old_active.as_str()));
            assert_eq!(SystemState::read(&stub).unwrap().markers(), Markers::Installed);
            println!("TWO {case} preview unchanged, external selection refused, canceled, additional restores={}",usize::from(fallback));
        }
    }

    // Each worker sees only its own synthetic supplies. Apply a fault
    // after a successful read so only the next boundary can detect it.
    thread_local! {
        static TEST_CHARGER: std::cell::RefCell<Option<(PathBuf, usize, &'static str)>> = const { std::cell::RefCell::new(None) };
    }

    struct TestCharger;
    impl Drop for TestCharger {
        fn drop(&mut self) {
            TEST_CHARGER.with(|slot| slot.replace(None));
        }
    }

    pub(super) fn sample_test_power(
        sample_power: impl Fn(&Path, Option<&str>) -> Result<()>,
    ) -> Option<Result<()>> {
        TEST_CHARGER.with(|cell| {
            let mut slot = cell.borrow_mut();
            let (root, remaining, fault) = slot.as_mut()?;
            let sample = sample_power(root, Some("laptop"));
            if *remaining == 1 {
                let usb = root.join("usb/online");
                let battery = root.join("battery");
                match *fault {
                    "lost" => {
                        fs::remove_dir_all(battery).unwrap();
                        fs::write(usb, "0\n").unwrap();
                    }
                    "capacity" => fs::write(battery.join("capacity"), "50\n").unwrap(),
                    "decode" => fs::write(battery.join("capacity"), [0xff]).unwrap(),
                    "absent" => fs::write(battery.join("present"), "0\n").unwrap(),
                    "status" => fs::write(battery.join("status"), "Discharging\n").unwrap(),
                    "unplug" => fs::write(usb, "0\n").unwrap(),
                    _ => panic!("unknown fault"),
                }
            }
            *remaining = remaining.saturating_sub(1);
            Some(sample)
        })
    }

    #[test]
    fn recovery_media_recheck_power() {
        let _reset = TestCharger;
        let env = build_env("recovery-power", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.skip_power_check = false;
        args.fallback_default = true;
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let root = env.tmp.0.join("supplies");
        for (name, kind) in [("usb", "USB"), ("battery", "Battery")] {
            fs::create_dir_all(root.join(name)).unwrap();
            fs::write(root.join(name).join("type"), kind).unwrap();
            fs::write(root.join(name).join("scope"), "System").unwrap();
        }
        let online = root.join("usb/online");
        let before = startup.current_raw.clone();
        let xid = || {
            let f = FileDevice::open(&env.stub_img, true).unwrap();
            Stub::open(Arc::new(f)).unwrap().cx.xid()
        };
        let checkpoint = xid();
        let isc = sha256(&fs::read(&env.isc_img).unwrap());
        for (mode, after) in [
            (PolicyMode::TwoTrip, 1),
            (PolicyMode::FullMainAndRecovery, 1),
            (PolicyMode::TwoTrip, 2),
            (PolicyMode::FullMainAndRecovery, 2),
            (PolicyMode::TwoTrip, 3),
            (PolicyMode::FullMainAndRecovery, 3),
        ] {
            args.policy_mode = mode;
            args.owner_container = mode
                .uses_sep()
                .then(|| env.tmp.0.join("absent-owner-container"));
            args.owner_mount = mode
                .uses_sep()
                .then(|| env.tmp.0.join("absent-owner-mount"));
            fs::write(&online, "1\n").unwrap();
            TEST_CHARGER.with(|slot| slot.replace(Some((root.clone(), after, "unplug"))));
            let mut sep = SimEnclave::new();
            let injected = if after >= 2 && mode.uses_sep() {
                Some((
                    SecretBytes::from_vec(b"test-owner-pw".to_vec()),
                    vec![1],
                    vec![2],
                ))
            } else {
                None
            };
            let outcome = run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), injected);
            assert_eq!(fs::read_to_string(&online).unwrap(), "0\n");
            println!(
                "mode={mode:?} after={after} result={outcome:?} state={} backups={} journal={} new_xid={} selector_changed={} policy_changed={}",
                args.state_path.as_ref().unwrap().exists(),
                args.backup_dir.as_ref().unwrap().exists(),
                args.journal.as_ref().unwrap().exists(),
                xid() != checkpoint,
                startup.current_raw != before,
                sha256(&fs::read(&env.isc_img).unwrap()) != isc
            );
            let reason = outcome.unwrap_err().to_string();
            assert!(
                reason.contains("power adapter is not connected"),
                "{reason}"
            );
            assert_eq!(args.state_path.as_ref().unwrap().exists(), after == 3);
            assert_eq!(args.backup_dir.as_ref().unwrap().exists(), after == 3);
            assert!(!args.journal.as_ref().unwrap().exists());
            assert_eq!(xid(), checkpoint);
            assert_eq!(startup.current_raw, before);
            assert!(startup.history.is_empty());
            assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()), isc);
            if after == 3 {
                let path = args.state_path.as_ref().unwrap();
                let state = UpgradeState::load(path, &env.container_uuid, &env.vgid)
                    .unwrap()
                    .unwrap();
                assert_eq!(state.phase, Phase::BackedUp);
                let mut rollback = base_upgrade_args(&env);
                rollback.action = Action::Rollback;
                run_rollback(&rollback, &mut startup).unwrap();
                assert!(!path.exists());
                assert_eq!(startup.current_raw, before);
                assert_eq!(xid(), checkpoint);
                assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()), isc);
                println!("post-backup checked rollback mode={mode:?}");
                args.backup_dir = Some(env.tmp.0.join("second-backups"));
            }
        }
    }

    #[test]
    fn two_trip_fallback_and_precommit_rollback_restores_everything() {
        let env = build_env("twotrip", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::TwoTrip;
        args.fallback_default = true;
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);

        run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None).unwrap();

        let vgid_s = uuid_text(&env.vgid);
        assert!(boot::has_retired_policy(&env.isc_img, &vgid_s).unwrap());
        assert!(boot::policies_opt(&env.isc_img, &vgid_s).unwrap().is_none());
        assert_eq!(startup.current_default().unwrap(), SIBLING_VGID);
        let st = UpgradeState::load(
            args.state_path.as_ref().unwrap(),
            &env.container_uuid,
            &env.vgid,
        )
        .unwrap()
        .unwrap();
        assert_eq!(st.phase, Phase::ReadyForRecovery);
        assert!(!st.policy_committed);
        assert!(st.rollback_permitted());

        // Pre-Recovery rollback restores policy, stub container, and NVRAM default cleanly.
        let mut rb_args = base_upgrade_args(&env);
        rb_args.action = Action::Rollback;
        rb_args.commit = true;
        run_rollback(&rb_args, &mut startup).unwrap();

        assert!(!boot::has_retired_policy(&env.isc_img, &vgid_s).unwrap());
        assert!(boot::policies_opt(&env.isc_img, &vgid_s).unwrap().is_some());
        assert_eq!(startup.current_default().unwrap(), env.vgid);
        assert!(!args.state_path.as_ref().unwrap().exists());
        let stub = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
        assert_eq!(
            boot::active(&stub, Role::Preboot).unwrap().as_deref(),
            Some(env.old_active.as_str())
        );
        assert_eq!(SystemState::read(&stub).unwrap().markers(), Markers::Installed);
    }

    #[test]
    fn preflight_refusals_cover_qualification_sysfw_and_repeat_upgrade() {
        // 1. Built-in qualification refuses a model whose fresh installs are paused.
        let env = build_env("refuse-qual", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.qualified_data = None; // use built-in table
        args.soc = Some("t6021".into());
        args.board = Some("j414c".into());
        args.commit = false;
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let err = run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("NOT qualified") && err.contains("paused for j414c"), "{err}");

        assert!(err.contains("26B123") && err.contains("updated distribution support"), "{err}");
        assert!(!err.contains("--dev-allow-unqualified"), "{err}");
        assert!(!args.state_path.as_ref().unwrap().exists());
        assert!(!args.journal.as_ref().unwrap().exists());

        // 2. System firmware below target is HARD REFUSED even with --dev-allow-unqualified.
        let env_low = build_env("refuse-sfr", "13.5", false);
        let mut low_args = base_upgrade_args(&env_low);
        low_args.dev_allow_unqualified = true;
        low_args.commit = false;
        let mut startup_low = MockStartup::new(env_low.vgid, "Macintosh HD", SIBLING_VGID);
        let err_sfr =
            run_upgrade_with_backends::<_, SimEnclave>(&low_args, &mut startup_low, None, None)
                .unwrap_err()
                .to_string();
        assert!(
            err_sfr.contains(
                "target firmware 27.2 is newer than system firmware 13.5. Start up macOS, \
                 update it to 27.2 or later in System Settings > General > Software Update"
            ),
            "{err_sfr}"
        );

        // 3. Issue #419: pre-existing LocalPolicy.before-upgrade (even empty) is refused!
        let env_rep = build_env("refuse-419", "27.2", true);
        let mut rep_args = base_upgrade_args(&env_rep);
        rep_args.commit = false;
        let mut startup_rep = MockStartup::new(env_rep.vgid, "Macintosh HD", SIBLING_VGID);
        let err_rep =
            run_upgrade_with_backends::<_, SimEnclave>(&rep_args, &mut startup_rep, None, None)
                .unwrap_err()
                .to_string();
        assert!(err_rep.contains("LocalPolicy.before-upgrade"), "{err_rep}");

        // 4. Retired-only policy with NO upgrade state file must refuse --rollback
        //    (consistent with --status rollback safe: NO).
        let mut rb_no_state = base_upgrade_args(&env_rep);
        rb_no_state.action = Action::Rollback;
        rb_no_state.commit = false;
        let mut isc_rw = Isc::open(&env_rep.isc_img, true).unwrap();
        isc_rw
            .remove(&[format!("{}/LocalPolicy", uuid_text(&env_rep.vgid))])
            .unwrap();
        drop(isc_rw);
        let err_rb = run_rollback(&rb_no_state, &mut startup_rep)
            .unwrap_err()
            .to_string();
        assert!(err_rb.contains("without an upgrade state file"), "{err_rb}");

        // 5. Wrong VGID in state file must be refused even when container UUID matches.
        let bad_state_path = env_rep.tmp.0.join("wrong-vgid-state.json");
        let mut bad_st = UpgradeState {
            schema_version: STATE_SCHEMA_VERSION,
            container_uuid: uuid_text(&env_rep.container_uuid),
            vgid: uuid_text(&SIBLING_VGID),
            stub_name: "Aurora".into(),
            target_firmware: "27.2".into(),
            policy_mode: PolicyMode::OneTrip,
            policy_kind: None,
            boot_restitched: false,
            proposed_lpnh_sha256: None,
            phase: Phase::Staged,
            dev_allow_unqualified: false,
            backup_dir: None,
            switched_default: false,
            original_boot_volume_raw: None,
            handoff_boot_volume_raw: None,
            fallback_vgid: None,
            fallback_name: None,
            retired_policy: false,
            policy_commit_sent: false,
            policy_committed: false,
            policy_commit_ambiguous: false,
            input_stage1_sha256: None,
            staged_stage1_sha256: None,
            staged_stage1_version: None,
            auto_finalize: false,
            source_sha256: None,
            staged_journal_sha256: None,
            closed_journal_sha256: None,
            rollback_prefixes: Vec::new(),
            staging_before: None,
            staging_after: None,
        };
        bad_st.save(&bad_state_path).unwrap();
        assert!(
            UpgradeState::load(&bad_state_path, &env_rep.container_uuid, &env_rep.vgid).is_err()
        );
        bad_st.vgid = uuid_text(&env_rep.vgid);
        bad_st.save(&bad_state_path).unwrap();
        assert!(
            UpgradeState::load(&bad_state_path, &env_rep.container_uuid, &env_rep.vgid)
                .unwrap()
                .is_some()
        );

        // 6. Cross-product m1n1 v1.5.2 -> Aura 1.0.0b20-179-gb8c198bd is ALLOWED,
        //    while Aura -> unknown candidate is REFUSED.
        let m1n1_152 = stage1_release::classify_stage1_version(Some("v1.5.2"), false);
        let aura_slim =
            stage1_release::classify_stage1_version(Some("1.0.0b20-179-gb8c198bd"), true);
        let unknown = stage1_release::Stage1Identity::Unknown;
        assert!(
            stage1_release::check_no_downgrade_identity(
                &m1n1_152,
                Some("v1.5.2"),
                &aura_slim,
                Some("1.0.0b20-179-gb8c198bd"),
                false,
            )
            .is_ok()
        );
        assert!(
            stage1_release::check_no_downgrade_identity(
                &aura_slim,
                Some("1.0.0b20-179-gb8c198bd"),
                &unknown,
                None,
                false,
            )
            .is_err()
        );
    }

    #[test]
    fn delegating_launcher_with_companions_stages_before_arm_and_rolls_back() {
        let env = build_env("delegating-launcher", "27.2", false);
        let new_s1_path = env.tmp.0.join("aura-slim.bin");
        fs::write(&new_s1_path, make_slim_stage1("1.0.0b20-179-gb8c198bd")).unwrap();
        let delegating_step2 = env.tmp.0.join("step2-delegating.sh");
        fs::write(
            &delegating_step2,
            "#!/bin/sh\nVGID=\"##VGID##\"\nPREBOOT=\"##PREBOOT##\"\nexec \"$(dirname \"$0\")/aurora-stage1-enrol.sh\" --format raw\n",
        )
        .unwrap();
        let companion = env.tmp.0.join("aurora-stage1-enrol.sh");
        fs::write(
            &companion,
            "#!/bin/sh\nkmutil configure-boot --raw -c boot.bin -v /Volumes/System\n",
        )
        .unwrap();

        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::TwoTrip;
        args.stage1 = Some(new_s1_path.to_string_lossy().into_owned());
        args.step2 = Some(delegating_step2);
        args.launcher_files = vec![companion];

        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None).unwrap();

        // Companion script is present on System and arm-finish is the LAST journal step!
        let s_ro = Session::open(
            Options {
                device: env.stub_img.clone(),
                container: Some(env.container_uuid),
                journal: args.journal.clone(),
                isc: Some(env.isc_img.clone()),
                commit: false,
            },
            false,
        )
        .unwrap();
        assert_eq!(s_ro.journal.steps.last().unwrap().name, "arm-finish");
        assert!(
            s_ro.stub
                .find(
                    Role::System,
                    "Finish Installation.app/Contents/Resources/aurora-stage1-enrol.sh"
                )
                .unwrap()
                .is_some()
        );
        drop(s_ro);

        // Pre-commit rollback removes the new companion file cleanly!
        let mut rb_args = base_upgrade_args(&env);
        rb_args.action = Action::Rollback;
        rb_args.commit = true;
        run_rollback(&rb_args, &mut startup).unwrap();

        let stub = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
        assert!(
            stub.find(
                Role::System,
                "Finish Installation.app/Contents/Resources/aurora-stage1-enrol.sh"
            )
            .unwrap()
            .is_none()
        );
    }

    fn run_growth_interruption(
        mode: PolicyMode,
        fault: &'static str,
        after: usize,
        full_backup: bool,
    ) {
        let _reset = TestCharger;
        let env = build_env("growth-power", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.skip_power_check = false;
        args.skip_container_backup_for_test = !full_backup;
        args.fallback_default = true;
        args.policy_mode = mode;
        args.grow_stub = true;
        args.grow_target_mb = 336;
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let before = startup.current_raw.clone();
        let root = env.tmp.0.join("supplies");
        for (name, kind) in [("usb", "USB"), ("battery", "Battery")] {
            fs::create_dir_all(root.join(name)).unwrap();
            fs::write(root.join(name).join("type"), kind).unwrap();
            fs::write(root.join(name).join("scope"), "System").unwrap();
        }
        fs::write(root.join("battery/capacity"), "51\n").unwrap();
        fs::write(root.join("usb/online"), "1\n").unwrap();
        TEST_CHARGER.with(|slot| slot.replace(Some((root.clone(), after, fault))));
        let inspect = || {
            let file = FileDevice::open(&env.stub_img, true).unwrap();
            let stub = Stub::open(Arc::new(file)).unwrap();
            assert_eq!(stub.uuid, env.container_uuid);
            assert_eq!(stub.vgid, env.vgid);
            assert_eq!(
                stub.size_bytes(),
                fs::metadata(&env.stub_img).unwrap().len()
            );
            (
                stub.cx.xid(),
                stub.size_bytes() >> 20,
                stub.free_bytes().unwrap(),
            )
        };
        let old = inspect();
        assert_eq!(old.1, 272);
        let isc = sha256(&fs::read(&env.isc_img).unwrap());
        let mut sep = SimEnclave::new();
        let injected = mode.uses_sep().then(|| {
            (
                SecretBytes::from_vec(b"test-owner-pw".to_vec()),
                vec![1],
                vec![2],
            )
        });
        let result = run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), injected);
        let current = inspect();
        let state_path = args.state_path.as_ref().unwrap();
        let state = UpgradeState::load(state_path, &env.container_uuid, &env.vgid)
            .unwrap()
            .unwrap();
        println!(
            "GROW mode={mode:?} fault={fault} after={after} full={full_backup} before={old:?} current={current:?} phase={:?} journal={} startup_changed={} policy_changed={} result={result:?}",
            state.phase,
            args.journal.as_ref().unwrap().exists(),
            startup.current_raw != before,
            sha256(&fs::read(&env.isc_img).unwrap()) != isc
        );
        let msg = result.unwrap_err().to_string();
        assert!(msg.contains("power") || msg.contains("battery"), "{msg}");
        assert!(msg.contains("--rollback --commit") && msg.contains("Keep the verified backups"));
        assert_eq!(msg.contains("larger container stays"), after == 4);
        assert_eq!(state.phase, Phase::BackedUp);
        assert!(!args.journal.as_ref().unwrap().exists());
        assert!(!sep.committed);
        assert_eq!(before, startup.current_raw);
        assert!(startup.history.is_empty());
        assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()), isc);
        if after == 4 {
            assert_eq!(current.1, 336);
            assert!(current.0 > old.0);
            assert!(current.2 > old.2 + (50 << 20));
        } else {
            assert_eq!(old, current);
        }
        let backup = args.backup_dir.clone().unwrap();
        let manifest = fs::read(backup.join("manifest.json")).unwrap();
        if full_backup {
            assert_eq!(
                fs::metadata(backup.join("stub-container.img"))
                    .unwrap()
                    .len(),
                272 << 20
            );
        }
        assert_eq!(
            sha256(&fs::read(backup.join("iscpreboot.img")).unwrap()),
            isc
        );
        status_with_startup(&args, &startup).unwrap();
        let mut rb = base_upgrade_args(&env);
        rb.action = Action::Rollback;
        rb.skip_power_check = false;
        run_rollback(&rb, &mut startup).unwrap();
        assert!(!state_path.exists());
        assert!(!args.journal.as_ref().unwrap().exists());
        assert_eq!(startup.current_raw, before);
        assert_eq!(inspect(), current);
        assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()), isc);
        assert_eq!(fs::read(backup.join("manifest.json")).unwrap(), manifest);
        println!(
            "CANCEL mode={mode:?} fault={fault} after={after} full={full_backup} retained={} identity, checkpoint, policy, default and manifest verified",
            current.1
        );
        if mode == PolicyMode::TwoTrip && fault == "lost" && after == 4 && !full_backup {
            // The requested target is already reached. The next attempt is an
            // ordinary upgrade even though the caller still passes --grow-stub.
            let retry = env.tmp.0.join("retry");
            args.backup_dir = Some(retry.clone());
            args.commit = false;
            let result =
                run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None);
            println!("RETRY missing battery, USB offline, no further growth, preview={result:?}");
            assert!(result.unwrap_err().to_string().contains("battery"));
            assert!(!retry.exists() && !state_path.exists());
            assert_eq!(inspect(), current);
            fs::create_dir(root.join("battery")).unwrap();
            fs::write(root.join("battery/type"), "Battery\n").unwrap();
            fs::write(root.join("battery/scope"), "System\n").unwrap();
            fs::write(root.join("battery/capacity"), "51\n").unwrap();
            fs::write(root.join("usb/online"), "1\n").unwrap();
            run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None).unwrap();
            assert_eq!(inspect(), current);
            args.commit = true;
            // Repeat two distinct stops on the already grown container without
            // replacing a prior attempt's verified backup.
            let mut saved = vec![(backup.clone(), manifest.clone())];
            for (n, loss) in ["unplug", "lost"].iter().enumerate() {
                args.backup_dir = Some(env.tmp.0.join(format!("repeat-{n}")));
                TEST_CHARGER.with(|slot| slot.replace(Some((root.clone(), 3, loss))));
                let msg =
                    run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None)
                        .unwrap_err()
                        .to_string();
                assert!(
                    msg.contains("--rollback --commit") && !msg.contains("larger container stays"),
                    "{msg}"
                );
                assert!(!args.journal.as_ref().unwrap().exists());
                assert_eq!(
                    UpgradeState::load(state_path, &env.container_uuid, &env.vgid)
                        .unwrap()
                        .unwrap()
                        .phase,
                    Phase::BackedUp
                );
                let folder = args.backup_dir.clone().unwrap();
                saved.push((
                    folder.clone(),
                    fs::read(folder.join("manifest.json")).unwrap(),
                ));
                run_rollback(&rb, &mut startup).unwrap();
                assert!(!state_path.exists());
                assert_eq!(inspect(), current);
                assert_eq!(startup.current_raw, before);
                assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()), isc);
                for (path, bytes) in &saved {
                    assert_eq!(&fs::read(path.join("manifest.json")).unwrap(), bytes);
                    assert_eq!(sha256(&fs::read(path.join("iscpreboot.img")).unwrap()), isc);
                }
                println!(
                    "REPEAT cancelled {loss} with {} original manifests, checkpoint={}, size={}",
                    saved.len(),
                    current.0,
                    current.1
                );
                fs::create_dir_all(root.join("battery")).unwrap();
                fs::write(root.join("battery/type"), "Battery\n").unwrap();
                fs::write(root.join("battery/scope"), "System\n").unwrap();
                fs::write(root.join("battery/capacity"), "51\n").unwrap();
                fs::write(root.join("usb/online"), "1\n").unwrap();
            }
            args.backup_dir = Some(retry);
            run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None).unwrap();
            assert_eq!(
                UpgradeState::load(state_path, &env.container_uuid, &env.vgid)
                    .unwrap()
                    .unwrap()
                    .phase,
                Phase::ReadyForRecovery
            );
            assert_eq!(inspect().1, 336);
            assert_eq!(startup.current_default().unwrap(), SIBLING_VGID);
            run_rollback(&rb, &mut startup).unwrap();
            assert!(!state_path.exists());
            assert_eq!(startup.current_default().unwrap(), env.vgid);
            assert_eq!(inspect().1, 336);
            assert_eq!(fs::read(backup.join("manifest.json")).unwrap(), manifest);
            assert!(!boot::has_retired_policy(&env.isc_img, &uuid_text(&env.vgid)).unwrap());
            println!("RETRY restored power, preview, stage, rollback and original backup retained");
        }
    }

    #[test]
    fn growth_interruption_matrix() {
        for (mode, fault) in [
            (PolicyMode::TwoTrip, "capacity"),
            (PolicyMode::FullMainAndRecovery, "decode"),
            (PolicyMode::TwoTrip, "absent"),
            (PolicyMode::FullMainAndRecovery, "status"),
            (PolicyMode::FullMainAndRecovery, "lost"),
        ] {
            for after in [3, 4] {
                run_growth_interruption(mode, fault, after, false);
            }
        }
    }

    #[test]
    fn growth_verified_backups() {
        for mode in [PolicyMode::TwoTrip, PolicyMode::FullMainAndRecovery] {
            run_growth_interruption(mode, "lost", 4, true);
        }
    }

    #[test]
    fn growth_interruption_unplug() {
        run_growth_interruption(PolicyMode::TwoTrip, "unplug", 4, false);
    }

    #[test]
    fn growth_interruption_lost() {
        run_growth_interruption(PolicyMode::TwoTrip, "lost", 4, false);
    }

    #[test]
    fn grow_in_place_on_image_preserves_uuids_and_expands_free_space() {
        let env = build_env("grow", "27.2", false);
        let before = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
        let free_before = before.free_bytes().unwrap();
        let size_before = before.size_bytes();
        drop(before);

        let target = size_before + (64 << 20);
        let grown = grow_stub_in_place(&env.stub_img, None, env.container_uuid, target).unwrap();
        assert_eq!(grown, target);

        let after = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
        assert_eq!(after.uuid, env.container_uuid);
        assert_eq!(after.vgid, env.vgid);
        assert!(after.free_bytes().unwrap() > free_before + (50 << 20));
    }

    #[test]
    fn post_boot_verify_and_finalize_cleans_prev_and_marks_state_finalized() {
        exercise_completion(false);
    }

    #[test]
    fn post_boot_recover_interrupted_close_without_new_cleanup() {
        exercise_completion(true);
    }

    fn exercise_completion(interrupt: bool) {
        let env = build_env("verify-finalize", "27.2", false);
        let args = base_upgrade_args(&env);
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        let auth = (
            SecretBytes::from_vec(b"test-owner-pw".to_vec()),
            vec![1],
            vec![2],
        );
        run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), Some(auth)).unwrap();

        // Simulate 1TR completing enrollment on the new generation:
        // 1. Read staged boot.bin and new active boot directory.
        let mut s = Session::open(
            Options {
                device: env.stub_img.clone(),
                container: Some(env.container_uuid),
                journal: args.journal.clone(),
                isc: Some(env.isc_img.clone()),
                commit: true,
            },
            true,
        )
        .unwrap();
        let vgid_s = s.stub.vgid_text();
        let new_active = boot::active(&s.stub, Role::Preboot).unwrap().unwrap();
        let boot_bin = SystemState::read(&s.stub).unwrap().boot_bin.unwrap();
        let fuos_im4p = im4p(b"fuos", &boot_bin);
        let fuos_im4m = im4m(&[], &[(b"fuos", sha384(&fuos_im4p))]);
        let coih_bytes = sha384(&fuos_im4m);
        let coih_hex = hex_upper(&coih_bytes);
        let enrolled_img4 = img4_wrap(&fuos_im4p, &fuos_im4m);

        // 2. Write kernelcache.custom.<coih> in Preboot/<vgid>/boot/<new_active>/...
        let kc_dir = format!(
            "{vgid_s}/boot/{new_active}/System/Library/Caches/com.apple.kernelcaches"
        );
        let kc_path = format!("{kc_dir}/kernelcache.custom.{coih_hex}");
        crate::edit::apply(
            &mut s.stub,
            Role::Preboot,
            &[
                crate::edit::Op::Mkdir { path: kc_dir },
                crate::edit::Op::Write {
                    path: kc_path,
                    content: crate::edit::Content::Bytes(enrolled_img4),
                    mode: 0o644,
                },
            ],
            |_| Ok(()),
        )
        .unwrap();

        // 3. Flip System markers back to Installed (as step2.sh does on success).
        crate::edit::apply(
            &mut s.stub,
            Role::System,
            &[
                crate::edit::Op::Rename {
                    from: crate::system::IAPM.into(),
                    to: crate::system::IAPM_OFF.into(),
                },
                crate::edit::Op::Rename {
                    from: crate::system::SV_OFF.into(),
                    to: crate::system::SV.into(),
                },
            ],
            |_| Ok(()),
        )
        .unwrap();
        drop(s);

        // 4. Write matching main + recovery + fuos policies at nonce 2 on iSCPreboot.
        let nsih_bytes: [u8; 48] = crate::hash::parse_hex(&new_active).unwrap();
        let main_pol = img4_wrap(
            &im4p(b"lpol", &[b'M', b':', 2, b':', 0x22]),
            &im4m(
                &[
                    (b"nsih", der_oct(&nsih_bytes)),
                    (b"coih", der_oct(&coih_bytes)),
                ],
                &[],
            ),
        );
        let rec_pol = img4_wrap(
            &im4p(b"lpol", &[b'R', b':', 2, b':', 0x22]),
            &im4m(&[(b"nsih", der_oct(&nsih_bytes))], &[]),
        );
        let nonce2 = hex_upper(&[2u8; 48]);
        let mut isc = Isc::open(&env.isc_img, true).unwrap();
        isc.remove(&[iscp::path(&env.vgid, &nonce2, Part::Recovery)])
            .unwrap();
        isc.write_new(&[
            (iscp::path(&env.vgid, &nonce2, Part::Main), main_pol),
            (iscp::path(&env.vgid, &nonce2, Part::Recovery), rec_pol),
            (iscp::path(&env.vgid, &nonce2, Part::Fuos), fuos_im4m),
        ])
        .unwrap();
        drop(isc);

        // 5. Issue #421 guards: verify AND finalize must refuse mismatched target
        //    firmware, mismatched staged Stage 1 SHA-256, and unresolved PolicyCommitSent!
        let state_p = args.state_path.as_ref().unwrap();
        let good_state =
            UpgradeState::load(state_p, &env.container_uuid, &env.vgid)
                .unwrap()
                .unwrap();

        let mut verify_args = base_upgrade_args(&env);
        verify_args.action = Action::Verify;
        verify_args.commit = false;
        let mut fin_dry = base_upgrade_args(&env);
        fin_dry.action = Action::Finalize;
        fin_dry.commit = false;

        let mut wrong_fw = good_state.clone();
        wrong_fw.target_firmware = "27.3".into();
        wrong_fw.save(state_p).unwrap();
        assert!(run_verify(&verify_args).is_err());
        assert!(run_finalize(&fin_dry).is_err());

        let mut wrong_sha = good_state.clone();
        wrong_sha.staged_stage1_sha256 = Some("0".repeat(64));
        wrong_sha.save(state_p).unwrap();
        assert!(run_verify(&verify_args).is_err());
        assert!(run_finalize(&fin_dry).is_err());

        let mut sent_only = good_state.clone();
        sent_only.phase = Phase::PolicyCommitSent;
        sent_only.policy_committed = false;
        sent_only.save(state_p).unwrap();
        assert!(run_verify(&verify_args).is_err());
        assert!(run_finalize(&fin_dry).is_err());

        // Restore valid ReadyForRecovery state.
        good_state.save(state_p).unwrap();

        let journal = args.journal.as_ref().unwrap();
        let original = fs::read_to_string(journal).unwrap();
        assert_eq!(good_state.staged_journal_sha256.as_ref().unwrap(), &hex(&sha256(original.as_bytes())));
        let checkpoint = || Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap().cx.xid();
        let before = (checkpoint(), sha256(&fs::read(&env.isc_img).unwrap()));
        let mut changed = good_state.clone();
        changed.staged_journal_sha256 = Some("0".repeat(64));
        changed.save(state_p).unwrap();
        let bad_record = (run_verify(&verify_args), run_finalize(&fin_dry));
        good_state.save(state_p).unwrap();
        let first = original.lines().find(|s| s.starts_with("step\t")).unwrap();
        let (key, xid) = first.rsplit_once('\t').unwrap();
        let other = original.replacen(first, &format!("{key}\t{}", xid.parse::<u64>().unwrap()-1), 1);
        fs::write(journal, &other).unwrap();
        let bad_journal = (run_verify(&verify_args), run_finalize(&fin_dry));
        fin_dry.commit = true;
        assert!(run_finalize(&fin_dry).is_err());
        fin_dry.commit = false;
        assert_eq!(fs::read_to_string(journal).unwrap(), other);
        fs::write(journal, &original).unwrap();
        assert_eq!(before, (checkpoint(), sha256(&fs::read(&env.isc_img).unwrap())));
        println!("PAIR record={bad_record:?} journal={bad_journal:?} no_changes=true");
        assert!(bad_record.0.is_err() && bad_record.1.is_err());
        assert!(bad_journal.0.is_err() && bad_journal.1.is_err());

        let missing = env.tmp.0.join("misspelled-state.json");
        let original_state = fs::read(state_p).unwrap();
        let journal = args.journal.as_ref().unwrap();
        let before = fs::read(journal).unwrap();
        let checkpoint = || Stub::open(Arc::new(FileDevice::open(&env.stub_img,true).unwrap())).unwrap().cx.xid();
        let xid = checkpoint();
        let policy = sha256(&fs::read(&env.isc_img).unwrap());
        verify_args.state_path = Some(missing.clone());
        fin_dry.state_path = Some(missing.clone());
        let check = run_verify(&verify_args);
        let plan = run_finalize(&fin_dry);
        assert_eq!(xid,checkpoint());
        assert_eq!(fs::read(journal).unwrap(),before);
        fin_dry.commit = true;
        let commit = run_finalize(&fin_dry);
        assert_eq!(original_state,fs::read(state_p).unwrap());
        assert_eq!(policy,sha256(&fs::read(&env.isc_img).unwrap()));
        println!("ABSENT check={check:?} plan={plan:?} commit={commit:?} checkpoint_changed={} journal_active={} actual_record_unchanged=true missing_created={}",xid!=checkpoint(),journal.exists(),missing.exists());
        assert!(check.is_err() && plan.is_err() && commit.is_err());
        assert_eq!(xid,checkpoint());
        assert_eq!(fs::read(journal).unwrap(),before);
        let alternate = env.tmp.0.join("previous-state.json");
        let mut stale = good_state.clone();
        stale.staged_journal_sha256 = Some(hex(&sha256(other.as_bytes())));
        stale.save(&alternate).unwrap();
        verify_args.state_path = Some(alternate.clone());
        fin_dry.state_path = Some(alternate.clone());
        for variant in ["stale", "early", "malformed", "closed"] {
            match variant {
                "early" => {
                    let mut early = good_state.clone();
                    early.phase = Phase::BackedUp;
                    early.save(&alternate).unwrap();
                }
                "malformed" => fs::write(&alternate,b"{").unwrap(),
                "closed" => {
                    let mut closed = good_state.clone();
                    closed.phase = Phase::Finalized;
                    closed.closed_journal_sha256 = Some(hex(&sha256(other.as_bytes())));
                    closed.save(&alternate).unwrap();
                }
                _ => {}
            }
            let keep = fs::read(&alternate).unwrap();
            assert!(run_verify(&verify_args).is_err());
            fin_dry.commit = false;
            assert!(run_finalize(&fin_dry).is_err());
            fin_dry.commit = true;
            assert!(run_finalize(&fin_dry).is_err());
            assert_eq!(checkpoint(),xid);
            assert_eq!(fs::read(state_p).unwrap(),original_state);
            assert_eq!(fs::read(&alternate).unwrap(),keep);
            assert_eq!(fs::read(journal).unwrap(),before);
            assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()),policy);
            println!("STATE {variant} refused with both records, journal, checkpoint and policy unchanged");
        }
        // A state-less legacy installation remains inspectable via status.
        verify_args.state_path = Some(missing.clone());
        run_status(&verify_args).unwrap();
        assert!(!missing.exists());
        verify_args.state_path = Some(state_p.clone());
        fin_dry.state_path = Some(state_p.clone());
        fin_dry.commit = false;
        assert_eq!(checkpoint(),xid);
        assert_eq!(fs::read(journal).unwrap(),before);
        println!("STATE missing status read-only, original selection restored");
        // 6. Read-only --verify must PASS without closing journal or removing .prev-*.
        run_verify(&verify_args).unwrap();
        assert!(args.journal.as_ref().unwrap().exists());

        // 7. --finalize --commit removes .prev-*, closes journal, marks state Finalized!
        let mut fin_args = base_upgrade_args(&env);
        fin_args.action = Action::Finalize;
        fin_args.commit = true;
        if !interrupt {
            run_finalize(&fin_args).unwrap();
        } else {
            // Stop after APFS cleanup, before the first durable close record.
            let blocked = state_p.with_extension("tmp");
            fs::create_dir(&blocked).unwrap();
            assert!(run_finalize(&fin_args).is_err());
            fs::remove_dir(&blocked).unwrap();
            let before_close = fs::read(journal).unwrap();
            let before_checkpoint = checkpoint();
            let policy_digest = sha256(&fs::read(&env.isc_img).unwrap());
            assert!(before_close.starts_with(original.as_bytes()));
            assert!(before_close.len() > original.len());
            let read_state = || UpgradeState::load(state_p,&env.container_uuid,&env.vgid).unwrap().unwrap();
            assert_eq!(read_state(),good_state);
            run_verify(&verify_args).unwrap();
            run_finalize(&fin_dry).unwrap();
            assert_eq!(fs::read(journal).unwrap(),before_close);
            println!("CLOSE failed intent preserved active journal and completed cleanup");

            let mut closing = good_state.clone();
            {
                let s = Session::open(Options {
                    device: fin_args.device.clone(), container: fin_args.container,
                    journal: fin_args.journal.clone(), isc: Some(fin_args.isc.clone()), commit: true,
                },true).unwrap();
                prepare_close(&s,&mut closing,state_p).unwrap();
            }
            assert_eq!(closing.phase,Phase::Closing);
            assert!(!closing.rollback_permitted());
            assert_eq!(read_state(),closing);
            run_verify(&verify_args).unwrap();
            run_finalize(&fin_dry).unwrap();
            let spare = journal.with_extension("journal.done-2");
            fs::write(&spare,&before_close).unwrap();
            assert!(run_verify(&verify_args).is_err());
            assert!(run_finalize(&fin_dry).is_err());
            assert!(run_finalize(&fin_args).is_err());
            assert_eq!(fs::read(journal).unwrap(),before_close);
            assert_eq!(fs::read(&spare).unwrap(),before_close);
            fs::remove_file(&spare).unwrap();
            println!("CLOSE ready before rename, simultaneous archive refused");

            // Let the rename succeed, then make the actual Finalized write fail.
            fs::create_dir(&blocked).unwrap();
            assert!(run_finalize(&fin_args).is_err());
            fs::remove_dir(&blocked).unwrap();
            assert!(!journal.exists());
            let archives = || fs::read_dir(&env.tmp.0).unwrap().map(|e| e.unwrap().path())
                .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("upgrade.journal.done-"))
                .collect::<Vec<_>>();
            let done = archives();
            assert_eq!(done.len(),1);
            let saved = &done[0];
            let stable = || {
                assert_eq!(before_checkpoint,checkpoint());
                assert_eq!(policy_digest,sha256(&fs::read(&env.isc_img).unwrap()));
                assert_eq!(fs::read(saved).unwrap(),before_close);
                assert_eq!(archives(),done);
                assert!(!journal.exists());
            };
            stable();
            assert_eq!(read_state(),closing);
            fin_args.journal = Some(saved.clone());
            assert!(run_finalize(&fin_args).is_err());
            fin_args.journal = Some(journal.clone());
            run_verify(&verify_args).unwrap();
            run_finalize(&fin_dry).unwrap();
            stable();
            assert_eq!(read_state(),closing);
            println!("CLOSE state write failed after rename, verify and preview succeeded unchanged");

            fs::write(&spare,&before_close).unwrap();
            assert!(run_verify(&verify_args).is_err());
            assert!(run_finalize(&fin_dry).is_err());
            assert!(run_finalize(&fin_args).is_err());
            fs::remove_file(&spare).unwrap();
            fs::rename(saved,&spare).unwrap();
            fs::write(&spare,&before_close[..before_close.len()-1]).unwrap();
            assert!(run_finalize(&fin_args).is_err());
            fs::remove_file(&spare).unwrap();
            assert!(run_finalize(&fin_args).is_err());
            fs::write(saved,&before_close).unwrap();
            fs::write(journal,&other).unwrap();
            assert!(run_finalize(&fin_args).is_err());
            assert_eq!(fs::read_to_string(journal).unwrap(),other);
            fs::remove_file(journal).unwrap();
            let mut wrong = closing.clone();
            wrong.closed_journal_sha256 = None;
            wrong.save(state_p).unwrap();
            assert!(run_finalize(&fin_args).is_err());
            wrong = closing.clone();
            wrong.target_firmware = "27.3".into();
            wrong.save(state_p).unwrap();
            assert!(run_finalize(&fin_args).is_err());
            wrong = closing.clone();
            wrong.policy_commit_ambiguous = true;
            wrong.save(state_p).unwrap();
            assert!(run_finalize(&fin_args).is_err());
            closing.save(state_p).unwrap();
            stable();
            println!("CLOSE duplicate, changed, absent, conflicting active, no digest, wrong target and ambiguous policy refused");
            run_finalize(&fin_args).unwrap();
            stable();
            assert_eq!(read_state().phase,Phase::Finalized);
            println!("CLOSE recovered only state, identical checkpoint, policy and single archive");

        }
        assert!(!args.journal.as_ref().unwrap().exists());
        let st = UpgradeState::load(
            args.state_path.as_ref().unwrap(),
            &env.container_uuid,
            &env.vgid,
        )
        .unwrap()
        .unwrap();
        assert_eq!(st.phase, Phase::Finalized);
        let archives = fs::read_dir(&env.tmp.0).unwrap().map(|e| e.unwrap().path())
            .filter(|p| p.file_name().unwrap().to_string_lossy().starts_with("upgrade.journal.done-"))
            .collect::<Vec<_>>();
        assert_eq!(archives.len(), 1);
        let closed = &archives[0];
        let canonical = fs::read(closed).unwrap();
        assert_eq!(st.closed_journal_sha256, Some(hex(&sha256(&canonical))));
        let intact = (checkpoint(), sha256(&fs::read(&env.isc_img).unwrap()), fs::read(state_p).unwrap());
        let check_unchanged = || {
            assert_eq!(intact, (checkpoint(), sha256(&fs::read(&env.isc_img).unwrap()), fs::read(state_p).unwrap()));
            assert!(!journal.exists());
        };
        run_verify(&verify_args).unwrap();
        assert!(run_finalize(&fin_args).is_err());
        check_unchanged();
        let older = journal.with_extension("journal.done-1");
        let newer = journal.with_extension("journal.done-9999999999");
        fs::write(&older, &other).unwrap();
        fs::write(&newer, &original).unwrap();
        run_verify(&verify_args).unwrap();
        check_unchanged();
        println!("HISTORY ignored unrelated older and newer files");
        fs::write(&newer, &canonical).unwrap();
        assert!(run_verify(&verify_args).is_err());
        verify_args.journal = Some(closed.clone());
        run_verify(&verify_args).unwrap();
        verify_args.journal = Some(journal.clone());
        fs::remove_file(&newer).unwrap();
        check_unchanged();
        println!("HISTORY duplicate refused, explicit verified archive accepted");
        fs::write(journal, &other).unwrap();
        assert!(run_verify(&verify_args).is_err());
        assert_eq!(fs::read_to_string(journal).unwrap(), other);
        fs::remove_file(journal).unwrap();
        check_unchanged();
        println!("HISTORY active unrelated update preserved");
        fs::write(closed, &canonical[..canonical.len()-1]).unwrap();
        assert!(run_verify(&verify_args).is_err());
        verify_args.journal = Some(closed.clone());
        assert!(run_verify(&verify_args).is_err());
        verify_args.journal = Some(journal.clone());
        fs::remove_file(closed).unwrap();
        assert!(run_verify(&verify_args).is_err());
        fs::write(closed, &canonical).unwrap();
        check_unchanged();
        println!("HISTORY truncated and missing archive refused");
        let mut legacy = st.clone();
        legacy.closed_journal_sha256 = None;
        legacy.save(state_p).unwrap();
        assert!(run_verify(&verify_args).is_err());
        verify_args.journal = Some(closed.clone());
        run_verify(&verify_args).unwrap();
        st.save(state_p).unwrap();
        check_unchanged();
        println!("HISTORY older record needs explicit matching journal");
        assert_eq!(fs::read(closed).unwrap(), canonical);
        let stub_final =
            Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
        assert!(
            stub_final
                .find(Role::Preboot, &format!("{vgid_s}/Restore.prev-22G74"))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn asahi_launcher_needs_no_helper_and_real_helpers_are_still_found() {
        // The lines of Asahi's step2.sh that name files.
        let asahi = r###"#!/bin/sh
set -e
VGID="##VGID##"
PREBOOT="##PREBOOT##"
self="$0"
cd "${self%%step2.sh}"
system_dir="$(cd ../../../; pwd)"
os_name="${system_dir##*/}"
bputil -nc -v "$VGID"
kmutil configure-boot -c boot.bin --raw --entry-point 2048 --lowest-virtual-address 0 -v "$system_dir"
mv -f "$system_dir/System/Library/CoreServices/SystemVersion"{-disabled,}".plist"
"###;
        assert!(extract_script_file_refs(asahi, &[".sh", ".py"]).is_empty());
        assert!(extract_script_file_refs(asahi, &[".bin", ".macho"]).contains("boot.bin"));

        for (line, helper) in [
            ("\"${0%step2.sh}auth.sh\" x", "auth.sh"),
            ("sh \"${dir%/}/auth.sh\"", "auth.sh"),
            ("sh \"${dir}/auth.sh\"", "auth.sh"),
            ("sh ${HELPER:-auth.sh}", "auth.sh"),
            ("sh ${0/step2.sh/x} auth.sh", "auth.sh"),
            ("sh ${broken%auth.sh", "broken%auth.sh"),
        ] {
            let refs = extract_script_file_refs(line, &[".sh"]);
            assert!(refs.iter().any(|r| r.ends_with(helper)), "{line}: {refs:?}");
            assert_eq!(refs.len(), 1, "{line}: {refs:?}");
        }

        // The whole preflight accepts it.
        let env = build_env("asahi-launcher", "27.2.1", false);
        let step2 = env.tmp.0.join("step2-asahi.sh");
        fs::write(&step2, asahi).unwrap();
        let mut args = base_upgrade_args(&env);
        args.commit = false;
        args.step2 = Some(step2);
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None).unwrap();
    }

    #[test]
    fn launcher_validation_rejects_missing_helper_and_unbound_stage1_object() {
        let env = build_env("launcher-410", "27.2", false);
        let new_s1 = make_slim_stage1("1.0.0b20-179-gb8c198bd");
        let new_s1_path = env.tmp.0.join("aura-slim.bin");
        fs::write(&new_s1_path, &new_s1).unwrap();

        let delegating_step2 = env.tmp.0.join("step2-del.sh");
        fs::write(
            &delegating_step2,
            "#!/bin/sh\nexec \"$(dirname \"$0\")/aurora-stage1-enrol.sh\"\n",
        )
        .unwrap();

        // 1. Only-enrollment-script missing referenced aurora-auth-pty.sh -> REFUSED.
        let enrol_needs_pty = env.tmp.0.join("aurora-stage1-enrol.sh");
        fs::write(
            &enrol_needs_pty,
            "#!/bin/sh\n\"$(dirname \"$0\")/aurora-auth-pty.sh\" kmutil configure-boot --raw -c boot.bin -v /Volumes/System\n",
        )
        .unwrap();
        let mut args_missing_pty = base_upgrade_args(&env);
        args_missing_pty.commit = false;
        args_missing_pty.stage1 = Some(new_s1_path.to_string_lossy().into_owned());
        args_missing_pty.step2 = Some(delegating_step2.clone());
        args_missing_pty.launcher_files = vec![enrol_needs_pty.clone()];
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let err_pty = run_upgrade_with_backends::<_, SimEnclave>(
            &args_missing_pty,
            &mut startup,
            None,
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err_pty.contains("aurora-auth-pty.sh"), "{err_pty}");

        // 2. Enrollment script referencing unbound stage1.macho (no boot.bin) -> REFUSED.
        let pty_helper = env.tmp.0.join("aurora-auth-pty.sh");
        fs::write(&pty_helper, "#!/bin/sh\nexec \"$@\"\n").unwrap();
        let enrol_unbound = env.tmp.0.join("unbound-dir");
        fs::create_dir_all(&enrol_unbound).unwrap();
        let enrol_unbound_sh = enrol_unbound.join("aurora-stage1-enrol.sh");
        fs::write(
            &enrol_unbound_sh,
            "#!/bin/sh\n\"$(dirname \"$0\")/aurora-auth-pty.sh\" kmutil configure-boot --raw -c stage1.macho -v /Volumes/System\n",
        )
        .unwrap();
        let mut args_unbound = base_upgrade_args(&env);
        args_unbound.commit = false;
        args_unbound.stage1 = Some(new_s1_path.to_string_lossy().into_owned());
        args_unbound.step2 = Some(delegating_step2.clone());
        args_unbound.launcher_files = vec![enrol_unbound_sh, pty_helper.clone()];
        let err_unbound =
            run_upgrade_with_backends::<_, SimEnclave>(&args_unbound, &mut startup, None, None)
                .unwrap_err()
                .to_string();
        assert!(err_unbound.contains("stage1.macho"), "{err_unbound}");

        // 3. Complete bundle (step2 + enrol + pty helper referencing boot.bin) -> dry run OK!
        let mut args_ok = base_upgrade_args(&env);
        args_ok.commit = false;
        args_ok.stage1 = Some(new_s1_path.to_string_lossy().into_owned());
        args_ok.step2 = Some(delegating_step2);
        args_ok.launcher_files = vec![enrol_needs_pty, pty_helper];
        run_upgrade_with_backends::<_, SimEnclave>(&args_ok, &mut startup, None, None).unwrap();
    }

    #[test]
    fn cancellation_status_after_policy_return() {
        for (cut, keep) in [("record",true),("record",false),("journal",true),("journal",false)] {
            let env = build_env("cancel-status", "27.2", false);
            let mut args = base_upgrade_args(&env);
            args.policy_mode = PolicyMode::TwoTrip;
            args.fallback_default = keep;
            args.fallback = Some("Test fallback".into());
            let mut startup = MockStartup::new(env.vgid,"Test fallback",SIBLING_VGID);
            let original = startup.current_raw.clone();
            run_upgrade_with_backends::<_,SimEnclave>(&args,&mut startup,None,None).unwrap();
            let record = args.state_path.as_ref().unwrap().clone();
            let journal = args.journal.as_ref().unwrap().clone();
            let group = uuid_text(&env.vgid);
            let has_saved = || boot::has_retired_policy(&env.isc_img,&group).unwrap();
            let has_live = || boot::policies_opt(&env.isc_img,&group).unwrap().is_some();
            let stub = || Stub::open(Arc::new(FileDevice::open(&env.stub_img,true).unwrap())).unwrap();
            let state = || UpgradeState::load(&record,&env.container_uuid,&env.vgid).unwrap().unwrap();
            let snap = || (stub().cx.xid(),sha256(&fs::read(&env.isc_img).unwrap()),
                            fs::read(&record).unwrap(),fs::read(&journal).ok());
            assert!(has_saved() && !has_live());
            assert_eq!(state().phase,Phase::ReadyForRecovery);
            assert!(interrupted_handoff(&state(),Markers::Armed,has_saved(),has_live(),true).is_none());
            let prior = snap();
            let history = startup.history.clone();
            let selected = startup.current_raw.clone();
            args.action = Action::Status;
            args.commit = false;
            println!("CASE {cut} keep={keep} normal");
            status_with_startup(&args,&startup).unwrap();
            assert_eq!(snap(),prior);
            let block = if cut == "record" { record.with_extension("tmp") }
                        else { journal.with_extension("journal.tmp") };
            fs::create_dir(&block).unwrap();
            args.action = Action::Rollback;
            args.commit = true;
            let failure = run_rollback(&args,&mut startup).unwrap_err();
            fs::remove_dir(&block).unwrap();
            assert!(matches!(failure,Error::Io(ref e) if e.kind()==std::io::ErrorKind::IsADirectory));
            assert!(!has_saved() && has_live());
            assert_eq!(state().phase, if cut=="record" {Phase::ReadyForRecovery} else {Phase::DefaultSwapped});
            assert_eq!(state().retired_policy,cut=="record");
            assert_eq!(SystemState::read(&stub()).unwrap().markers(),Markers::Armed);
            let current = state();
            assert!(interrupted_handoff(&current,Markers::Armed,has_saved(),has_live(),true)
                .unwrap().contains("Review the --rollback plan"));
            assert!(interrupted_handoff(&current,Markers::Installed,false,true,true).is_none());
            assert!(interrupted_handoff(&current,Markers::Armed,true,true,true).is_none());
            let mut committed = current.clone();
            committed.policy_committed = true;
            assert!(interrupted_handoff(&committed,Markers::Armed,false,true,true).is_none());
            let partial = snap();
            assert_eq!(partial.0,prior.0);
            assert_eq!(partial.3,prior.3);
            assert_ne!(partial.1,prior.1);
            assert_eq!(partial.2 == prior.2,cut=="record");
            args.action = Action::Status;
            args.commit = false;
            println!("CASE {cut} keep={keep} returned");
            status_with_startup(&args,&startup).unwrap();
            run_rollback(&args,&mut startup).unwrap();
            assert_eq!(snap(),partial);
            assert_eq!(startup.history,history);
            assert_eq!(startup.current_raw,selected);
            fs::rename(&journal,journal.with_extension("hold")).unwrap();
            assert!(interrupted_handoff(&state(),Markers::Armed,has_saved(),has_live(),false)
                .unwrap().contains("Rollback checks failed"));
            let missing=snap();
            println!("CASE {cut} keep={keep} missing");
            status_with_startup(&args,&startup).unwrap();
            assert!(run_rollback(&args,&mut startup).is_err());
            args.commit=true;
            assert!(run_rollback(&args,&mut startup).is_err());
            assert_eq!(snap(),missing);
            assert_eq!(startup.history,history);
            assert_eq!(startup.current_raw,selected);
            fs::rename(journal.with_extension("hold"),&journal).unwrap();
            args.action = Action::Rollback;
            run_rollback(&args,&mut startup).unwrap();
            assert_eq!(startup.history.len(),history.len()+usize::from(keep));
            assert_eq!(startup.current_raw,original);
            assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()),partial.1);
            assert!(!journal.exists() && !record.exists());
            assert_eq!(SystemState::read(&stub()).unwrap().markers(),Markers::Installed);
            assert_eq!(boot::active(&stub(),Role::Preboot).unwrap().as_deref(),Some(env.old_active.as_str()));
            println!("CASE {cut} keep={keep} recovered, no repeated policy write");
        }
    }

    fn staged_pair(label: &str, active: bool) -> (Env, Args, MockStartup) {
        let env = build_env(label, "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::TwoTrip;
        args.fallback_default = true;
        let first = if active { env.vgid } else { SIBLING_VGID };
        let mut startup = MockStartup::new(first, "Fallback", SIBLING_VGID);
        args.fallback = Some("Fallback".into());
        run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None).unwrap();
        assert_eq!(startup.current_default().unwrap(), SIBLING_VGID);
        args.action = Action::Rollback;
        (env, args, startup)
    }

    #[test]
    fn unsupported_state_with_pending_step_preserves_records() {
        let (env, mut args, mut startup) = staged_pair("unsupported-state", true);
        let state = args.state_path.clone().unwrap();
        let journal = args.journal.clone().unwrap();
        let mut pending = crate::journal::Journal::load(&journal, env.container_uuid).unwrap();
        pending.steps.last_mut().unwrap().xid = None;
        let text = pending.encode_prefix(pending.steps.len());
        fs::write(&journal, &text).unwrap();

        let original = fs::read_to_string(&state).unwrap();
        let selected = startup.current_raw.clone();
        let history = startup.history.clone();
        for (field, unknown) in [
            ("schema_version", Value::Int(STATE_SCHEMA_VERSION as i64 + 1)),
            ("policy_mode", Value::Str("future-mode".into())),
            ("policy_kind", Value::Str("future-kind".into())),
            ("phase", Value::Str("future-phase".into())),
        ] {
            let Value::Object(mut record) = json::parse(&original).unwrap() else {
                panic!("expected an upgrade record");
            };
            assert!(record.insert(field.into(), unknown).is_some());
            let saved = Value::Object(record).to_pretty_string();
            fs::write(&state, &saved).unwrap();

            args.action = Action::Status;
            args.commit = false;
            let error = status_with_startup(&args, &startup).unwrap_err().to_string();
            assert!(error.contains(field), "{error}");
            assert!(
                error.contains("Keep the upgrade record and journal"),
                "{error}"
            );
            assert!(
                error.contains("--status") && !error.contains("--commit"),
                "{error}"
            );

            args.action = Action::Rollback;
            args.commit = true;
            assert!(run_rollback(&args, &mut startup).is_err());
            assert_eq!(fs::read_to_string(&state).unwrap(), saved);
            assert_eq!(fs::read_to_string(&journal).unwrap(), text);
            assert_eq!(startup.current_raw, selected);
            assert_eq!(startup.history, history);
        }
    }

    fn exercise_interruption(case: &str) {
        let (env, mut args, mut startup) = staged_pair(case, case != "nondefault");
        let journal = args.journal.as_ref().unwrap();
        let state = args.state_path.as_ref().unwrap();
        let group = uuid_text(&env.vgid);
        if case == "restored" {
            Isc::open(&env.isc_img, true)
                .unwrap()
                .rename_policies(&env.vgid, false)
                .unwrap();
            let mut st = UpgradeState::load(state, &env.container_uuid, &env.vgid)
                .unwrap()
                .unwrap();
            st.retired_policy = false;
            st.phase = Phase::DefaultSwapped;
            st.save(state).unwrap();
        }
        if case == "truncated" {
            let text = fs::read_to_string(journal).unwrap();
            let first = text.find("step\t").unwrap();
            fs::write(journal, &text[..first]).unwrap();
        } else if case == "different-default" {
            startup.current_raw =
                MockStartup::new([0x77; 16], "Fallback", SIBLING_VGID).current_raw;
        } else {
            fs::rename(journal, journal.with_extension("held")).unwrap();
        }
        let before = (
            fs::read(state).unwrap(),
            startup.current_raw.clone(),
            startup.history.clone(),
            boot::has_retired_policy(&env.isc_img, &group).unwrap(),
        );
        let refused = if case == "unwind" {
            let mut st = UpgradeState::load(state, &env.container_uuid, &env.vgid)
                .unwrap()
                .unwrap();
            unwind_precommit(
                &args,
                &mut startup,
                &mut st,
                state,
                &Error::Refused("test interruption".into()),
            );
            true
        } else {
            args.commit = false;
            let plan = run_rollback(&args, &mut startup);
            args.commit = true;
            let action = run_rollback(&args, &mut startup);
            println!("AUDIT {case} plan={plan:?} rollback={action:?}");
            plan.is_err() && action.is_err()
        };
        let saved = fs::read(state).ok().as_ref() == Some(&before.0);
        let unchanged = startup.current_raw == before.1 && startup.history == before.2;
        let policy = boot::has_retired_policy(&env.isc_img, &group).unwrap() == before.3;
        let stub = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
        let armed = SystemState::read(&stub).unwrap().markers() != Markers::Installed;
        let staged =
            boot::active(&stub, Role::Preboot).unwrap().as_deref() != Some(env.old_active.as_str());
        println!(
            "AUDIT {case} refused={refused} state_kept={saved} startup_untouched={unchanged} policy_untouched={policy} armed={armed} staged={staged}"
        );
        assert!(refused && saved && unchanged && policy && armed && staged);
    }

    #[test]
    fn rollback_reports_unpublished_first_journal() {
        let env = build_env("first-journal", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::TwoTrip;
        let mut startup = MockStartup::new(env.vgid, "Fallback", SIBLING_VGID);
        let original = startup.current_raw.clone();
        let record = args.state_path.as_ref().unwrap();
        let journal = args.journal.as_ref().unwrap();
        let tmp = journal.with_extension("journal.tmp");
        let mut session = Session::open(
            Options {
                device: args.device.clone(),
                container: args.container,
                journal: args.journal.clone(),
                isc: Some(args.isc.clone()),
                commit: false,
            },
            false,
        )
        .unwrap();
        let mut state = new_upgrade_state(
            &args,
            &session.stub,
            args.firmware.clone(),
            original.clone(),
            source_digest(&session).unwrap(),
            hex(&sha256(b"stage1")),
            None,
        );
        state.phase = Phase::BackedUp;
        state.save(record).unwrap();
        let mut progress =
            StageProgress::attach(record, &state, &session.journal, env.vgid).unwrap();

        // Cut the first save between recording both possible digests and rename.
        session.journal.baseline = Some(session.baseline().unwrap());
        session.journal.steps.push(crate::journal::Step {
            name: "bundle".into(),
            role: Role::System,
            volume: session.stub.vol(Role::System).uuid,
            xid: None,
            ops: vec![],
        });
        let bytes = session.journal.encode_prefix(1);
        fs::write(&tmp, &bytes).unwrap();
        progress
            .before_publish(journal, Some(bytes.as_bytes()))
            .unwrap();
        drop(session);

        let empty = crate::journal::Journal::load(journal, env.container_uuid).unwrap();
        let saved = UpgradeState::load(record, &env.container_uuid, &env.vgid)
            .unwrap()
            .unwrap();
        let note = unpublished_first_journal(&saved, &empty).unwrap();
        assert!(note.contains("never published") && note.contains("upgrade.journal.tmp"));
        assert!(unpublished_first_journal(&state, &empty).is_none());
        let mut later = saved.clone();
        later.staging_before = later.staging_after.clone();
        assert!(unpublished_first_journal(&later, &empty).is_none());
        fs::rename(&tmp, journal).unwrap();
        fs::write(&tmp, &bytes).unwrap();
        assert!(unpublished_first_journal(&saved, &empty).is_none());
        fs::remove_file(journal).unwrap();
        fs::write(&tmp, b"unrelated").unwrap();
        assert!(unpublished_first_journal(&saved, &empty).is_none());
        assert_eq!(fs::read(&tmp).unwrap(), b"unrelated");
        fs::remove_file(&tmp).unwrap();
        fs::create_dir(&tmp).unwrap();
        assert!(unpublished_first_journal(&saved, &empty).is_none());
        fs::remove_dir(&tmp).unwrap();
        fs::write(&tmp, &bytes).unwrap();

        args.commit = false;
        args.action = Action::Status;
        status_with_startup(&args, &startup).unwrap();
        args.action = Action::Rollback;
        run_rollback(&args, &mut startup).unwrap();
        assert!(record.exists() && !journal.exists());
        args.commit = true;
        run_rollback(&args, &mut startup).unwrap();
        assert!(!record.exists() && !journal.exists());
        assert_eq!(startup.current_raw, original);
        assert_eq!(fs::read_to_string(&tmp).unwrap(), bytes);
        // A temporary record alone can never authorize another cancellation.
        assert!(run_rollback(&args, &mut startup).is_err());
        assert_eq!(fs::read_to_string(&tmp).unwrap(), bytes);
    }

    #[test]
    fn rollback_missing_before_restore() {
        exercise_interruption("missing");
    }

    #[test]
    fn rollback_missing_after_restore() {
        exercise_interruption("restored");
    }

    #[test]
    fn rollback_missing_nondefault() {
        exercise_interruption("nondefault");
    }

    #[test]
    fn rollback_missing_in_unwind() {
        exercise_interruption("unwind");
    }

    #[test]
    fn rollback_no_steps() {
        exercise_interruption("truncated");
    }

    #[test]
    fn rollback_preserves_new_default() {
        exercise_interruption("different-default");
    }

    #[test]
    fn rollback_refuses_a_later_transaction() {
        let (env, mut args, mut startup) = staged_pair("later-journal", true);
        Isc::open(&env.isc_img, true)
            .unwrap()
            .rename_policies(&env.vgid, false)
            .unwrap();
        let state = args.state_path.as_ref().unwrap();
        let mut st = UpgradeState::load(state, &env.container_uuid, &env.vgid)
            .unwrap()
            .unwrap();
        st.retired_policy = false;
        st.phase = Phase::DefaultSwapped;
        st.save(state).unwrap();
        let mut s = Session::open(
            Options {
                device: args.device.clone(),
                container: args.container,
                journal: args.journal.clone(),
                isc: Some(args.isc.clone()),
                commit: true,
            },
            true,
        )
        .unwrap();
        stage1::rollback(&mut s).unwrap();
        drop(s);
        assert!(!args.journal.as_ref().unwrap().exists());
        assert_eq!(startup.current_default().unwrap(), SIBLING_VGID);
        let mut s = Session::open(
            Options {
                device: args.device.clone(),
                container: args.container,
                journal: args.journal.clone(),
                isc: Some(args.isc.clone()),
                commit: true,
            },
            true,
        ).unwrap();
        stage1::arm(&mut s).unwrap();
        assert_eq!(s.journal.steps.len(),1);
        let xid = s.stub.cx.xid();
        drop(s);
        let journal = args.journal.as_ref().unwrap();
        let before = (fs::read(journal).unwrap(), fs::read(state).unwrap(), startup.history.clone());
        args.commit = false;
        let plan = run_rollback(&args, &mut startup);
        args.commit = true;
        let action = run_rollback(&args, &mut startup);
        let same_journal = fs::read(journal).ok().as_ref() == Some(&before.0);
        let same_state = fs::read(state).ok().as_ref() == Some(&before.1);
        let same_startup = startup.history == before.2;
        let stub = Stub::open(Arc::new(FileDevice::open(&env.stub_img,true).unwrap())).unwrap();
        let same_checkpoint = stub.cx.xid()==xid;
        println!("AUDIT later journal plan={plan:?} commit={action:?} same_journal={same_journal} same_state={same_state} same_startup={same_startup} same_checkpoint={same_checkpoint}");
        assert!(plan.is_err() && action.is_err() && same_journal && same_state && same_startup && same_checkpoint);
    }

    #[test]
    fn rollback_checks_interrupted_inverse_before_settling() {
        let (env, mut args, mut startup) = staged_pair("real-inverse", true);
        Isc::open(&env.isc_img, true)
            .unwrap()
            .rename_policies(&env.vgid, false)
            .unwrap();
        let state = args.state_path.as_ref().unwrap();
        let mut st = UpgradeState::load(state, &env.container_uuid, &env.vgid)
            .unwrap()
            .unwrap();
        st.retired_policy = false;
        st.phase = Phase::DefaultSwapped;
        st.save(state).unwrap();
        let mut s = Session::open(
            Options {
                device: args.device.clone(),
                container: args.container,
                journal: args.journal.clone(),
                isc: Some(args.isc.clone()),
                commit: true,
            },
            true,
        )
        .unwrap();

        // First reduce the journal by a real disarm. Then lose the reply to
        // the second undo after APFS commit, before the journal is shortened.
        stage1::disarm(&mut s).unwrap();
        let step = s.journal.steps.last().unwrap().clone();
        let ops = crate::edit::inverse(&step.ops).unwrap();
        let name = format!("undo {}", step.name);
        let baseline = s.baseline().unwrap();
        let journal = &mut s.journal;
        crate::edit::apply(&mut s.stub, step.role, &ops, |done| {
            journal.begin(step.volume, &name, step.role, done, &baseline)
        }).unwrap();
        drop(s);
        let path = args.journal.as_ref().unwrap();
        let valid = fs::read_to_string(path).unwrap();
        let (prefix, tail) = valid.rsplit_once("op\t").unwrap();
        let mut fields: Vec<_> = tail.split('\t').collect();
        let changed = format!("{}-changed", fields[1]);
        fields[1] = &changed;
        let wrong = format!("{prefix}op\t{}", fields.join("\t"));
        fs::write(path, &wrong).unwrap();
        let record = fs::read(state).unwrap();
        args.commit = false;
        assert!(run_rollback(&args, &mut startup).is_err());
        args.commit = true;
        assert!(run_rollback(&args, &mut startup).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), wrong);
        assert_eq!(fs::read(state).unwrap(), record);
        assert_eq!(startup.current_default().unwrap(), SIBLING_VGID);
        fs::write(path, &valid).unwrap();
        args.commit = false;
        run_rollback(&args, &mut startup).unwrap();
        assert_eq!(fs::read_to_string(path).unwrap(), valid);
        args.commit = true;
        run_rollback(&args, &mut startup).unwrap();
        assert_eq!(startup.current_default().unwrap(), env.vgid);
        assert!(!state.exists() && !path.exists());
    }

    #[test]
    fn rollback_refuses_journal_change_between_plan_and_settle() {
        let (env, args, startup) = staged_pair("reopen", true);
        let path = args.journal.as_ref().unwrap();
        let before = crate::journal::Journal::load(path, env.container_uuid).unwrap();
        fs::rename(path, path.with_extension("held")).unwrap();
        let err = Session::open_matching(
            Options {
                device: args.device.clone(),
                container: args.container,
                journal: args.journal.clone(),
                isc: Some(args.isc.clone()),
                commit: true,
            },
            true,
            Some(&before),
        ).err().unwrap();
        assert!(err.to_string().contains("rollback journal changed"));
        assert!(!path.exists());
        assert_eq!(startup.current_default().unwrap(), SIBLING_VGID);
    }

    #[test]
    fn backup_collision_checks_preserve_partial_backups() {
        let tmp = TestDir::new("partial-backups");
        let dir = &tmp.0;
        let src = dir.join("source");
        fs::write(&src, b"second").unwrap();
        check_backup_destination(dir).unwrap();
        for name in BACKUP_NAMES {
            let dest = dir.join(name);
            fs::write(&dest, b"original").unwrap();
            assert!(check_backup_destination(dir).is_err());
            assert!(copy_and_verify(&src, &dest, None).is_err());
            assert!(write_backup_metadata(&dest, b"new").is_err());
            assert_eq!(fs::read(&dest).unwrap(), b"original");
            fs::remove_file(&dest).unwrap();
        }
        check_backup_destination(dir).unwrap();
    }

    #[test]
    fn prepared_restore_members_are_bound_to_qualification_and_reused() {
        let env = build_env("prepared-media", "27.2", false);
        let args = base_upgrade_args(&env);
        let mut s = Session::open(Options {
            device: env.stub_img.clone(),
            container: args.container,
            journal: args.journal.clone(),
            isc: Some(env.isc_img.clone()),
            commit: false,
        }, false).unwrap();
        let sys = SystemState::read(&s.stub).unwrap();
        let (incoming, _, _, _) = prepare_stage1_replacement(&s, &sys, &args).unwrap();
        let prepare = |version, build| firmware::UpgradeMedia::prepare(
            &s,
            firmware::Args {
                ipsw: args.ipsw.clone(),
                basesystem: None,
                mode: FwMode::DryRun,
                personalize: Some(Personalize {
                    apticket: args.apticket.clone(),
                    tss_url: None,
                    tss_cacert: None,
                }),
            },
            version,
            build,
            "27.2",
        );
        for (version, build) in [("27.1", "26B123"), ("27.2", "26B124")] {
            let reason = prepare(version, build).err().unwrap().to_string();
            assert!(reason.contains("changed after qualification"), "{reason}");
        }
        let media = prepare("27.2", "26B123").unwrap();
        fs::remove_file(&env.ipsw_new).unwrap();
        media.stage(&mut s, incoming).unwrap();
        assert!(s.journal.is_empty());
    }

    #[test]
    fn missing_restore_member_after_plan_leaves_no_upgrade_to_cancel() {
        let env = build_env("lost-member", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::TwoTrip;
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let before = startup.current_raw.clone();
        let checkpoint = || {
            Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap()))
                .unwrap().cx.xid()
        };
        let xid = checkpoint();
        let isc = sha256(&fs::read(&env.isc_img).unwrap());
        args.commit = false;
        run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None).unwrap();

        // Both zip headers still agree. The manifest remains readable, but
        // the server's replacement archive no longer contains a required file.
        let mut archive = fs::read(&env.ipsw_new).unwrap();
        let name = b"PlatformSupport.plist";
        let offsets: Vec<_> = archive.windows(name.len()).enumerate()
            .filter_map(|(i, bytes)| (bytes == name).then_some(i)).collect();
        assert_eq!(offsets.len(), 2);
        for i in offsets {
            archive[i] = b'X';
        }
        fs::write(&env.ipsw_new, archive).unwrap();
        args.commit = true;
        let err = run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None)
            .unwrap_err().to_string();
        assert!(err.contains("restore media preflight failed before backup"), "{err}");
        assert!(err.contains("PlatformSupport.plist"), "{err}");
        assert!(!args.state_path.as_ref().unwrap().exists(), "{err}");
        assert!(!args.backup_dir.as_ref().unwrap().exists());
        assert!(!args.journal.as_ref().unwrap().exists());
        assert_eq!(checkpoint(), xid);
        assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()), isc);
        assert_eq!(startup.current_raw, before);
        assert!(startup.history.is_empty());
    }

    #[test]
    fn repeat_with_same_backup_path_preserves_original_files() {
        let env = build_env("repeat-backup", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::TwoTrip;
        args.fallback_default = true;
        args.fallback = Some("Fallback".into());
        args.skip_container_backup_for_test = false;
        let mut startup = MockStartup::new(env.vgid, "Fallback", SIBLING_VGID);
        run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None).unwrap();
        let dir = args.backup_dir.as_ref().unwrap().clone();
        let digest = || {
            ["iscpreboot.img", "iscpreboot.img.sha256", "stub-container.img",
             "stub-container.img.sha256", "manifest.json"]
                .map(|name| sha256(&fs::read(dir.join(name)).unwrap()))
        };
        let original = digest();
        args.action = Action::Rollback;
        run_rollback(&args, &mut startup).unwrap();
        assert_eq!(original, digest());
        let checkpoint = || Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap().cx.xid();
        let xid = checkpoint();
        let isc = sha256(&fs::read(&env.isc_img).unwrap());
        let history = startup.history.clone();
        args.action = Action::Upgrade;
        args.commit = false;
        let plan = run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None);
        assert_eq!(original, digest());
        args.commit = true;
        let commit = run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None);
        let current = digest();
        let kept = std::array::from_fn::<_, 5, _>(|i| current[i] == original[i]);
        println!("REPEAT plan={plan:?} commit={commit:?} unchanged={kept:?} checkpoint_same={} isc_same={} selection_same={}",
                 xid == checkpoint(), isc == sha256(&fs::read(&env.isc_img).unwrap()), startup.history == history);
        assert!(plan.is_err() && commit.is_err());
        assert_eq!(original, current);
        assert_eq!(xid, checkpoint());
        assert_eq!(isc, sha256(&fs::read(&env.isc_img).unwrap()));
        assert_eq!(startup.history, history);
        assert!(!args.state_path.as_ref().unwrap().exists());
        assert!(!args.journal.as_ref().unwrap().exists());
        args.backup_dir = Some(env.tmp.0.join("second-backups"));
        run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None).unwrap();
        args.action = Action::Rollback;
        run_rollback(&args, &mut startup).unwrap();
        assert_eq!(original, digest());
        assert!(args.backup_dir.as_ref().unwrap().join("manifest.json").is_file());
        println!("REPEAT distinct backup accepted, second cancellation verified, original retained");
    }

    #[test]
    fn rollback_after_final_undo_before_default_restore() {
        let (env, args, mut startup) = staged_pair("final-undo", true);
        Isc::open(&env.isc_img, true)
            .unwrap()
            .rename_policies(&env.vgid, false)
            .unwrap();
        let state = args.state_path.as_ref().unwrap();
        let mut st = UpgradeState::load(state, &env.container_uuid, &env.vgid)
            .unwrap()
            .unwrap();
        st.retired_policy = false;
        st.phase = Phase::DefaultSwapped;
        st.save(state).unwrap();
        let mut s = Session::open(
            Options {
                device: args.device.clone(),
                container: args.container,
                journal: args.journal.clone(),
                isc: Some(args.isc.clone()),
                commit: true,
            },
            true,
        )
        .unwrap();
        stage1::rollback(&mut s).unwrap();
        drop(s);
        assert!(!args.journal.as_ref().unwrap().exists());
        assert_eq!(startup.current_default().unwrap(), SIBLING_VGID);
        run_rollback(&args, &mut startup).unwrap();
        assert_eq!(startup.current_default().unwrap(), env.vgid);
        assert!(!state.exists());
    }

    #[test]
    fn rollback_preserves_existing_nondefault_with_valid_journal() {
        let (env, args, mut startup) = staged_pair("valid-nondefault", false);
        run_rollback(&args, &mut startup).unwrap();
        assert_eq!(startup.current_default().unwrap(), SIBLING_VGID);
        assert!(startup.history.is_empty());
        let stub = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
        assert_eq!(
            boot::active(&stub, Role::Preboot).unwrap().as_deref(),
            Some(env.old_active.as_str())
        );
        assert_eq!(
            SystemState::read(&stub).unwrap().markers(),
            Markers::Installed
        );
    }

    #[test]
    fn sigpipe_ignored_and_closed_pipe_writer_never_panics_mid_commit() {
        use std::os::fd::FromRawFd;

        // 1. Create a real pipe, close the read end so writes trigger SIGPIPE / EPIPE,
        //    enable `ignore_sigpipe()`, and verify `emit_line` never terminates or panics.
        let mut fds = [-1i32; 2];
        // SAFETY: valid 2-element fd array.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: closing the freshly created read end.
        unsafe { libc::close(fds[0]) };
        // SAFETY: taking ownership of the freshly created write end.
        let write_end = unsafe { File::from_raw_fd(fds[1]) };

        ignore_sigpipe();
        emit_line(&write_end, format_args!("  policy: committed"));
        drop(write_end);

        // 2. Verify `run_upgrade_with_backends --commit` sets SIGPIPE to SIG_IGN.
        let env = build_env("sigpipe-commit", "27.2", false);
        let args = base_upgrade_args(&env);
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        let auth = (
            SecretBytes::from_vec(b"test-owner-pw".to_vec()),
            vec![1],
            vec![2],
        );
        run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), Some(auth)).unwrap();
        let mut act: libc::sigaction = unsafe { std::mem::zeroed() };
        // SAFETY: querying current SIGPIPE disposition.
        assert_eq!(
            unsafe { libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut act) },
            0
        );
        assert_eq!(act.sa_sigaction, libc::SIG_IGN);
    }

    #[test]
    fn failed_check_retire_after_default_swap_unwinds_and_restores_nvram() {
        let env = build_env("unwind-after-swap", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::TwoTrip;
        // Fallback name resolves to a group that has NO complete policy on iSCPreboot:
        // `set_default_by_name` mutates NVRAM, then `boot::check_retire` fails.
        let bad_fb: [u8; 16] = [0xBB; 16];
        args.fallback = Some("IncompleteFallback".into());
        let mut startup = MockStartup::new(env.vgid, "IncompleteFallback", bad_fb);

        let err = run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None)
            .unwrap_err()
            .to_string();
        assert!(!err.is_empty());

        // Must have unwound cleanly: original NVRAM default restored, stub back to
        // baseline Installed markers + old active boot dir, state & journal removed.
        assert_eq!(startup.current_default().unwrap(), env.vgid);
        assert!(!args.state_path.as_ref().unwrap().exists());
        assert!(!args.journal.as_ref().unwrap().exists());
        let stub = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
        assert_eq!(
            SystemState::read(&stub).unwrap().markers(),
            Markers::Installed
        );
        assert_eq!(
            boot::active(&stub, Role::Preboot).unwrap().as_deref(),
            Some(env.old_active.as_str())
        );
    }

    #[test]
    fn commit_without_container_uuid_refuses_upfront_without_mutations() {
        // 1. Upgrade --commit with container: None refuses before creating backups/state/journal.
        let env = build_env("no-cid-upgrade", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.container = None;
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let isc_before = sha256(&fs::read(&env.isc_img).unwrap());
        let xid_before = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap()))
            .unwrap()
            .cx
            .xid();
        let err = run_upgrade_with_backends::<_, SimEnclave>(&args, &mut startup, None, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--container-uuid"), "{err}");
        assert!(!args.backup_dir.as_ref().unwrap().exists());
        assert!(!args.state_path.as_ref().unwrap().exists());
        assert!(!args.journal.as_ref().unwrap().exists());
        assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()), isc_before);
        assert_eq!(
            Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap()))
                .unwrap()
                .cx
                .xid(),
            xid_before
        );
        assert!(startup.history.is_empty());

        // 2. Rollback --commit with container: None refuses BEFORE mutating iSCPreboot!
        let (env_rb, mut rb_args, mut rb_startup) = staged_pair("no-cid-rollback", true);
        let group = uuid_text(&env_rb.vgid);
        let isc_rb_before = sha256(&fs::read(&env_rb.isc_img).unwrap());
        let state_rb_before = fs::read(rb_args.state_path.as_ref().unwrap()).unwrap();
        rb_args.container = None;
        rb_args.commit = true;
        let err_rb = run_rollback(&rb_args, &mut rb_startup)
            .unwrap_err()
            .to_string();
        assert!(err_rb.contains("--container-uuid"), "{err_rb}");
        assert!(boot::has_retired_policy(&env_rb.isc_img, &group).unwrap());
        assert_eq!(sha256(&fs::read(&env_rb.isc_img).unwrap()), isc_rb_before);
        assert_eq!(
            fs::read(rb_args.state_path.as_ref().unwrap()).unwrap(),
            state_rb_before
        );

        // 3. Finalize --commit with container: None refuses upfront.
        let mut fin_args = base_upgrade_args(&env_rb);
        fin_args.action = Action::Finalize;
        fin_args.container = None;
        fin_args.commit = true;
        let err_fin = run_finalize(&fin_args).unwrap_err().to_string();
        assert!(err_fin.contains("--container-uuid"), "{err_fin}");
    }

    #[test]
    fn prompt_password_from_tty_restores_echo_handles_eof_and_bounds_length() {
        use std::ffi::CStr;
        use std::os::fd::FromRawFd;

        fn open_pty() -> (File, File) {
            // SAFETY: standard POSIX PTY creation sequence with checked return values.
            unsafe {
                let mfd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY);
                assert!(mfd >= 0, "posix_openpt failed");
                assert_eq!(libc::grantpt(mfd), 0, "grantpt failed");
                assert_eq!(libc::unlockpt(mfd), 0, "unlockpt failed");
                let name_ptr = libc::ptsname(mfd);
                assert!(!name_ptr.is_null(), "ptsname failed");
                let name = CStr::from_ptr(name_ptr).to_str().unwrap().to_string();
                let master = File::from_raw_fd(mfd);
                let slave = fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&name)
                    .unwrap();
                (master, slave)
            }
        }

        fn echo_enabled(tty: &File) -> bool {
            let mut t: libc::termios = unsafe { std::mem::zeroed() };
            // SAFETY: valid open slave tty fd.
            assert_eq!(unsafe { libc::tcgetattr(tty.as_raw_fd(), &mut t) }, 0);
            (t.c_lflag & libc::ECHO) != 0
        }

        // 1. Normal password + newline: returns exact bytes and restores ECHO!
        let (mut master, slave) = open_pty();
        assert!(echo_enabled(&slave));
        master.write_all(b"s3cr3t-pw\n").unwrap();
        let got = prompt_password_from_tty(&slave, "pw: ").unwrap();
        assert_eq!(&*got, b"s3cr3t-pw");
        assert!(echo_enabled(&slave), "ECHO must be restored after return");

        // 2. Immediate Ctrl-D (EOF -> Ok(0)) returns empty error without spinning,
        //    and restores ECHO.
        let (mut master2, slave2) = open_pty();
        master2.write_all(b"\x04").unwrap();
        let err_eof = prompt_password_from_tty(&slave2, "pw: ").err().unwrap().to_string();
        assert!(err_eof.contains("empty"), "{err_eof}");
        assert!(echo_enabled(&slave2), "ECHO must be restored on EOF error");
        drop(master2);

        // 2b. Partial input terminated by Ctrl-D returns exact bytes without spinning.
        let (mut master2b, slave2b) = open_pty();
        master2b.write_all(b"part\x04\x04").unwrap();
        let got_eof = prompt_password_from_tty(&slave2b, "pw: ").unwrap();
        assert_eq!(&*got_eof, b"part");
        assert!(echo_enabled(&slave2b), "ECHO must be restored on partial EOF");
        drop(master2b);

        // 3. Oversize password (> PASSWORD_MAX) is refused (never truncated) and restores ECHO.
        let (mut master3, slave3) = open_pty();
        let mut long = vec![b'x'; owner::PASSWORD_MAX + 5];
        long.push(b'\n');
        master3.write_all(&long).unwrap();
        let err_long = prompt_password_from_tty(&slave3, "pw: ").err().unwrap().to_string();
        assert!(err_long.contains("exceeds"), "{err_long}");
        assert!(echo_enabled(&slave3), "ECHO must be restored on oversize error");
    }

    fn make_snuf_ticket_for_272(proposed: [u8; 48]) -> Vec<u8> {
        let ibss = im4p(b"ibss", &[b"ibss-".as_slice(), b"272"].concat());
        let ibot = im4p(b"ibot", &[b"ibot-".as_slice(), b"272"].concat());
        let ibss_d = sha384(&ibss);
        let ibot_d = sha384(&ibot);
        im4m(
            &[
                (b"ECID", der_u64(TEST_ECID)),
                (b"BORD", der_u64(TEST_BOARD_ID)),
                (b"CHIP", der_u64(TEST_CHIP_ID)),
                (b"SDOM", der_u64(TEST_SDOM)),
                (b"snuf", der_oct(&proposed)),
            ],
            &[(b"ibss", ibss_d), (b"ibot", ibot_d)],
        )
    }

    #[test]
    fn picker_requires_one_exact_unambiguous_default() {
        let list = " 1) Other\n*2) Aurora Test\n";
        check_picker(list, "Aurora Test", true).unwrap();
        check_picker(list, "Other", false).unwrap();
        assert!(check_picker(list, "Other", true).is_err());
        for bad in ["*1) Aurora Test\n 2) aurora test", "*1) Aurora Test\n*2) Other",
                    " 1) Aurora Test", "*foo) Aurora Test", "*1) Aurora Test Extra",
                    "*1) Aurora Test\ntrailing", "*1) aurora test"] {
            assert!(check_picker(bad, "Aurora Test", true).is_err(), "{bad}");
        }
    }

    #[test]
    fn owner_refresh_detects_a_stale_complete_set_on_stub_preboot() {
        let env = build_env("owner-refresh", "27.2", false);
        let mut session = Session::open(Options {
            device: env.stub_img.clone(), container: Some(env.container_uuid),
            journal: Some(env.tmp.0.join("owner.journal")), isc: Some(env.isc_img.clone()),
            commit: true,
        }, true).unwrap();
        for user in [[45;16], [46;16]] {
            assert!(owner_refresh_needed(&session.stub, &user).unwrap());
            let files = owner::OWNER_FILES.into_iter().map(|name|
                (name, owner::test_owner_plist(name, &[&uuid_text(&user)]))
            ).collect();
            owner::sync(&mut session, &owner::OwnerFiles::new(user, files).unwrap()).unwrap();
            assert!(!owner_refresh_needed(&session.stub, &user).unwrap());
            assert!(check_stub_owner_files(&session.stub).unwrap().is_empty());
        }
    }

    #[test]
    fn full_main_policy_precommit_restitch_commits_verifies_and_finalizes() {
        check_stage1_upgrade("full-main-ok", "1.0.0b20-179-gb8c198bd", "1.0.0b21.1");
    }

    #[test]
    fn stage1_only_b21_to_b23() {
        check_stage1_upgrade("stage1-b21-b23", "1.0.0b21", "1.0.0b23");
    }

    fn check_stage1_upgrade(label: &str, installed: &str, next: &str) {
        let env = build_env(label, "27.2", false);
        let mut args = upgrade_args_with_stage1(&env, installed);
        args.policy_mode = Args::default().policy_mode;
        assert_eq!(args.policy_mode, PolicyMode::FullMainAndRecovery);
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        let auth = (
            SecretBytes::from_vec(b"test-owner-pw".to_vec()),
            vec![1],
            vec![2],
        );

        let initial_staged_nsih = hex_upper(&sha384(&fs::read(&env.ticket_new).unwrap()));
        let expected_snuf_ticket = make_snuf_ticket_for_272([2u8; 48]);
        let expected_snuf_nsih = hex_upper(&sha384(&expected_snuf_ticket));
        assert_ne!(initial_staged_nsih, expected_snuf_nsih);

        run_upgrade_with_hooks(
            &args,
            &mut startup,
            Some(&mut sep),
            Some(auth),
            Some(|proposed: [u8; 48]| Ok(make_snuf_ticket_for_272(proposed))),
            None::<fn() -> Result<()>>,
        )
        .unwrap();

        // Both 0x52 and 0x4E plus 0x03 commit ran; iSCPreboot has BOTH main and recovery.
        assert!(sep.ops.contains(&0x52));
        assert!(sep.ops.contains(&0x4E));
        assert!(sep.ops.contains(&0x03));
        assert!(sep.committed);

        let isc_ro = Isc::open(&env.isc_img, false).unwrap();
        let listing = isc_ro.listing().unwrap();
        let nonce2 = hex_upper(&[2u8; 48]);
        let parts = &listing[&env.vgid][&nonce2];
        assert!(parts.contains(&Part::Main), "{parts:?}");
        assert!(parts.contains(&Part::Recovery), "{parts:?}");
        drop(isc_ro);

        // Persisted state cleanly distinguishes FullMainAndRecovery from legacy OneTrip.
        let state_p = args.state_path.as_ref().unwrap();
        let st = UpgradeState::load(state_p, &env.container_uuid, &env.vgid)
            .unwrap()
            .unwrap();
        assert_eq!(st.policy_mode, PolicyMode::FullMainAndRecovery);
        assert_eq!(st.policy_kind, Some(PolicyKind::FullMainAndRecovery));
        assert!(st.boot_restitched);
        assert_eq!(st.proposed_lpnh_sha256, Some(hex(&sha256(&[2u8; 48]))));
        assert!(st.policy_committed);
        assert_eq!(st.phase, Phase::ReadyForRecovery);

        assert!(st.handoff_boot_volume_raw.is_some());
        let check_auto = |record: &UpgradeState| {
            use crate::upgrade_host::may_finish;
            assert!(!may_finish(record, env.vgid).unwrap());
            let mut auto = record.clone();
            auto.auto_finalize = true;
            auto.dev_allow_unqualified = false;
            let file = env.tmp.0.join("auto.json");
            auto.save(&file).unwrap();
            let mut auto = UpgradeState::load(&file, &env.container_uuid, &env.vgid).unwrap().unwrap();
            assert!(may_finish(&auto, env.vgid).unwrap());
            auto.dev_allow_unqualified = true;
            assert!(may_finish(&auto, env.vgid).is_err());
            auto.dev_allow_unqualified = false;
            assert!(may_finish(&auto, SIBLING_VGID).is_err());
            auto.phase = Phase::Closing;
            assert!(may_finish(&auto, env.vgid).unwrap());
            auto.phase = Phase::Finalized;
            assert!(!may_finish(&auto, env.vgid).unwrap());
            auto.phase = Phase::Staged;
            assert!(may_finish(&auto, env.vgid).is_err());
            auto.phase = Phase::ReadyForRecovery;
            auto.policy_commit_ambiguous = true;
            assert!(may_finish(&auto, env.vgid).is_err());
            auto.policy_commit_ambiguous = false;
            auto.handoff_boot_volume_raw = None;
            assert!(may_finish(&auto, env.vgid).is_err());
        };
        check_auto(&st);
        let mut props = [
            ("os-fw-version", st.target_firmware.clone()),
            ("aura-stage1-version", st.staged_stage1_version.clone().unwrap()),
        ];
        check_running_boot(&st, Some(&props)).unwrap();
        assert!(check_running_boot(&st, None).is_err());
        assert!(check_running_boot(&st, Some(&props[..1])).is_err());
        props[0].1 = "13.5".to_owned();
        assert!(check_running_boot(&st, Some(&props)).is_err());
        props[0].1 = st.target_firmware.clone();
        props[1].1.push_str(".1");
        assert!(check_running_boot(&st, Some(&props)).is_err());

        // If another group started out as default, select the target for
        // Recovery, then restore exactly once after a successful return.
        let mut other = MockStartup::new(SIBLING_VGID, &st.stub_name, env.vgid);
        let before = other.current_raw.clone();
        let mut handoff = st.clone();
        handoff.original_boot_volume_raw = Some(before.clone());
        handoff.handoff_boot_volume_raw = None;
        other.cut = Some("picker");
        assert!(select_for_recovery(&mut other, &mut handoff).is_err());
        assert!(handoff.handoff_boot_volume_raw.is_none());
        other.cut = None;
        other.current_raw = before.clone();
        select_for_recovery(&mut other, &mut handoff).unwrap();
        let selected = other.current_raw.clone();
        assert_eq!(other.current_default().unwrap(), env.vgid);
        other.current_raw = format!("changed:partition:{}", st.vgid);
        assert!(restore_after_recovery(&mut other, &handoff).is_err());
        assert!(other.current_raw.starts_with("changed:"));
        other.current_raw = selected;
        restore_after_recovery(&mut other, &handoff).unwrap();
        assert_eq!(other.current_raw, before);
        let n = other.history.len();
        restore_after_recovery(&mut other, &handoff).unwrap();
        assert_eq!(other.history.len(), n);

        // Preboot and Recovery boot/active BOTH point to the restitched snuf nsih.
        let stub_ro = Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap())).unwrap();
        assert_eq!(
            boot::active(&stub_ro, Role::Preboot).unwrap().as_deref(),
            Some(expected_snuf_nsih.as_str())
        );
        assert_eq!(
            boot::active(&stub_ro, Role::Recovery).unwrap().as_deref(),
            Some(expected_snuf_nsih.as_str())
        );
        drop(stub_ro);

        // --status succeeds on the FullMainAndRecovery state.
        let mut status_args = base_upgrade_args(&env);
        status_args.action = Action::Status;
        status_args.commit = false;
        run_status(&status_args).unwrap();

        let enroll = |repeat: bool| {
            // Simulate 1TR Stage 1 enrollment against the restitched active directory.
            let mut s = Session::open(
                Options {
                    device: env.stub_img.clone(),
                    container: Some(env.container_uuid),
                    journal: args.journal.clone(),
                    isc: Some(env.isc_img.clone()),
                    commit: true,
                },
                true,
            )
            .unwrap();
            let vgid_s = s.stub.vgid_text();
            let boot_bin = SystemState::read(&s.stub).unwrap().boot_bin.unwrap();
            let fuos_im4p = im4p(b"fuos", &boot_bin);
            let fuos_im4m = im4m(&[], &[(b"fuos", sha384(&fuos_im4p))]);
            let coih_bytes = sha384(&fuos_im4m);
            let coih_hex = hex_upper(&coih_bytes);
            let enrolled_img4 = img4_wrap(&fuos_im4p, &fuos_im4m);
            let kc_dir = format!(
                "{vgid_s}/boot/{expected_snuf_nsih}/System/Library/Caches/com.apple.kernelcaches"
            );
            if !repeat {
                crate::edit::apply(
                    &mut s.stub, Role::Preboot,
                    &[crate::edit::Op::Mkdir { path: kc_dir.clone() }], |_| Ok(()),
                ).unwrap();
            }
            crate::edit::apply(
                &mut s.stub,
                Role::Preboot,
                &[

                    crate::edit::Op::Write {
                        path: format!("{kc_dir}/kernelcache.custom.{coih_hex}"),
                        content: crate::edit::Content::Bytes(enrolled_img4),
                        mode: 0o644,
                    },
                ],
                |_| Ok(()),
            )
            .unwrap();
            crate::edit::apply(
                &mut s.stub,
                Role::System,
                &[
                    crate::edit::Op::Rename {
                        from: crate::system::IAPM.into(),
                        to: crate::system::IAPM_OFF.into(),
                    },
                    crate::edit::Op::Rename {
                        from: crate::system::SV_OFF.into(),
                        to: crate::system::SV.into(),
                    },
                ],
                |_| Ok(()),
            )
            .unwrap();
            drop(s);

            let nsih_bytes: [u8; 48] = crate::hash::parse_hex(&expected_snuf_nsih).unwrap();
            let main_pol = img4_wrap(
                &im4p(b"lpol", &[b'M', b':', 2, b':', 0x22]),
                &im4m(
                    &[
                        (b"nsih", der_oct(&nsih_bytes)),
                        (b"coih", der_oct(&coih_bytes)),
                    ],
                    &[],
                ),
            );
            let rec_pol = img4_wrap(
                &im4p(b"lpol", &[b'R', b':', 2, b':', 0x22]),
                &im4m(&[(b"nsih", der_oct(&nsih_bytes))], &[]),
            );
            let mut isc = Isc::open(&env.isc_img, true).unwrap();
            if repeat {
                isc.remove(&[iscp::path(&env.vgid, &nonce2, Part::Fuos)]).unwrap();
            }
            isc.remove(&[
                iscp::path(&env.vgid, &nonce2, Part::Main),
                iscp::path(&env.vgid, &nonce2, Part::Recovery),
            ])
            .unwrap();
            isc.write_new(&[
                (iscp::path(&env.vgid, &nonce2, Part::Main), main_pol),
                (iscp::path(&env.vgid, &nonce2, Part::Recovery), rec_pol),
                (iscp::path(&env.vgid, &nonce2, Part::Fuos), fuos_im4m),
            ])
            .unwrap();
            drop(isc);
        };
        enroll(false);

        // Both --verify and --finalize --commit MUST PASS against the post-restitch journal!
        let mut verify_args = base_upgrade_args(&env);
        verify_args.action = Action::Verify;
        verify_args.commit = false;
        run_verify(&verify_args).unwrap();

        let mut fin_args = base_upgrade_args(&env);
        fin_args.action = Action::Finalize;
        fin_args.commit = true;
        run_finalize(&fin_args).unwrap();

        let final_st = UpgradeState::load(state_p, &env.container_uuid, &env.vgid)
            .unwrap()
            .unwrap();
        assert_eq!(final_st.phase, Phase::Finalized);
        assert_eq!(final_st.policy_kind, Some(PolicyKind::FullMainAndRecovery));
        assert!(final_st.boot_restitched);
        assert_eq!(final_st.staged_stage1_version.as_deref(), Some(installed));

        let mut only = base_upgrade_args(&env);
        only.policy_mode = PolicyMode::Stage1Only;
        only.ipsw = None;
        only.apticket = None;
        let incoming = env.tmp.0.join("next-aura.bin");
        let mut local = make_slim_stage1(next);
        local[7] = 0x14;
        local[640..649].copy_from_slice(b"mcc,t8112");
        fs::write(&incoming, &local).unwrap();
        only.aura_version = Some(incoming.to_string_lossy().into_owned());
        only.custom = true;
        only.stage1_manifest = None;
        let before = sha256(&fs::read(&env.isc_img).unwrap());
        only.commit = false;
        let mut damaged = local.clone();
        damaged[512] ^= 1;
        fs::write(&incoming, damaged).unwrap();
        let error = run_aura(&only, &mut startup).unwrap_err().to_string();
        assert!(error.contains("CRC-32"), "{error}");
        fs::write(&incoming, &local).unwrap();
        run_aura(&only, &mut startup).unwrap();
        assert_eq!(UpgradeState::load(state_p, &env.container_uuid, &env.vgid).unwrap().unwrap(), final_st);
        only.commit = true;
        // Stage 1 must stop before publishing intent if the laptop has no
        // battery reading, or loses telemetry or AC during preparation.
        {
            let _reset = TestCharger;
            let root = env.tmp.0.join("stage1-power");
            fs::create_dir_all(root.join("usb")).unwrap();
            fs::write(root.join("usb/type"), "USB").unwrap();
            let history = startup.history.clone();
            let checkpoint = || Stub::open(Arc::new(FileDevice::open(&env.stub_img, true).unwrap()))
                .unwrap().cx.xid();
            let initial = checkpoint();
            only.skip_power_check = false;
            for (fault, message) in [
                ("missing", "without a host battery reading"),
                ("unplug", "AC power adapter is not connected"),
                ("lost", "without a host battery reading"),
            ] {
                fs::write(root.join("usb/online"), "1").unwrap();
                if fault != "missing" {
                    fs::create_dir_all(root.join("battery")).unwrap();
                    fs::write(root.join("battery/type"), "Battery").unwrap();
                }
                let after = usize::from(fault != "missing");
                TEST_CHARGER.with(|slot| slot.replace(Some((root.clone(), after, fault))));
                let error = run_aura(&only, &mut startup).unwrap_err().to_string();
                assert!(error.contains(message), "{fault}: {error}");
                assert_eq!(checkpoint(), initial);
                assert_eq!(startup.history, history);
                assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()), before);
                assert_eq!(UpgradeState::load(state_p, &env.container_uuid, &env.vgid).unwrap().unwrap(), final_st);
            }
            only.skip_power_check = true;
        }
        run_aura(&only, &mut startup).unwrap();
        assert!(run_aura(&only, &mut startup).is_err());
        assert!(run_verify(&verify_args).is_err());
        let staged = UpgradeState::load(state_p, &env.container_uuid, &env.vgid).unwrap().unwrap();
        check_auto(&staged);
        assert_eq!(staged.policy_mode, PolicyMode::Stage1Only);
        assert_eq!(staged.phase, Phase::ReadyForRecovery);
        assert_eq!(staged.target_firmware, "27.2");
        assert_eq!(staged.input_stage1_sha256, Some(hex(&sha256(&local))));
        assert_eq!(staged.staged_stage1_version.as_deref(), Some(next));
        assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()), before);
        status_with_startup(&only, &startup).unwrap();
        {
            let s = Session::open(Options {
                device: only.device.clone(), container: only.container, journal: only.journal.clone(),
                isc: Some(only.isc.clone()), commit: false,
            }, false).unwrap();
            for archived in [false, true] {
                assert!(status_selection(&s, &staged, archived, true, &startup).is_ok());
                assert!(status_selection(&s, &staged, archived, false, &startup).is_err());
                assert!(interrupted_handoff(&staged, Markers::Armed, archived, true, true).is_none());
            }
            assert!(post_visit_guidance(&staged, Markers::Armed).is_none());
            assert!(post_visit_guidance(&staged, Markers::Installed).unwrap().contains("upgrade-aura --verify"));
            assert!(post_visit_guidance(&staged, Markers::Inconsistent).unwrap().contains("disagree"));
        }
        run_rollback(&only, &mut startup).unwrap();
        assert_eq!(sha256(&fs::read(&env.isc_img).unwrap()), before);
        // The second fixture has no historical policy at the reserved path.
        {
            let dev = crate::stub::open_device(&env.isc_img, true).unwrap();
            let cx = Arc::new(apfuse_fs::Container::open(dev.clone()).unwrap());
            let oid = cx.volume_slots().into_iter().next().unwrap().1;
            crate::edit::apply_volume_as(&dev, &cx, Role::Preboot, oid, &[crate::edit::Op::Rename {
                from: format!("{}/LocalPolicy.before-upgrade", staged.vgid),
                to: format!("{}/historical", staged.vgid),
            }], crate::edit::ROOT_WHEEL).unwrap();
        }
        assert!(!boot::has_retired_policy(&env.isc_img, &staged.vgid).unwrap());
        run_aura(&only, &mut startup).unwrap();
        status_with_startup(&only, &startup).unwrap();
        enroll(true);
        status_with_startup(&only, &startup).unwrap();
        run_verify(&verify_args).unwrap();
        fin_args.automatic_handoff = Some(st);
        assert!(run_finalize(&fin_args).unwrap_err().to_string().contains("record changed"));
        fin_args.automatic_handoff = UpgradeState::load(state_p, &env.container_uuid, &env.vgid).unwrap();
        run_finalize(&fin_args).unwrap();
        let done = UpgradeState::load(state_p, &env.container_uuid, &env.vgid).unwrap().unwrap();
        assert_eq!(done.policy_mode, PolicyMode::Stage1Only);
        assert_eq!(done.phase, Phase::Finalized);
        assert_eq!(done.staged_stage1_version.as_deref(), Some(next));
        assert_eq!(done.target_firmware, "27.2");
        assert!(!boot::has_retired_policy(&env.isc_img, &done.vgid).unwrap());
    }

    fn check_reset_cancellation(args: &Args, startup: &mut MockStartup, env: &Env) {
        let mut check = base_upgrade_args(env);
        check.commit = false;
        check.action = Action::Status;
        run_status(&check).unwrap();
        run_rollback(&check, startup).unwrap();
        assert_eq!(startup.current_default().unwrap(), SIBLING_VGID);
        run_rollback(args, startup).unwrap();
        assert_eq!(startup.current_default().unwrap(), env.vgid);
        assert!(!args.state_path.as_ref().unwrap().exists());
        assert!(!args.journal.as_ref().unwrap().exists());
        assert!(!boot::has_retired_policy(&env.isc_img, &uuid_text(&env.vgid)).unwrap());
        assert!(boot::policies_opt(&env.isc_img, &uuid_text(&env.vgid)).unwrap().is_some());
    }

    fn full_policy_run(args: &Args, startup: &mut MockStartup, sep: &mut SimEnclave) -> Result<()> {
        let auth = (SecretBytes::from_vec(b"test-owner-pw".to_vec()), vec![1], vec![2]);
        run_upgrade_with_hooks(
            args, startup, Some(sep), Some(auth),
            Some(|proposed: [u8; 48]| Ok(make_snuf_ticket_for_272(proposed))),
            Some(|| Ok(())),
        )
    }

    #[test]
    fn a_power_cut_before_the_commit_leaves_the_stub_its_policy() {
        let env = build_env("cut-before-commit", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::FullMainAndRecovery;
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        sep.copy_at_commit = Some((env.isc_img.clone(), env.tmp.0.join("cut-commit.img")));
        let auth = (SecretBytes::from_vec(b"test-owner-pw".to_vec()), vec![1], vec![2]);
        run_upgrade_with_hooks(
            &args, &mut startup, Some(&mut sep), Some(auth),
            Some(|proposed: [u8; 48]| {
                fs::copy(&env.isc_img, env.tmp.0.join("cut-ticket.img"))?;
                Ok(make_snuf_ticket_for_272(proposed))
            }),
            Some(|| {
                fs::copy(&env.isc_img, env.tmp.0.join("cut-restitch.img"))?;
                Ok(())
            }),
        ).unwrap();
        let in_force = hex_upper(&[1u8; 48]);
        let lost: Vec<_> = ["cut-ticket.img", "cut-restitch.img", "cut-commit.img"]
            .into_iter()
            .filter(|cut| {
                let listing = Isc::open(&env.tmp.0.join(cut), false).unwrap().listing().unwrap();
                !listing.get(&env.vgid).and_then(|g| g.get(&in_force)).is_some_and(|parts| {
                    parts.contains(&Part::Main) && parts.contains(&Part::Recovery)
                })
            })
            .collect();
        assert!(lost.is_empty(), "no policy in force for the stub after a power cut at {lost:?}");
        // The finished upgrade still ends with the old generation set aside.
        assert!(boot::has_retired_policy(&env.isc_img, &uuid_text(&env.vgid)).unwrap());
        let live = Isc::open(&env.isc_img, false).unwrap().listing().unwrap();
        assert_eq!(live[&env.vgid].keys().collect::<Vec<_>>(), [&hex_upper(&[2u8; 48])]);
    }

    fn copy_tree(from: &Path, to: &Path) {
        fs::create_dir_all(to).unwrap();
        for entry in fs::read_dir(from).unwrap() {
            let entry = entry.unwrap();
            let target = to.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).unwrap();
            }
        }
    }

    /// Every file of an upgrade as a power cut at `point` leaves it, and the
    /// Mac back on the fallback. Returns what was there before the upgrade too.
    fn cut_at(point: &str) -> (Env, Args, MockStartup, Vec<u8>, Vec<u8>) {
        let env = build_env(&format!("cut-{point}"), "27.2", false);
        let keep = TestDir::new(&format!("cut-keep-{point}"));
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::FullMainAndRecovery;
        let policies = |env: &Env| {
            let isc = Isc::open(&env.isc_img, false).unwrap();
            let mut all = Vec::new();
            for (vg, generations) in isc.listing().unwrap() {
                for (stem, parts) in generations {
                    for part in parts {
                        let path = iscp::path(&vg, &stem, part);
                        all.extend(path.as_bytes());
                        all.extend(isc.read(&path).unwrap());
                    }
                }
            }
            all
        };
        let before = policies(&env);
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        if point == "commit" {
            sep.copy_at_commit = Some((env.tmp.0.clone(), keep.0.clone()));
        }
        let auth = (SecretBytes::from_vec(b"test-owner-pw".to_vec()), vec![1], vec![2]);
        run_upgrade_with_hooks(
            &args, &mut startup, Some(&mut sep), Some(auth),
            Some(|proposed: [u8; 48]| {
                if point == "ticket" { copy_tree(&env.tmp.0, &keep.0); }
                Ok(make_snuf_ticket_for_272(proposed))
            }),
            Some(|| {
                if point == "restitch" { copy_tree(&env.tmp.0, &keep.0); }
                Ok(())
            }),
        ).unwrap();
        for name in ["upgrade.journal", "upgrade-state.json"] {
            fs::remove_file(env.tmp.0.join(name)).unwrap();
        }
        copy_tree(&keep.0, &env.tmp.0);
        startup.set_default_by_name("Macintosh HD").unwrap();
        let at_cut = policies(&env);
        assert_eq!(at_cut != before, point == "commit", "new policies exist only at the commit");
        (env, args, startup, before, at_cut)
    }

    #[test]
    fn a_power_cut_around_the_commit_can_be_rolled_back() {
        for (point, pending) in [("ticket", false), ("restitch", false), ("commit", false), ("commit", true)] {
            let (env, args, mut startup, before, at_cut) = cut_at(point);
            let sep = || {
                let mut sep = SimEnclave::new();
                // A kill without a restart leaves the proposal open.
                sep.proposed = pending.then_some(2);
                sep
            };
            let read = |env: &Env| {
                let isc = Isc::open(&env.isc_img, false).unwrap();
                let mut all = Vec::new();
                for (vg, generations) in isc.listing().unwrap() {
                    for (stem, parts) in generations {
                        for part in parts {
                            let path = iscp::path(&vg, &stem, part);
                            all.extend(path.as_bytes());
                            all.extend(isc.read(&path).unwrap());
                        }
                    }
                }
                all
            };
            // The plan asks and writes nothing.
            let mut plan = base_upgrade_args(&env);
            plan.policy_mode = PolicyMode::FullMainAndRecovery;
            plan.commit = false;
            let record = fs::read(args.state_path.as_ref().unwrap()).unwrap();
            assert_eq!(settle_interrupted(&plan, || Ok(sep())).unwrap(), point == "ticket");
            assert_eq!(fs::read(args.state_path.as_ref().unwrap()).unwrap(), record);
            assert!(read(&env) == at_cut, "{point}: the plan changed iSCPreboot");
            if point == "restitch" {
                let st = UpgradeState::load(args.state_path.as_ref().unwrap(), &env.container_uuid, &env.vgid)
                    .unwrap().unwrap();
                let s = Session::open(Options {
                    device: args.device.clone(), container: args.container, journal: args.journal.clone(),
                    isc: Some(args.isc.clone()), commit: false,
                }, false).unwrap();
                let next = reset_record(&st, &s.journal).unwrap().unwrap();
                assert!(status_selection(&s, &next, false, true, &startup).is_ok());
            }

            assert!(settle_interrupted(&args, || Ok(sep())).unwrap(), "{point}");
            run_rollback(&args, &mut startup).unwrap();
            assert!(read(&env) == before, "{point}: the policies are not the old ones");
            assert_eq!(startup.current_default().unwrap(), env.vgid, "{point}");
            assert!(!args.state_path.as_ref().unwrap().exists(), "{point}");
            assert!(!args.journal.as_ref().unwrap().exists(), "{point}");
            // Everything is back: the same upgrade goes through afterwards.
            fs::rename(env.tmp.0.join("backups"), env.tmp.0.join("backups-1")).unwrap();
            full_policy_run(&args, &mut startup, &mut SimEnclave::new()).unwrap();
        }
    }

    #[test]
    fn a_cut_commit_is_only_rolled_back_if_the_enclave_did_not_move() {
        let (env, args, mut startup, _, at_cut) = cut_at("commit");
        let record = fs::read(args.state_path.as_ref().unwrap()).unwrap();
        let moved = |blessed| {
            let mut sep = SimEnclave::new();
            sep.blessed = blessed;
            sep
        };
        // The commit got through; a nonce the stub has no policy for; no answer;
        // a proposal that cannot be abandoned.
        let err = settle_interrupted(&args, || Ok(moved(2))).unwrap_err().to_string();
        assert!(err.contains("new policy is in force"), "{err}");
        let err = settle_interrupted(&args, || Ok(moved(7))).unwrap_err().to_string();
        assert!(err.contains("no policy for the nonce in force"), "{err}");
        let err = settle_interrupted(&args, || -> Result<SimEnclave> { Err(Error::Refused("busy".into())) })
            .unwrap_err().to_string();
        assert!(err.contains("Nothing was changed"), "{err}");
        let mut stuck = moved(1);
        (stuck.proposed, stuck.fail_reset) = (Some(2), true);
        assert!(settle_interrupted(&args, || Ok(stuck)).is_err());
        assert!(run_rollback(&args, &mut startup).is_err());
        assert_eq!(startup.current_default().unwrap(), SIBLING_VGID);
        assert_eq!(fs::read(args.state_path.as_ref().unwrap()).unwrap(), record);
        let listing = Isc::open(&env.isc_img, false).unwrap().listing().unwrap();
        for group in [&env.vgid, &SIBLING_VGID] {
            assert!(listing[group].contains_key(&hex_upper(&[2u8; 48])), "a new policy was removed");
        }
        assert!(!at_cut.is_empty());
        // A journal that is not the one of this upgrade.
        let journal = args.journal.as_ref().unwrap();
        let mut other = fs::read(journal).unwrap();
        other.extend(b"\n");
        fs::write(journal, other).unwrap();
        assert!(settle_interrupted(&args, || Ok(moved(1))).is_err());
    }

    /// Another system re-signs the policies in force and moves the nonce on
    /// before --rollback runs. What they name tells if the commit got through.
    #[test]
    fn a_cut_commit_is_judged_by_the_policy_in_force() {
        for (signed_again, committed) in [(2u8, true), (1, false)] {
            let (env, args, mut startup, _, _) = cut_at("commit");
            let mut isc = Isc::open(&env.isc_img, true).unwrap();
            let listing = isc.listing().unwrap();
            let (mut new, mut old) = (Vec::new(), Vec::new());
            for (vg, generations) in &listing {
                for (stem, parts) in generations.iter().filter(|(s, _)| **s == hex_upper(&[signed_again; 48])) {
                    for part in parts {
                        let path = iscp::path(vg, stem, *part);
                        new.push((iscp::path(vg, &hex_upper(&[3u8; 48]), *part), isc.read(&path).unwrap()));
                        old.push(path);
                    }
                }
            }
            isc.write_new(&new).unwrap();
            isc.remove(&old).unwrap();
            drop(isc);
            let record = fs::read(args.state_path.as_ref().unwrap()).unwrap();
            let sep = || {
                let mut sep = SimEnclave::new();
                sep.blessed = 3;
                sep
            };
            if committed {
                let err = settle_interrupted(&args, || Ok(sep())).unwrap_err().to_string();
                assert!(err.contains("may have been in force"), "{err}");
                assert!(run_rollback(&args, &mut startup).is_err());
                assert_eq!(fs::read(args.state_path.as_ref().unwrap()).unwrap(), record);
                let now = Isc::open(&env.isc_img, false).unwrap().listing().unwrap();
                assert!(now[&env.vgid].contains_key(&hex_upper(&[3u8; 48])));
            } else {
                assert!(settle_interrupted(&args, || Ok(sep())).unwrap());
                run_rollback(&args, &mut startup).unwrap();
                assert_eq!(startup.current_default().unwrap(), env.vgid);
            }
        }
    }

    #[test]
    fn full_policy_refused_ticket_unwinds_with_the_policy_live() {
        let env = build_env("refused-ticket", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::FullMainAndRecovery;
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        let auth = (SecretBytes::from_vec(b"test-owner-pw".to_vec()), vec![1], vec![2]);
        let err = run_upgrade_with_hooks(
            &args, &mut startup, Some(&mut sep), Some(auth),
            Some(|_: [u8; 48]| -> Result<Vec<u8>> { Err(Error::Refused("no ticket".into())) }),
            None::<fn() -> Result<()>>,
        ).unwrap_err();
        assert!(matches!(err, Error::Refused(_)), "{err}");
        assert_eq!(startup.current_default().unwrap(), env.vgid);
        assert!(!args.state_path.as_ref().unwrap().exists());
        assert!(!boot::has_retired_policy(&env.isc_img, &uuid_text(&env.vgid)).unwrap());
    }

    #[test]
    fn full_policy_declined_by_the_enclave_can_be_rolled_back() {
        let env = build_env("full-declined", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::FullMainAndRecovery;
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        sep.decline_commit = true;
        let err = full_policy_run(&args, &mut startup, &mut sep).unwrap_err();
        assert!(matches!(&err, Error::Refused(m) if m.contains("nothing changed")), "{err}");
        assert_eq!((sep.blessed, sep.proposed), (1, None));
        let st = UpgradeState::load(args.state_path.as_ref().unwrap(), &env.container_uuid, &env.vgid)
            .unwrap().unwrap();
        assert_eq!(st.phase, Phase::PolicyReset);
        check_reset_cancellation(&args, &mut startup, &env);
    }

    #[test]
    fn full_policy_is_kept_if_the_nonce_moved_despite_a_refusal() {
        let env = build_env("full-declined-moved", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::FullMainAndRecovery;
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        sep.decline_but_move = true;
        assert!(full_policy_run(&args, &mut startup, &mut sep).is_err());
        let st = UpgradeState::load(args.state_path.as_ref().unwrap(), &env.container_uuid, &env.vgid)
            .unwrap().unwrap();
        assert_eq!(st.phase, Phase::PolicyCommitAmbiguous);
        assert!(run_rollback(&args, &mut startup).is_err());
        let listing = Isc::open(&env.isc_img, false).unwrap().listing().unwrap();
        assert!(
            listing[&SIBLING_VGID].contains_key(&hex_upper(&[2u8; 48])),
            "the other system lost its policies for the nonce in force"
        );
    }

    #[test]
    fn full_main_policy_hook_refusal_after_restitch_allows_checked_cancellation() {
        let env = build_env("refused-after-restitch", "27.2", false);
        let mut args = base_upgrade_args(&env);
        args.policy_mode = PolicyMode::FullMainAndRecovery;
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        let auth = (SecretBytes::from_vec(b"test-owner-pw".to_vec()), vec![1], vec![2]);
        let err = run_upgrade_with_hooks(
            &args, &mut startup, Some(&mut sep), Some(auth),
            Some(|proposed: [u8; 48]| Ok(make_snuf_ticket_for_272(proposed))),
            Some(|| Err(Error::Refused("stop after restitch".into()))),
        ).unwrap_err();
        assert!(matches!(err, Error::Refused(_)));
        assert!(!sep.ops.contains(&0x03));
        assert_eq!(sep.ops.last(), Some(&0x04));
        let saved = UpgradeState::load(
            args.state_path.as_ref().unwrap(), &env.container_uuid, &env.vgid,
        ).unwrap().unwrap();
        assert_eq!(saved.phase, Phase::PolicyReset);
        check_reset_cancellation(&args, &mut startup, &env);
    }

    #[test]
    fn full_main_policy_hook_io_failure_preserves_io_and_refused_reset_marks_ambiguous() {
        // Case A: Hook returns Error::Io and SEP 0x04 reset succeeds ->
        // returns Error::Io (NOT Verify), writes zero policies to iSCPreboot,
        // and does NOT run generic rollback.
        let env_a = build_env("full-hook-io-ok", "27.2", false);
        let mut args_a = base_upgrade_args(&env_a);
        args_a.policy_mode = PolicyMode::FullMainAndRecovery;
        let mut startup_a = MockStartup::new(env_a.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep_a = SimEnclave::new();
        let auth_a = (
            SecretBytes::from_vec(b"test-owner-pw".to_vec()),
            vec![1],
            vec![2],
        );
        let err_a = run_upgrade_with_hooks(
            &args_a,
            &mut startup_a,
            Some(&mut sep_a),
            Some(auth_a),
            Some(|proposed: [u8; 48]| Ok(make_snuf_ticket_for_272(proposed))),
            Some(|| Err(Error::Io(std::io::Error::other("simulated journal rename failure")))),
        )
        .unwrap_err();
        assert!(matches!(err_a, Error::Io(_)), "expected Io, got {err_a:?}");
        assert!(!sep_a.ops.contains(&0x03), "{:?}", sep_a.ops);
        assert_eq!(sep_a.ops.last(), Some(&0x04));
        assert_eq!(startup_a.current_default().unwrap(), SIBLING_VGID);
        let live_a = Isc::open(&env_a.isc_img, false).unwrap().listing().unwrap();
        assert_eq!(live_a[&env_a.vgid].keys().collect::<Vec<_>>(), [&hex_upper(&[1u8; 48])]);
        let st_a = UpgradeState::load(
            args_a.state_path.as_ref().unwrap(),
            &env_a.container_uuid,
            &env_a.vgid,
        )
        .unwrap()
        .unwrap();
        assert_eq!(st_a.policy_mode, PolicyMode::FullMainAndRecovery);
        assert_eq!(st_a.policy_kind, Some(PolicyKind::FullMainAndRecovery));
        assert!(!st_a.policy_commit_sent);
        assert!(!st_a.policy_commit_ambiguous);
        let advice = |st: &UpgradeState, checked| {
            interrupted_handoff(st, Markers::Armed, true, false, checked)
        };
        assert!(advice(&st_a, false).unwrap().contains("Do not reboot or retry a write"));
        assert!(advice(&st_a, true).unwrap().contains("without --commit"));
        let mut other = st_a.clone();
        other.policy_commit_ambiguous = true;
        assert!(advice(&other, true).is_none());
        other = st_a.clone();
        other.staging_before = None;
        other.staging_after = None;
        assert!(advice(&other, true).is_none());
        other = st_a.clone();
        other.policy_mode = PolicyMode::TwoTrip;
        assert!(advice(&other, true).is_none());

        assert_eq!(st_a.phase, Phase::PolicyReset);
        check_reset_cancellation(&args_a, &mut startup_a, &env_a);

        // Case B: Hook returns Error::Io and SEP 0x04 reset is REFUSED ->
        // returns Error::Verify and marks PolicyCommitAmbiguous (forbids rollback).
        let env_b = build_env("full-hook-io-badreset", "27.2", false);
        let mut args_b = base_upgrade_args(&env_b);
        args_b.policy_mode = PolicyMode::FullMainAndRecovery;
        let mut startup_b = MockStartup::new(env_b.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep_b = SimEnclave::new();
        sep_b.fail_reset = true;
        let auth_b = (
            SecretBytes::from_vec(b"test-owner-pw".to_vec()),
            vec![1],
            vec![2],
        );
        let err_b = run_upgrade_with_hooks(
            &args_b,
            &mut startup_b,
            Some(&mut sep_b),
            Some(auth_b),
            Some(|proposed: [u8; 48]| Ok(make_snuf_ticket_for_272(proposed))),
            Some(|| Err(Error::Io(std::io::Error::other("simulated journal rename failure")))),
        )
        .unwrap_err();
        assert!(matches!(err_b, Error::Verify(_)), "expected Verify, got {err_b:?}");
        assert!(!sep_b.ops.contains(&0x03), "{:?}", sep_b.ops);
        assert_eq!(startup_b.current_default().unwrap(), SIBLING_VGID);
        let st_b = UpgradeState::load(
            args_b.state_path.as_ref().unwrap(),
            &env_b.container_uuid,
            &env_b.vgid,
        )
        .unwrap()
        .unwrap();
        assert_eq!(st_b.policy_mode, PolicyMode::FullMainAndRecovery);
        assert_eq!(st_b.policy_kind, Some(PolicyKind::FullMainAndRecovery));
        assert_eq!(st_b.phase, Phase::PolicyCommitAmbiguous);
        assert!(st_b.policy_commit_ambiguous);
        assert!(!st_b.rollback_permitted());
        assert!(!st_b.policy_commit_sent && !st_b.policy_committed);
        for commit in [false, true] {
            args_b.action = Action::Rollback;
            args_b.commit = commit;
            let err = run_rollback(&args_b, &mut startup_b).unwrap_err().to_string();
            assert!(err.contains(handoff_warning(&st_b).unwrap()), "{err}");
            assert!(!err.contains("already sent"), "{err}");
            assert!(!err.contains("Complete the paired Recovery"), "{err}");
            assert_eq!(startup_b.current_default().unwrap(), SIBLING_VGID);
        }
    }

    #[test]
    fn post_boot_single_generation_checks_reject_split_and_accept_either_order() {
        let env = build_env("single-gen", "27.2", false);
        let args = base_upgrade_args(&env);
        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut sep = SimEnclave::new();
        let auth = (
            SecretBytes::from_vec(b"test-owner-pw".to_vec()),
            vec![1],
            vec![2],
        );
        run_upgrade_with_backends(&args, &mut startup, Some(&mut sep), Some(auth)).unwrap();

        let mut s = Session::open(
            Options {
                device: env.stub_img.clone(),
                container: Some(env.container_uuid),
                journal: args.journal.clone(),
                isc: Some(env.isc_img.clone()),
                commit: true,
            },
            true,
        )
        .unwrap();
        let vgid_s = s.stub.vgid_text();
        let new_active = boot::active(&s.stub, Role::Preboot).unwrap().unwrap();
        let boot_bin = SystemState::read(&s.stub).unwrap().boot_bin.unwrap();
        let fuos_im4p = im4p(b"fuos", &boot_bin);
        let fuos_im4m = im4m(&[], &[(b"fuos", sha384(&fuos_im4p))]);
        let coih_bytes = sha384(&fuos_im4m);
        let coih_hex = hex_upper(&coih_bytes);
        let enrolled_img4 = img4_wrap(&fuos_im4p, &fuos_im4m);
        let kc_dir = format!(
            "{vgid_s}/boot/{new_active}/System/Library/Caches/com.apple.kernelcaches"
        );
        crate::edit::apply(
            &mut s.stub,
            Role::Preboot,
            &[
                crate::edit::Op::Mkdir { path: kc_dir.clone() },
                crate::edit::Op::Write {
                    path: format!("{kc_dir}/kernelcache.custom.{coih_hex}"),
                    content: crate::edit::Content::Bytes(enrolled_img4),
                    mode: 0o644,
                },
            ],
            |_| Ok(()),
        )
        .unwrap();
        crate::edit::apply(
            &mut s.stub,
            Role::System,
            &[
                crate::edit::Op::Rename {
                    from: crate::system::IAPM.into(),
                    to: crate::system::IAPM_OFF.into(),
                },
                crate::edit::Op::Rename {
                    from: crate::system::SV_OFF.into(),
                    to: crate::system::SV.into(),
                },
            ],
            |_| Ok(()),
        )
        .unwrap();
        drop(s);

        let nsih_bytes: [u8; 48] = crate::hash::parse_hex(&new_active).unwrap();
        let old_nsih_bytes: [u8; 48] = crate::hash::parse_hex(&env.old_active).unwrap();
        let main_good = img4_wrap(
            &im4p(b"lpol", &[b'M', b':', 2, b':', 0x22]),
            &im4m(
                &[
                    (b"nsih", der_oct(&nsih_bytes)),
                    (b"coih", der_oct(&coih_bytes)),
                ],
                &[],
            ),
        );
        let rec_good = img4_wrap(
            &im4p(b"lpol", &[b'R', b':', 2, b':', 0x22]),
            &im4m(&[(b"nsih", der_oct(&nsih_bytes))], &[]),
        );
        let main_old = img4_wrap(
            &im4p(b"lpol", &[b'M', b':', 1, b':', 0x22]),
            &im4m(&[(b"nsih", der_oct(&old_nsih_bytes))], &[]),
        );
        let rec_old = img4_wrap(
            &im4p(b"lpol", &[b'R', b':', 1, b':', 0x22]),
            &im4m(&[(b"nsih", der_oct(&old_nsih_bytes))], &[]),
        );

        let gen_low = hex_upper(&[0x11u8; 48]);
        let gen_mid = hex_upper(&[0x55u8; 48]);
        let gen_high = hex_upper(&[0xEEu8; 48]);

        let replace_policies = |files: Vec<(String, Vec<u8>)>| {
            let mut isc = Isc::open(&env.isc_img, true).unwrap();
            let existing: Vec<String> = isc
                .listing()
                .unwrap()
                .get(&env.vgid)
                .into_iter()
                .flat_map(|m| {
                    m.iter().flat_map(|(lpnh, parts)| {
                        parts
                            .iter()
                            .map(move |p| iscp::path(&env.vgid, lpnh, *p))
                    })
                })
                .collect();
            if !existing.is_empty() {
                isc.remove(&existing).unwrap();
            }
            if !files.is_empty() {
                isc.write_new(&files).unwrap();
            }
        };

        let mut verify_args = base_upgrade_args(&env);
        verify_args.action = Action::Verify;
        verify_args.commit = false;

        // 1. Missing recovery -> REFUSE.
        replace_policies(vec![
            (iscp::path(&env.vgid, &gen_mid, Part::Main), main_good.clone()),
            (iscp::path(&env.vgid, &gen_mid, Part::Fuos), fuos_im4m.clone()),
        ]);
        assert!(run_verify(&verify_args).is_err(), "missing recovery must fail");

        // 2-4. Split main / recovery / fuos across two generations -> all 3 MUST REFUSE!
        replace_policies(vec![
            (iscp::path(&env.vgid, &gen_low, Part::Main), main_good.clone()),
            (iscp::path(&env.vgid, &gen_low, Part::Fuos), fuos_im4m.clone()),
            (iscp::path(&env.vgid, &gen_high, Part::Recovery), rec_good.clone()),
        ]);
        assert!(run_verify(&verify_args).is_err(), "split recovery must fail");

        replace_policies(vec![
            (iscp::path(&env.vgid, &gen_low, Part::Main), main_good.clone()),
            (iscp::path(&env.vgid, &gen_low, Part::Recovery), rec_good.clone()),
            (iscp::path(&env.vgid, &gen_high, Part::Fuos), fuos_im4m.clone()),
        ]);
        assert!(run_verify(&verify_args).is_err(), "split fuos must fail");

        replace_policies(vec![
            (iscp::path(&env.vgid, &gen_high, Part::Main), main_good.clone()),
            (iscp::path(&env.vgid, &gen_low, Part::Recovery), rec_good.clone()),
            (iscp::path(&env.vgid, &gen_low, Part::Fuos), fuos_im4m.clone()),
        ]);
        assert!(run_verify(&verify_args).is_err(), "split main must fail");

        // 5. Old generation sorting BEFORE current complete generation -> PASS.
        replace_policies(vec![
            (iscp::path(&env.vgid, &gen_low, Part::Main), main_old.clone()),
            (iscp::path(&env.vgid, &gen_low, Part::Recovery), rec_old.clone()),
            (iscp::path(&env.vgid, &gen_high, Part::Main), main_good.clone()),
            (iscp::path(&env.vgid, &gen_high, Part::Recovery), rec_good.clone()),
            (iscp::path(&env.vgid, &gen_high, Part::Fuos), fuos_im4m.clone()),
        ]);
        run_verify(&verify_args).unwrap();

        // 6. Old generation sorting AFTER current complete generation -> PASS.
        replace_policies(vec![
            (iscp::path(&env.vgid, &gen_low, Part::Main), main_good.clone()),
            (iscp::path(&env.vgid, &gen_low, Part::Recovery), rec_good.clone()),
            (iscp::path(&env.vgid, &gen_low, Part::Fuos), fuos_im4m.clone()),
            (iscp::path(&env.vgid, &gen_high, Part::Main), main_old),
            (iscp::path(&env.vgid, &gen_high, Part::Recovery), rec_old),
        ]);
        run_verify(&verify_args).unwrap();
    }

    fn der_int_u64(v: u64) -> Vec<u8> {
        let be = v.to_be_bytes();
        let first = be.iter().position(|&b| b != 0).unwrap_or(7);
        let mut body = Vec::new();
        if be[first] & 0x80 != 0 {
            body.push(0);
        }
        body.extend_from_slice(&be[first..]);
        der_tlv(0x02, &body)
    }

    fn im4p_compressed(kind: &[u8; 4], compressed: &[u8], uncompressed_size: u64) -> Vec<u8> {
        der_seq(&[
            der_ia5(b"IM4P"),
            der_ia5(kind),
            der_ia5(b"synthetic-compressed"),
            der_oct(compressed),
            der_seq(&[der_int_u64(1), der_int_u64(uncompressed_size)]),
        ])
    }

    fn make_native_slim_raw(ver: &str, soc: &str) -> Vec<u8> {
        let mut raw = vec![0u8; 0x18000];
        let raw_len = raw.len();
        raw[7] = 0x14;
        raw[0x808..0x810].copy_from_slice(b"AURALOAD");
        raw[0x810..0x814].copy_from_slice(&1u32.to_le_bytes());
        raw[0x814..0x818].copy_from_slice(&1u32.to_le_bytes());
        raw[0x818..0x820].copy_from_slice(&(raw_len as u64).to_le_bytes());
        let tag = format!("chosen.aurora,aura-stage1-version={ver}\0");
        raw[0x900..0x900 + tag.len()].copy_from_slice(tag.as_bytes());
        let compat = format!("mcc,{soc}\0");
        raw[0xa00..0xa00 + compat.len()].copy_from_slice(compat.as_bytes());
        raw[0x1000..0x1010].copy_from_slice(b"AURORA-S1-CFG01\0");
        raw[0x1010..0x1014].copy_from_slice(&1u32.to_le_bytes());
        raw[0x1014..0x1018].copy_from_slice(&0u32.to_le_bytes());
        raw[raw_len - 8..].copy_from_slice(b"STACKBOT");
        raw
    }

    /// Populate a test stub on 27.2 as an authentic native macOS Aurora Installer
    /// (`Aurora Installer.app`) stub, returning `(vars, raw_v1, macho_v1, active_nsih)`.
    fn install_native_stub_layout(
        env: &Env,
        chip_hex: &str,
        soc: &str,
        execute_window: bool,
        installed_ver: &str,
    ) -> (Vec<String>, Vec<u8>, Vec<u8>, String) {
        use crate::edit::{Content, Op};
        use crate::system::{
            BOOT_BIN, BOOT_MACHO, IAPM_OFF, NATIVE_INSTALL_CONFIG, NATIVE_MACHO_STAGE1,
            NATIVE_MANIFEST, NATIVE_RAW_STAGE1, NATIVE_RECEIPT, STEP2,
        };

        let esp_uuid = "11111111-2222-3333-4444-555555555555";
        let boot_mode = if execute_window { "macho" } else { "macho-standard" };
        let stage2_rel = if execute_window {
            "m1n1/boot-ctxr.bin"
        } else {
            "m1n1/boot.bin"
        };
        let stage2_bytes = b"stage2-payload##aura_ver##v1.0.0b99\0".to_vec();
        fs::create_dir_all(env.esp_dir.join("m1n1")).unwrap();
        fs::write(env.esp_dir.join(stage2_rel), &stage2_bytes).unwrap();

        let vars = vec![
            format!("chosen.asahi,efi-system-partition={esp_uuid}"),
            format!("chainload={esp_uuid};{stage2_rel}"),
        ];
        let raw_unfilled = make_native_slim_raw(installed_ver, soc);
        let macho_unfilled = crate::window::build_test_aura_macho(&raw_unfilled);
        let raw_filled = m1n1::prepare(&raw_unfilled, Format::Raw, &vars).unwrap();
        let macho_filled =
            crate::window::fill_macho(&macho_unfilled, &raw_unfilled, &raw_filled).unwrap();

        let mut s = Session::open(
            Options {
                device: env.stub_img.clone(),
                container: Some(env.container_uuid),
                journal: Some(env.tmp.0.join("upgrade.journal")),
                isc: Some(env.isc_img.clone()),
                commit: true,
            },
            true,
        )
        .unwrap();
        let vgid_s = s.stub.vgid_text();
        let sys_uuid = uuid_text(&s.stub.vol(Role::System).uuid);
        let preboot_uuid = uuid_text(&s.stub.vol(Role::Preboot).uuid);
        let active = boot::active(&s.stub, Role::Preboot).unwrap().unwrap();

        // Update Preboot Restore BuildManifest.plist chip + version to 27.2 / chip_hex.
        let restore_bm = format!("{vgid_s}/Restore/BuildManifest.plist");
        let old_bm = String::from_utf8(s.stub.read(Role::Preboot, &restore_bm, 1 << 20).unwrap())
            .unwrap();
        let new_bm = old_bm
            .replace("<string>13.5</string>", "<string>27.2</string>")
            .replace("<string>22G74</string>", "<string>26B123</string>")
            .replace("<string>0x8112</string>", &format!("<string>{chip_hex}</string>"));
        crate::edit::apply(
            &mut s.stub,
            Role::Preboot,
            &[
                Op::Remove {
                    path: restore_bm.clone(),
                },
                Op::Write {
                    path: restore_bm,
                    content: Content::Bytes(new_bm.into_bytes()),
                    mode: 0o644,
                },
            ],
            |_| Ok(()),
        )
        .unwrap();

        let iapm_plist = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>AppName</key><string>Aurora Installer.app</string>
<key>ProductBuildVersion</key><string>00A191</string>
<key>ProductVersion</key><string>12.1</string>
</dict></plist>"#;
        let native_step2 = "#!/bin/sh\nset -eu\nresources=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\nexec \"$resources/../../../Aurora Installer.app/Contents/MacOS/OmarchyRecovery\" \"$@\"\n";
        let config_json = format!(
            r#"{{
  "schema": 2,
  "volumeName": "Aurora Linux",
  "systemUUID": "{sys_uuid}",
  "groupUUID": "{vgid_s}",
  "prebootUUID": "{preboot_uuid}",
  "espUUID": "{}",
  "bootMode": "{boot_mode}",
  "stage2Path": "{stage2_rel}",
  "bootstrap": null
}}"#,
            esp_uuid.to_ascii_uppercase()
        );
        let manifest_json = format!(
            r#"{{
  "schema": 2,
  "defaultMode": "{boot_mode}",
  "modes": {{
    "{boot_mode}": {{
      "espPath": "{stage2_rel}"
    }}
  }},
  "files": {{
    "raw/aura-raw.bin": {{
      "bytes": {},
      "sha256": "{}"
    }},
    "macho/aura-boot.macho": {{
      "bytes": {},
      "sha256": "{}"
    }},
    "raw/boot.bin": {{
      "bytes": {},
      "sha256": "{}"
    }}
  }}
}}"#,
            raw_filled.len(),
            hex(&sha256(&raw_filled)),
            macho_filled.len(),
            hex(&sha256(&macho_filled)),
            stage2_bytes.len(),
            hex(&sha256(&stage2_bytes)),
        );
        let window_field = if execute_window {
            format!(",\n  \"executeWindowSize\": {}", crate::window::EXECUTE_WINDOW_SIZE)
        } else {
            String::new()
        };
        let receipt_json = format!(
            r#"{{
  "schema": 1,
  "status": "installed",
  "mode": "{boot_mode}",
  "stage1SHA256": "{}",
  "stage2Path": "{stage2_rel}",
  "stage2SHA256": "{}"{window_field}
}}"#,
            hex(&sha256(&macho_filled)),
            hex(&sha256(&stage2_bytes)),
        );

        let sys_ops = vec![
            Op::Mkdir { path: "Aurora Installer.app".into() },
            Op::Mkdir { path: "Aurora Installer.app/Contents".into() },
            Op::Mkdir { path: "Aurora Installer.app/Contents/MacOS".into() },
            Op::Write {
                path: "Aurora Installer.app/Contents/MacOS/OmarchyRecovery".into(),
                content: Content::Bytes(b"#!/bin/sh\n".to_vec()),
                mode: 0o755,
            },
            Op::Mkdir { path: "Aurora".into() },
            Op::Mkdir { path: "Aurora/Recovery".into() },
            Op::Mkdir { path: "Aurora/Recovery/InstallData".into() },
            Op::Mkdir { path: "Aurora/Recovery/InstallData/AuraPayloads".into() },
            Op::Mkdir { path: "Aurora/Recovery/InstallData/AuraPayloads/raw".into() },
            Op::Mkdir { path: "Aurora/Recovery/InstallData/AuraPayloads/macho".into() },
            Op::Mkdir { path: "Aurora/Recovery/State".into() },
            Op::Remove { path: IAPM_OFF.into() },
            Op::Write {
                path: IAPM_OFF.into(),
                content: Content::Bytes(iapm_plist.as_bytes().to_vec()),
                mode: 0o644,
            },
            Op::Remove { path: STEP2.into() },
            Op::Write {
                path: STEP2.into(),
                content: Content::Bytes(native_step2.as_bytes().to_vec()),
                mode: 0o755,
            },
            Op::Remove { path: BOOT_BIN.into() },
            Op::Write {
                path: BOOT_BIN.into(),
                content: Content::Bytes(raw_filled.clone()),
                mode: 0o644,
            },
            Op::Write {
                path: BOOT_MACHO.into(),
                content: Content::Bytes(macho_filled.clone()),
                mode: 0o644,
            },
            Op::Write {
                path: NATIVE_INSTALL_CONFIG.into(),
                content: Content::Bytes(config_json.into_bytes()),
                mode: 0o600,
            },
            Op::Write {
                path: NATIVE_MANIFEST.into(),
                content: Content::Bytes(manifest_json.into_bytes()),
                mode: 0o600,
            },
            Op::Write {
                path: NATIVE_RAW_STAGE1.into(),
                content: Content::Bytes(raw_filled.clone()),
                mode: 0o600,
            },
            Op::Write {
                path: NATIVE_MACHO_STAGE1.into(),
                content: Content::Bytes(macho_filled.clone()),
                mode: 0o600,
            },
            Op::Write {
                path: "Aurora/Recovery/InstallData/AuraPayloads/raw/boot.bin".into(),
                content: Content::Bytes(stage2_bytes),
                mode: 0o600,
            },
            Op::Write {
                path: NATIVE_RECEIPT.into(),
                content: Content::Bytes(receipt_json.into_bytes()),
                mode: 0o600,
            },
        ];
        crate::edit::apply(&mut s.stub, Role::System, &sys_ops, |_| Ok(())).unwrap();

        // Enroll macho_filled (unpadded on M1–M3, LZFSE-compressed expanded on M4/M5/Neo).
        let fuos_im4p = if execute_window {
            let (compressed, total_size) = crate::window::test_expand_macho_lzfse(&macho_filled);
            im4p_compressed(b"fuos", &compressed, total_size)
        } else {
            im4p(b"fuos", &macho_filled)
        };
        let fuos_im4m = im4m(&[], &[(b"fuos", sha384(&fuos_im4p))]);
        let coih_bytes = sha384(&fuos_im4m);
        let coih_hex = hex_upper(&coih_bytes);
        let enrolled_img4 = img4_wrap(&fuos_im4p, &fuos_im4m);
        let kc_dir = format!("{vgid_s}/boot/{active}/System/Library/Caches/com.apple.kernelcaches");
        let mut pb_ops: Vec<Op> = {
            let vol = s.stub.volume(Role::Preboot).unwrap();
            if let Some(dir) = crate::stub::find(&vol, &kc_dir).unwrap() {
                crate::stub::list(&vol, &dir)
                    .unwrap()
                    .into_iter()
                    .filter(|(n, _)| n.starts_with("kernelcache.custom."))
                    .map(|(n, _)| Op::Remove {
                        path: format!("{kc_dir}/{n}"),
                    })
                    .collect()
            } else {
                vec![Op::Mkdir { path: kc_dir.clone() }]
            }
        };
        pb_ops.push(Op::Write {
            path: format!("{kc_dir}/kernelcache.custom.{coih_hex}"),
            content: Content::Bytes(enrolled_img4),
            mode: 0o644,
        });
        crate::edit::apply(&mut s.stub, Role::Preboot, &pb_ops, |_| Ok(())).unwrap();
        drop(s);

        // Update iSCPreboot LocalPolicy to bind active nsih + new coih.
        let nsih_bytes: [u8; 48] = crate::hash::parse_hex(&active).unwrap();
        let lpnh = hex_upper(&[0x44u8; 48]);
        let main_pol = img4_wrap(
            &im4p(b"lpol", &[b'M', b':', 1, b':', 0x22]),
            &im4m(
                &[
                    (b"nsih", der_oct(&nsih_bytes)),
                    (b"coih", der_oct(&coih_bytes)),
                ],
                &[],
            ),
        );
        let rec_pol = img4_wrap(
            &im4p(b"lpol", &[b'R', b':', 1, b':', 0x22]),
            &im4m(&[(b"nsih", der_oct(&nsih_bytes))], &[]),
        );
        let mut isc = Isc::open(&env.isc_img, true).unwrap();
        let old_files: Vec<String> = isc
            .listing()
            .unwrap()
            .get(&env.vgid)
            .into_iter()
            .flat_map(|m| {
                m.iter()
                    .flat_map(|(k, parts)| parts.iter().map(move |p| iscp::path(&env.vgid, k, *p)))
            })
            .collect();
        if !old_files.is_empty() {
            isc.remove(&old_files).unwrap();
        }
        isc.write_new(&[
            (iscp::path(&env.vgid, &lpnh, Part::Main), main_pol),
            (iscp::path(&env.vgid, &lpnh, Part::Recovery), rec_pol),
            (iscp::path(&env.vgid, &lpnh, Part::Fuos), fuos_im4m),
        ])
        .unwrap();

        (vars, raw_filled, macho_filled, active)
    }

    fn simulate_native_recovery_enrollment(env: &Env, active: &str, execute_window: bool) {
        use crate::edit::{Content, Op};
        use crate::system::{
            BOOT_BIN, BOOT_MACHO, IAPM, IAPM_OFF, NATIVE_MACHO_STAGE1, NATIVE_MANIFEST,
            NATIVE_RAW_STAGE1, NATIVE_RECEIPT, SV, SV_OFF,
        };

        let mut s = Session::open(
            Options {
                device: env.stub_img.clone(),
                container: Some(env.container_uuid),
                journal: Some(env.tmp.0.join("upgrade.journal")),
                isc: Some(env.isc_img.clone()),
                commit: true,
            },
            true,
        )
        .unwrap();
        let vgid_s = s.stub.vgid_text();
        let raw = s.stub.read(Role::System, NATIVE_RAW_STAGE1, boot::OBJECT_LIMIT).unwrap();
        let macho = s.stub.read(Role::System, NATIVE_MACHO_STAGE1, boot::OBJECT_LIMIT).unwrap();
        let manifest_bytes = s.stub.read(Role::System, NATIVE_MANIFEST, 1 << 20).unwrap();
        let manifest = crate::json::parse(std::str::from_utf8(&manifest_bytes).unwrap()).unwrap();
        let files = manifest.get("files").unwrap();
        assert_eq!(
            files.get("raw/aura-raw.bin").unwrap().str_field("sha256"),
            Some(hex(&sha256(&raw)).as_str())
        );
        assert_eq!(
            files.get("macho/aura-boot.macho").unwrap().str_field("sha256"),
            Some(hex(&sha256(&macho)).as_str())
        );

        let fuos_im4p = if execute_window {
            let (compressed, total_size) = crate::window::test_expand_macho_lzfse(&macho);
            im4p_compressed(b"fuos", &compressed, total_size)
        } else {
            im4p(b"fuos", &macho)
        };
        let fuos_im4m = im4m(&[], &[(b"fuos", sha384(&fuos_im4p))]);
        let coih_bytes = sha384(&fuos_im4m);
        let coih_hex = hex_upper(&coih_bytes);
        let enrolled_img4 = img4_wrap(&fuos_im4p, &fuos_im4m);
        let kc_dir = format!("{vgid_s}/boot/{active}/System/Library/Caches/com.apple.kernelcaches");
        crate::edit::apply(
            &mut s.stub,
            Role::Preboot,
            &[Op::Write {
                path: format!("{kc_dir}/kernelcache.custom.{coih_hex}"),
                content: Content::Bytes(enrolled_img4),
                mode: 0o644,
            }],
            |_| Ok(()),
        )
        .unwrap();

        let receipt_bytes = s.stub.read(Role::System, NATIVE_RECEIPT, 65_536).unwrap();
        let mut receipt = crate::json::parse(std::str::from_utf8(&receipt_bytes).unwrap()).unwrap();
        receipt
            .as_object_mut()
            .unwrap()
            .insert("stage1SHA256".into(), crate::json::Value::Str(hex(&sha256(&macho))));
        crate::edit::apply(
            &mut s.stub,
            Role::System,
            &[
                Op::Remove { path: BOOT_BIN.into() },
                Op::Write {
                    path: BOOT_BIN.into(),
                    content: Content::Bytes(raw),
                    mode: 0o644,
                },
                Op::Remove { path: BOOT_MACHO.into() },
                Op::Write {
                    path: BOOT_MACHO.into(),
                    content: Content::Bytes(macho),
                    mode: 0o644,
                },
                Op::Remove { path: NATIVE_RECEIPT.into() },
                Op::Write {
                    path: NATIVE_RECEIPT.into(),
                    content: Content::Bytes(receipt.to_pretty_string().into_bytes()),
                    mode: 0o600,
                },
                Op::Rename {
                    from: IAPM.into(),
                    to: IAPM_OFF.into(),
                },
                Op::Rename {
                    from: SV_OFF.into(),
                    to: SV.into(),
                },
            ],
            |_| Ok(()),
        )
        .unwrap();
        drop(s);

        let nsih_bytes: [u8; 48] = crate::hash::parse_hex(active).unwrap();
        let lpnh = hex_upper(&[0x44u8; 48]);
        let main_pol = img4_wrap(
            &im4p(b"lpol", &[b'M', b':', 2, b':', 0x22]),
            &im4m(
                &[
                    (b"nsih", der_oct(&nsih_bytes)),
                    (b"coih", der_oct(&coih_bytes)),
                ],
                &[],
            ),
        );
        let rec_pol = img4_wrap(
            &im4p(b"lpol", &[b'R', b':', 2, b':', 0x22]),
            &im4m(&[(b"nsih", der_oct(&nsih_bytes))], &[]),
        );
        let mut isc = Isc::open(&env.isc_img, true).unwrap();
        isc.remove(&[
            iscp::path(&env.vgid, &lpnh, Part::Main),
            iscp::path(&env.vgid, &lpnh, Part::Recovery),
            iscp::path(&env.vgid, &lpnh, Part::Fuos),
        ])
        .unwrap();
        isc.write_new(&[
            (iscp::path(&env.vgid, &lpnh, Part::Main), main_pol),
            (iscp::path(&env.vgid, &lpnh, Part::Recovery), rec_pol),
            (iscp::path(&env.vgid, &lpnh, Part::Fuos), fuos_im4m),
        ])
        .unwrap();
    }

    #[test]
    fn native_installer_macho_standard_upgrade_aura_disarm_rollback_verify_finalize() {
        use crate::edit::{Content, Op};
        use crate::system::{
            BOOT_MACHO, NATIVE_MACHO_STAGE1, NATIVE_PENDING, NATIVE_RECEIPT,
        };

        let env = build_env("native-macho-std", "27.2", false);
        let (_vars, raw_v1, macho_v1, active) =
            install_native_stub_layout(&env, "0x8112", "t8112", false, "1.0.0b21");

        // 1. inspect + verify_paired_stage1 succeed even though boot.bin != enrolled.
        let ro = Session::open(
            Options {
                device: env.stub_img.clone(),
                container: Some(env.container_uuid),
                journal: Some(env.tmp.0.join("upgrade.journal")),
                isc: Some(env.isc_img.clone()),
                commit: false,
            },
            false,
        )
        .unwrap();
        let sys = SystemState::read(&ro.stub).unwrap();
        assert_eq!(sys.boot_bin.as_deref(), Some(raw_v1.as_slice()));
        assert_eq!(sys.boot_macho.as_deref(), Some(macho_v1.as_slice()));
        let enrolled = boot::enrolled(&ro.stub).unwrap().unwrap();
        assert_ne!(sha256(&raw_v1), enrolled.payload_sha256);
        assert_eq!(
            sys.enrolled_match(&enrolled),
            Some(crate::system::EnrolledStage1Match::BootMacho)
        );
        firmware::verify_paired_stage1(&ro, &sys, &active, true).unwrap();
        assert_eq!(
            crate::offer::check_stage1(&ro).unwrap(),
            crate::offer::Stage1Check::Paired
        );
        crate::inspect::run(&ro, false).unwrap();
        drop(ro);

        // 2. Fail-closed: corrupt boot.macho so neither boot.bin nor boot.macho matches -> REFUSED.
        {
            let mut s = Session::open(
                Options {
                    device: env.stub_img.clone(),
                    container: Some(env.container_uuid),
                    journal: Some(env.tmp.0.join("upgrade.journal")),
                    isc: Some(env.isc_img.clone()),
                    commit: true,
                },
                true,
            )
            .unwrap();
            let mut bad_macho = macho_v1.clone();
            bad_macho[0x10900] ^= 1;
            crate::edit::apply(
                &mut s.stub,
                Role::System,
                &[
                    Op::Remove { path: BOOT_MACHO.into() },
                    Op::Write {
                        path: BOOT_MACHO.into(),
                        content: Content::Bytes(bad_macho),
                        mode: 0o644,
                    },
                ],
                |_| Ok(()),
            )
            .unwrap();
            let bad_sys = SystemState::read(&s.stub).unwrap();
            let err = firmware::verify_paired_stage1(&s, &bad_sys, &active, true)
                .unwrap_err()
                .to_string();
            assert!(err.contains("matches neither boot.bin nor boot.macho"), "{err}");
            // The offer sees the same refusal, and names the cause.
            assert_eq!(
                crate::offer::check_stage1(&s).unwrap(),
                crate::offer::Stage1Check::OtherObject
            );
            // Restore good boot.macho.
            crate::edit::apply(
                &mut s.stub,
                Role::System,
                &[
                    Op::Remove { path: BOOT_MACHO.into() },
                    Op::Write {
                        path: BOOT_MACHO.into(),
                        content: Content::Bytes(macho_v1.clone()),
                        mode: 0o644,
                    },
                ],
                |_| Ok(()),
            )
            .unwrap();
        }

        // Prepare incoming v1.0.0b23 directory with both aura.bin and aura-boot.macho.
        let next_dir = env.tmp.0.join("next-b23");
        fs::create_dir_all(&next_dir).unwrap();
        let raw_v2_unfilled = make_native_slim_raw("1.0.0b23", "t8112");
        let macho_v2_unfilled = crate::window::build_test_aura_macho(&raw_v2_unfilled);
        fs::write(next_dir.join("aura.bin"), &raw_v2_unfilled).unwrap();

        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut aura_args = base_upgrade_args(&env);
        aura_args.policy_mode = PolicyMode::Stage1Only;
        aura_args.ipsw = None;
        aura_args.apticket = None;
        aura_args.stage1_manifest = None;
        aura_args.custom = true;
        aura_args.commit = false;
        aura_args.aura_version = Some(next_dir.to_string_lossy().into_owned());

        // 3. Raw-only directory without aura-boot.macho -> REFUSED cleanly.
        let err = run_aura(&aura_args, &mut startup).unwrap_err().to_string();
        assert!(err.contains("aura-boot.macho"), "{err}");

        // Write aura-boot.macho beside aura.bin.
        fs::write(next_dir.join("aura-boot.macho"), &macho_v2_unfilled).unwrap();

        // 4. installation.pending.json present -> REFUSED cleanly.
        {
            let mut s = Session::open(
                Options {
                    device: env.stub_img.clone(),
                    container: Some(env.container_uuid),
                    journal: Some(env.tmp.0.join("upgrade.journal")),
                    isc: Some(env.isc_img.clone()),
                    commit: true,
                },
                true,
            )
            .unwrap();
            crate::edit::apply(
                &mut s.stub,
                Role::System,
                &[Op::Write {
                    path: NATIVE_PENDING.into(),
                    content: Content::Bytes(b"{}\n".to_vec()),
                    mode: 0o600,
                }],
                |_| Ok(()),
            )
            .unwrap();
            drop(s);
            let err = run_aura(&aura_args, &mut startup).unwrap_err().to_string();
            assert!(err.contains("installation.pending.json"), "{err}");
            let mut s = Session::open(
                Options {
                    device: env.stub_img.clone(),
                    container: Some(env.container_uuid),
                    journal: Some(env.tmp.0.join("upgrade.journal")),
                    isc: Some(env.isc_img.clone()),
                    commit: true,
                },
                true,
            )
            .unwrap();
            crate::edit::apply(
                &mut s.stub,
                Role::System,
                &[Op::Remove {
                    path: NATIVE_PENDING.into(),
                }],
                |_| Ok(()),
            )
            .unwrap();
        }

        // 5. Custom owner key in installation.json -> REFUSED cleanly.
        {
            let mut s = Session::open(
                Options {
                    device: env.stub_img.clone(),
                    container: Some(env.container_uuid),
                    journal: Some(env.tmp.0.join("upgrade.journal")),
                    isc: Some(env.isc_img.clone()),
                    commit: true,
                },
                true,
            )
            .unwrap();
            let orig_receipt = s.stub.read(Role::System, NATIVE_RECEIPT, 65_536).unwrap();
            let mut parsed =
                crate::json::parse(std::str::from_utf8(&orig_receipt).unwrap()).unwrap();
            parsed
                .as_object_mut()
                .unwrap()
                .insert("startupKeys".into(), crate::json::Value::Str("owner".into()));
            crate::edit::apply(
                &mut s.stub,
                Role::System,
                &[
                    Op::Remove { path: NATIVE_RECEIPT.into() },
                    Op::Write {
                        path: NATIVE_RECEIPT.into(),
                        content: Content::Bytes(parsed.to_pretty_string().into_bytes()),
                        mode: 0o600,
                    },
                ],
                |_| Ok(()),
            )
            .unwrap();
            drop(s);
            let err = run_aura(&aura_args, &mut startup).unwrap_err().to_string();
            assert!(err.contains("owner key"), "{err}");
            let mut s = Session::open(
                Options {
                    device: env.stub_img.clone(),
                    container: Some(env.container_uuid),
                    journal: Some(env.tmp.0.join("upgrade.journal")),
                    isc: Some(env.isc_img.clone()),
                    commit: true,
                },
                true,
            )
            .unwrap();
            crate::edit::apply(
                &mut s.stub,
                Role::System,
                &[
                    Op::Remove { path: NATIVE_RECEIPT.into() },
                    Op::Write {
                        path: NATIVE_RECEIPT.into(),
                        content: Content::Bytes(orig_receipt),
                        mode: 0o600,
                    },
                ],
                |_| Ok(()),
            )
            .unwrap();
        }

        // 6. Dry-run succeeds without touching disk.
        run_aura(&aura_args, &mut startup).unwrap();

        // 7. Commit stages native payload files and arms Aurora Installer.app,
        //    leaving Finish Installation boot.bin/boot.macho untouched until Recovery.
        aura_args.commit = true;
        run_aura(&aura_args, &mut startup).unwrap();
        {
            let ro = Session::open(
                Options {
                    device: env.stub_img.clone(),
                    container: Some(env.container_uuid),
                    journal: Some(env.tmp.0.join("upgrade.journal")),
                    isc: Some(env.isc_img.clone()),
                    commit: false,
                },
                false,
            )
            .unwrap();
            let armed = SystemState::read(&ro.stub).unwrap();
            assert_eq!(armed.markers(), Markers::Armed);
            assert_eq!(armed.boot_bin.as_deref(), Some(raw_v1.as_slice()));
            assert_eq!(armed.boot_macho.as_deref(), Some(macho_v1.as_slice()));
            let staged_macho = ro
                .stub
                .read(Role::System, NATIVE_MACHO_STAGE1, boot::OBJECT_LIMIT)
                .unwrap();
            assert_eq!(m1n1::version(&staged_macho).as_deref(), Some("1.0.0b23"));
        }

        // 8. Rollback restores exact pre-upgrade native Recovery files and markers.
        run_rollback(&aura_args, &mut startup).unwrap();
        {
            let ro = Session::open(
                Options {
                    device: env.stub_img.clone(),
                    container: Some(env.container_uuid),
                    journal: Some(env.tmp.0.join("upgrade.journal")),
                    isc: Some(env.isc_img.clone()),
                    commit: false,
                },
                false,
            )
            .unwrap();
            let restored = SystemState::read(&ro.stub).unwrap();
            assert_eq!(restored.markers(), Markers::Installed);
            let restored_macho = ro
                .stub
                .read(Role::System, NATIVE_MACHO_STAGE1, boot::OBJECT_LIMIT)
                .unwrap();
            assert_eq!(restored_macho, macho_v1);
        }

        // 9. Stage again, test standalone `stage1::disarm` works before Recovery, then rollback.
        run_aura(&aura_args, &mut startup).unwrap();
        {
            let mut s = Session::open(
                Options {
                    device: env.stub_img.clone(),
                    container: Some(env.container_uuid),
                    journal: Some(env.tmp.0.join("upgrade.journal")),
                    isc: Some(env.isc_img.clone()),
                    commit: true,
                },
                true,
            )
            .unwrap();
            crate::stage1::disarm(&mut s).unwrap();
            assert_eq!(SystemState::read(&s.stub).unwrap().markers(), Markers::Installed);
            // Undo remaining stage-stage1 step and clean state file before final run.
            crate::stage1::rollback(&mut s).unwrap();
        }
        let _ = fs::remove_file(aura_args.state_path.as_ref().unwrap());

        // 10. Stage again, simulate Recovery enrolling b23, then --verify and --finalize!
        run_aura(&aura_args, &mut startup).unwrap();
        simulate_native_recovery_enrollment(&env, &active, false);

        let mut verify_args = base_upgrade_args(&env);
        verify_args.action = Action::Verify;
        verify_args.commit = false;
        run_verify(&verify_args).unwrap();

        let mut fin_args = base_upgrade_args(&env);
        fin_args.action = Action::Finalize;
        fin_args.commit = true;
        run_finalize(&fin_args).unwrap();

        let final_st = UpgradeState::load(
            aura_args.state_path.as_ref().unwrap(),
            &env.container_uuid,
            &env.vgid,
        )
        .unwrap()
        .unwrap();
        assert_eq!(final_st.phase, Phase::Finalized);

        // 11. Re-running upgrade-aura with the same b23 is refused as already installed.
        let err = run_aura(&aura_args, &mut startup).unwrap_err().to_string();
        assert!(err.contains("already installed"), "{err}");
    }

    #[test]
    fn native_installer_execute_window_macho_verify_and_upgrade_aura_from_zip() {
        let env = build_env("native-macho-ew", "27.2", false);
        let (vars, raw_v1, macho_v1, active) =
            install_native_stub_layout(&env, "0x6040", "t6040", true, "1.0.0b21");

        // 1. Verify enrolled compressed execute-window Stage 1 matches unpadded boot.macho,
        //    and tampering 1 byte in boot.macho fails closed.
        {
            let ro = Session::open(
                Options {
                    device: env.stub_img.clone(),
                    container: Some(env.container_uuid),
                    journal: Some(env.tmp.0.join("upgrade.journal")),
                    isc: Some(env.isc_img.clone()),
                    commit: false,
                },
                false,
            )
            .unwrap();
            let mut sys = SystemState::read(&ro.stub).unwrap();
            let enrolled = boot::enrolled(&ro.stub).unwrap().unwrap();
            assert_ne!(sha256(&raw_v1), enrolled.payload_sha256);
            assert_ne!(sha256(&macho_v1), enrolled.payload_sha256);
            assert_eq!(
                sys.enrolled_match(&enrolled),
                Some(crate::system::EnrolledStage1Match::BootMachoExpanded)
            );
            sys.boot_macho.as_mut().unwrap()[0x10900] ^= 1;
            assert_eq!(sys.enrolled_match(&enrolled), None);
        }

        // 2. Build a local Stage 1 release .zip containing both aura.bin and aura-boot.macho.
        let raw_v2_unfilled = make_native_slim_raw("1.0.0b23", "t6040");
        let macho_v2_unfilled = crate::window::build_test_aura_macho(&raw_v2_unfilled);
        let raw_v2_filled = m1n1::prepare(&raw_v2_unfilled, Format::Raw, &vars).unwrap();
        let macho_v2_filled =
            crate::window::fill_macho(&macho_v2_unfilled, &raw_v2_unfilled, &raw_v2_filled)
                .unwrap();
        let (expected_v2_enrolled_sha, _) =
            crate::window::expanded_sha256_and_size(&macho_v2_filled).unwrap();

        let zip_bytes = crate::zip::tests::archive(&[
            ("aura.bin", &raw_v2_unfilled, 0o100644),
            ("aura-boot.macho", &macho_v2_unfilled, 0o100644),
        ]);
        let zip_path = env.tmp.0.join("aura-1.0.0b23-stage1.zip");
        fs::write(&zip_path, &zip_bytes).unwrap();

        let mut startup = MockStartup::new(env.vgid, "Macintosh HD", SIBLING_VGID);
        let mut aura_args = base_upgrade_args(&env);
        aura_args.policy_mode = PolicyMode::Stage1Only;
        aura_args.ipsw = None;
        aura_args.apticket = None;
        aura_args.stage1_manifest = None;
        aura_args.soc = Some("t6040".into());
        aura_args.stage1 = Some(zip_path.to_string_lossy().into_owned());
        aura_args.commit = true;

        run_aura(&aura_args, &mut startup).unwrap();
        let staged = UpgradeState::load(
            aura_args.state_path.as_ref().unwrap(),
            &env.container_uuid,
            &env.vgid,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            staged.staged_stage1_sha256.as_deref(),
            Some(hex(&expected_v2_enrolled_sha).as_str())
        );

        // 3. Simulate Recovery expanding + compressing + enrolling b23, then finalize
        //    (which runs check_state_matches_postboot + verify_post_boot + verify_paired_stage1).
        simulate_native_recovery_enrollment(&env, &active, true);
        let mut fin_args = base_upgrade_args(&env);
        fin_args.action = Action::Finalize;
        fin_args.commit = true;
        run_finalize(&fin_args).unwrap();

        let final_st = UpgradeState::load(
            aura_args.state_path.as_ref().unwrap(),
            &env.container_uuid,
            &env.vgid,
        )
        .unwrap()
        .unwrap();
        assert_eq!(final_st.phase, Phase::Finalized);
    }

    #[test]
    fn legacy_boot_bin_only_stub_refuses_mismatch_unchanged() {
        use crate::edit::{Content, Op};

        let env = build_env("legacy-mismatch", "27.2", false);
        let mut s = Session::open(
            Options {
                device: env.stub_img.clone(),
                container: Some(env.container_uuid),
                journal: Some(env.tmp.0.join("upgrade.journal")),
                isc: Some(env.isc_img.clone()),
                commit: true,
            },
            true,
        )
        .unwrap();
        let mut sys = SystemState::read(&s.stub).unwrap();
        assert!(sys.boot_macho.is_none());
        let boot_bin = sys.boot_bin.clone().unwrap();
        let active = boot::active(&s.stub, Role::Preboot).unwrap().unwrap();
        let vgid_s = s.stub.vgid_text();

        let fuos_im4p = im4p(b"fuos", &boot_bin);
        let fuos_im4m = im4m(&[], &[(b"fuos", sha384(&fuos_im4p))]);
        let coih_bytes = sha384(&fuos_im4m);
        let coih_hex = hex_upper(&coih_bytes);
        let kc_dir = format!("{vgid_s}/boot/{active}/System/Library/Caches/com.apple.kernelcaches");
        crate::edit::apply(
            &mut s.stub,
            Role::Preboot,
            &[
                Op::Mkdir { path: kc_dir.clone() },
                Op::Write {
                    path: format!("{kc_dir}/kernelcache.custom.{coih_hex}"),
                    content: Content::Bytes(img4_wrap(&fuos_im4p, &fuos_im4m)),
                    mode: 0o644,
                },
            ],
            |_| Ok(()),
        )
        .unwrap();
        let nsih_bytes: [u8; 48] = crate::hash::parse_hex(&active).unwrap();
        let lpnh = hex_upper(&[0x33u8; 48]);
        let main_pol = img4_wrap(
            &im4p(b"lpol", &[b'M', b':', 1, b':', 0x22]),
            &im4m(
                &[
                    (b"nsih", der_oct(&nsih_bytes)),
                    (b"coih", der_oct(&coih_bytes)),
                ],
                &[],
            ),
        );
        let rec_pol = img4_wrap(
            &im4p(b"lpol", &[b'R', b':', 1, b':', 0x22]),
            &im4m(&[(b"nsih", der_oct(&nsih_bytes))], &[]),
        );
        let mut isc = Isc::open(&env.isc_img, true).unwrap();
        let old_files: Vec<String> = isc
            .listing()
            .unwrap()
            .get(&env.vgid)
            .into_iter()
            .flat_map(|m| {
                m.iter()
                    .flat_map(|(k, parts)| parts.iter().map(move |p| iscp::path(&env.vgid, k, *p)))
            })
            .collect();
        if !old_files.is_empty() {
            isc.remove(&old_files).unwrap();
        }
        isc.write_new(&[
            (iscp::path(&env.vgid, &lpnh, Part::Main), main_pol),
            (iscp::path(&env.vgid, &lpnh, Part::Recovery), rec_pol),
            (iscp::path(&env.vgid, &lpnh, Part::Fuos), fuos_im4m),
        ])
        .unwrap();
        drop(isc);

        // Matching boot.bin passes.
        firmware::verify_paired_stage1(&s, &sys, &active, true).unwrap();
        // Tamper boot_bin in memory so it mismatches enrolled Stage 1 -> exact legacy message.
        sys.boot_bin.as_mut().unwrap()[0] ^= 0xff;
        let err = firmware::verify_paired_stage1(&s, &sys, &active, true)
            .unwrap_err()
            .to_string();
        assert!(err.contains("the enrolled Stage 1 is not boot.bin"), "{err}");
    }
}
