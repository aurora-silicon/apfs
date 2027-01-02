// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! `aurora-stub policy`: create a new stub's first LocalPolicy from Linux, as
//! macOS's `bless` does, so the stub's own recoveryOS (1TR) is left with only
//! Permissive Security and the Stage 1 enrollment.
//!
//! The Secure Enclave signs the policy. It needs the Mac owner's password
//! (the owner proof), and signing a new group moves the local-policy nonce
//! every group's policies are bound to, so every existing group is re-signed
//! too. In order:
//!
//! 1. plan (reads only): the nonces in force; every group on iSCPreboot whose
//!    policy pair matches the nonce in force, and that the enclave pairs it.
//! 2. txn: owner proof; open a nonce transaction; the enclave creates the new
//!    group's paired recovery policy and re-signs it and every existing
//!    group's policies under the proposed nonce, checking each. The
//!    transaction is reset after this phase.
//! 3. write: the new generation goes onto iSCPreboot beside the one in force,
//!    in one transaction, is read back, and every pair is checked by the
//!    enclave. The files are removed and the transaction reset after this
//!    phase.
//! 4. commit: the proposed nonce is committed and read back; iBoot then loads
//!    the new generation. Irreversible: a commit whose outcome is unknown
//!    leaves everything as it is for a person to look at.
//!
//! Nothing here sets a startup volume: the new stub is booted once from the
//! boot picker before anything makes it the default.

use std::collections::BTreeMap;

use crate::boot;
use crate::bootpolicy::{
    self, NonceTransaction, OWNER_MARKER, RECOVERY_MODE, Read, SECURITY_FULL, Transport, check,
    create_main, create_paired, created_policy, paired, parse_reply, resign, resigned_policy,
    verify_pairing,
};
use crate::error::{Error, Result, refuse};
use crate::hash::{hex, hex_upper, sha256};
use crate::image4::{Img4, Manifest};
use crate::iscp::{self, APTICKET, Isc, Part};

/// How far a run goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Plan,
    Txn,
    Write,
    Commit,
}

impl Phase {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "plan" => Some(Phase::Plan),
            "txn" => Some(Phase::Txn),
            "write" => Some(Phase::Write),
            "commit" => Some(Phase::Commit),
            _ => None,
        }
    }
}

/// The enclave as this command needs it: requests, and the owner proof.
pub trait Enclave: Transport {
    /// `Ok(0)` when the enclave accepted the password; else its status.
    fn owner_proof(
        &mut self,
        password: &[u8],
        unlock: &[u8],
        volume_key: &[u8],
        uid: u32,
    ) -> Result<i32>;
}

impl Enclave for crate::sepdev::SepPnon {
    fn owner_proof(
        &mut self,
        password: &[u8],
        unlock: &[u8],
        volume_key: &[u8],
        uid: u32,
    ) -> Result<i32> {
        crate::sepdev::SepPnon::owner_proof(self, password, unlock, volume_key, uid)
    }
}

pub struct Inputs<'a> {
    /// The new stub's volume group.
    pub vgid: [u8; 16],
    /// The new stub's personalized manifest (its global ticket).
    pub manifest: &'a [u8],
    /// The owner's unlock record and the wrapped key of their volume.
    pub unlock: &'a [u8],
    pub volume_key: &'a [u8],
    pub password: &'a [u8],
    /// The session uid the owner's context is made for.
    pub uid: u32,
}

/// One group's policies: main, recovery and, if it has one, the custom
/// kernel's manifest (which is copied, not re-signed).
#[derive(Clone)]
struct Pair {
    main: Vec<u8>,
    recovery: Vec<u8>,
    fuos: Option<Vec<u8>>,
}

fn body(rep: &[u8]) -> Result<Vec<u8>> {
    let r = parse_reply(rep)?;
    if r.result != 0 {
        refuse!("the enclave answered result {:#x}", r.result);
    }
    Ok(r.body.to_vec())
}

fn digest(rep: &[u8]) -> Result<[u8; 48]> {
    body(rep)?
        .get(..48)
        .and_then(|d| d.try_into().ok())
        .ok_or_else(|| Error::Verify("a nonce reply without its digest".into()))
}

/// Groups are named in messages by their place on iSCPreboot, never by UUID.
fn nth(old: &BTreeMap<[u8; 16], Pair>, vg: &[u8; 16]) -> String {
    let n = old.keys().position(|k| k == vg).map_or(0, |n| n + 1);
    format!("group #{n}")
}

/// Check a policy in force, then re-sign it under the proposed nonce.
fn check_and_resign<E: Enclave>(
    txn: &mut NonceTransaction<'_, E>,
    policy: &[u8],
    tick: &[u8],
) -> Result<Vec<u8>> {
    txn.call(&check(policy, tick, OWNER_MARKER, 0, 1))?;
    let r = txn.call(&resign(policy, OWNER_MARKER, 0)?)?;
    Ok(resigned_policy(&r)?.to_vec())
}

/// Ends the transaction after `e`, reporting a reset that failed with it.
fn abort<E: Enclave>(txn: NonceTransaction<'_, E>, e: Error) -> Error {
    match txn.reset() {
        Ok(()) => e,
        Err(r) => Error::Verify(format!(
            "{e}; and the nonce transaction could not be reset ({r}): reset it before anything else"
        )),
    }
}

/// Removes what a write put on iSCPreboot and resets the transaction; any
/// part that fails is an error naming what is left to undo.
fn clean_up<E: Enclave>(
    isc: &mut Isc,
    undo: &[String],
    txn: NonceTransaction<'_, E>,
) -> Result<()> {
    let files = isc.remove(undo);
    let reset = txn.reset();
    match (files, reset) {
        (Ok(()), Ok(())) => Ok(()),
        (f, r) => Err(Error::Verify(format!(
            "cleanup incomplete: new generation on iSCPreboot {}; nonce transaction {}",
            if f.is_ok() {
                "removed"
            } else {
                "NOT removed, remove it by hand"
            },
            if r.is_ok() {
                "reset"
            } else {
                "NOT reset, reset it before anything else"
            },
        ))),
    }
}

/// After the enclave declined the commit: removes the new generation and
/// resets the transaction (outside the spent one), and says how that went.
///
/// An error reply alone does not prove the nonce stayed. Removing the new
/// generation after it moved would strand every group, so that is left alone
/// unless the nonce in force still is `blessed`.
fn undo_declined<E: Enclave>(
    sep: &mut E,
    isc: &mut Isc,
    undo: &[String],
    blessed: &[u8; 48],
    why: &str,
) -> Error {
    let now = sep
        .exchange(&bootpolicy::read(Read::BlessedLocal))
        .and_then(|r| digest(&r));
    if !matches!(&now, Ok(n) if n == blessed) {
        return Error::Verify(format!(
            "the enclave declined the commit ({why}), but the nonce in force changed or cannot be \
             read: do not reboot; leave iSCPreboot as it is"
        ));
    }
    let files = isc.remove(undo);
    let reset = bootpolicy::reset_local(b"")
        .and_then(|r| sep.exchange(&r))
        .and_then(|r| body(&r));
    match (files, reset) {
        (Ok(()), Ok(_)) => Error::Refused(format!(
            "the enclave declined the commit ({why}); nothing changed"
        )),
        (f, r) => Error::Verify(format!(
            "the enclave declined the commit ({why}); new generation {}; nonce transaction {}",
            if f.is_ok() {
                "removed"
            } else {
                "NOT removed, remove it by hand"
            },
            if r.is_ok() {
                "reset"
            } else {
                "NOT reset, reset it before anything else"
            },
        )),
    }
}

/// What a run left that was cut off after it announced its commit: the policy
/// files for its nonce, of every group. Refuses unless the enclave shows that
/// the commit did not happen: the nonce in force is not the proposed one, and
/// the stub still has its policy pair for it, naming `old_boot`, the boot
/// directory from before the upgrade. Another system may have moved the nonce
/// on after a commit that got through. Writes nothing.
pub fn uncommitted<T: Transport>(
    sep: &mut T,
    isc: &Isc,
    vgid: &[u8; 16],
    proposed_sha256: Option<&str>,
    old_boot: &str,
) -> Result<Vec<String>> {
    let Some(proposed) = proposed_sha256 else {
        refuse!("the upgrade record does not name the new policy, keep the upgrade records");
    };
    let blessed = digest(&sep.exchange(&bootpolicy::read(Read::BlessedLocal))?)?;
    if hex(&sha256(&blessed)).eq_ignore_ascii_case(proposed) {
        refuse!(
            "the new policy is in force, so the upgrade can no longer be rolled back. \
             Do not restore old policies. Keep the upgrade records"
        );
    }
    let listing = isc.listing()?;
    if !listing
        .get(vgid)
        .and_then(|g| g.get(&hex_upper(&blessed)))
        .is_some_and(|p| p.contains(&Part::Main) && p.contains(&Part::Recovery))
    {
        refuse!(
            "the stub has no policy for the nonce in force. Keep the fallback selected and the \
             upgrade records"
        );
    }
    for part in [Part::Main, Part::Recovery] {
        let bytes = isc.read(&iscp::path(vgid, &hex_upper(&blessed), part))?;
        let manifest = Manifest::parse(Img4::parse(&bytes)?.im4m)?;
        if old_boot.is_empty()
            || boot::policy_hash(&manifest, "nsih").as_deref() != Some(old_boot)
        {
            refuse!(
                "the policy in force is not for the startup files from before the upgrade, so the \
                 new one may have been in force. Do not restore old policies. Keep the upgrade records"
            );
        }
    }
    let mut left = Vec::new();
    for (vg, generations) in &listing {
        for (stem, parts) in generations {
            if nonce_of(stem).is_some_and(|n| hex(&sha256(&n)).eq_ignore_ascii_case(proposed)) {
                left.extend(parts.iter().map(|p| iscp::path(vg, stem, *p)));
            }
        }
    }
    Ok(left)
}

/// Abandon the proposal `uncommitted` judged, if the enclave still holds one,
/// and remove the files it found. The nonce in force must not move meanwhile.
pub fn drop_uncommitted<T: Transport>(
    sep: &mut T,
    isc: &mut Isc,
    left: &[String],
) -> Result<()> {
    let mut read = |what| sep.exchange(&bootpolicy::read(what)).and_then(|r| digest(&r));
    let blessed = read(Read::BlessedLocal)?;
    // A restart ends a proposal, and a reset without one may be an error.
    let pending = !matches!(read(Read::ProposedLocal), Ok(p) if p == blessed);
    let reset = if pending {
        bootpolicy::reset_local(b"")
            .and_then(|r| sep.exchange(&r))
            .and_then(|r| body(&r).map(drop))
    } else {
        Ok(())
    };
    let mut read = |what| sep.exchange(&bootpolicy::read(what)).and_then(|r| digest(&r));
    if read(Read::BlessedLocal)? != blessed {
        return Err(Error::Verify("the nonce in force changed, leave iSCPreboot as it is".into()));
    }
    if let Err(e) = reset
        && matches!(read(Read::ProposedLocal), Ok(p) if p != blessed)
    {
        refuse!("the enclave keeps the interrupted proposal ({e}), restart the Mac and try again");
    }
    isc.remove(left)
}

fn nonce_of(stem: &str) -> Option<Vec<u8>> {
    (0..stem.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(stem.get(i..i + 2)?, 16).ok())
        .collect()
}

/// Run the steps up to `phase`. `log` gets one line per step, with no nonce,
/// key or identifier values.
pub fn run<E: Enclave>(
    sep: &mut E,
    isc: &mut Isc,
    inp: &Inputs<'_>,
    phase: Phase,
    log: &mut dyn FnMut(&str),
) -> Result<()> {
    // ---- plan ----
    let mode = body(&sep.exchange(&bootpolicy::read(Read::BootMode))?)?;
    let blessed = digest(&sep.exchange(&bootpolicy::read(Read::BlessedLocal))?)?;
    let bl = hex_upper(&blessed);
    let listing = isc.listing()?;
    // Files for any other nonce are not in force. A run that was interrupted
    // before its commit leaves some, and must not block the next one.
    if listing.get(&inp.vgid).is_some_and(|g| g.contains_key(&bl)) {
        refuse!(
            "the stub's volume group already has a LocalPolicy on iSCPreboot for the nonce in force"
        );
    }
    let mut old: BTreeMap<[u8; 16], Pair> = BTreeMap::new();
    for (vg, gens) in &listing {
        let Some(parts) = gens.get(&bl) else {
            continue;
        };
        if !(parts.contains(&Part::Main) && parts.contains(&Part::Recovery)) {
            refuse!("a group has an incomplete generation in force; look at it by hand");
        }
        old.insert(
            *vg,
            Pair {
                main: isc.read(&iscp::path(vg, &bl, Part::Main))?,
                recovery: isc.read(&iscp::path(vg, &bl, Part::Recovery))?,
                fuos: isc.read_optional(&iscp::path(vg, &bl, Part::Fuos))?,
            },
        );
    }
    for (vg, p) in &old {
        if !paired(&sep.exchange(&verify_pairing(&p.main, &p.recovery)?)?)? {
            refuse!(
                "{}'s policies in force do not pair; look at it by hand",
                nth(&old, vg)
            );
        }
    }
    if old.is_empty() {
        refuse!("no group on iSCPreboot has policies for the nonce in force");
    }
    log(&format!(
        "plan: boot mode {}, {} groups on iSCPreboot, {} in force and paired",
        mode.first().copied().unwrap_or(0xff),
        listing.len(),
        old.len()
    ));
    if phase == Phase::Plan {
        return Ok(());
    }

    // ---- txn ----
    if !matches!(mode.first(), Some(0 | 1)) {
        refuse!("the Mac did not boot normally (boot mode {mode:02x?})");
    }
    let tick = isc.read(APTICKET)?;
    let status = sep.owner_proof(inp.password, inp.unlock, inp.volume_key, inp.uid)?;
    if status != 0 {
        refuse!("the enclave refused the owner's password (status {status}); nothing begun");
    }
    log("owner proof accepted");
    let mut txn = NonceTransaction::begin(sep, b"")?;
    // Every failure from here on ends the transaction and says if that failed.
    macro_rules! t {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(e) => return Err(abort(txn, e)),
            }
        };
    }
    let proposed = t!(txn
        .call(&bootpolicy::read(Read::ProposedLocal))
        .and_then(|r| digest(&r)));
    if proposed == blessed {
        return Err(abort(
            txn,
            Error::Refused("the proposed nonce equals the one in force".into()),
        ));
    }
    let ph = hex_upper(&proposed);
    let rep = t!(txn.call(&create_paired(
        inp.manifest,
        &inp.vgid,
        OWNER_MARKER,
        RECOVERY_MODE
    )));
    let r0 = t!(created_policy(&rep).map(|(p, _)| p.to_vec()));
    let fresh = t!(resign(&r0, OWNER_MARKER, 0)
        .and_then(|r| txn.call(&r))
        .and_then(|r| resigned_policy(&r).map(<[u8]>::to_vec)));
    t!(txn.call(&check(&fresh, &tick, OWNER_MARKER, 0, 1)));
    log(&format!(
        "txn: new group's recovery policy {} B, re-signed and checked",
        fresh.len()
    ));
    let mut new: BTreeMap<[u8; 16], Pair> = BTreeMap::new();
    for (vg, p) in &old {
        let m1 = t!(check_and_resign(&mut txn, &p.main, &tick));
        let r1 = t!(check_and_resign(&mut txn, &p.recovery, &tick));
        t!(txn.call(&check(&r1, &tick, OWNER_MARKER, 0, 1)));
        t!(txn.call(&check(&m1, &tick, OWNER_MARKER, 0, 1)));
        if m1 == p.main || r1 == p.recovery {
            let e = Error::Refused(format!(
                "re-signing {} returned the old policy",
                nth(&old, vg)
            ));
            return Err(abort(txn, e));
        }
        new.insert(
            *vg,
            Pair {
                main: m1,
                recovery: r1,
                fuos: p.fuos.clone(),
            },
        );
    }
    log(&format!("txn: {} groups re-signed and checked", new.len()));
    if phase == Phase::Txn {
        txn.reset().map_err(|e| {
            Error::Verify(format!(
                "the nonce transaction could not be reset ({e}): reset it before anything else"
            ))
        })?;
        log("txn: the transaction is reset");
        return Ok(());
    }

    // ---- write ----
    for (vg, p) in &old {
        let same = (|| -> Result<bool> {
            Ok(isc.read(&iscp::path(vg, &bl, Part::Main))? == p.main
                && isc.read(&iscp::path(vg, &bl, Part::Recovery))? == p.recovery
                && isc.read_optional(&iscp::path(vg, &bl, Part::Fuos))? == p.fuos)
        })();
        match same {
            Ok(true) => {}
            Ok(false) => {
                let e = Error::Refused(format!(
                    "{}'s policies changed since the plan",
                    nth(&old, vg)
                ));
                return Err(abort(txn, e));
            }
            Err(e) => return Err(abort(txn, e)),
        }
    }
    let mut files = Vec::new();
    for (vg, p) in &new {
        files.push((iscp::path(vg, &ph, Part::Main), p.main.clone()));
        files.push((iscp::path(vg, &ph, Part::Recovery), p.recovery.clone()));
        if let Some(f) = &p.fuos {
            files.push((iscp::path(vg, &ph, Part::Fuos), f.clone()));
        }
    }
    files.push((iscp::path(&inp.vgid, &ph, Part::Recovery), fresh.clone()));
    // One transaction: all of the files land, or none. An error does not say
    // which, because the result is checked after it landed. Files left that way
    // are for a nonce that is never in force, and the next run passes over them.
    let undo = t!(isc.write_new(&files));
    let checked = (|| -> Result<()> {
        for (path, bytes) in &files {
            if &isc.read(path)? != bytes {
                return Err(Error::Verify(
                    "a new policy file read back different".into(),
                ));
            }
        }
        for vg in new.keys() {
            let (m, r) = (
                isc.read(&iscp::path(vg, &ph, Part::Main))?,
                isc.read(&iscp::path(vg, &ph, Part::Recovery))?,
            );
            if !paired(&txn.call(&verify_pairing(&m, &r)?)?)? {
                return Err(Error::Refused(format!(
                    "{}'s new pair does not pair",
                    nth(&old, vg)
                )));
            }
        }
        Ok(())
    })();
    if let Err(e) = checked {
        return Err(match clean_up(isc, &undo, txn) {
            Ok(()) => e,
            Err(c) => Error::Verify(format!("{e}; {c}")),
        });
    }
    log(&format!(
        "write: {} files read back; every new pair pairs",
        files.len()
    ));
    if phase == Phase::Write {
        clean_up(isc, &undo, txn)?;
        log("write: the new generation is removed and the transaction reset");
        return Ok(());
    }

    // ---- commit ----
    let same = txn
        .call(&bootpolicy::read(Read::ProposedLocal))
        .and_then(|r| digest(&r));
    if !matches!(&same, Ok(p) if *p == proposed) {
        let e = same
            .err()
            .unwrap_or_else(|| Error::Refused("the proposed nonce changed under the run".into()));
        return Err(match clean_up(isc, &undo, txn) {
            Ok(()) => e,
            Err(c) => Error::Verify(format!("{e}; {c}")),
        });
    }
    log("commit: sending");
    match txn.commit() {
        Ok(()) => {}
        Err(Error::Refused(why)) => {
            return Err(undo_declined(sep, isc, &undo, &blessed, &why));
        }
        Err(e) => {
            return Err(Error::Verify(format!(
                "the commit's outcome is unknown ({e}): do not reboot; read the nonces back and leave \
                 iSCPreboot as it is"
            )));
        }
    }
    let verified = (|| -> Result<bool> {
        let now = digest(&sep.exchange(&bootpolicy::read(Read::BlessedLocal))?)?;
        let mut all = now == proposed;
        for vg in new.keys() {
            let (m, r) = (
                isc.read(&iscp::path(vg, &ph, Part::Main))?,
                isc.read(&iscp::path(vg, &ph, Part::Recovery))?,
            );
            all &= paired(&sep.exchange(&verify_pairing(&m, &r)?)?)?;
        }
        Ok(all)
    })();
    match verified {
        Ok(true) => {
            log("commit: the new nonce is in force and every group's new pair pairs");
            Ok(())
        }
        Ok(false) => Err(Error::Verify(
            "the commit was sent, but the nonce in force or a new pair does not check out: do not reboot; \
             leave iSCPreboot as it is"
                .into(),
        )),
        Err(e) => Err(Error::Verify(format!(
            "the commit was sent, but checking it failed ({e}): do not reboot; leave iSCPreboot as it is"
        ))),
    }
}

/// Non-destructive transaction-only probe of Full Security (`mode = 1`)
/// `0x52` (paired recovery) + `0x4E` (main boot LocalPolicy) creation using a
/// personalized IM4M bound to the open transaction's proposed local-policy
/// nonce (`snuf`). Writes zero bytes to `iSCPreboot` and always resets the
/// transaction.
pub fn probe_main_full<E, F>(
    sep: &mut E,
    isc: &Isc,
    inp: &Inputs<'_>,
    personalize: F,
    log: &mut dyn FnMut(&str),
) -> Result<()>
where
    E: Enclave,
    F: FnOnce([u8; 48]) -> Result<Vec<u8>>,
{
    let mode = body(&sep.exchange(&bootpolicy::read(Read::BootMode))?)?;
    let blessed = digest(&sep.exchange(&bootpolicy::read(Read::BlessedLocal))?)?;
    let tick = isc.read(APTICKET)?;
    log(&format!(
        "probe-main-full: boot mode {}",
        mode.first().copied().unwrap_or(0xff)
    ));
    if !matches!(mode.first(), Some(0 | 1)) {
        refuse!("the Mac did not boot normally (boot mode {mode:02x?})");
    }
    let status = sep.owner_proof(inp.password, inp.unlock, inp.volume_key, inp.uid)?;
    if status != 0 {
        refuse!("the enclave refused the owner's password (status {status}); nothing begun");
    }
    log("probe-main-full: owner proof accepted");

    let mut txn = NonceTransaction::begin(sep, b"")?;
    let run_body = |txn: &mut NonceTransaction<'_, E>| -> Result<()> {
        let proposed = txn
            .call(&bootpolicy::read(Read::ProposedLocal))
            .and_then(|r| digest(&r))?;
        if proposed == blessed {
            refuse!("the proposed nonce equals the one in force");
        }
        let manifest = personalize(proposed)?;
        log(&format!(
            "probe-main-full: personalized IM4M {} B (snuf = proposed lpnh)",
            manifest.len()
        ));

        let rep52 = match txn.call(&create_paired(
            &manifest,
            &inp.vgid,
            OWNER_MARKER,
            SECURITY_FULL,
        )) {
            Ok(rep) => {
                let parsed52 = parse_reply(&rep)?;
                log(&format!(
                    "probe-main-full: 0x52(mode=1 Full) result={:#x} ({})",
                    parsed52.result, parsed52.result
                ));
                rep
            }
            Err(e) => {
                log(&format!("probe-main-full: 0x52(mode=1 Full) refused: {e}"));
                return Ok(());
            }
        };
        let (r0, _) = created_policy(&rep52)?;
        let r0 = r0.to_vec();
        log(&format!(
            "probe-main-full: 0x52(mode=1 Full) recovery policy {} B",
            r0.len()
        ));

        let rep4e = match txn.call(&create_main(
            &manifest,
            &r0,
            &inp.vgid,
            OWNER_MARKER,
            SECURITY_FULL,
        )) {
            Ok(rep) => {
                let parsed4e = parse_reply(&rep)?;
                log(&format!(
                    "probe-main-full: 0x4E(mode=1 Full) result={:#x} ({})",
                    parsed4e.result, parsed4e.result
                ));
                rep
            }
            Err(e) => {
                log(&format!("probe-main-full: 0x4E(mode=1 Full) refused: {e}"));
                return Ok(());
            }
        };
        let (m0, _) = created_policy(&rep4e)?;
        let m0 = m0.to_vec();
        log(&format!(
            "probe-main-full: 0x4E(mode=1 Full) main policy {} B",
            m0.len()
        ));

        let pair0_rep = txn.call(&verify_pairing(&m0, &r0)?)?;
        let paired0 = paired(&pair0_rep)?;
        log(&format!(
            "probe-main-full: 0x44 verify_pairing(m0, r0) = {paired0}"
        ));

        let r1_rep = txn.call(&resign(&r0, OWNER_MARKER, 0)?)?;
        let r1 = resigned_policy(&r1_rep)?.to_vec();
        let m1_rep = txn.call(&resign(&m0, OWNER_MARKER, 0)?)?;
        let m1 = resigned_policy(&m1_rep)?.to_vec();
        log(&format!(
            "probe-main-full: 0x13 resign recovery={} B main={} B",
            r1.len(),
            m1.len()
        ));

        let pair1_rep = txn.call(&verify_pairing(&m1, &r1)?)?;
        let paired1 = paired(&pair1_rep)?;
        log(&format!(
            "probe-main-full: 0x44 verify_pairing(m1, r1) = {paired1}"
        ));

        let chk_r_rep = txn.call(&check(&r1, &tick, OWNER_MARKER, 0, 1))?;
        let chk_r = parse_reply(&chk_r_rep)?;
        let chk_m_rep = txn.call(&check(&m1, &tick, OWNER_MARKER, 0, 1))?;
        let chk_m = parse_reply(&chk_m_rep)?;
        log(&format!(
            "probe-main-full: 0x50 check(SFR ticket) recovery={:#x} main={:#x}",
            chk_r.result, chk_m.result
        ));
        Ok(())
    };

    let outcome = run_body(&mut txn);
    let reset = txn.reset();
    match (outcome, reset) {
        (Ok(()), Ok(())) => {
            log("probe-main-full: transaction reset ok (zero disk writes)");
            Ok(())
        }
        (Err(e), Ok(())) => Err(e),
        (Ok(()), Err(r)) => Err(Error::Verify(format!(
            "the nonce transaction could not be reset ({r}): reset it before anything else"
        ))),
        (Err(e), Err(r)) => Err(Error::Verify(format!(
            "{e}; and the nonce transaction could not be reset ({r}): reset it before anything else"
        ))),
    }
}

/// Kind of LocalPolicy pair created from Linux, kept distinct in persisted
/// upgrade state and status output so a Full-Security main+recovery commit is
/// never confused with a legacy Recovery-only commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)]
pub enum PolicyKind {
    /// Legacy one-trip path: only `<lpnh>.recovery.img4` was created from Linux
    /// (mode 2 Reduced); `<lpnh>.img4` (main) is left to iBoot / Recovery.
    RecoveryOnly,
    /// Full-Security Linux path: both `<lpnh>.img4` (main, `0x4E` mode 1) and
    /// `<lpnh>.recovery.img4` (recovery, `0x52` mode 1) were created and paired
    /// from Linux against a `snuf`-bound personalized IM4M.
    FullMainAndRecovery,
}

impl PolicyKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RecoveryOnly => "recovery-only",
            Self::FullMainAndRecovery => "full-main-and-recovery",
        }
    }
}

/// Outcome returned by [`run_main_full_with_hook`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MainFullOutcome {
    /// The personalized IM4M bound to `proposed_lpnh` (`Ap,SoftwareNonceForUpdateFreshness`).
    pub manifest: Vec<u8>,
    /// The 48-byte proposed local-policy nonce the new policies were signed under.
    pub proposed_lpnh: [u8; 48],
    /// Distinguishes this Full pair from legacy Recovery-only transactions.
    pub kind: PolicyKind,
    /// `true` only when `0x03 commit` was sent and post-commit verification passed.
    pub committed: bool,
}

/// Full-Security (`mode = 1`) paired recovery (`0x52`) + main (`0x4E`)
/// LocalPolicy transaction for a new volume group, using a personalized IM4M
/// bound to the open transaction's proposed local-policy nonce (`snuf`).
///
/// Returns `Ok(Some(manifest))` when a personalized manifest was fetched
/// (phases `txn`, `write`, `commit`) and `Ok(None)` in `plan`.
#[allow(dead_code)]
pub fn run_main_full<E, F>(
    sep: &mut E,
    isc: &mut Isc,
    inp: &Inputs<'_>,
    phase: Phase,
    personalize: F,
    log: &mut dyn FnMut(&str),
) -> Result<Option<Vec<u8>>>
where
    E: Enclave,
    F: FnOnce([u8; 48]) -> Result<Vec<u8>>,
{
    Ok(
        run_main_full_with_hook(sep, isc, inp, phase, false, personalize, |_, _| Ok(()), log)?
            .map(|o| o.manifest),
    )
}

/// Same as [`run_main_full`], with a `before_commit` hook invoked in `write`
/// and `commit` phases **after** `0x52(1)`, `0x4E(1)`, `0x13`, `0x50`, `0x44`,
/// and all sibling group re-signs succeed, and **before** any `iSCPreboot`
/// writes or `0x03 commit`.
///
/// Callers such as `upgrade-stub` use `before_commit` to stitch and verify
/// `Preboot`/`Recovery` `boot/<nsih>` + `boot/active` inside their tracked
/// staging journal and record the final digest while the SEP transaction is
/// still 100% reversible via `0x04 reset`. If `before_commit` returns `Err`,
/// nothing is written to `iSCPreboot` and the SEP transaction is reset cleanly.
///
/// `replace` allows a group that already has a policy for the nonce in force:
/// it stays beside the new generation, so the group starts until the commit.
pub fn run_main_full_with_hook<E, F, B>(
    sep: &mut E,
    isc: &mut Isc,
    inp: &Inputs<'_>,
    phase: Phase,
    replace: bool,
    personalize: F,
    before_commit: B,
    log: &mut dyn FnMut(&str),
) -> Result<Option<MainFullOutcome>>
where
    E: Enclave,
    F: FnOnce([u8; 48]) -> Result<Vec<u8>>,
    B: FnOnce(&[u8], [u8; 48]) -> Result<()>,
{
    // ---- plan ----
    let mode = body(&sep.exchange(&bootpolicy::read(Read::BootMode))?)?;
    let blessed = digest(&sep.exchange(&bootpolicy::read(Read::BlessedLocal))?)?;
    let bh = hex_upper(&blessed);
    let listing = isc.listing()?;
    let mut old: BTreeMap<[u8; 16], Pair> = BTreeMap::new();
    for (vg, generations) in &listing {
        if *vg == inp.vgid {
            if !replace && generations.contains_key(&bh) {
                refuse!(
                    "this stub's volume group already has a LocalPolicy on iSCPreboot for the nonce in force"
                );
            }
            continue;
        }
        let Some(parts) = generations.get(&bh) else {
            continue;
        };
        let has = |part: Part| parts.contains(&part);
        match (has(Part::Main), has(Part::Recovery)) {
            (false, false) => {}
            (true, false) | (false, true) => {
                refuse!(
                    "an existing volume group on iSCPreboot has only half of its policy pair for the nonce in force"
                );
            }
            (true, true) => {
                let mb = isc.read(&iscp::path(vg, &bh, Part::Main))?;
                let rb = isc.read(&iscp::path(vg, &bh, Part::Recovery))?;
                if !paired(&sep.exchange(&verify_pairing(&mb, &rb)?)?)? {
                    refuse!(
                        "an existing volume group on iSCPreboot failed the enclave's pairing check"
                    );
                }
                let fuos = if has(Part::Fuos) {
                    Some(isc.read(&iscp::path(vg, &bh, Part::Fuos))?)
                } else {
                    None
                };
                old.insert(
                    *vg,
                    Pair {
                        main: mb,
                        recovery: rb,
                        fuos,
                    },
                );
            }
        }
    }
    if old.is_empty() {
        refuse!("no group on iSCPreboot has policies for the nonce in force");
    }
    log(&format!(
        "plan(main-full): boot mode {}, {} groups on iSCPreboot, {} in force and paired",
        mode.first().copied().unwrap_or(0xff),
        listing.len(),
        old.len()
    ));
    if phase == Phase::Plan {
        return Ok(None);
    }

    // ---- txn ----
    if !matches!(mode.first(), Some(0 | 1)) {
        refuse!("the Mac did not boot normally (boot mode {mode:02x?})");
    }
    let tick = isc.read(APTICKET)?;
    let status = sep.owner_proof(inp.password, inp.unlock, inp.volume_key, inp.uid)?;
    if status != 0 {
        refuse!("the enclave refused the owner's password (status {status}); nothing begun");
    }
    log("owner proof accepted");
    let mut txn = NonceTransaction::begin(sep, b"")?;
    macro_rules! t {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(e) => return Err(abort(txn, e)),
            }
        };
    }
    let proposed = t!(txn
        .call(&bootpolicy::read(Read::ProposedLocal))
        .and_then(|r| digest(&r)));
    if proposed == blessed {
        return Err(abort(
            txn,
            Error::Refused("the proposed nonce equals the one in force".into()),
        ));
    }
    let ph = hex_upper(&proposed);
    let manifest = t!(personalize(proposed));
    log(&format!(
        "txn(main-full): personalized IM4M {} B (snuf = proposed lpnh)",
        manifest.len()
    ));
    let rep52 = t!(txn.call(&create_paired(
        &manifest,
        &inp.vgid,
        OWNER_MARKER,
        SECURITY_FULL
    )));
    let r0 = t!(created_policy(&rep52).map(|(p, _)| p.to_vec()));
    let rep4e = t!(txn.call(&create_main(
        &manifest,
        &r0,
        &inp.vgid,
        OWNER_MARKER,
        SECURITY_FULL
    )));
    let m0 = t!(created_policy(&rep4e).map(|(p, _)| p.to_vec()));
    let fresh_rec = t!(resign(&r0, OWNER_MARKER, 0)
        .and_then(|r| txn.call(&r))
        .and_then(|r| resigned_policy(&r).map(<[u8]>::to_vec)));
    let fresh_main = t!(resign(&m0, OWNER_MARKER, 0)
        .and_then(|r| txn.call(&r))
        .and_then(|r| resigned_policy(&r).map(<[u8]>::to_vec)));
    t!(txn.call(&check(&fresh_rec, &tick, OWNER_MARKER, 0, 1)));
    t!(txn.call(&check(&fresh_main, &tick, OWNER_MARKER, 0, 1)));
    if !t!(txn
        .call(&t!(verify_pairing(&fresh_main, &fresh_rec)))
        .and_then(|r| paired(&r)))
    {
        return Err(abort(
            txn,
            Error::Refused("new group's main + recovery policies did not pair".into()),
        ));
    }
    log(&format!(
        "txn(main-full): new group main {} B + recovery {} B, re-signed, checked, and paired",
        fresh_main.len(),
        fresh_rec.len()
    ));

    let mut new: BTreeMap<[u8; 16], Pair> = BTreeMap::new();
    for (vg, p) in &old {
        let m1 = t!(check_and_resign(&mut txn, &p.main, &tick));
        let r1 = t!(check_and_resign(&mut txn, &p.recovery, &tick));
        t!(txn.call(&check(&r1, &tick, OWNER_MARKER, 0, 1)));
        t!(txn.call(&check(&m1, &tick, OWNER_MARKER, 0, 1)));
        if m1 == p.main || r1 == p.recovery {
            let e = Error::Refused(format!(
                "re-signing {} returned the old policy",
                nth(&old, vg)
            ));
            return Err(abort(txn, e));
        }
        new.insert(
            *vg,
            Pair {
                main: m1,
                recovery: r1,
                fuos: p.fuos.clone(),
            },
        );
    }
    log(&format!("txn(main-full): {} existing groups re-signed and checked", new.len()));
    if phase == Phase::Txn {
        txn.reset().map_err(|e| {
            Error::Verify(format!(
                "the nonce transaction could not be reset ({e}): reset it before anything else"
            ))
        })?;
        log("txn(main-full): the transaction is reset");
        return Ok(Some(MainFullOutcome {
            manifest,
            proposed_lpnh: proposed,
            kind: PolicyKind::FullMainAndRecovery,
            committed: false,
        }));
    }

    // ---- pre-commit hook (before any iSCPreboot write or 0x03 commit) ----
    t!(before_commit(&manifest, proposed));

    // ---- write ----
    for (vg, p) in &old {
        let same = (|| -> Result<bool> {
            Ok(isc.read(&iscp::path(vg, &bh, Part::Main))? == p.main
                && isc.read(&iscp::path(vg, &bh, Part::Recovery))? == p.recovery
                && isc.read_optional(&iscp::path(vg, &bh, Part::Fuos))? == p.fuos)
        })();
        match same {
            Ok(true) => {}
            Ok(false) => {
                let e = Error::Refused(format!(
                    "{}'s policies changed since the plan",
                    nth(&old, vg)
                ));
                return Err(abort(txn, e));
            }
            Err(e) => return Err(abort(txn, e)),
        }
    }
    let mut files = Vec::new();
    for (vg, p) in &new {
        files.push((iscp::path(vg, &ph, Part::Main), p.main.clone()));
        files.push((iscp::path(vg, &ph, Part::Recovery), p.recovery.clone()));
        if let Some(f) = &p.fuos {
            files.push((iscp::path(vg, &ph, Part::Fuos), f.clone()));
        }
    }
    files.push((iscp::path(&inp.vgid, &ph, Part::Main), fresh_main.clone()));
    files.push((
        iscp::path(&inp.vgid, &ph, Part::Recovery),
        fresh_rec.clone(),
    ));
    let undo = t!(isc.write_new(&files));
    let checked = (|| -> Result<()> {
        for (path, bytes) in &files {
            if &isc.read(path)? != bytes {
                return Err(Error::Verify(
                    "a new policy file read back different".into(),
                ));
            }
        }
        for vg in new.keys().chain(std::iter::once(&inp.vgid)) {
            let (m, r) = (
                isc.read(&iscp::path(vg, &ph, Part::Main))?,
                isc.read(&iscp::path(vg, &ph, Part::Recovery))?,
            );
            if !paired(&txn.call(&verify_pairing(&m, &r)?)?)? {
                refuse!("a policy pair read back from iSCPreboot failed the pairing check");
            }
        }
        Ok(())
    })();
    if let Err(e) = checked {
        return Err(match clean_up(isc, &undo, txn) {
            Ok(()) => e,
            Err(c) => Error::Verify(format!("{e}; {c}")),
        });
    }
    log(&format!(
        "write(main-full): {} files on iSCPreboot, read back and paired",
        files.len()
    ));
    if phase == Phase::Write {
        clean_up(isc, &undo, txn)?;
        log("write(main-full): test files removed and transaction reset");
        return Ok(Some(MainFullOutcome {
            manifest,
            proposed_lpnh: proposed,
            kind: PolicyKind::FullMainAndRecovery,
            committed: false,
        }));
    }

    // ---- commit ----
    let same = txn
        .call(&bootpolicy::read(Read::ProposedLocal))
        .and_then(|r| digest(&r));
    if !matches!(&same, Ok(p) if *p == proposed) {
        let e = same
            .err()
            .unwrap_or_else(|| Error::Refused("the proposed nonce changed under the run".into()));
        return Err(match clean_up(isc, &undo, txn) {
            Ok(()) => e,
            Err(c) => Error::Verify(format!("{e}; {c}")),
        });
    }
    log("commit(main-full): sending");
    match txn.commit() {
        Ok(()) => {}
        Err(Error::Refused(why)) => {
            return Err(undo_declined(sep, isc, &undo, &blessed, &why));
        }
        Err(e) => {
            return Err(Error::Verify(format!(
                "the commit's outcome is unknown ({e}): do not reboot; read the nonces back and leave \
                 iSCPreboot as it is"
            )));
        }
    }
    let verified = (|| -> Result<bool> {
        let now = digest(&sep.exchange(&bootpolicy::read(Read::BlessedLocal))?)?;
        let mut all = now == proposed;
        for vg in new.keys().chain(std::iter::once(&inp.vgid)) {
            let (m, r) = (
                isc.read(&iscp::path(vg, &ph, Part::Main))?,
                isc.read(&iscp::path(vg, &ph, Part::Recovery))?,
            );
            all &= paired(&sep.exchange(&verify_pairing(&m, &r)?)?)?;
        }
        Ok(all)
    })();
    match verified {
        Ok(true) => {
            log("commit(main-full): the new nonce is in force and every group (including the new stub) pairs");
            Ok(Some(MainFullOutcome {
                manifest,
                proposed_lpnh: proposed,
                kind: PolicyKind::FullMainAndRecovery,
                committed: true,
            }))
        }
        Ok(false) => Err(Error::Verify(
            "the commit was sent, but the nonce in force or a new pair does not check out: do not reboot; \
             leave iSCPreboot as it is"
                .into(),
        )),
        Err(e) => Err(Error::Verify(format!(
            "the commit was sent, but checking it failed ({e}): do not reboot; leave iSCPreboot as it is"
        ))),
    }
}

/// `text` with every UUID and every 96-digit nonce digest replaced, for
/// messages that leave the machine.
pub fn redact(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < b.len() {
        let uuid = b.len() >= i + 36
            && b[i..i + 36].iter().enumerate().all(|(k, &c)| match k {
                8 | 13 | 18 | 23 => c == b'-',
                _ => c.is_ascii_hexdigit(),
            });
        let hex_run = b[i..].iter().take_while(|c| c.is_ascii_hexdigit()).count();
        if uuid {
            out.push_str("<uuid>");
            i += 36;
        } else if hex_run >= 96 {
            out.push_str("<nonce>");
            i += hex_run;
        } else {
            let c = text[i..].chars().next().expect("i is on a char boundary");
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bootpolicy::{HEADER_LEN, REPLY_MAGIC, REQUEST_MAGIC};
    use crate::stub::uuid_text;
    use apfuse_core::nx::NX_DEFAULT_BLOCK_SIZE;
    use apfuse_core::volume::VolumeRole;
    use apfuse_fs::manage::{FormatOptions, VolumeOptions, create_volume, format_container};
    use apfuse_fs::ops::NewFile;
    use apfuse_fs::write::VolumeWriter;
    use apfuse_fs::{Device, FileDevice};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    const GROUP: [u8; 16] = [0x11; 16];
    const NEW: [u8; 16] = [0x22; 16];

    /// An enclave whose policies read "<kind>:<nonce>:<group byte>" and whose
    /// nonces are one repeated byte.
    struct Fake {
        blessed: u8,
        proposed: Option<u8>,
        owner: bool,
        ops: Vec<u32>,
        decline_commit: bool,
        /// Commit, then answer that it was declined.
        commit_and_decline: bool,
        refuse_reset: bool,
        committed: bool,
        fail_after_commit: bool,
        main_create_result: u32,
    }

    fn reply(result: u32, body: &[u8]) -> Vec<u8> {
        let mut r = vec![0; HEADER_LEN];
        r[..4].copy_from_slice(REPLY_MAGIC);
        r[4..8].copy_from_slice(&result.to_le_bytes());
        r.extend_from_slice(body);
        r
    }

    fn signed(policy: &[u8], nonce: u8) -> Vec<u8> {
        let mut p = policy.to_vec();
        p[2] = nonce;
        p
    }

    impl Transport for Fake {
        fn exchange(&mut self, req: &[u8]) -> Result<Vec<u8>> {
            assert_eq!(&req[..4], REQUEST_MAGIC);
            let op = u32::from_le_bytes(req[4..8].try_into().unwrap());
            self.ops.push(op);
            let slot = |at: usize| -> Vec<u8> {
                let n = u64::from_le_bytes(req[at..at + 8].try_into().unwrap()) as usize;
                req[at + 8..at + 8 + n].to_vec()
            };
            Ok(match op {
                0x3E => reply(0, &[0]),
                0x0E if self.committed && self.fail_after_commit => {
                    return Err(Error::Verify("no answer".into()));
                }
                0x0E => reply(0, &[self.blessed; 48]),
                0x0B => reply(0, &[self.proposed.unwrap_or(self.blessed); 48]),
                0x02 => {
                    assert!(self.owner);
                    self.proposed = Some(self.blessed + 1);
                    reply(0, &[])
                }
                0x04 if self.refuse_reset => reply(11, &[]),
                0x04 => {
                    self.proposed = None;
                    reply(0, &[])
                }
                0x03 if self.decline_commit => reply(11, &[]),
                0x03 => {
                    self.blessed = self.proposed.take().unwrap();
                    self.committed = true;
                    reply(if self.commit_and_decline { 11 } else { 0 }, &[])
                }
                0x52 => {
                    let policy = [b'R', b':', self.blessed, b':', 0x22];
                    let mut fields = vec![0x86, 48];
                    fields.extend_from_slice(&[9; 48]);
                    fields.extend_from_slice(&[0x87, policy.len() as u8]);
                    fields.extend_from_slice(&policy);
                    let mut b = (fields.len() as u32).to_le_bytes().to_vec();
                    b.extend_from_slice(&fields);
                    reply(0, &b)
                }
                0x4E => {
                    if self.main_create_result != 0 {
                        return Ok(reply(self.main_create_result, &[]));
                    }
                    let policy = [b'M', b':', self.blessed, b':', 0x22];
                    let mut fields = vec![0x86, 48];
                    fields.extend_from_slice(&[8; 48]);
                    fields.extend_from_slice(&[0x87, policy.len() as u8]);
                    fields.extend_from_slice(&policy);
                    let mut b = (fields.len() as u32).to_le_bytes().to_vec();
                    b.extend_from_slice(&fields);
                    reply(0, &b)
                }
                0x13 => {
                    let n = u16::from_le_bytes(req[0x20..0x22].try_into().unwrap()) as usize;
                    let p = signed(&req[0x28..0x28 + n], self.proposed.unwrap());
                    let mut b = (p.len() as u16).to_le_bytes().to_vec();
                    b.extend_from_slice(&p);
                    reply(0, &b)
                }
                0x50 => reply(0, &[]),
                0x44 => {
                    let (m, r) = (slot(0x20), slot(0x4028));
                    let ok = m.len() == 5
                        && r.len() == 5
                        && m[0] == b'M'
                        && r[0] == b'R'
                        && m[2..] == r[2..];
                    reply(0, &[ok as u8])
                }
                other => panic!("unexpected op {other:#x}"),
            })
        }
    }

    impl Enclave for Fake {
        fn owner_proof(&mut self, password: &[u8], _: &[u8], _: &[u8], _: u32) -> Result<i32> {
            self.owner = password == b"pw";
            Ok(if self.owner { 0 } else { 5 })
        }
    }

    fn fake() -> Fake {
        Fake {
            blessed: 1,
            proposed: None,
            owner: false,
            ops: vec![],
            decline_commit: false,
            commit_and_decline: false,
            refuse_reset: false,
            committed: false,
            fail_after_commit: false,
            main_create_result: 0,
        }
    }

    /// An iSCPreboot container with GROUP's policies for nonce 1.
    fn isc_image(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "aurora-stub-policy-{name}-{}.img",
            std::process::id()
        ));
        let f = std::fs::File::create(&path).unwrap();
        f.set_len(8 << 20).unwrap();
        drop(f);
        let dev: Arc<dyn Device> = Arc::new(device(&path, false));
        let mut opts = VolumeOptions::new("iSCPreboot");
        opts.role = VolumeRole::PREBOOT;
        let cx = format_container(
            dev,
            FormatOptions {
                block_size: NX_DEFAULT_BLOCK_SIZE,
                block_count: None,
                uuid: None,
                max_file_systems: Some(4),
                initial_volume: Some(opts),
            },
        )
        .unwrap();
        let mut xart = VolumeOptions::new("xART");
        xart.role = VolumeRole::XART;
        let (_, cx) = create_volume(&cx, xart).unwrap();
        let oid = cx.volume_slots()[0].1;
        let (mut w, mut txn) = VolumeWriter::begin(&cx, oid).unwrap();
        let dir = |mode| NewFile {
            mode,
            uid: 0,
            gid: 0,
            rdev: 0,
        };
        let root = apfuse_core::jrec::ino::ROOT_DIR;
        let mk = |w: &mut VolumeWriter, txn: &mut _, parent, name: &str| {
            w.create(txn, parent, name.as_bytes(), dir(0o040755))
                .unwrap()
        };
        let file = |w: &mut VolumeWriter, txn: &mut _, parent, name: &str, bytes: &[u8]| {
            let id = w
                .create(txn, parent, name.as_bytes(), dir(0o100644))
                .unwrap();
            w.write_at(txn, id, 0, bytes).unwrap();
        };
        let sfr = mk(&mut w, &mut txn, root, "SFR");
        let cur = mk(&mut w, &mut txn, sfr, "current");
        file(&mut w, &mut txn, cur, "apticket.der", b"ticket");
        let g = mk(&mut w, &mut txn, root, &uuid_text(&GROUP));
        let lp = mk(&mut w, &mut txn, g, "LocalPolicy");
        let live = hex_upper(&[1; 48]);
        file(
            &mut w,
            &mut txn,
            lp,
            &format!("{live}.img4"),
            &[b'M', b':', 1, b':', 0x11],
        );
        file(
            &mut w,
            &mut txn,
            lp,
            &format!("{live}.recovery.img4"),
            &[b'R', b':', 1, b':', 0x11],
        );
        file(&mut w, &mut txn, lp, &format!("{live}.fuos.im4m"), b"fuos");
        let (o, p) = w.finish(&mut txn).unwrap();
        txn.container_omap_put(o, p).unwrap();
        txn.commit().unwrap();
        path
    }

    fn inputs() -> Inputs<'static> {
        Inputs {
            vgid: NEW,
            manifest: b"manifest",
            unlock: b"record",
            volume_key: b"key",
            password: b"pw",
            uid: 501,
        }
    }

    /// Open `path`, waiting out a lock that a concurrent test's fork/exec
    /// inherited for a moment (the same race `create`'s tests avoid).
    fn device(path: &Path, read_only: bool) -> FileDevice {
        for _ in 0..200 {
            match FileDevice::open(path, read_only) {
                Ok(d) => return d,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(10))
                }
                Err(e) => panic!("{e}"),
            }
        }
        panic!("{} stayed locked", path.display())
    }

    fn open(path: &Path) -> Isc {
        Isc::from_device(Arc::new(device(path, false))).unwrap()
    }

    fn generations(path: &Path) -> Vec<(String, usize)> {
        let isc = open(path);
        isc.listing()
            .unwrap()
            .into_iter()
            .map(|(vg, gens)| (uuid_text(&vg), gens.len()))
            .collect()
    }

    #[test]
    fn plan_and_txn_change_nothing() {
        let path = isc_image("txn");
        for phase in [Phase::Plan, Phase::Txn] {
            let mut sep = fake();
            run(&mut sep, &mut open(&path), &inputs(), phase, &mut |_| {}).unwrap();
            assert_eq!(sep.blessed, 1);
            assert_eq!(sep.proposed, None, "{phase:?} leaves no transaction open");
            if phase == Phase::Txn {
                assert_eq!(sep.ops.last(), Some(&0x04), "the transaction is reset");
            } else {
                assert!(!sep.ops.contains(&0x02));
            }
        }
        assert_eq!(generations(&path), [(uuid_text(&GROUP), 1)]);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn write_lands_checks_and_removes_the_generation() {
        let path = isc_image("write");
        let mut sep = fake();
        let mut lines = vec![];
        run(
            &mut sep,
            &mut open(&path),
            &inputs(),
            Phase::Write,
            &mut |l| lines.push(l.to_string()),
        )
        .unwrap();
        assert!(
            lines.iter().any(|l| l.contains("4 files read back")),
            "{lines:?}"
        );
        assert_eq!(sep.blessed, 1);
        assert_eq!(sep.ops.last(), Some(&0x04));
        assert!(!sep.ops.contains(&0x03));
        // Removed again, the new group's directory included.
        assert_eq!(generations(&path), [(uuid_text(&GROUP), 1)]);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn commit_moves_the_nonce_and_keeps_both_generations() {
        let path = isc_image("commit");
        let mut sep = fake();
        run(
            &mut sep,
            &mut open(&path),
            &inputs(),
            Phase::Commit,
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(sep.blessed, 2);
        let isc = open(&path);
        let listing = isc.listing().unwrap();
        let gen2 = hex_upper(&[2; 48]);
        assert_eq!(
            listing[&GROUP].len(),
            2,
            "old generation kept beside the new"
        );
        assert_eq!(
            listing[&GROUP][&gen2],
            [Part::Main, Part::Recovery, Part::Fuos]
        );
        assert_eq!(listing[&NEW][&gen2], [Part::Recovery]);
        assert_eq!(
            isc.read(&iscp::path(&GROUP, &gen2, Part::Fuos)).unwrap(),
            b"fuos"
        );
        assert_eq!(
            isc.read(&iscp::path(&NEW, &gen2, Part::Recovery)).unwrap(),
            [b'R', b':', 2, b':', 0x22]
        );
        // Owned as macOS owns them.
        drop(isc);
        let cx = isc_cx(&path);
        let vol = apfuse_fs::Volume::open(&cx, cx.volume_slots()[0].1).unwrap();
        let n = crate::stub::find(&vol, &iscp::path(&NEW, &gen2, Part::Recovery))
            .unwrap()
            .unwrap();
        assert_eq!((n.uid, n.gid), (0, 0));
        std::fs::remove_file(path).unwrap();
    }

    fn isc_cx(path: &Path) -> Arc<apfuse_fs::Container> {
        Arc::new(
            apfuse_fs::Container::open(Arc::new(FileDevice::open(path, true).unwrap())).unwrap(),
        )
    }

    #[test]
    fn a_declined_commit_undoes_the_files() {
        let path = isc_image("decline");
        let mut sep = fake();
        sep.decline_commit = true;
        let e = run(
            &mut sep,
            &mut open(&path),
            &inputs(),
            Phase::Commit,
            &mut |_| {},
        );
        assert!(matches!(e, Err(Error::Refused(_))));
        assert_eq!(sep.blessed, 1);
        assert_eq!(sep.ops.last(), Some(&0x04));
        assert_eq!(generations(&path), [(uuid_text(&GROUP), 1)]);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_declined_commit_that_moved_the_nonce_keeps_the_files() {
        let path = isc_image("decline-moved");
        for unreadable in [false, true] {
            let mut sep = fake();
            sep.commit_and_decline = true;
            sep.fail_after_commit = unreadable;
            let e = run(
                &mut sep,
                &mut open(&path),
                &inputs(),
                Phase::Commit,
                &mut |_| {},
            )
            .unwrap_err();
            assert!(
                matches!(&e, Error::Verify(m) if m.contains("do not reboot")),
                "{e}"
            );
            // The nonce in force may name the new generation: it has to stay,
            // for the existing group and for the new one.
            let all = generations(&path);
            assert!(all.contains(&(uuid_text(&GROUP), 2)), "{all:?}");
            assert!(all.contains(&(uuid_text(&NEW), 1)), "{all:?}");
            assert_ne!(sep.ops.last(), Some(&0x04), "nothing is reset");
            std::fs::remove_file(&path).unwrap();
            isc_image("decline-moved");
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_refused_reset_is_a_failure() {
        let path = isc_image("reset");
        for phase in [Phase::Txn, Phase::Write] {
            let mut sep = fake();
            sep.refuse_reset = true;
            let e = run(&mut sep, &mut open(&path), &inputs(), phase, &mut |_| {}).unwrap_err();
            assert!(e.to_string().contains("reset"), "{phase:?}: {e}");
            if phase == Phase::Write {
                assert!(e.to_string().contains("NOT reset"), "{e}");
                // The files were still removed.
                assert_eq!(generations(&path), [(uuid_text(&GROUP), 1)]);
            }
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_failed_check_after_the_commit_says_do_not_reboot() {
        let path = isc_image("after");
        let mut sep = fake();
        sep.fail_after_commit = true;
        let e = run(
            &mut sep,
            &mut open(&path),
            &inputs(),
            Phase::Commit,
            &mut |_| {},
        )
        .unwrap_err();
        assert!(
            matches!(&e, Error::Verify(m) if m.contains("do not reboot")),
            "{e}"
        );
        // The new generation stays: it is what the committed nonce names.
        assert_eq!(open(&path).listing().unwrap()[&GROUP].len(), 2);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn messages_are_redacted() {
        let msg = format!(
            "iSCPreboot:/{}/LocalPolicy/{}.img4 é",
            uuid_text(&GROUP),
            hex_upper(&[0xab; 48])
        );
        assert_eq!(
            redact(&msg),
            "iSCPreboot:/<uuid>/LocalPolicy/<nonce>.img4 é"
        );
        assert_eq!(redact("group #2 is fine"), "group #2 is fine");
    }

    #[test]
    fn a_wrong_password_begins_nothing() {
        let path = isc_image("pw");
        let mut sep = fake();
        let mut inp = inputs();
        inp.password = b"nope";
        assert!(run(&mut sep, &mut open(&path), &inp, Phase::Commit, &mut |_| {}).is_err());
        assert!(!sep.ops.contains(&0x02));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_group_that_already_has_policies_is_refused() {
        let path = isc_image("exists");
        let mut sep = fake();
        let mut inp = inputs();
        inp.vgid = GROUP;
        assert!(run(&mut sep, &mut open(&path), &inp, Phase::Plan, &mut |_| {}).is_err());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn files_of_an_interrupted_run_do_not_block_the_next_one() {
        let path = isc_image("policy-leftover");
        let left = iscp::path(&NEW, &hex_upper(&[9u8; 48]), Part::Recovery);
        open(&path)
            .write_new(&[(left.clone(), b"left over".to_vec())])
            .unwrap();
        let mut sep = fake();
        let mut go = |phase| run(&mut sep, &mut open(&path), &inputs(), phase, &mut |_| {});
        go(Phase::Plan).unwrap();
        go(Phase::Commit).unwrap();
        // The new policy is in force, and the file left over is as it was.
        let parts = &open(&path).listing().unwrap()[&NEW];
        assert_eq!(parts.len(), 2);
        assert!(parts[&hex_upper(&[2u8; 48])].contains(&Part::Recovery));
        assert_eq!(open(&path).read(&left).unwrap(), b"left over");
        // Now there is one for the nonce in force, so another run is refused.
        assert!(matches!(go(Phase::Plan), Err(Error::Refused(_))));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn probe_main_full_exercises_52_and_4e_and_resets_without_writes() {
        let path = isc_image("probe4e");
        let mut sep = fake();
        let mut seen_proposed = None;
        let mut logs = Vec::new();
        probe_main_full(
            &mut sep,
            &open(&path),
            &inputs(),
            |p| {
                seen_proposed = Some(p);
                Ok(b"personalized-im4m".to_vec())
            },
            &mut |l| logs.push(l.to_string()),
        )
        .unwrap();
        assert_eq!(seen_proposed, Some([2u8; 48]));
        assert!(sep.ops.contains(&0x52));
        assert!(sep.ops.contains(&0x4E));
        assert!(sep.ops.contains(&0x44));
        assert!(sep.ops.contains(&0x13));
        assert!(sep.ops.contains(&0x50));
        assert_eq!(sep.ops.last(), Some(&0x04));
        assert_eq!(sep.blessed, 1);
        assert_eq!(generations(&path), [(uuid_text(&GROUP), 1)]);
        assert!(logs.iter().any(|l| l.contains("0x4E(mode=1 Full) result=0x0 (0)")));
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn probe_main_full_reports_4e_refusal_and_resets() {
        let path = isc_image("probe4e-refuse");
        let mut sep = fake();
        sep.main_create_result = 11;
        let mut logs = Vec::new();
        probe_main_full(
            &mut sep,
            &open(&path),
            &inputs(),
            |_| Ok(b"personalized-im4m".to_vec()),
            &mut |l| logs.push(l.to_string()),
        )
        .unwrap();
        assert!(
            logs.iter()
                .any(|l| l.contains("0x4E(mode=1 Full) refused:") && l.contains("0xb")),
            "{logs:?}"
        );
        assert_eq!(sep.ops.last(), Some(&0x04));
        assert_eq!(sep.blessed, 1);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn run_main_full_commits_both_main_and_recovery_for_new_group() {
        let path = isc_image("mainfull");
        let mut sep = fake();
        let got = run_main_full(
            &mut sep,
            &mut open(&path),
            &inputs(),
            Phase::Commit,
            |p| {
                assert_eq!(p, [2u8; 48]);
                Ok(b"personalized-im4m".to_vec())
            },
            &mut |_| {},
        )
        .unwrap();
        assert_eq!(got.as_deref(), Some(&b"personalized-im4m"[..]));
        assert_eq!(sep.blessed, 2);
        let listing = open(&path).listing().unwrap();
        let new_parts = &listing[&NEW][&hex_upper(&[2u8; 48])];
        assert!(new_parts.contains(&Part::Main), "{new_parts:?}");
        assert!(new_parts.contains(&Part::Recovery), "{new_parts:?}");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn run_main_full_with_hook_runs_before_isc_write_and_commit() {
        let path = isc_image("mainfull-hook-ok");
        let mut sep = fake();
        let mut hook_called = false;
        let mut isc = open(&path);
        let before_gen = isc.listing().unwrap()[&GROUP].len();
        let out = run_main_full_with_hook(
            &mut sep,
            &mut isc,
            &inputs(),
            Phase::Commit,
            false,
            |p| {
                assert_eq!(p, [2u8; 48]);
                Ok(b"snuf-im4m".to_vec())
            },
            |manifest, lpnh| {
                hook_called = true;
                assert_eq!(manifest, b"snuf-im4m");
                assert_eq!(lpnh, [2u8; 48]);
                assert_eq!(before_gen, 1);
                Ok(())
            },
            &mut |_| {},
        )
        .unwrap()
        .unwrap();
        drop(isc);
        assert!(hook_called);
        assert_eq!(out.kind, PolicyKind::FullMainAndRecovery);
        assert!(out.committed);
        assert_eq!(out.proposed_lpnh, [2u8; 48]);
        assert_eq!(sep.blessed, 2);
        assert_eq!(generations(&path), [(uuid_text(&GROUP), 2), (uuid_text(&NEW), 1)]);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn run_main_full_with_hook_aborts_and_resets_when_before_commit_fails() {
        let path = isc_image("mainfull-hook-fail");
        let mut sep = fake();
        let err = run_main_full_with_hook(
            &mut sep,
            &mut open(&path),
            &inputs(),
            Phase::Commit,
            false,
            |_| Ok(b"snuf-im4m".to_vec()),
            |_, _| Err(Error::Refused("staged boot verification failed".into())),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(err, Error::Refused(_)), "{err:?}");
        // SEP transaction must be reset via 0x04 and never committed (0x03).
        assert!(!sep.ops.contains(&0x03), "{:?}", sep.ops);
        assert_eq!(sep.ops.last(), Some(&0x04));
        assert_eq!(sep.blessed, 1);
        // Zero writes to iSCPreboot.
        assert_eq!(generations(&path), [(uuid_text(&GROUP), 1)]);
        std::fs::remove_file(path).unwrap();
    }
}
