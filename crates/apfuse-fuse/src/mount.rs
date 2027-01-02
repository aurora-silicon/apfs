// SPDX-License-Identifier: MIT OR GPL-2.0-only
//! The mounted filesystem.
//!
//! The volume and the transaction open on it are a [`Session`], which this
//! frontend shares with the kernel module. What is kept here is what only a
//! FUSE mount needs: which inodes the kernel still holds, the names it has to
//! be told to forget, and whether the mount is still being served.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use apfuse_core::Result;
use apfuse_fs::Device;
use apfuse_fs::session::{Edit, Session};
use apfuse_fs::txn::Transaction;
use apfuse_fs::write::VolumeWriter;

#[derive(Default)]
struct Lookup {
    refs: u64,
    parked: bool,
}

pub struct Mount {
    pub session: Session,
    pub cache_names: bool,
    pub quota_limited: bool,
    pub policy_writes: bool,
    running: AtomicBool,
    /// Set once the failure that broke the session has been reported, so the
    /// refusals that follow it are not.
    reported_broken: AtomicBool,
    /// Entries removed under a spelling nobody asked for, waiting to be sent
    /// to the kernel so it forgets them.
    ///
    /// The kernel caches the name it looked up, and a case-folding volume can
    /// remove that entry under another spelling entirely, which leaves the
    /// kernel believing a deleted file is still there. Telling it cannot be
    /// done from inside the request that did the removing — the kernel holds
    /// the directory while it waits for the reply, and the message would take
    /// the same lock — so they are queued and sent from elsewhere.
    forgotten: Mutex<Vec<(u64, Vec<u8>)>>,
    /// Woken when something is added to it, so the message goes out at once
    /// rather than on the next sweep: until it does, the kernel answers from
    /// a name that is no longer there.
    has_forgotten: Condvar,
    /// Files whose last name has gone while the kernel still knows about
    /// them. They sit in the volume's private directory, readable through the
    /// handles that hold them, until the kernel says it is done.
    lookups: Mutex<HashMap<u64, Lookup>>,
}

/// What `Mount::open_at` refuses a writable encrypted volume with, when
/// `experiment` was not given.
const ENCRYPTED_WRITES: &str = "writing an encrypted volume without -o experiment";

/// Why a writable open failed where a read-only one would not, if it did.
pub fn read_only_reason(e: &apfuse_core::Error) -> Option<&'static str> {
    match e {
        apfuse_core::Error::Unsupported { feature, bits: 0 } if *feature == ENCRYPTED_WRITES => {
            Some("writing an encrypted volume is experimental (-o experiment)")
        }
        apfuse_core::Error::Unsupported {
            feature: "container read-only compatible",
            ..
        } => Some("the container carries an unsupported read-only-compatible feature"),
        apfuse_core::Error::Unsupported {
            feature: "writing a Fusion container",
            ..
        } => Some("a Fusion container cannot be written"),
        apfuse_core::Error::Unsupported {
            feature: "volume read-only compatible",
            ..
        } => Some("the volume carries an unsupported read-only-compatible feature"),
        apfuse_core::Error::Unsupported {
            feature: "writing a volume with an unsupported key-upgrade layout",
            ..
        } => Some("the volume's key-upgrade feature layout is not supported for writing"),
        apfuse_core::Error::Unsupported { feature, .. }
            if *feature == apfuse_fs::write::REVERT_PENDING =>
        {
            Some("macOS has yet to revert it to a snapshot, which would discard what is written")
        }
        // Session::open refuses a writable sealed volume with this.
        apfuse_core::Error::ReadOnly => Some("a sealed system volume cannot be written"),
        _ => None,
    }
}

impl Mount {
    /// Mount a volume, or one of its snapshots when named.
    ///
    /// A snapshot is frozen, so it is read-only whatever was asked for.
    #[allow(dead_code)]
    pub fn open_at(
        dev: Arc<dyn Device>,
        selector: apfuse_core::volume_select::VolumeSelector,
        read_only: bool,
        experiment: bool,
        snapshot: Option<&[u8]>,
    ) -> Result<Self> {
        Self::open_at_with_tier2(dev, None, selector, read_only, experiment, snapshot)
    }

    /// Mount a single-device or two-tier Fusion volume (read-only when `tier2`
    /// is supplied).
    pub fn open_at_with_tier2(
        dev: Arc<dyn Device>,
        tier2: Option<Arc<dyn Device>>,
        selector: apfuse_core::volume_select::VolumeSelector,
        read_only: bool,
        experiment: bool,
        snapshot: Option<&[u8]>,
    ) -> Result<Self> {
        let (cx, slot) = match tier2 {
            Some(t2) => apfuse_fs::keybag::open_selected_fusion(dev, t2, selector)?,
            None => apfuse_fs::keybag::open_selected(dev, selector)?,
        };
        // Writing an encrypted volume is experimental in both frontends.
        if !read_only && !experiment && snapshot.is_none() && cx.volume_key().is_some() {
            return Err(apfuse_core::Error::Unsupported {
                feature: ENCRYPTED_WRITES,
                bits: 0,
            });
        }
        let cx = Arc::new(cx);
        let oid = cx.volume_oid(slot)?;
        let snapshot = match snapshot {
            None => None,
            Some(name) => Some(
                apfuse_fs::snapshot::named(&cx, oid, name)?.ok_or(apfuse_core::Error::NotFound)?,
            ),
        };
        let session = Session::open(Arc::clone(&cx), oid, snapshot.as_ref(), read_only)?;
        let read_only = !session.writable();
        let (quota_limited, hashed) = {
            let held = session.read();
            let sb = held.published().superblock();
            (sb.fs_quota_block_count.get() != 0, sb.has_hashed_drec())
        };
        let policy_writes = if read_only {
            false
        } else {
            let reserves = apfuse_fs::allocator::Allocator::verified_reserves(&cx)?;
            quota_limited || reserves.reserved != 0
        };
        Ok(Self {
            session,
            // Linux keys FUSE dentries by raw bytes. A mutation can invalidate
            // any number of case and normalization aliases at once.
            cache_names: read_only || !hashed,
            quota_limited,
            policy_writes,
            running: AtomicBool::new(true),
            reported_broken: AtomicBool::new(false),
            forgotten: Mutex::new(Vec::new()),
            has_forgotten: Condvar::new(),
            lookups: Mutex::default(),
        })
    }

    /// Apply one change through the session, and queue whatever names it
    /// removed under a spelling the kernel may have cached.
    pub fn change<T>(
        &self,
        edit: Edit,
        f: impl FnOnce(&mut VolumeWriter, &mut Transaction) -> Result<T>,
    ) -> Result<T> {
        let (out, gone) = self
            .session
            .change(edit, |w, txn| {
                let out = f(w, txn)?;
                Ok((out, w.take_vanished()))
            })
            .inspect_err(|e| {
                if self.session.is_broken() && !self.reported_broken.swap(true, Ordering::Relaxed) {
                    eprintln!("apfuse-mount: operation failed mid-transaction: {e}");
                }
            })?;
        if !gone.is_empty() {
            self.forgotten
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .extend(gone);
            self.has_forgotten.notify_one();
        }
        Ok(out)
    }

    /// Wait for names the kernel has to forget, and take them.
    ///
    /// Returns empty when the mount is going away, which is how the thread
    /// sending them knows to stop.
    pub fn wait_forgotten(&self) -> Vec<(u64, Vec<u8>)> {
        let mut queue = self.forgotten.lock().unwrap_or_else(|e| e.into_inner());
        while queue.is_empty() && self.running() {
            let (next, timed_out) = self
                .has_forgotten
                .wait_timeout(queue, std::time::Duration::from_millis(200))
                .unwrap_or_else(|e| e.into_inner());
            queue = next;
            if timed_out.timed_out() && !self.running() {
                break;
            }
        }
        std::mem::take(&mut *queue)
    }

    pub fn remember(&self, id: u64) {
        if !self.session.writable() {
            return;
        }
        let mut map = self.lookups.lock().unwrap_or_else(|e| e.into_inner());
        let entry = map.entry(id).or_default();
        entry.refs = entry.refs.saturating_add(1);
    }

    pub fn park(&self, id: u64) {
        let mut map = self.lookups.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = map.get_mut(&id) {
            entry.parked = true;
        } else {
            drop(map);
            self.reap(id);
        }
    }

    pub fn forget(&self, id: u64, count: u64) {
        if !self.session.writable() {
            return;
        }
        let mut map = self.lookups.lock().unwrap_or_else(|e| e.into_inner());
        let Some(entry) = map.get_mut(&id) else {
            return;
        };
        entry.refs = entry.refs.saturating_sub(count);
        if entry.refs == 0 {
            let parked = entry.parked;
            map.remove(&id);
            drop(map);
            if parked {
                self.reap(id);
            }
        }
    }

    fn reap(&self, id: u64) {
        if let Err(e) = self.session.reap(id) {
            eprintln!("apfuse-mount: reaping inode {id}: {e}");
        }
    }

    #[inline]
    pub fn running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub fn stop(&self) {
        self.running.store(false, Ordering::Relaxed);
        self.has_forgotten.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::{ENCRYPTED_WRITES, read_only_reason};
    use apfuse_core::Error;

    #[test]
    fn read_only_reason_matches_fallback_errors() {
        assert!(read_only_reason(&Error::ReadOnly).is_some());
        assert!(
            read_only_reason(&Error::Unsupported {
                feature: ENCRYPTED_WRITES,
                bits: 0,
            })
            .is_some()
        );
        assert!(
            read_only_reason(&Error::Unsupported {
                feature: "writing a volume with an unsupported key-upgrade layout",
                bits: apfuse_core::volume::incompat::KEY_UPGRADE_TREE,
            })
            .is_some()
        );
        assert!(
            read_only_reason(&Error::Unsupported {
                feature: "volume incompatible",
                bits: 0x80,
            })
            .is_none()
        );
        assert!(
            read_only_reason(&Error::Unsupported {
                feature: "container read-only compatible",
                bits: 0x1,
            })
            .is_some()
        );
        assert!(
            read_only_reason(&Error::Unsupported {
                feature: "writing a Fusion container",
                bits: apfuse_core::nx::incompat::FUSION,
            })
            .is_some()
        );
        assert!(
            read_only_reason(&Error::Unsupported {
                feature: "volume read-only compatible",
                bits: 0x1,
            })
            .is_some()
        );
        assert!(
            read_only_reason(&Error::Unsupported {
                feature: apfuse_fs::write::REVERT_PENDING,
                bits: 1,
            })
            .is_some()
        );
        assert!(read_only_reason(&Error::NotFound).is_none());
    }
}
