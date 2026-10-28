//! A held grant: its record, its liveness lock for the holder's whole
//! life, and its release. Only the queue makes one.

use crate::Error;
use crate::id::Ulid;
use crate::liveness::{Held, RecordKind};
use crate::location::Ledger;
use crate::progress::{LeaseEvent, Progress};
use crate::queue::Probes;
use crate::record::GrantRecord;

/// What a holder's round found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// The record is in place and names this holder.
    Held,
    /// The record is gone or no longer this grant's; the holder must
    /// stop as if it had never been granted.
    Revoked,
}

/// A live grant. Dropping it releases the record on a best-effort
/// basis; [`Grant::release`] reports a failure instead.
#[derive(Debug)]
pub struct Grant<'l> {
    ledger: &'l Ledger,
    record: GrantRecord,
    lock: Option<Held>,
    queued_ms: u64,
    probes: Probes,
}

impl<'l> Grant<'l> {
    pub(crate) fn new(
        ledger: &'l Ledger,
        record: GrantRecord,
        lock: Held,
        queued_ms: u64,
        probes: Probes,
    ) -> Self {
        Self {
            ledger,
            record,
            lock: Some(lock),
            queued_ms,
            probes,
        }
    }

    /// The grant id, which is also the run id.
    pub fn id(&self) -> Ulid {
        self.record.id
    }

    pub fn record(&self) -> &GrantRecord {
        &self.record
    }

    /// How long the request waited before it was granted.
    pub fn queued_ms(&self) -> u64 {
        self.queued_ms
    }

    /// One holder round at `now_ms`, every [`crate::HOLDER_POLL_MS`]:
    /// the record is checked and the shared CPU history advances.
    pub fn keep(
        &mut self,
        now_ms: u64,
        progress: &mut dyn FnMut(&Progress),
    ) -> Result<Standing, Error> {
        let id = self.record.id;
        let cpu_stat = self.probes.cpu_stat().to_path_buf();
        let standing = self.ledger.fence("hold", |f| {
            let ours = matches!(f.load_grant(id)?, Some(r) if r.pid == self.record.pid);
            if ours {
                let previous = f.usage_latest()?;
                if previous.is_none_or(|p| p.at_ms < now_ms) {
                    f.sample_usage(previous, &cpu_stat, now_ms)?;
                }
                Ok(Standing::Held)
            } else {
                Ok(Standing::Revoked)
            }
        })?;
        if standing == Standing::Revoked {
            progress(&Progress::Lease(LeaseEvent::Revoked { id }));
        }
        Ok(standing)
    }

    /// Deletes the grant record under the fence, then lets the lock
    /// go. The lock file stays.
    pub fn release(mut self, progress: &mut dyn FnMut(&Progress)) -> Result<(), Error> {
        let result = self.release_record();
        if result.is_ok() {
            progress(&Progress::Lease(LeaseEvent::Released {
                id: self.record.id,
            }));
        }
        result
    }

    fn release_record(&mut self) -> Result<(), Error> {
        let Some(lock) = self.lock.take() else {
            return Ok(());
        };
        let id = self.record.id.to_string();
        let result = self
            .ledger
            .fence("release", |f| f.delete_record(RecordKind::Grant, &id))
            .map(drop);
        // Whether or not the delete landed, the lock goes: a record left
        // behind is then revoked by the next peer's round.
        drop(lock);
        result
    }
}

impl Drop for Grant<'_> {
    fn drop(&mut self) {
        let _ = self.release_record();
    }
}
