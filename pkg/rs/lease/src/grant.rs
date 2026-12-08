//! A held grant: its record, its liveness lock for the holder's whole
//! life, and its release. Only the queue makes one.

use crate::Error;
use crate::admit::Request;
use crate::cgroup::{Parent, Scope};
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

/// What a completed release measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Released {
    /// The scope's peak memory, read before the scope was removed;
    /// `None` for a grant that never had a scope.
    pub peak_bytes: Option<u64>,
    /// The scope's cumulative CPU time in microseconds (`cpu.stat`
    /// `usage_usec`, or `cpuacct.usage` over 1000 under cgroup v1),
    /// read after its processes ended and before it was removed;
    /// `None` for a grant that never had a scope or a counter that
    /// could not be read.
    pub cpu_usec: Option<u64>,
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
    scope: Option<Scope>,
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
            scope: None,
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

    /// The grant's scope, once attached.
    pub fn scope(&self) -> Option<&Scope> {
        self.scope.as_ref()
    }

    /// Creates the grant's scope under `parent` with limits from the
    /// grant's own reservation and records its path, so admission
    /// counts the scope's measured peak. A grant takes one scope only.
    pub fn attach_scope(&mut self, parent: &Parent) -> Result<&Scope, Error> {
        if let Some(scope) = &self.scope {
            return Err(Error::ScopeCreate {
                path: scope.dir().to_path_buf(),
                why: "the grant already has a scope".to_string(),
            });
        }
        let request = Request::new(
            self.record.reservation_mem_mib,
            self.record.reservation_millicores,
        )
        .ok_or_else(|| Error::RequestInvalid {
            why: "the grant reserves an unrepresentable amount".to_string(),
        })?;
        let scope = parent.create_scope(self.record.id, request)?;
        let mut record = self.record.clone();
        record.cgroup_path = Some(scope.rel().to_string());
        let id = record.id;
        let pid = record.pid;
        let stored = self.ledger.fence("scope", |f| {
            if !matches!(f.load_grant(id)?, Some(r) if r.pid == pid) {
                return Err(Error::ScopeCreate {
                    path: scope.dir().to_path_buf(),
                    why: "the grant was revoked before its scope was recorded".to_string(),
                });
            }
            f.store_grant(&record)
        });
        if let Err(e) = stored {
            let _ = scope.remove();
            return Err(e);
        }
        self.record = record;
        Ok(self.scope.insert(scope))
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
            return Ok(standing);
        }
        // Outside the fence: ending a breached scope takes its grace.
        if let Some(scope) = &self.scope {
            scope.enforce()?;
        }
        Ok(standing)
    }

    /// Ends the scope's processes and reads its peak outside the
    /// fence, deletes the grant record under the fence, then removes
    /// the emptied scope and lets the lock go. The lock file stays.
    pub fn release(mut self, progress: &mut dyn FnMut(&Progress)) -> Result<Released, Error> {
        let result = self.release_record();
        if result.is_ok() {
            progress(&Progress::Lease(LeaseEvent::Released {
                id: self.record.id,
            }));
        }
        result
    }

    fn release_record(&mut self) -> Result<Released, Error> {
        let Some(lock) = self.lock.take() else {
            return Ok(Released {
                peak_bytes: None,
                cpu_usec: None,
            });
        };
        let scope = self.scope.take();
        let measured = match &scope {
            None => Ok(None),
            Some(scope) => scope
                .terminate()
                .and_then(|()| scope.peak_bytes())
                .map(Some),
        };
        let cpu_usec = scope.as_ref().and_then(|scope| scope.cpu_usage_usec().ok());
        let id = self.record.id.to_string();
        let deleted = self
            .ledger
            .fence("release", |f| f.delete_record(RecordKind::Grant, &id));
        // Removed only once no record names it, so a peer's round never
        // reads a scope that has just vanished.
        let removed = match (&scope, &measured) {
            (Some(scope), Ok(_)) => scope.remove(),
            _ => Ok(()),
        };
        // Whether or not the delete landed, the lock goes: a record left
        // behind is then revoked by the next peer's round.
        drop(lock);
        let peak_bytes = measured?;
        deleted?;
        removed?;
        Ok(Released {
            peak_bytes,
            cpu_usec,
        })
    }
}

impl Drop for Grant<'_> {
    fn drop(&mut self) {
        let _ = self.release_record();
    }
}
