//! The host-wide budget ledger: locks, records, admission, queue,
//! cgroup enforcement, the one launch under a grant and the one tool
//! start before any grant exists. The fence and
//! every `.lock` file are never unlinked.

mod admit;
mod cgroup;
mod fence;
mod grant;
mod id;
mod learn;
mod liveness;
mod location;
mod probe;
mod progress;
mod queue;
mod record;
mod reserve;
mod spawn;
mod survey;
mod usage;

pub use admit::{
    ADMIT_PERCENT, BudgetLine, Cause, Decision, GUARD_HEADROOM_BYTES, History,
    PSI_LIMIT_HUNDREDTHS, RESUME_PERCENT, Refusal, Request, Round, SETTLE_MS, Wait,
};
#[cfg(target_os = "macos")]
pub use cgroup::background_qos;
pub use cgroup::{
    CPU_PERIOD_US, Candidate, Delegated, Parent, REMEDY, SLICE, Scope, Siblings, TERM_GRACE_MS,
    delegation, not_a_grant_scope,
};
pub use fence::{FENCESTATS_ENV, Fence, TIMEOUT_MS};
pub use grant::{Grant, Released, Standing};
pub use id::{Issued, ULID_LEN, Ulid, entropy, now_ms};
pub use learn::{Folded, Ignored, LearnKey, Learned, Sample};
pub use liveness::{Held, Liveness, Probed, Reap, RecordKind, never_unlinked};
pub use location::{
    Candidates, ENV_OVERRIDE, FENCE, FsKind, FsProbe, ISSUED_IDS, Inspected, Layout, Ledger,
    NEXT_TICKET, Opened, SeamProbe, StatfsProbe, USAGE_HISTORY, inspect, inspect_with, locate,
    locate_with, open_present, open_present_with,
};
pub use probe::{
    Admission, BUDGET_CPU_PERCENT, BUDGET_MEMORY_PERCENT, CgroupLimit, ENV_BUDGET_CPU_PERCENT,
    ENV_BUDGET_MEMORY_PERCENT, Hierarchy, HostProbe, Pressure, ProcRoots, Reported, Shares, Source,
    Totals, pid_cgroup, probe_host,
};
pub use progress::{
    BACKOFF_POLL_MS, Cadence, HEAD_POLL_MS, HOLDER_POLL_MS, LeaseEvent, Progress, QueueEvent,
    STABLE_POLLS, Waiter,
};
pub use queue::{
    BYPASS_CAP, Blocked, DEFAULT_MAX_DURATION_MS, DEFAULT_WAIT_TIMEOUT_MS, LeaseRequest, Outcome,
    Probes, Refused, SILENT_PROCEED, Status, Ticket, TimedOut,
};
pub use record::{Class, EXTENSION_MS, GrantRecord, LearnRecord, SCHEMA_VERSION, TicketRecord};
pub use reserve::{Declared, LEARN_MIN_RUNS, Origin, Reservation, resolve};
pub use spawn::{Program, Stream, end_bounded, launch, launch_bounded, launch_tool};
pub use survey::{GrantView, LearnState, LearnView, Survey, TicketView, scope_pids};
pub use usage::{STALE_MS, UsageEntry, WINDOW_MS};

use std::io;
use std::path::PathBuf;

/// A named, stable refusal or failure of the lease machinery.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// `$WEBPROBE_LEDGER` is set but is not an absolute path.
    OverrideInvalid { value: String },
    /// A budget share override is set but is not a whole number of
    /// percent from 1 to 100.
    BudgetOverrideInvalid { var: &'static str, value: String },
    /// A candidate root cannot serve as the ledger; never a fall-through.
    Unusable { path: PathBuf, why: String },
    /// The fence could not be taken within the bounded wait.
    FenceTimeout { label: &'static str, waited_ms: u64 },
    /// A record's liveness lock is already held.
    LockBusy { path: PathBuf },
    /// The never-unlink guard refused a deletion.
    Guard { path: PathBuf },
    /// A record exists but its lock file does not: death is unprovable
    /// and the record is never treated as reclaimed.
    LockMissing { path: PathBuf },
    /// A record id is empty or carries characters outside
    /// `[0-9A-Za-z_-]`; it could otherwise name a path outside its
    /// record directory.
    InvalidId { id: String },
    /// File I/O on a ledger path failed.
    Io { path: PathBuf, why: io::Error },
    /// An id was already issued or claimed.
    IdReuse { id: String },
    /// A claim named an id the ledger never issued.
    IdNotIssued { id: String },
    /// No id above the last issued one exists within its millisecond.
    IdExhausted { last: String },
    /// The kernel had no entropy to give without blocking.
    Entropy { why: String },
    /// The clock reads before the epoch or past a ULID's range.
    Clock { why: String },
    /// A record or log line does not validate; it is left as found.
    RecordInvalid { path: PathBuf, why: String },
    /// A record or log ends before its final newline.
    RecordTruncated { path: PathBuf },
    /// A record carries a schema version this build does not know.
    RecordVersion { path: PathBuf, found: String },
    /// A host or cgroup probe input is missing or does not parse; it is
    /// never read as zero.
    ProbeUnreadable { path: PathBuf, why: String },
    /// A declared reservation is below the class default.
    UnderReserve {
        field: &'static str,
        declared: u64,
        default: u64,
    },
    /// A lease request carries a value peers could not read back.
    RequestInvalid { why: String },
    /// A waiter's own ticket is gone from the queue while it still
    /// holds the lock: the queue was altered outside the fence.
    TicketLost { id: u64 },
    /// No cgroup can host the parent slice, or the slice's limits do
    /// not hold; enforcement is never skipped.
    DelegationMissing { why: String },
    /// A grant's scope could not be created with its limits.
    ScopeCreate { path: PathBuf, why: String },
    /// A grant's scope could not be emptied or removed.
    ScopeTeardown { path: PathBuf, why: String },
    /// A grant reached its hard memory limit and was ended alone.
    OverReservation {
        path: PathBuf,
        peak_bytes: u64,
        reservation_bytes: u64,
        limit_bytes: u64,
    },
    /// A child could not be started inside its grant's bounds; it is
    /// never started outside them instead.
    Launch { program: PathBuf, why: String },
}

impl Error {
    /// The stable refusal spelling, kebab-case like the report codes.
    pub fn code(&self) -> &'static str {
        match self {
            Error::OverrideInvalid { .. } => "ledger-override-invalid",
            Error::BudgetOverrideInvalid { .. } => "budget-override-invalid",
            Error::Unusable { .. } => "ledger-unusable",
            Error::FenceTimeout { .. } => "ledger-fence-timeout",
            Error::LockBusy { .. } => "lock-held",
            Error::Guard { .. } => "ledger-never-unlink",
            Error::LockMissing { .. } => "lock-missing",
            Error::InvalidId { .. } => "ledger-invalid-id",
            Error::Io { .. } => "ledger-io",
            Error::IdReuse { .. } => "id-reuse",
            Error::IdNotIssued { .. } => "ledger-id-not-issued",
            Error::IdExhausted { .. } => "ledger-id-exhausted",
            Error::Entropy { .. } => "ledger-entropy",
            Error::Clock { .. } => "ledger-clock",
            Error::RecordInvalid { .. } => "ledger-record-invalid",
            Error::RecordTruncated { .. } => "ledger-record-truncated",
            Error::RecordVersion { .. } => "ledger-record-version",
            Error::ProbeUnreadable { .. } => "probe-unreadable",
            Error::UnderReserve { .. } => "under-reserve",
            Error::RequestInvalid { .. } => "lease-request-invalid",
            Error::TicketLost { .. } => "ledger-ticket-lost",
            Error::DelegationMissing { .. } => "cgroup-delegation-missing",
            Error::ScopeCreate { .. } => "scope-create-failed",
            Error::ScopeTeardown { .. } => "scope-teardown-failed",
            Error::OverReservation { .. } => "over-reservation-kill",
            Error::Launch { .. } => "launch-failed",
        }
    }

    /// The path the error is about, when there is one.
    pub fn path(&self) -> Option<&std::path::Path> {
        match self {
            Error::OverrideInvalid { .. }
            | Error::BudgetOverrideInvalid { .. }
            | Error::FenceTimeout { .. }
            | Error::InvalidId { .. }
            | Error::IdReuse { .. }
            | Error::IdNotIssued { .. }
            | Error::IdExhausted { .. }
            | Error::Entropy { .. }
            | Error::Clock { .. }
            | Error::UnderReserve { .. }
            | Error::RequestInvalid { .. }
            | Error::TicketLost { .. }
            | Error::DelegationMissing { .. }
            | Error::Launch { .. } => None,
            Error::Unusable { path, .. }
            | Error::LockBusy { path }
            | Error::Guard { path }
            | Error::LockMissing { path }
            | Error::Io { path, .. }
            | Error::RecordInvalid { path, .. }
            | Error::RecordTruncated { path }
            | Error::RecordVersion { path, .. }
            | Error::ProbeUnreadable { path, .. }
            | Error::ScopeCreate { path, .. }
            | Error::ScopeTeardown { path, .. }
            | Error::OverReservation { path, .. } => Some(path),
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::OverrideInvalid { value } => write!(
                f,
                "{}: {ENV_OVERRIDE} must be an absolute path (got {value:?})",
                self.code()
            ),
            Error::BudgetOverrideInvalid { var, value } => write!(
                f,
                "{}: {var} must be a whole number of percent from 1 to 100 (got {value:?})",
                self.code()
            ),
            Error::Unusable { path, why } => {
                write!(f, "{}: {}: {why}", self.code(), path.display())
            }
            Error::FenceTimeout { label, waited_ms } => write!(
                f,
                "{}: the fence was not free after {waited_ms} ms (operation {label})",
                self.code()
            ),
            Error::LockBusy { path } => {
                write!(f, "{}: {}", self.code(), path.display())
            }
            Error::Guard { path } => write!(
                f,
                "{}: {} is a fence or lock path and is never unlinked",
                self.code(),
                path.display()
            ),
            Error::LockMissing { path } => write!(
                f,
                "{}: {} exists but its lock file does not; liveness is unprovable",
                self.code(),
                path.display()
            ),
            Error::InvalidId { id } => write!(f, "{}: {id:?}", self.code()),
            Error::Io { path, why } => write!(f, "{}: {}: {why}", self.code(), path.display()),
            Error::IdReuse { id } => {
                write!(f, "{}: {id} was already issued or claimed", self.code())
            }
            Error::IdNotIssued { id } => {
                write!(f, "{}: {id} was never issued by this ledger", self.code())
            }
            Error::IdExhausted { last } => write!(
                f,
                "{}: no id above {last} is left in its millisecond",
                self.code()
            ),
            Error::Entropy { why } | Error::Clock { why } => write!(f, "{}: {why}", self.code()),
            Error::RecordInvalid { path, why } => {
                write!(f, "{}: {}: {why}", self.code(), path.display())
            }
            Error::RecordTruncated { path } => write!(
                f,
                "{}: {} ends before its final newline",
                self.code(),
                path.display()
            ),
            Error::RecordVersion { path, found } => write!(
                f,
                "{}: {}: schemaVersion {found} is not {}",
                self.code(),
                path.display(),
                SCHEMA_VERSION
            ),
            Error::ProbeUnreadable { path, why } => {
                write!(f, "{}: {}: {why}", self.code(), path.display())
            }
            Error::UnderReserve {
                field,
                declared,
                default,
            } => write!(
                f,
                "{}: {field} {declared} is below the class default {default}",
                self.code()
            ),
            Error::RequestInvalid { why } => write!(f, "{}: {why}", self.code()),
            Error::TicketLost { id } => write!(
                f,
                "{}: ticket {id} left the queue while its waiter held it",
                self.code()
            ),
            Error::DelegationMissing { why } => {
                write!(f, "{}: {why}; {REMEDY}", self.code())
            }
            Error::ScopeCreate { path, why } | Error::ScopeTeardown { path, why } => {
                write!(f, "{}: {}: {why}", self.code(), path.display())
            }
            Error::OverReservation {
                path,
                peak_bytes,
                reservation_bytes,
                limit_bytes,
            } => write!(
                f,
                "{}: the browser used {} MiB of memory and was killed: its reservation of {} MiB allows {} MiB. A heavy page needs more: `reserve memory-mib=<MiB>` in the document ({})",
                self.code(),
                peak_bytes >> 20,
                reservation_bytes >> 20,
                limit_bytes >> 20,
                path.display()
            ),
            Error::Launch { program, why } => {
                write!(f, "{}: {}: {why}", self.code(), program.display())
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { why, .. } => Some(why),
            _ => None,
        }
    }
}
