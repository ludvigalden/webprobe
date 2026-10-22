//! The host-wide budget ledger: its location chain, the fence that
//! serializes every mutation, and the liveness locks. The fence and
//! every `.lock` file are never unlinked.

mod fence;
mod liveness;
mod location;

pub use fence::{FENCESTATS_ENV, Fence, TIMEOUT_MS};
pub use liveness::{Held, Liveness, Reap, RecordKind, never_unlinked};
pub use location::{
    Candidates, ENV_OVERRIDE, FENCE, FsKind, FsProbe, ISSUED_IDS, Layout, Ledger, NEXT_TICKET,
    SeamProbe, StatfsProbe, USAGE_HISTORY, locate, locate_with,
};

use std::io;
use std::path::PathBuf;

/// A named, stable refusal or failure of the lease machinery.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// `$WEBPROBE_LEDGER` is set but is not an absolute path.
    OverrideInvalid { value: String },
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
}

impl Error {
    /// The stable refusal spelling, kebab-case like the report codes.
    pub fn code(&self) -> &'static str {
        match self {
            Error::OverrideInvalid { .. } => "ledger-override-invalid",
            Error::Unusable { .. } => "ledger-unusable",
            Error::FenceTimeout { .. } => "ledger-fence-timeout",
            Error::LockBusy { .. } => "lock-held",
            Error::Guard { .. } => "ledger-never-unlink",
            Error::LockMissing { .. } => "lock-missing",
            Error::InvalidId { .. } => "ledger-invalid-id",
            Error::Io { .. } => "ledger-io",
        }
    }

    /// The path the error is about, when there is one.
    pub fn path(&self) -> Option<&std::path::Path> {
        match self {
            Error::OverrideInvalid { .. }
            | Error::FenceTimeout { .. }
            | Error::InvalidId { .. } => None,
            Error::Unusable { path, .. }
            | Error::LockBusy { path }
            | Error::Guard { path }
            | Error::LockMissing { path }
            | Error::Io { path, .. } => Some(path),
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
