//! Liveness locks: a holder keeps an exclusive `flock` on its `.lock`
//! file while it lives, so a prober that takes the lock has proved the
//! holder dead. File age is never consulted.

use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use crate::Error;
use crate::fence::Fence;
use crate::location::{FENCE, Ledger};

/// Which kind of ledger record a lock guards.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordKind {
    /// A waiting ticket in the queue.
    Ticket,
    /// A live grant.
    Grant,
}

impl RecordKind {
    pub(crate) fn dir(self) -> &'static str {
        match self {
            RecordKind::Ticket => "tickets",
            RecordKind::Grant => "grants",
        }
    }

    pub(crate) fn flat(self) -> &'static str {
        match self {
            RecordKind::Ticket => "ticket",
            RecordKind::Grant => "grant",
        }
    }
}

/// A held liveness lock. Dropping it releases the flock; the lock file
/// stays on disk.
#[derive(Debug)]
pub struct Held {
    path: PathBuf,
    _file: fs::File,
}

impl Held {
    /// The lock file this handle holds.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// What a liveness probe proved.
#[derive(Debug, PartialEq, Eq)]
pub enum Liveness {
    /// Another open file description holds the lock: the holder lives.
    Live,
    /// The lock was free: the holder is dead.
    Dead,
}

/// What the read-only probe could prove about one holder. Only
/// [`Probed::Dead`] means free; [`Probed::Unknown`] never does.
#[derive(Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Probed {
    /// The lock is held: the holder lives.
    Live,
    /// The lock was free: no process holds it.
    Dead,
    /// The lock could not be probed; why names the failure.
    Unknown { why: String },
}

impl Probed {
    /// Whether the holder is proved gone. Unknown is not free.
    pub fn is_free(&self) -> bool {
        matches!(self, Probed::Dead)
    }

    /// `live`, `dead` or `unknown`.
    pub fn spelling(&self) -> &'static str {
        match self {
            Probed::Live => "live",
            Probed::Dead => "dead",
            Probed::Unknown { .. } => "unknown",
        }
    }
}

impl Ledger {
    /// Probes the liveness locks of `ids` in one fence hold without
    /// reaping, writing or creating anything: one answer per id, in
    /// order. Any failure, including the fence itself, is unknown for
    /// the ids it touches and never dead.
    pub fn probe(&self, kind: RecordKind, ids: &[&str]) -> Vec<Probed> {
        let probed = self.fence("probe", |f| {
            Ok(ids.iter().map(|id| f.probe_lock(kind, id)).collect())
        });
        probed.unwrap_or_else(|e| {
            ids.iter()
                .map(|_| Probed::Unknown { why: e.to_string() })
                .collect()
        })
    }
}

/// The outcome of reaping one record under the fence.
#[derive(Debug)]
pub enum Reap {
    /// The holder is alive; nothing changed.
    Live,
    /// The holder was dead: for a grant the `.revoked` marker was
    /// written first, then the record was deleted. The lock file is
    /// kept and the prober holds it until this handle drops.
    Reaped {
        /// The dead holder's lock, now held by the prober.
        lock: Held,
        /// Whether a `.revoked` marker was written (grants only).
        revoked: bool,
    },
    /// No record exists under this id; the lock was not probed.
    Absent,
}

/// Whether a path is the fence or a lock file: never unlinked.
pub fn never_unlinked(path: &Path) -> bool {
    match path.file_name().and_then(|n| n.to_str()) {
        Some(name) => name == FENCE || name.ends_with(".lock"),
        // A name that is not UTF-8 cannot be proved safe.
        None => true,
    }
}

impl Fence<'_> {
    /// Takes the liveness lock of a record for the calling process.
    /// The caller writes the record only after this succeeds.
    pub fn hold(&mut self, kind: RecordKind, id: &str) -> Result<Held, Error> {
        let path = self.ledger.lock_path(kind, id)?;
        let file = open_lock(&path, true)?;
        match try_lock(&file) {
            Ok(Liveness::Dead) => Ok(Held { path, _file: file }),
            Ok(Liveness::Live) => Err(Error::LockBusy { path }),
            Err(why) => Err(Error::Io { path, why }),
        }
    }

    /// Probes a record's liveness lock and reclaims the record when its
    /// holder is proved dead.
    pub fn reap(&mut self, kind: RecordKind, id: &str) -> Result<Reap, Error> {
        let record = self.ledger.record_path(kind, id)?;
        let lock = self.ledger.lock_path(kind, id)?;
        let revoked = match kind {
            RecordKind::Grant => Some(self.ledger.revoked_path(id)?),
            RecordKind::Ticket => None,
        };
        self.reap_at(&record, lock, revoked.as_deref())
    }

    /// One read-only probe: the lock is opened without creating it and
    /// released at once when it was free.
    pub(crate) fn probe_lock(&mut self, kind: RecordKind, id: &str) -> Probed {
        match self.ledger.lock_path(kind, id) {
            Ok(path) => probe_lock_at(&path),
            Err(e) => Probed::Unknown { why: e.to_string() },
        }
    }

    /// [`Fence::reap`] over explicit paths; `revoked` is the marker a
    /// grant gets before its record is deleted, `None` for a ticket.
    pub(crate) fn reap_at(
        &mut self,
        record: &Path,
        lock: PathBuf,
        revoked: Option<&Path>,
    ) -> Result<Reap, Error> {
        match fs::symlink_metadata(record) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Reap::Absent),
            Err(why) => {
                return Err(Error::Io {
                    path: record.to_path_buf(),
                    why,
                });
            }
        }
        // A record whose lock file is gone was never legitimately held
        // or had its lock unlinked: death is unprovable, so refuse.
        let file = match open_lock(&lock, false) {
            Ok(file) => file,
            Err(Error::Io { why, .. }) if why.kind() == io::ErrorKind::NotFound => {
                return Err(Error::LockMissing { path: lock });
            }
            Err(e) => return Err(e),
        };
        match try_lock(&file) {
            Ok(Liveness::Live) => Ok(Reap::Live),
            Ok(Liveness::Dead) => {
                if let Some(marker) = revoked {
                    self.write_revoked_at(marker)?;
                }
                unlink_record(record)?;
                Ok(Reap::Reaped {
                    lock: Held {
                        path: lock,
                        _file: file,
                    },
                    revoked: revoked.is_some(),
                })
            }
            Err(why) => Err(Error::Io { path: lock, why }),
        }
    }
}

/// One read-only probe of the lock file at `path`, fence-free: opened
/// without creating it and released at once when it was free. Anything
/// that cannot be proved is unknown, never dead.
pub(crate) fn probe_lock_at(path: &Path) -> Probed {
    let unknown = |why: String| Probed::Unknown { why };
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return unknown(format!(
                "{}: no lock file; liveness is unprovable",
                path.display()
            ));
        }
        Err(e) => return unknown(format!("{}: {e}", path.display())),
    };
    match file.metadata() {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return unknown(format!("{}: not a regular file", path.display())),
        Err(e) => return unknown(format!("{}: {e}", path.display())),
    }
    match try_lock(&file) {
        Ok(Liveness::Live) => Probed::Live,
        Ok(Liveness::Dead) => Probed::Dead,
        Err(e) => unknown(format!("{}: {e}", path.display())),
    }
}

fn open_lock(path: &Path, create: bool) -> Result<fs::File, Error> {
    use std::os::unix::fs::PermissionsExt;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o666)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|why| Error::Io {
            path: path.to_path_buf(),
            why,
        })?;
    // Locks are shared across users: widen past the umask so any
    // webprobe process can open and probe them.
    let _ = file.set_permissions(fs::Permissions::from_mode(0o666));
    Ok(file)
}

fn try_lock(file: &fs::File) -> io::Result<Liveness> {
    // SAFETY: the descriptor is open for the duration of the call.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(Liveness::Dead);
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(Liveness::Live)
    } else {
        Err(e)
    }
}

/// The crate's only deletion site. The guard refuses the fence and
/// every lock path before anything is removed.
pub(crate) fn unlink_record(path: &Path) -> Result<bool, Error> {
    if never_unlinked(path) {
        return Err(Error::Guard {
            path: path.to_path_buf(),
        });
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(why) => Err(Error::Io {
            path: path.to_path_buf(),
            why,
        }),
    }
}
