//! The fence: one exclusive `flock` on the `fence` file around every
//! mutation. Fenced bodies do file I/O only, and a structural fixture
//! scans them for exactly that.

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::Error;
use crate::liveness::{self, RecordKind};
use crate::location::{Ledger, unix_millis};

/// How long a fenced operation waits for the fence before refusing.
pub const TIMEOUT_MS: u64 = 10_000;

/// Opt-in fence timing evidence: when set to a path, every fenced
/// operation appends `unix_ms<TAB>wait_ms<TAB>held_ms<TAB>label`.
/// Off when the variable is unset or empty.
pub const FENCESTATS_ENV: &str = "WEBPROBE_FENCESTATS";

const RETRY: Duration = Duration::from_millis(1);

impl Ledger {
    /// Runs `body` under one exclusive `flock` on the fence file.
    ///
    /// Every ledger mutation goes through here and nowhere else; the
    /// closure receives a [`Fence`], whose methods are the only ways
    /// to mutate ledger state, and they are file I/O only.
    pub fn fence<T>(
        &self,
        label: &'static str,
        body: impl FnOnce(&mut Fence<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.fence_within(label, Duration::from_millis(TIMEOUT_MS), body)
    }

    /// [`Ledger::fence`] with an explicit bound on the wait for the
    /// fence; past it the operation refuses with `ledger-fence-timeout`
    /// and `body` never runs.
    pub fn fence_within<T>(
        &self,
        label: &'static str,
        wait: Duration,
        body: impl FnOnce(&mut Fence<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let started = Instant::now();
        let path = self.fence_path();
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o666)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| Error::Io {
                path: path.clone(),
                why: e,
            })?;
        let fd = {
            use std::os::fd::AsRawFd;
            file.as_raw_fd()
        };
        loop {
            // SAFETY: `fd` is an open file descriptor.
            let rc = unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) };
            if rc == 0 {
                break;
            }
            let e = std::io::Error::last_os_error();
            if !matches!(
                e.raw_os_error(),
                Some(libc::EWOULDBLOCK) | Some(libc::EINTR)
            ) {
                return Err(Error::Io {
                    path: path.clone(),
                    why: e,
                });
            }
            if started.elapsed() >= wait {
                return Err(Error::FenceTimeout {
                    label,
                    waited_ms: started.elapsed().as_millis() as u64,
                });
            }
            std::thread::sleep(RETRY);
        }
        let waited = started.elapsed();
        let acquired_at = Instant::now();
        let mut fence = Fence {
            ledger: self,
            _flock: file,
        };
        let out = body(&mut fence);
        drop(fence);
        record_stats(label, waited, acquired_at.elapsed());
        out
    }
}

/// The handle a fenced body receives. Its methods are file I/O only.
pub struct Fence<'a> {
    pub(crate) ledger: &'a Ledger,
    // Kept open so the flock holds until the closure returns.
    pub(crate) _flock: fs::File,
}

impl Fence<'_> {
    /// Reads a record's bytes, or `None` when it is absent.
    pub fn read_record(&self, kind: RecordKind, id: &str) -> Result<Option<Vec<u8>>, Error> {
        let path = self.ledger.record_path(kind, id)?;
        match fs::read(&path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(Error::Io {
                path: path.clone(),
                why: e,
            }),
        }
    }

    /// Writes a record's bytes in place, truncating first.
    pub fn write_record(&mut self, kind: RecordKind, id: &str, bytes: &[u8]) -> Result<(), Error> {
        // In place, never via rename: a sticky root forbids renaming
        // over another user's file, so the fence is the atomicity.
        let path = self.ledger.record_path(kind, id)?;
        self.write_record_at(&path, bytes)
    }

    pub(crate) fn write_record_at(&mut self, path: &Path, bytes: &[u8]) -> Result<(), Error> {
        let path = path.to_path_buf();
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|e| Error::Io {
                path: path.clone(),
                why: e,
            })?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .map_err(|e| Error::Io {
                path: path.clone(),
                why: e,
            })
    }

    /// Writes a grant's `.revoked` marker. Called before the record is
    /// deleted, so no instant exists where a dead grant is neither
    /// live nor explained.
    pub fn write_revoked(&mut self, id: &str) -> Result<(), Error> {
        let path = self.ledger.revoked_path(id)?;
        self.write_revoked_at(&path)
    }

    pub(crate) fn write_revoked_at(&mut self, path: &Path) -> Result<(), Error> {
        let line = format!(
            "{{\"schemaVersion\":1,\"reason\":\"dead-holder\",\"revokedAt\":{}}}\n",
            unix_millis()
        );
        fs::write(path, line.as_bytes()).map_err(|e| Error::Io {
            path: path.to_path_buf(),
            why: e,
        })
    }

    /// Deletes a record's file, returning whether it existed. The
    /// fence and every `.lock` path are refused by the never-unlink
    /// guard inside.
    pub fn delete_record(&mut self, kind: RecordKind, id: &str) -> Result<bool, Error> {
        liveness::unlink_record(&self.ledger.record_path(kind, id)?)
    }
}

fn record_stats(label: &'static str, waited: Duration, held: Duration) {
    // Timing evidence only: a stats write must never turn a committed
    // mutation into a failure, so its errors are swallowed.
    let Some(path) = std::env::var_os(FENCESTATS_ENV).filter(|p| !p.is_empty()) else {
        return;
    };
    let line = format!(
        "{}\t{}\t{}\t{}\n",
        unix_millis(),
        waited.as_millis(),
        held.as_millis(),
        label
    );
    if let Ok(mut file) = fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(Path::new(&path))
    {
        let _ = file.write_all(line.as_bytes());
    }
}
