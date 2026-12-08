//! The retention trees: the runs root, its `pinned/` sibling, the lock
//! that serializes `prune --apply` and `runs pin`, and the containment
//! check every entry passes before anything is removed or copied.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use crate::Failure;

/// The retention lock; never unlinked. It sits beside the two trees
/// under `<state>/webprobe`, or inside the runs root when `--runs-dir`
/// or `WEBPROBE_RUNS_DIR` chose it, so a chosen root holds everything
/// `prune` and `runs rm` write. Scans and counts skip it there.
pub(crate) const LOCK_NAME: &str = "retention.lock";

/// The two trees: the runs root, and `pinned/` under
/// `<state>/webprobe`.
pub(crate) struct Trees {
    /// Where the lock lives.
    lock_dir: PathBuf,
    /// Whether the lock lives inside the runs root.
    pub(crate) lock_in_runs: bool,
    pub(crate) runs: PathBuf,
    /// `None` only where a chosen runs root is in use and the state
    /// directory cannot be named; the pinned tree is then unreachable.
    pinned: Option<PathBuf>,
    why_no_pinned: Option<String>,
}

pub(crate) fn trees() -> Result<Trees, Failure> {
    let runs = crate::input::runs_root()?;
    let chosen = crate::input::runs_dir_chosen();
    match crate::input::state_home() {
        Ok(home) => {
            let base = home.join("webprobe");
            Ok(Trees {
                lock_dir: if chosen { runs.clone() } else { base.clone() },
                lock_in_runs: chosen,
                runs,
                pinned: Some(base.join("pinned")),
                why_no_pinned: None,
            })
        }
        Err(failure) if chosen => Ok(Trees {
            lock_dir: runs.clone(),
            lock_in_runs: true,
            runs,
            pinned: None,
            why_no_pinned: Some(failure.message),
        }),
        Err(failure) => Err(failure),
    }
}

/// The held retention lock; released when dropped.
pub(crate) struct Lock {
    _file: File,
}

impl Trees {
    /// The pinned tree, for a verb that writes it: refused by name
    /// when the state directory cannot be named.
    pub(crate) fn pinned_for_write(&self) -> Result<&Path, Failure> {
        self.pinned.as_deref().ok_or_else(|| {
            Failure::infra(format!(
                "the pinned tree needs the state directory: {}",
                self.why_no_pinned.as_deref().unwrap_or("unavailable")
            ))
        })
    }

    /// The pinned tree to read, `None` where it cannot be named.
    pub(crate) fn pinned_to_read(&self) -> Option<&Path> {
        self.pinned.as_deref()
    }

    /// Take the retention lock without waiting: a second `prune
    /// --apply` or `runs pin` is refused, never queued behind the first.
    pub(crate) fn lock(&self) -> Result<Lock, Failure> {
        make_dir(&self.lock_dir)?;
        let path = self.lock_dir.join(LOCK_NAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|error| io_failure(&path, &error))?;
        // SAFETY: a valid open descriptor and a constant operation.
        let taken = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if taken == 0 {
            return Ok(Lock { _file: file });
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err(Failure::infra(format!(
                "retention: {} is held by another `prune --apply` or `runs pin`",
                path.display()
            )));
        }
        Err(io_failure(&path, &error))
    }
}

/// The realpath of `dir`, or `None` when nothing is there. Anything
/// there that is not a directory once resolved is a failure.
pub(crate) fn real_dir(dir: &Path) -> Result<Option<PathBuf>, Failure> {
    match fs::symlink_metadata(dir) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_failure(dir, &error)),
        Ok(_) => {}
    }
    let real = dir
        .canonicalize()
        .map_err(|error| io_failure(dir, &error))?;
    if !real.is_dir() {
        return Err(Failure::infra(format!(
            "retention: {} resolves to {}, which is not a directory",
            dir.display(),
            real.display()
        )));
    }
    Ok(Some(real))
}

/// Whether `inner` is `outer` or lies under it, component-wise.
pub(crate) fn at_or_under(inner: &Path, outer: &Path) -> bool {
    inner.starts_with(outer)
}

/// One entry of a canonical root, contained: its realpath must be the
/// root joined with its own name. A symlink leaving the root, an alias
/// of another entry and a dangling link all fail, naming why.
pub(crate) fn contained(root_real: &Path, name: &std::ffi::OsStr) -> Result<PathBuf, String> {
    let path = root_real.join(name);
    match path.canonicalize() {
        Ok(real) if real == path => Ok(path),
        Ok(real) if at_or_under(&real, root_real) => Err(format!(
            "{} is an alias of {}, not an entry of its own",
            path.display(),
            real.display()
        )),
        Ok(real) => Err(format!(
            "{} resolves to {}, outside {}",
            path.display(),
            real.display(),
            root_real.display()
        )),
        Err(error) => Err(format!(
            "{}: its realpath cannot be proved: {error}",
            path.display()
        )),
    }
}

/// The apparent size of a tree, symlinks counted as themselves and
/// never followed. An unreadable entry fails: a partial count is never
/// a size.
pub(crate) fn size(path: &Path) -> Result<u64, Failure> {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(at) = stack.pop() {
        let meta = fs::symlink_metadata(&at).map_err(|error| io_failure(&at, &error))?;
        total = total.saturating_add(meta.len());
        if meta.is_dir() {
            for entry in fs::read_dir(&at).map_err(|error| io_failure(&at, &error))? {
                stack.push(entry.map_err(|error| io_failure(&at, &error))?.path());
            }
        }
    }
    Ok(total)
}

/// Remove the entry `name` of the canonical `root`, planned at
/// `planned`, re-proving its containment first. The run lock is held
/// across the removal, so a signal waits for it; the root is synced
/// after.
pub(crate) fn remove(
    root: &Path,
    name: &std::ffi::OsStr,
    planned: &Path,
    shared: &crate::interrupt::Shared,
) -> Result<(), String> {
    let path = contained(root, name)?;
    if path != planned {
        return Err(format!("{} moved since the plan", planned.display()));
    }
    let _run = crate::interrupt::lock(shared);
    fs::remove_dir_all(&path).map_err(|error| format!("deleting {}: {error}", path.display()))?;
    sync_dir(root).map_err(|failure| failure.message)
}

/// Create a private directory and its parents; existing ones are kept.
pub(crate) fn make_dir(path: &Path) -> Result<(), Failure> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|error| io_failure(path, &error))
}

/// Sync a directory so an entry added to or removed from it is durable.
pub(crate) fn sync_dir(dir: &Path) -> Result<(), Failure> {
    File::open(dir)
        .and_then(|file| file.sync_all())
        .map_err(|error| io_failure(dir, &error))
}

pub(crate) fn io_failure(path: &Path, error: &io::Error) -> Failure {
    Failure::infra(format!("retention: {}: {error}", path.display()))
}
