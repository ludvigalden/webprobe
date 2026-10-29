//! The install root: where managed browsers live, the shared caches it
//! must never overlap, and the install lock.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use webprobe_report::Code;

use crate::Failure;

/// Overrides the install root; honoured only as an absolute path.
pub(crate) const HOME_ENV: &str = "WEBPROBE_BROWSERS_HOME";

/// The lock every install takes; never unlinked.
pub(crate) const LOCK_NAME: &str = "install.lock";

/// Where an install stages its download and extraction, on the root's
/// own filesystem so publication is a rename.
pub(crate) const STAGING: &str = ".staging";

/// How long an install waits for another install to finish.
const LOCK_WAIT_MS: u64 = 10_000;
const LOCK_POLL_MS: u64 = 100;

/// The install root: `$WEBPROBE_BROWSERS_HOME`, else
/// `$XDG_DATA_HOME/webprobe/browsers`, else
/// `$HOME/.local/share/webprobe/browsers`. A relative override, or one
/// with `.` or `..` components, is usage; it is never resolved against
/// the working directory.
pub(crate) fn install_root() -> Result<PathBuf, Failure> {
    if let Some(value) = std::env::var_os(HOME_ENV) {
        let path = PathBuf::from(&value);
        let plain = path
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)));
        if !path.is_absolute() || !plain {
            return Err(Failure::usage(format!(
                "{HOME_ENV} must be an absolute path without `.` or `..` (got {value:?})"
            )));
        }
        return Ok(path);
    }
    if let Some(dir) = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from)
        && dir.is_absolute()
    {
        return Ok(dir.join("webprobe").join("browsers"));
    }
    match std::env::var_os("HOME").map(PathBuf::from) {
        Some(home) if home.is_absolute() => Ok(home
            .join(".local")
            .join("share")
            .join("webprobe")
            .join("browsers")),
        _ => Err(Failure::infra(
            "browsers: neither XDG_DATA_HOME nor HOME is an absolute path".to_owned(),
        )),
    }
}

/// The browser caches other tools share. Each is compared after its
/// symlinks resolve, so an alias of one is still that cache.
fn shared_caches() -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(dir) = std::env::var_os("PLAYWRIGHT_BROWSERS_PATH").map(PathBuf::from)
        && dir.is_absolute()
    {
        roots.push(dir);
    }
    if let Some(dir) = std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from)
        && dir.is_absolute()
    {
        roots.push(dir.join("ms-playwright"));
    }
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && home.is_absolute()
    {
        roots.push(home.join(".cache").join("ms-playwright"));
    }
    roots
}

/// Refuse a root at, under or above a shared cache: an install there
/// would write into another tool's browsers, and one above would own
/// them.
pub(crate) fn refuse_shared(root: &Path) -> Result<(), Failure> {
    let ours = resolved(root);
    for cache in shared_caches() {
        let theirs = resolved(&cache);
        if ours.starts_with(&theirs) || theirs.starts_with(&ours) {
            return Err(Failure::coded(
                Code::BrowserPathSharedCache,
                format!(
                    "the install root {} resolves to {}, which overlaps the shared cache {} ({})",
                    root.display(),
                    ours.display(),
                    cache.display(),
                    theirs.display()
                ),
            ));
        }
    }
    Ok(())
}

/// Refuse a binary override whose realpath `real` lies at or under a
/// shared cache: launching it would reintroduce the cache webprobe
/// never launches from.
pub(crate) fn refuse_shared_binary(given: &Path, real: &Path) -> Result<(), Failure> {
    for cache in shared_caches() {
        let theirs = resolved(&cache);
        if real.starts_with(&theirs) {
            return Err(Failure::coded(
                Code::BrowserPathSharedCache,
                format!(
                    "the override {} resolves to {}, inside the shared cache {} ({}); it is \
                     never launched",
                    given.display(),
                    real.display(),
                    cache.display(),
                    theirs.display()
                ),
            ));
        }
    }
    Ok(())
}

/// `path` with its deepest existing ancestor canonicalized and the rest
/// appended, so a root that does not exist yet still compares by where
/// it would land.
fn resolved(path: &Path) -> PathBuf {
    let mut tail = Vec::new();
    let mut probe = path.to_path_buf();
    loop {
        if let Ok(real) = probe.canonicalize() {
            let mut out = real;
            for part in tail.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (probe.file_name().map(ToOwned::to_owned), probe.parent()) {
            (Some(name), Some(parent)) => {
                tail.push(name);
                probe = parent.to_path_buf();
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// Create a directory and its parents, mode 0755.
pub(crate) fn make_dirs(path: &Path) -> Result<(), Failure> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(path)
        .map_err(|error| Failure::infra(format!("browsers: {}: {error}", path.display())))
}

/// The held install lock; released when dropped, never unlinked.
pub(crate) struct InstallLock {
    _file: File,
}

/// Take `install.lock` under `root`, waiting a bounded time for another
/// install; still busy afterwards is `browser-install-busy`.
pub(crate) fn lock(root: &Path) -> Result<InstallLock, Failure> {
    let path = root.join(LOCK_NAME);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|error| Failure::infra(format!("browsers: {}: {error}", path.display())))?;
    let started = Instant::now();
    loop {
        // SAFETY: a valid open descriptor and a constant operation.
        let taken = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if taken == 0 {
            return Ok(InstallLock { _file: file });
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EWOULDBLOCK) {
            return Err(Failure::infra(format!(
                "browsers: locking {}: {error}",
                path.display()
            )));
        }
        if started.elapsed() >= Duration::from_millis(LOCK_WAIT_MS) {
            return Err(Failure::coded(
                Code::BrowserInstallBusy,
                format!(
                    "{} is still held after {LOCK_WAIT_MS} ms; another install is running",
                    path.display()
                ),
            ));
        }
        std::thread::sleep(Duration::from_millis(LOCK_POLL_MS));
    }
}
