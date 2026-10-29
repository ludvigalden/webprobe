//! Per-run managed policy for a client-certificate run. The browser
//! reads policy only from a machine-wide path, which is never written
//! and has no settled per-run view yet, so every such run is refused.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

use webprobe_report::Code;

use super::resolve::Resolved;
use crate::Failure;
use crate::interrupt::{self, Shared};

/// The per-install lock that serializes client-certificate runs of one
/// version; never unlinked.
pub(crate) const LOCK: &str = "mtls.lock";
/// Where each run's policy directory lives inside the version.
pub(crate) const RUNS: &str = "policy-runs";
/// The directory a browser reads managed policy from.
const MANAGED: &str = "managed";

/// The kernel switch that keeps a non-root process from creating the
/// private mount namespace a per-run policy view needs.
pub(crate) const USERNS_SYSCTL: &str = "kernel.apparmor_restrict_unprivileged_userns";
const USERNS_SYSCTL_PATH: &str = "/proc/sys/kernel/apparmor_restrict_unprivileged_userns";

/// Prepare the per-run policy for `resolved` and stop by name. The
/// install lock is taken first and released on return; the per-run
/// directory is created exclusively and removed again. Always a refusal.
pub(crate) fn prepare(resolved: &Resolved, runid: &str, shared: &Shared) -> Failure {
    let refused = |why: String| Failure::coded(Code::PolicyWriteRefused, why);
    let (Some(version_dir), Some(policy_path)) = (&resolved.version_dir, &resolved.policy_path)
    else {
        return refused(match resolved.version_dir {
            None => "a client certificate needs a managed install to hold its per-run policy; \
                     a browser override has none, so nothing is launched"
                .to_owned(),
            Some(_) => "the install records no policy path, so a per-run policy has nowhere \
                        to be read from; nothing is launched"
                .to_owned(),
        });
    };
    if !Path::new(policy_path).is_absolute() {
        return refused(format!(
            "the install records the policy path `{policy_path}`, which is not absolute; \
             nothing is launched"
        ));
    }
    let _lock = match take_lock(&version_dir.join(LOCK)) {
        Ok(lock) => lock,
        Err(failure) => return failure,
    };
    let run_dir = match create(version_dir, runid, shared) {
        Ok(dir) => dir,
        Err(failure) => return failure,
    };
    let removed = remove(version_dir, &run_dir, shared);
    let reason = if unprivileged() {
        format!(
            "a non-root caller cannot give the browser a private view of {policy_path}: a \
             private mount namespace needs root on this host ({USERNS_SYSCTL}={}); nothing is \
             written there and nothing is launched",
            userns_setting()
        )
    } else {
        format!(
            "the browser reads managed policy only from {policy_path}, which is never written; \
             policy realization awaits the ladder decision on how a per-run policy becomes \
             visible there, so nothing is launched"
        )
    };
    match removed {
        Ok(()) => refused(reason),
        Err(why) => refused(format!("{reason}; and {why}")),
    }
}

/// Take the install's client-certificate lock without waiting.
fn take_lock(path: &Path) -> Result<File, Failure> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|error| {
            Failure::coded(
                Code::PolicyWriteRefused,
                format!("{}: {error}; nothing is launched", path.display()),
            )
        })?;
    // SAFETY: a valid open descriptor and a constant operation.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(file);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
        return Err(Failure::coded(
            Code::MtlsInstallBusy,
            format!(
                "{} is held by another client-certificate run of this install; nothing is \
                 launched",
                path.display()
            ),
        ));
    }
    Err(Failure::coded(
        Code::PolicyWriteRefused,
        format!("locking {}: {error}; nothing is launched", path.display()),
    ))
}

/// Create `<version>/policy-runs/<runid>/managed/`, each new level
/// exclusively and private. A path already standing where the run's
/// own directory goes is refused, never reused.
fn create(version_dir: &Path, runid: &str, shared: &Shared) -> Result<PathBuf, Failure> {
    let refused = |path: &Path, why: String| {
        Failure::coded(
            Code::PolicyWriteRefused,
            format!(
                "{}: {why}; the per-run policy directory is never reused, and nothing is \
                 launched",
                path.display()
            ),
        )
    };
    let runs = version_dir.join(RUNS);
    match make(&runs) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            match fs::symlink_metadata(&runs) {
                Ok(meta) if meta.file_type().is_dir() => {}
                Ok(_) => {
                    return Err(refused(
                        &runs,
                        "a path that is no directory stands here".to_owned(),
                    ));
                }
                Err(error) => return Err(refused(&runs, error.to_string())),
            }
        }
        Err(error) => return Err(refused(&runs, error.to_string())),
    }
    let run_dir = runs.join(runid);
    make(&run_dir).map_err(|error| refused(&run_dir, error.to_string()))?;
    // Ours from here: a signal removes it with the run's other staging.
    interrupt::lock(shared).staged.push(run_dir.clone());
    let managed = run_dir.join(MANAGED);
    if let Err(error) = make(&managed) {
        let failure = refused(&managed, error.to_string());
        let _ = remove(version_dir, &run_dir, shared);
        return Err(failure);
    }
    Ok(run_dir)
}

/// One directory, created only if absent, mode 0700 whatever the umask.
fn make(path: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

/// Remove the run's own policy directory, then `policy-runs` if that
/// left it empty.
fn remove(version_dir: &Path, run_dir: &Path, shared: &Shared) -> Result<(), String> {
    let removed = fs::remove_dir_all(run_dir);
    interrupt::lock(shared).staged.retain(|dir| dir != run_dir);
    removed.map_err(|error| format!("removing {}: {error}", run_dir.display()))?;
    match fs::remove_dir(version_dir.join(RUNS)) {
        Err(error) if error.kind() != io::ErrorKind::DirectoryNotEmpty => Err(format!(
            "removing {}: {error}",
            version_dir.join(RUNS).display()
        )),
        _ => Ok(()),
    }
}

fn unprivileged() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() != 0 }
}

/// The switch's value as the kernel reports it, or why it cannot be read.
pub(crate) fn userns_setting() -> String {
    match fs::read_to_string(USERNS_SYSCTL_PATH) {
        Ok(value) => value.trim().to_owned(),
        Err(error) => format!("unreadable: {error}"),
    }
}
