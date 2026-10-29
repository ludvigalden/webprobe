//! Client-certificate runs of a managed install: the per-install mTLS
//! lock held by another process, paths already standing where the
//! per-run policy goes, a caller that is not root, and what the install
//! holds afterwards.

use std::fs;
use std::os::unix::fs::{PermissionsExt, lchown, symlink};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::manifest::Case;

/// The version every fake install records.
const VERSION: &str = "1.0.0.0";
const LOCK: &str = "mtls.lock";
const RUNS: &str = "policy-runs";
/// The unprivileged account a `user=nobody` case runs as.
const NOBODY: u32 = 65534;

/// What the case arranged for the checks after the run.
pub(crate) struct Arranged {
    version_dir: Option<PathBuf>,
    /// The mTLS lock, held exclusively for the run.
    _held: Option<fs::File>,
}

/// `hold-mtls=yes` holds the install's mTLS lock; `pre-policy=file`
/// leaves a regular file where `policy-runs/` goes, `pre-policy=symlink`
/// a symlink to a real directory. Every construction is a path that
/// already exists, never a permission, so it holds under uid 0 too.
pub(crate) fn arrange(case: &Case, install: Option<&Path>) -> Result<Arranged, String> {
    let version_dir = install.map(|root| root.join("chromium").join(VERSION));
    let mut arranged = Arranged {
        version_dir: version_dir.clone(),
        _held: None,
    };
    let wants = case.option("hold-mtls").is_some() || case.option("pre-policy").is_some();
    let Some(dir) = version_dir else {
        if wants {
            return Err("hold-mtls= and pre-policy= need install=chromium".to_owned());
        }
        return Ok(arranged);
    };
    match case.option("hold-mtls") {
        None => {}
        Some("yes") => arranged._held = Some(hold_exclusive(&dir.join(LOCK))?),
        Some(other) => return Err(format!("hold-mtls={other} is not yes")),
    }
    let runs = dir.join(RUNS);
    match case.option("pre-policy") {
        None => {}
        Some("file") => fs::write(&runs, b"not a directory\n")
            .map_err(|e| format!("{}: {e}", runs.display()))?,
        Some("symlink") => {
            let elsewhere = dir.join("elsewhere");
            crate::run::make_dir(&elsewhere)?;
            symlink(&elsewhere, &runs).map_err(|e| format!("{}: {e}", runs.display()))?;
        }
        Some(other) => return Err(format!("pre-policy={other} is not file or symlink")),
    }
    Ok(arranged)
}

/// `policy=clean`: no `policy-runs/` debris (or, for `pre-policy=`, the
/// standing path untouched and nothing created through it), and the
/// mTLS lock present, never unlinked, and free once the run is over.
/// `policy=held`: as clean, but the case holds the lock itself.
pub(crate) fn check(case: &Case, arranged: &Arranged, problems: &mut Vec<String>) {
    let Some(want) = case.option("policy") else {
        return;
    };
    let Some(dir) = &arranged.version_dir else {
        problems.push("policy= needs install=chromium".to_owned());
        return;
    };
    let runs = dir.join(RUNS);
    let lock = dir.join(LOCK);
    match case.option("pre-policy") {
        None => {
            if fs::symlink_metadata(&runs).is_ok() {
                problems.push(format!("{} was left behind", runs.display()));
            }
        }
        Some("file") => match fs::read(&runs) {
            Ok(bytes) if bytes == b"not a directory\n" => {}
            _ => problems.push(format!("the standing file {} was changed", runs.display())),
        },
        Some(_) => {
            let linked = fs::symlink_metadata(&runs).is_ok_and(|m| m.file_type().is_symlink());
            let empty = fs::read_dir(dir.join("elsewhere")).is_ok_and(|mut d| d.next().is_none());
            if !linked || !empty {
                problems.push(format!(
                    "the standing symlink {} was changed or written through",
                    runs.display()
                ));
            }
        }
    }
    match want {
        "clean" => match exclusive(&lock) {
            Ok(true) => {}
            Ok(false) => problems.push(format!("{} is still held", lock.display())),
            Err(why) => problems.push(why),
        },
        // The case itself holds the lock: present, never unlinked.
        "held" => {
            if !lock.is_file() {
                problems.push(format!("{} is gone", lock.display()));
            }
        }
        other => problems.push(format!("policy={other} is not clean or held")),
    }
}

/// `user=nobody`: the case runs as an unprivileged account through
/// `setpriv`, from a copy of the binary inside its scratch, with the
/// scratch handed to that account. `None` for every other case.
pub(crate) fn unprivileged(
    case: &Case,
    binary: &Path,
    scratch: &Path,
) -> Result<Option<Command>, String> {
    match case.option("user") {
        None => return Ok(None),
        Some("nobody") => {}
        Some(other) => return Err(format!("user={other} is not nobody")),
    }
    let copy = scratch.join("bin").join("webprobe");
    crate::run::make_dir(copy.parent().ok_or("no parent")?)?;
    fs::copy(binary, &copy).map_err(|e| format!("{}: {e}", copy.display()))?;
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("{}: {e}", copy.display()))?;
    let mut command = Command::new("/usr/bin/setpriv");
    command
        .arg(format!("--reuid={NOBODY}"))
        .arg(format!("--regid={NOBODY}"))
        .arg("--clear-groups")
        .arg("--")
        .arg(copy);
    Ok(Some(command))
}

/// Give a `user=nobody` case's scratch to that account, and let it pass
/// through the harness directories above it (traverse only, no listing).
pub(crate) fn hand_over(case: &Case, scratch: &Path) -> Result<(), String> {
    if case.option("user") != Some("nobody") {
        return Ok(());
    }
    chown_tree(scratch)?;
    let top = std::env::temp_dir();
    let mut at = scratch.parent();
    while let Some(dir) = at {
        if dir == top || !dir.starts_with(&top) {
            break;
        }
        fs::set_permissions(dir, fs::Permissions::from_mode(0o711))
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        at = dir.parent();
    }
    Ok(())
}

fn chown_tree(root: &Path) -> Result<(), String> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        lchown(&path, Some(NOBODY), Some(NOBODY))
            .map_err(|e| format!("chown {}: {e}", path.display()))?;
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.is_dir() {
            for entry in fs::read_dir(&path).map_err(|e| format!("{}: {e}", path.display()))? {
                stack.push(entry.map_err(|e| e.to_string())?.path());
            }
        }
    }
    Ok(())
}

fn hold_exclusive(path: &Path) -> Result<fs::File, String> {
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    // SAFETY: a valid open descriptor and constant operations.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(format!(
            "flock {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        ));
    }
    Ok(file)
}

fn exclusive(path: &Path) -> Result<bool, String> {
    let file = fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // SAFETY: a valid open descriptor and constant operations.
    let taken = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0;
    Ok(taken)
}
