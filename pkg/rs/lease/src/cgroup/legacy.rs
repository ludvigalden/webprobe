//! Enforcement on a cgroup v1 host: the same slice and scopes, kept in
//! the `memory`, `cpu` and `cpuacct` hierarchies at once. The `memory`
//! copy is the one a grant records; the others follow it by name.
//!
//! Two things v1 cannot do are done here instead. It has no
//! `cgroup.kill`, so a scope is ended by signalling its processes until
//! none is left. It has no group OOM kill, so a scope the kernel killed
//! inside is ended whole by the holder's next round. And it has no
//! throttling band below the hard limit: `memory.soft_limit_in_bytes`
//! only steers reclaim, so a scope runs unthrottled up to its limit.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::{
    CPU_PERIOD_US, Candidate, Delegated, KILL_SETTLE_MS, POLL_MS, SLICE, bytes_hold, remove_cgroup,
};
use crate::Error;
use crate::probe::{
    LEGACY_CPU_USAGE, ProcRoots, digits, legacy_cgroup_path, legacy_memory_limit, read_capped,
    single_line, unreadable,
};

/// The most directories a search for a scope's copies visits in one
/// hierarchy before it gives up rather than under-report.
const VISIT_CAP: usize = 8192;

/// A cgroup's copies in the hierarchies beside `memory`. The two are
/// one directory where a host mounts `cpu,cpuacct` together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Siblings {
    /// Where the CFS quota is set.
    pub cpu: PathBuf,
    /// Where CPU time is read.
    pub cpuacct: PathBuf,
}

impl Siblings {
    /// Both directories, once each.
    pub(super) fn dirs(&self) -> Vec<&Path> {
        if same_dir(&self.cpu, &self.cpuacct) {
            vec![&self.cpu]
        } else {
            vec![&self.cpu, &self.cpuacct]
        }
    }

    pub(super) fn child(&self, name: &str) -> Siblings {
        Siblings {
            cpu: self.cpu.join(name),
            cpuacct: self.cpuacct.join(name),
        }
    }

    /// The file holding the cgroup's cumulative CPU time.
    pub(super) fn cpu_usage(&self) -> PathBuf {
        self.cpuacct.join(LEGACY_CPU_USAGE)
    }
}

fn same_dir(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

fn writable(dir: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c` is a valid NUL-terminated path for the call.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

/// The nearest cgroup at or above the process's own, in one
/// controller's hierarchy, that a child can be created in.
fn nearest_writable(
    roots: &ProcRoots,
    controller: &str,
    marker: &str,
) -> Result<(PathBuf, String, Vec<Candidate>), Error> {
    let leaf = legacy_cgroup_path(&roots.proc.join("self/cgroup"), controller)?;
    let mut examined = Vec::new();
    for depth in (0..=leaf.len()).rev() {
        let parts = &leaf[..depth];
        let rel = format!("/{controller}/{}", parts.join("/"));
        let rel = rel.trim_end_matches('/').to_string();
        let mut dir = roots.cgroup.join(controller);
        dir.extend(parts);
        let rejected = if !dir.join(marker).is_file() {
            Some(format!("no {marker}"))
        } else if !writable(&dir) {
            Some("the cgroup is not writable".to_string())
        } else {
            None
        };
        let found = rejected.is_none();
        examined.push(Candidate {
            rel: rel.clone(),
            rejected,
        });
        if found {
            return Ok((dir, rel, examined));
        }
    }
    let probed = examined
        .iter()
        .map(|c| format!("{} ({})", c.rel, c.rejected.as_deref().unwrap_or("?")))
        .collect::<Vec<_>>()
        .join(", ");
    Err(Error::DelegationMissing {
        why: format!("no {controller} cgroup qualifies: {probed}"),
    })
}

/// The v1 delegation walk: in each hierarchy, the nearest cgroup at or
/// above the process's own that a child can be created in. Nesting
/// under the process's own cgroups keeps every enclosing limit in
/// force; v1 lets a cgroup hold processes and children at once, so the
/// process's own cgroup qualifies.
pub(super) fn delegation(roots: &ProcRoots) -> Result<Delegated, Error> {
    let (dir, rel, examined) = nearest_writable(roots, "memory", "memory.limit_in_bytes")?;
    let (cpu, _, _) = nearest_writable(roots, "cpu", "cpu.cfs_quota_us")?;
    let (cpuacct, _, _) = nearest_writable(roots, "cpuacct", LEGACY_CPU_USAGE)?;
    Ok(Delegated {
        dir,
        rel,
        examined,
        legacy: Some(Siblings { cpu, cpuacct }),
    })
}

fn create(dir: &Path) -> Result<(), String> {
    match fs::create_dir(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!("{} could not be created: {e}", dir.display())),
    }
}

/// Creates the slice's directory in every hierarchy; one that exists
/// is reused.
pub(super) fn create_slice(delegated: &Delegated, siblings: &Siblings) -> Result<(), Error> {
    let slice = siblings.child(SLICE);
    let mut dirs = vec![delegated.dir.join(SLICE)];
    dirs.extend(slice.dirs().into_iter().map(Path::to_path_buf));
    for dir in dirs {
        create(&dir).map_err(|why| Error::DelegationMissing { why })?;
    }
    Ok(())
}

fn write(dir: &Path, file: &str, value: &str) -> Result<(), String> {
    fs::write(dir.join(file), value)
        .map_err(|e| format!("writing {value:?} to {}: {e}", dir.join(file).display()))
}

fn line(dir: &Path, file: &str) -> Result<String, String> {
    single_line(&dir.join(file)).map_err(|e| e.to_string())
}

/// Writes a CFS quota with the crate's period.
fn set_cpu(dir: &Path, quota_us: u64) -> Result<(), String> {
    write(dir, "cpu.cfs_period_us", &CPU_PERIOD_US.to_string())?;
    write(dir, "cpu.cfs_quota_us", &quota_us.to_string())
}

/// `None` when the directory holds the quota and the crate's period.
fn cpu_drift(dir: &Path, quota_us: u64) -> Result<Option<String>, String> {
    let period = line(dir, "cpu.cfs_period_us")?;
    let quota = line(dir, "cpu.cfs_quota_us")?;
    if period == CPU_PERIOD_US.to_string() && quota == quota_us.to_string() {
        Ok(None)
    } else {
        Ok(Some(format!(
            "{} holds cfs quota {quota:?} over period {period:?}, not {quota_us} over {CPU_PERIOD_US} \
             (another webprobe on this host may run on another WEBPROBE_BUDGET_CPU_PERCENT)",
            dir.display()
        )))
    }
}

/// `None` when the directory's hard memory limit is the one asked for.
fn memory_drift(dir: &Path, bytes: u64) -> Result<Option<String>, Error> {
    let got = legacy_memory_limit(&dir.join("memory.limit_in_bytes"))?;
    if got.is_some_and(|got| bytes_hold(bytes, got)) {
        Ok(None)
    } else {
        Ok(Some(format!(
            "{} holds memory.limit_in_bytes {}, not {bytes}",
            dir.display(),
            got.map_or("unlimited".to_string(), |got| got.to_string())
        )))
    }
}

/// Sets the slice's limits: the budget.
pub(super) fn set_slice_limits(
    memory: &Path,
    siblings: &Siblings,
    memory_bytes: u64,
    cpu_quota_us: u64,
) -> Result<(), Error> {
    let failed = |why: String| Error::DelegationMissing { why };
    write(memory, "memory.limit_in_bytes", &memory_bytes.to_string()).map_err(failed)?;
    set_cpu(&siblings.cpu, cpu_quota_us).map_err(failed)
}

/// `None` when the slice exists in every hierarchy with its limits;
/// otherwise what is gone or drifted.
pub(super) fn slice_drift(
    memory: &Path,
    siblings: &Siblings,
    memory_bytes: u64,
    cpu_quota_us: u64,
) -> Result<Option<String>, Error> {
    for dir in std::iter::once(memory).chain(siblings.dirs()) {
        if !dir.is_dir() {
            return Ok(Some(format!("{} is gone", dir.display())));
        }
    }
    if let Some(why) = memory_drift(memory, memory_bytes)? {
        return Ok(Some(why));
    }
    cpu_drift(&siblings.cpu, cpu_quota_us).map_err(|why| unreadable(&siblings.cpu, why))
}

/// Creates one scope's directories, a fresh one in every hierarchy.
pub(super) fn create_scope(memory: &Path, siblings: &Siblings) -> Result<(), String> {
    fs::create_dir(memory).map_err(|e| e.to_string())?;
    for dir in siblings.dirs() {
        if let Err(e) = fs::create_dir(dir) {
            return Err(format!("creating {}: {e}", dir.display()));
        }
    }
    Ok(())
}

/// Sets one scope's limits and reads them back. The soft limit stands
/// where v2 has `memory.high`; swap is denied through the combined
/// memory-and-swap limit where the kernel accounts swap, and through
/// swappiness where it does not.
pub(super) fn configure_scope(
    memory: &Path,
    siblings: &Siblings,
    high_bytes: u64,
    max_bytes: u64,
    cpu_quota_us: u64,
) -> Result<(), String> {
    write(memory, "memory.limit_in_bytes", &max_bytes.to_string())?;
    if memory.join("memory.memsw.limit_in_bytes").is_file() {
        write(
            memory,
            "memory.memsw.limit_in_bytes",
            &max_bytes.to_string(),
        )?;
    } else if memory.join("memory.swappiness").is_file() {
        write(memory, "memory.swappiness", "0")?;
    }
    write(
        memory,
        "memory.soft_limit_in_bytes",
        &high_bytes.to_string(),
    )?;
    set_cpu(&siblings.cpu, cpu_quota_us)?;
    if let Some(why) = memory_drift(memory, max_bytes).map_err(|e| e.to_string())? {
        return Err(why);
    }
    let soft = line(memory, "memory.soft_limit_in_bytes")?;
    if !soft
        .parse::<u64>()
        .is_ok_and(|got| bytes_hold(high_bytes, got))
    {
        return Err(format!(
            "memory.soft_limit_in_bytes reads {soft:?} after writing {high_bytes}"
        ));
    }
    match cpu_drift(&siblings.cpu, cpu_quota_us)? {
        None => Ok(()),
        Some(why) => Err(why),
    }
}

/// Every `cgroup.procs` a child must be written to, the `memory` one
/// first.
pub(super) fn procs_files(memory: &Path, siblings: &Siblings) -> Vec<PathBuf> {
    std::iter::once(memory)
        .chain(siblings.dirs())
        .map(|dir| dir.join("cgroup.procs"))
        .collect()
}

fn pids_of(dir: &Path) -> Result<Vec<i32>, Error> {
    let path = dir.join("cgroup.procs");
    let text = read_capped(&path)?;
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            digits(&path, l.trim())
                .and_then(|p| i32::try_from(p).map_err(|_| unreadable(&path, format!("pid {p}"))))
        })
        .collect()
}

/// The live process ids across a scope's directories, each once.
pub(super) fn pids(dirs: &[&Path]) -> Result<Vec<i32>, Error> {
    let mut all = Vec::new();
    for dir in dirs {
        if dir.is_dir() {
            all.extend(pids_of(dir)?);
        }
    }
    all.sort_unstable();
    all.dedup();
    Ok(all)
}

/// Whether the scope reached its hard limit or the kernel killed
/// inside it: a non-zero `memory.failcnt`, or an `oom_kill` count in
/// `memory.oom_control` on a kernel that reports one.
pub(super) fn breached(memory: &Path) -> Result<bool, Error> {
    let failcnt = memory.join("memory.failcnt");
    if digits(&failcnt, &single_line(&failcnt)?)? > 0 {
        return Ok(true);
    }
    let control = memory.join("memory.oom_control");
    let text = read_capped(&control)?;
    for line in text.lines() {
        if let Some(count) = line.strip_prefix("oom_kill ") {
            return Ok(digits(&control, count.trim())? > 0);
        }
    }
    Ok(false)
}

/// Waits until no directory holds a process.
pub(super) fn emptied_within(dirs: &[&Path], ms: u64) -> Result<bool, Error> {
    let until = Instant::now() + Duration::from_millis(ms);
    loop {
        if pids(dirs)?.is_empty() {
            return Ok(true);
        }
        if Instant::now() >= until {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(POLL_MS));
    }
}

/// Signals every process in the directories once.
pub(super) fn signal(dirs: &[&Path], signal: libc::c_int) -> Result<(), String> {
    for pid in pids(dirs).map_err(|e| e.to_string())? {
        // SAFETY: kill has no memory preconditions.
        if unsafe { libc::kill(pid, signal) } != 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ESRCH) {
                return Err(format!("signal {signal} to {pid}: {e}"));
            }
        }
    }
    Ok(())
}

/// What `cgroup.kill` does on v2: SIGKILL to every process, repeated
/// while the scope still holds one, since a process can fork between
/// the listing and the signal.
pub(super) fn kill(dirs: &[&Path]) -> Result<bool, String> {
    let until = Instant::now() + Duration::from_millis(KILL_SETTLE_MS);
    loop {
        signal(dirs, libc::SIGKILL)?;
        if pids(dirs).map_err(|e| e.to_string())?.is_empty() {
            return Ok(true);
        }
        if Instant::now() >= until {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(POLL_MS));
    }
}

/// The cgroup root above a path in the `memory` hierarchy: the parent
/// of the nearest ancestor named `memory` that sits beside a `cpu`
/// tree and is itself no cgroup.
pub(super) fn root_of(memory_dir: &Path) -> Option<PathBuf> {
    memory_dir.ancestors().find_map(|ancestor| {
        let root = ancestor.parent()?;
        (ancestor.file_name()? == "memory"
            && root.join("cpu").is_dir()
            && !root.join("cgroup.procs").exists())
        .then(|| root.to_path_buf())
    })
}

/// A scope's copies in the hierarchies beside `memory`, found by name:
/// a grant records only its `memory` path, and its holder's place in
/// the other hierarchies is not derivable from it.
pub(super) fn find_copies(root: &Path, scope_name: &str) -> Result<Vec<PathBuf>, String> {
    let mut found: Vec<PathBuf> = Vec::new();
    for controller in ["cpu", "cpuacct"] {
        let mut stack = vec![root.join(controller)];
        let mut visited = 0usize;
        while let Some(dir) = stack.pop() {
            visited += 1;
            if visited > VISIT_CAP {
                return Err(format!(
                    "the {controller} hierarchy holds more than {VISIT_CAP} cgroups"
                ));
            }
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                if !entry.file_type().is_ok_and(|t| t.is_dir()) {
                    continue;
                }
                let path = entry.path();
                if entry.file_name() == SLICE {
                    let scope = path.join(scope_name);
                    if scope.is_dir() && !found.iter().any(|known| same_dir(known, &scope)) {
                        found.push(scope);
                    }
                } else {
                    stack.push(path);
                }
            }
        }
    }
    Ok(found)
}

/// Removes a scope's directories through the crate's one removal,
/// the copies first so a failure leaves the recorded one in place to
/// be found again. A directory already gone is passed over.
pub(super) fn remove(memory: &Path, copies: &[&Path]) -> Result<(), Error> {
    for dir in copies.iter().copied().chain(std::iter::once(memory)) {
        if fs::symlink_metadata(dir).is_ok() {
            remove_cgroup(dir)?;
        }
    }
    Ok(())
}
