//! Linux enforcement: the delegation walk, the parent `webprobe.slice`
//! capped at the budget, and one scope per grant whose hard memory
//! limit is the over-reservation boundary. On a cgroup v1 host the
//! same slice and scopes are kept by the `legacy` module.

mod legacy;

pub use legacy::Siblings;

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, ExitStatus};
use std::time::{Duration, Instant};

use crate::Error;
use crate::admit::Request;
use crate::id::Ulid;
use crate::location::Ledger;
use crate::probe::{
    Hierarchy, HostProbe, ProcRoots, Source, Totals, cgroup_path, cpu_max, digits, memory_max,
    memory_peak_of, read_capped, single_line, unreadable,
};

/// The parent cgroup's name under the delegated ancestor.
pub const SLICE: &str = "webprobe.slice";

/// What a refused delegation tells the caller to do.
pub const REMEDY: &str = "run webprobe inside a cgroup with cpu and memory delegated, e.g. `systemd-run --user --scope webprobe …`";

/// The CFS period every `cpu.max` this crate writes uses.
pub const CPU_PERIOD_US: u64 = 100_000;

/// SIGTERM grace before the scope's processes are killed outright.
pub const TERM_GRACE_MS: u64 = 5_000;

/// How long a killed scope may take to empty before teardown refuses.
const KILL_SETTLE_MS: u64 = 2_000;

const POLL_MS: u64 = 50;

const CONTROLLERS: [&str; 2] = ["cpu", "memory"];

/// One cgroup the walk looked at, and its verdict.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Candidate {
    /// The path below the hierarchy root, with a leading `/`.
    pub rel: String,
    /// `None` when the cgroup qualifies; otherwise why not.
    pub rejected: Option<String>,
}

/// The nearest cgroup that can host `webprobe.slice`.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Delegated {
    pub dir: PathBuf,
    /// The path below the hierarchy root, with a leading `/`.
    pub rel: String,
    /// Every cgroup examined, nearest first, ending at the chosen one.
    pub examined: Vec<Candidate>,
    /// On a cgroup v1 host, the cgroups chosen in the hierarchies
    /// beside `memory`, where `dir` is.
    pub legacy: Option<Siblings>,
}

/// Walks from the process's own cgroup to the root and returns the
/// nearest ancestor with `cpu` and `memory` available, a writable
/// `cgroup.subtree_control` and no processes of its own (the root is
/// exempt). Writability alone would select a busy cgroup when running
/// as root, where the no-internal-processes rule then forbids children.
pub fn delegation(roots: &ProcRoots) -> Result<Delegated, Error> {
    if roots.hierarchy() == Hierarchy::Legacy {
        return legacy::delegation(roots);
    }
    let leaf = cgroup_path(&roots.proc.join("self/cgroup"))?;
    let mut examined = Vec::new();
    for depth in (0..=leaf.len()).rev() {
        let parts = &leaf[..depth];
        let rel = format!("/{}", parts.join("/"));
        let mut dir = roots.cgroup.clone();
        dir.extend(parts);
        let rejected = rejection(&dir, depth == 0)?;
        let found = rejected.is_none();
        examined.push(Candidate {
            rel: rel.clone(),
            rejected,
        });
        if found {
            return Ok(Delegated {
                dir,
                rel,
                examined,
                legacy: None,
            });
        }
    }
    let probed = examined
        .iter()
        .map(|c| format!("{} ({})", c.rel, c.rejected.as_deref().unwrap_or("?")))
        .collect::<Vec<_>>()
        .join(", ");
    Err(Error::DelegationMissing {
        why: format!("no cgroup qualifies: {probed}"),
    })
}

fn rejection(dir: &Path, root: bool) -> Result<Option<String>, Error> {
    let controllers = read_capped(&dir.join("cgroup.controllers"))?;
    let have: Vec<&str> = controllers.split_whitespace().collect();
    if let Some(missing) = CONTROLLERS.iter().find(|c| !have.contains(c)) {
        return Ok(Some(format!("no {missing} controller")));
    }
    let type_file = dir.join("cgroup.type");
    if !root {
        let kind = single_line(&type_file)?;
        if kind != "domain" {
            return Ok(Some(format!("cgroup.type is {kind}")));
        }
    }
    if !writable(&dir.join("cgroup.subtree_control")) {
        return Ok(Some("cgroup.subtree_control is not writable".to_string()));
    }
    if !root {
        let procs = read_capped(&dir.join("cgroup.procs"))?;
        let count = procs.lines().filter(|l| !l.trim().is_empty()).count();
        if count > 0 {
            return Ok(Some(format!("{count} processes of its own")));
        }
    }
    Ok(None)
}

fn writable(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `c` is a valid NUL-terminated path for the call.
    unsafe { libc::access(c.as_ptr(), libc::W_OK) == 0 }
}

/// The parent slice, created or reused with the budget as its limits.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Parent {
    pub dir: PathBuf,
    /// The path below the hierarchy root, with a leading `/`.
    pub rel: String,
    /// The `memory.max` asked for: 20% of effective RAM.
    pub memory_max_bytes: u64,
    /// The `cpu.max` quota per [`CPU_PERIOD_US`]: 40% of effective CPU.
    pub cpu_quota_us: u64,
    /// The slice already existed with these limits.
    pub reused: bool,
    pub delegated: Delegated,
    /// On a cgroup v1 host, the slice's copies in the hierarchies
    /// beside `memory`.
    pub legacy: Option<Siblings>,
}

impl Ledger {
    /// Finds the delegated ancestor and creates or reuses
    /// `webprobe.slice` there with the budget as its limits, under the
    /// fence and from that round's single probe. A host without a
    /// qualifying ancestor, or a slice whose limits do not hold,
    /// refuses as `cgroup-delegation-missing`; enforcement is never
    /// skipped.
    pub fn parent_slice(&self, source: &Source) -> Result<Parent, Error> {
        #[cfg(not(target_os = "macos"))]
        let Source::Proc(roots) = source;
        #[cfg(target_os = "macos")]
        let Source::Proc(roots) = source else {
            return Err(Error::DelegationMissing {
                why: "darwin has no cgroups; its runs are admitted unenforced by design"
                    .to_string(),
            });
        };
        self.fence_probed("slice", source, |_, probe| ensure_slice(roots, probe))
    }
}

fn ensure_slice(roots: &ProcRoots, probe: &HostProbe) -> Result<Parent, Error> {
    let delegated = delegation(roots)?;
    let Totals {
        memory_bytes,
        millicores,
    } = probe.admission.budget;
    let cpu_quota_us = millicores.saturating_mul(CPU_PERIOD_US / 1000);
    if cpu_quota_us < 1000 {
        return Err(Error::DelegationMissing {
            why: format!("a {millicores} mc budget is below the kernel's minimum cpu.max quota"),
        });
    }
    if let Some(siblings) = delegated.legacy.clone() {
        return ensure_legacy_slice(delegated, &siblings, memory_bytes, cpu_quota_us);
    }
    enable_controllers(&delegated.dir)?;
    let dir = delegated.dir.join(SLICE);
    match fs::create_dir(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => {
            return Err(Error::DelegationMissing {
                why: format!("{} could not be created: {e}", dir.display()),
            });
        }
    }
    let parent = Parent {
        rel: child_rel(&delegated.rel, SLICE),
        dir,
        memory_max_bytes: memory_bytes,
        cpu_quota_us,
        reused: false,
        delegated,
        legacy: None,
    };
    let reused = parent.limits_hold()?.is_none();
    if !reused {
        set(&parent.dir.join("memory.max"), &memory_bytes.to_string())?;
        set(
            &parent.dir.join("cpu.max"),
            &format!("{cpu_quota_us} {CPU_PERIOD_US}"),
        )?;
    }
    enable_controllers(&parent.dir)?;
    let parent = Parent { reused, ..parent };
    parent.verify()?;
    Ok(parent)
}

/// The same slice on a cgroup v1 host: one directory per hierarchy,
/// the budget as the `memory` copy's limit and the `cpu` copy's quota.
fn ensure_legacy_slice(
    delegated: Delegated,
    siblings: &Siblings,
    memory_bytes: u64,
    cpu_quota_us: u64,
) -> Result<Parent, Error> {
    legacy::create_slice(&delegated, siblings)?;
    let parent = Parent {
        rel: child_rel(&delegated.rel, SLICE),
        dir: delegated.dir.join(SLICE),
        memory_max_bytes: memory_bytes,
        cpu_quota_us,
        reused: false,
        legacy: Some(siblings.child(SLICE)),
        delegated,
    };
    let reused = parent.limits_hold()?.is_none();
    if !reused {
        let slice = siblings.child(SLICE);
        legacy::set_slice_limits(&parent.dir, &slice, memory_bytes, cpu_quota_us)?;
    }
    let parent = Parent { reused, ..parent };
    parent.verify()?;
    Ok(parent)
}

fn child_rel(rel: &str, name: &str) -> String {
    if rel == "/" {
        format!("/{name}")
    } else {
        format!("{rel}/{name}")
    }
}

fn enable_controllers(dir: &Path) -> Result<(), Error> {
    let file = dir.join("cgroup.subtree_control");
    if !missing_controllers(&file)?.is_empty() {
        set(&file, "+cpu +memory")?;
    }
    let still = missing_controllers(&file)?;
    if still.is_empty() {
        Ok(())
    } else {
        Err(Error::DelegationMissing {
            why: format!("{} does not enable {}", file.display(), still.join(" ")),
        })
    }
}

fn missing_controllers(file: &Path) -> Result<Vec<&'static str>, Error> {
    let text = read_capped(file)?;
    let have: Vec<&str> = text.split_whitespace().collect();
    Ok(CONTROLLERS
        .iter()
        .copied()
        .filter(|c| !have.contains(c))
        .collect())
}

fn set(path: &Path, value: &str) -> Result<(), Error> {
    fs::write(path, value).map_err(|e| Error::DelegationMissing {
        why: format!("writing {value:?} to {}: {e}", path.display()),
    })
}

fn page_size() -> u64 {
    // SAFETY: sysconf has no preconditions.
    let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    u64::try_from(size).ok().filter(|s| *s > 0).unwrap_or(4096)
}

/// Whether a written byte limit reads back as the kernel stores it:
/// rounded down to a page, never above what was asked.
fn bytes_hold(asked: u64, read: u64) -> bool {
    read <= asked && asked - read < page_size()
}

impl Parent {
    /// The slice's `cpu.stat`, the counter admission smooths; on a
    /// cgroup v1 host, its `cpuacct.usage`.
    pub fn cpu_stat(&self) -> PathBuf {
        match &self.legacy {
            Some(siblings) => siblings.cpu_usage(),
            None => self.dir.join("cpu.stat"),
        }
    }

    /// Re-reads the slice: it must exist with its limits and enabled
    /// controllers. Anything else means another cgroup manager removed
    /// or rewrote it, which refuses rather than runs unenforced.
    pub fn verify(&self) -> Result<(), Error> {
        if self.legacy.is_some() {
            // v1 has no controller switches to lose: the slice holds
            // while its directories and limits do.
            return match self.limits_hold()? {
                None => Ok(()),
                Some(why) => Err(Error::DelegationMissing { why }),
            };
        }
        if !self.dir.is_dir() {
            return Err(Error::DelegationMissing {
                why: format!("{} is gone", self.dir.display()),
            });
        }
        // A manager that disables a controller above the slice removes
        // the slice's limit files with it.
        let above = missing_controllers(&self.delegated.dir.join("cgroup.subtree_control"))?;
        if !above.is_empty() {
            return Err(Error::DelegationMissing {
                why: format!(
                    "{} no longer enables {}",
                    self.delegated.dir.display(),
                    above.join(" ")
                ),
            });
        }
        if let Some(why) = self.limits_hold()? {
            return Err(Error::DelegationMissing { why });
        }
        let missing = missing_controllers(&self.dir.join("cgroup.subtree_control"))?;
        if !missing.is_empty() {
            return Err(Error::DelegationMissing {
                why: format!(
                    "{} no longer enables {}",
                    self.dir.display(),
                    missing.join(" ")
                ),
            });
        }
        Ok(())
    }

    /// `None` when both limits read back as set; otherwise the drift.
    fn limits_hold(&self) -> Result<Option<String>, Error> {
        if let Some(siblings) = &self.legacy {
            return legacy::slice_drift(
                &self.dir,
                siblings,
                self.memory_max_bytes,
                self.cpu_quota_us,
            );
        }
        let memory = memory_max(&self.dir.join("memory.max"))?;
        let cpu_file = self.dir.join("cpu.max");
        let cpu = single_line(&cpu_file)?;
        cpu_max(&cpu_file)?;
        let want_cpu = format!("{} {CPU_PERIOD_US}", self.cpu_quota_us);
        let memory_ok = memory.is_some_and(|m| bytes_hold(self.memory_max_bytes, m));
        if memory_ok && cpu == want_cpu {
            return Ok(None);
        }
        Ok(Some(format!(
            "{} holds memory.max {} and cpu.max {cpu:?}, not {} and {want_cpu:?}",
            self.dir.display(),
            memory.map_or("max".to_string(), |m| m.to_string()),
            self.memory_max_bytes
        )))
    }

    /// Creates the grant's scope with its limits: `cpu.max` at the
    /// reserved cores, `memory.high` at 1.25× and `memory.max` at 1.5×
    /// the reserved memory, no swap, and a group OOM kill so the
    /// kernel can only ever take this grant's processes. A scope that
    /// already exists is never adopted.
    pub fn create_scope(&self, id: Ulid, request: Request) -> Result<Scope, Error> {
        self.verify()?;
        let name = format!("{id}.scope");
        let dir = self.dir.join(&name);
        let failed = |why: String| Error::ScopeCreate {
            path: dir.clone(),
            why,
        };
        let siblings = self.legacy.as_ref().map(|slice| slice.child(&name));
        match &siblings {
            Some(siblings) => legacy::create_scope(&dir, siblings).map_err(&failed)?,
            None => fs::create_dir(&dir).map_err(|e| failed(e.to_string()))?,
        }
        let reservation = request.memory_bytes();
        let scope = Scope {
            legacy: siblings,
            rel: child_rel(&self.rel, &name),
            dir: dir.clone(),
            reservation_bytes: reservation,
            high_bytes: reservation.saturating_mul(5) / 4,
            max_bytes: reservation.saturating_mul(3) / 2,
            cpu_quota_us: request
                .millicores()
                .saturating_mul(CPU_PERIOD_US / 1000)
                .max(1000),
        };
        if let Err(why) = scope.configure() {
            return Err(failed(match scope.remove() {
                Ok(()) => why,
                Err(e) => format!("{why}; removing it then failed: {e}"),
            }));
        }
        Ok(scope)
    }
}

/// One grant's cgroup.
#[derive(Debug, PartialEq, Eq)]
pub struct Scope {
    dir: PathBuf,
    rel: String,
    reservation_bytes: u64,
    high_bytes: u64,
    max_bytes: u64,
    cpu_quota_us: u64,
    /// On a cgroup v1 host, the scope's copies in the hierarchies
    /// beside `memory`, where `dir` is.
    legacy: Option<Siblings>,
}

impl Scope {
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The path below the hierarchy root, with a leading `/`, as the
    /// grant record and `/proc/<pid>/cgroup` carry it.
    pub fn rel(&self) -> &str {
        &self.rel
    }

    /// Where a child's pid is written to place it in the scope.
    pub fn procs_file(&self) -> PathBuf {
        self.dir.join("cgroup.procs")
    }

    /// How `child` ended, when it has ended or is ending: a witness asks
    /// this before it reads a cgroup other than the scope as a breach.
    /// A process leaves its cgroups on its way out, before its parent
    /// can reap it (it then reads as the hierarchy's root on cgroup v1),
    /// so a cgroup read past that point says nothing about where it
    /// ran. The kernel marks the process exiting before it leaves them,
    /// so a read that saw it gone is always followed by this seeing the
    /// mark or the exit.
    pub fn ended(child: &mut Child) -> Option<ExitStatus> {
        /// The kernel's per-process flag for a process in its exit.
        const PF_EXITING: u64 = 0x4;
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        let stat = fs::read_to_string(
            ProcRoots::host()
                .proc
                .join(child.id().to_string())
                .join("stat"),
        )
        .ok()?;
        // The flags are the ninth field, the seventh after the command
        // name's closing parenthesis.
        let flags: u64 = stat
            .rsplit_once(')')?
            .1
            .split_whitespace()
            .nth(6)?
            .parse()
            .ok()?;
        if flags & PF_EXITING == 0 {
            return None;
        }
        child.wait().ok()
    }

    /// The cgroup process `pid` runs in, in the form [`Scope::rel`]
    /// has, so a launcher can witness its child's placement. On a
    /// cgroup v1 host the answer is the scope's only when the process
    /// is in the scope's copy in every hierarchy; otherwise it names
    /// the hierarchy where it is not.
    pub fn cgroup_of(&self, pid: u32) -> Result<String, Error> {
        let roots = ProcRoots::host();
        let recorded = crate::probe::pid_cgroup(&roots, pid)?;
        let Some(siblings) = &self.legacy else {
            return Ok(recorded);
        };
        if recorded != self.rel {
            return Ok(recorded);
        }
        let proc = roots.proc.join(pid.to_string()).join("cgroup");
        for (controller, dir) in [("cpu", &siblings.cpu), ("cpuacct", &siblings.cpuacct)] {
            let parts = crate::probe::legacy_cgroup_path(&proc, controller)?;
            let mut at = roots.cgroup.join(controller);
            at.extend(&parts);
            if at != *dir {
                return Ok(format!("/{controller}/{}", parts.join("/")));
            }
        }
        Ok(recorded)
    }

    /// Every file a child's pid is written to: one on cgroup v2, one
    /// per hierarchy on cgroup v1. A child is in the scope once it is
    /// in all of them.
    pub fn procs_files(&self) -> Vec<PathBuf> {
        match &self.legacy {
            Some(siblings) => legacy::procs_files(&self.dir, siblings),
            None => vec![self.procs_file()],
        }
    }

    /// The scope's directories: one on cgroup v2, one per hierarchy on
    /// cgroup v1.
    fn dirs(&self) -> Vec<&Path> {
        let mut dirs = vec![self.dir.as_path()];
        if let Some(siblings) = &self.legacy {
            dirs.extend(siblings.dirs());
        }
        dirs
    }

    pub fn reservation_bytes(&self) -> u64 {
        self.reservation_bytes
    }

    /// The hard limit: the over-reservation boundary.
    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    fn configure(&self) -> Result<(), String> {
        if let Some(siblings) = &self.legacy {
            return legacy::configure_scope(
                &self.dir,
                siblings,
                self.high_bytes,
                self.max_bytes,
                self.cpu_quota_us,
            );
        }
        let write = |file: &str, value: String| -> Result<(), String> {
            let path = self.dir.join(file);
            fs::write(&path, &value).map_err(|e| format!("writing {value:?} to {file}: {e}"))
        };
        // Swap would let the scope run past its hard limit unseen.
        write("memory.swap.max", "0".to_string())?;
        write("memory.oom.group", "1".to_string())?;
        write("memory.high", self.high_bytes.to_string())?;
        write("memory.max", self.max_bytes.to_string())?;
        write("cpu.max", format!("{} {CPU_PERIOD_US}", self.cpu_quota_us))?;
        let read = |file: &str| -> Result<String, String> {
            single_line(&self.dir.join(file)).map_err(|e| e.to_string())
        };
        let bytes = |file: &str, asked: u64| -> Result<(), String> {
            let got = read(file)?;
            match got.parse::<u64>() {
                Ok(v) if bytes_hold(asked, v) => Ok(()),
                _ => Err(format!("{file} reads {got:?} after writing {asked}")),
            }
        };
        bytes("memory.high", self.high_bytes)?;
        bytes("memory.max", self.max_bytes)?;
        let want = format!("{} {CPU_PERIOD_US}", self.cpu_quota_us);
        for (file, asked) in [
            ("memory.swap.max", "0"),
            ("memory.oom.group", "1"),
            ("cpu.max", want.as_str()),
        ] {
            let got = read(file)?;
            if got != asked {
                return Err(format!("{file} reads {got:?} after writing {asked:?}"));
            }
        }
        Ok(())
    }

    /// The scope's live process ids.
    pub fn pids(&self) -> Result<Vec<i32>, Error> {
        if self.legacy.is_some() {
            return legacy::pids(&self.dirs());
        }
        let path = self.procs_file();
        let text = read_capped(&path)?;
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                digits(&path, l.trim()).and_then(|p| {
                    i32::try_from(p).map_err(|_| unreadable(&path, format!("pid {p}")))
                })
            })
            .collect()
    }

    /// Whether the scope reached its hard limit or the kernel killed
    /// inside it, from `memory.events`.
    pub fn breached(&self) -> Result<bool, Error> {
        if self.legacy.is_some() {
            return legacy::breached(&self.dir);
        }
        let path = self.dir.join("memory.events");
        let text = read_capped(&path)?;
        let mut hits = 0u64;
        let mut seen = 0;
        for line in text.lines() {
            let mut words = line.split_whitespace();
            let (Some(key), Some(value)) = (words.next(), words.next()) else {
                return Err(unreadable(&path, format!("bad line {line:?}")));
            };
            if matches!(key, "max" | "oom_kill" | "oom_group_kill") {
                seen += 1;
                hits = hits.saturating_add(digits(&path, value)?);
            }
        }
        if seen != 3 {
            return Err(unreadable(
                &path,
                "expected max, oom_kill and oom_group_kill lines",
            ));
        }
        Ok(hits > 0)
    }

    /// The scope's peak memory; read it before the scope is removed,
    /// which discards it.
    pub fn peak_bytes(&self) -> Result<u64, Error> {
        memory_peak_of(&self.dir)
    }

    /// The scope's cumulative CPU time, `cpu.stat` `usage_usec`.
    pub fn cpu_usage_usec(&self) -> Result<u64, Error> {
        match &self.legacy {
            Some(siblings) => crate::usage::cpu_usage_usec(&siblings.cpu_usage()),
            None => crate::usage::cpu_usage_usec(&self.dir.join("cpu.stat")),
        }
    }

    /// The over-reservation rule: a scope that reached 1.5× its
    /// reservation is ended alone and named, with its peak.
    pub fn enforce(&self) -> Result<(), Error> {
        if !self.breached()? {
            return Ok(());
        }
        self.terminate()?;
        Err(Error::OverReservation {
            path: self.dir.clone(),
            peak_bytes: self.peak_bytes()?,
            reservation_bytes: self.reservation_bytes,
            limit_bytes: self.max_bytes,
        })
    }

    /// Ends every process in this scope and no other: SIGTERM, up to
    /// [`TERM_GRACE_MS`] for the scope to empty, then SIGKILL through
    /// `cgroup.kill`. Never call it while holding the fence.
    pub fn terminate(&self) -> Result<(), Error> {
        let failed = |why: String| Error::ScopeTeardown {
            path: self.dir.clone(),
            why,
        };
        for pid in self.pids()? {
            // SAFETY: kill has no memory preconditions.
            if unsafe { libc::kill(pid, libc::SIGTERM) } != 0 {
                let e = io::Error::last_os_error();
                if e.raw_os_error() != Some(libc::ESRCH) {
                    return Err(failed(format!("SIGTERM to {pid}: {e}")));
                }
            }
        }
        if self.emptied_within(TERM_GRACE_MS)? {
            return Ok(());
        }
        if self.legacy.is_some() {
            return match legacy::kill(&self.dirs()).map_err(&failed)? {
                true => Ok(()),
                false => Err(failed(format!(
                    "processes {:?} outlived SIGKILL",
                    self.pids()?
                ))),
            };
        }
        fs::write(self.dir.join("cgroup.kill"), "1")
            .map_err(|e| failed(format!("writing cgroup.kill: {e}")))?;
        if self.emptied_within(KILL_SETTLE_MS)? {
            Ok(())
        } else {
            Err(failed(format!(
                "processes {:?} outlived SIGKILL",
                self.pids()?
            )))
        }
    }

    fn emptied_within(&self, ms: u64) -> Result<bool, Error> {
        if self.legacy.is_some() {
            return legacy::emptied_within(&self.dirs(), ms);
        }
        emptied_within(&self.dir, ms)
    }

    /// Removes the emptied scope. Its peak is gone afterwards.
    pub fn remove(&self) -> Result<(), Error> {
        if let Some(siblings) = &self.legacy {
            return legacy::remove(&self.dir, &siblings.dirs()).map_err(|e| Error::ScopeTeardown {
                path: self.dir.clone(),
                why: e.to_string(),
            });
        }
        remove_cgroup(&self.dir).map_err(|e| Error::ScopeTeardown {
            path: self.dir.clone(),
            why: e.to_string(),
        })
    }
}

fn emptied_within(dir: &Path, ms: u64) -> Result<bool, Error> {
    let until = Instant::now() + Duration::from_millis(ms);
    loop {
        if !populated(dir)? {
            return Ok(true);
        }
        if Instant::now() >= until {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(POLL_MS));
    }
}

fn populated(dir: &Path) -> Result<bool, Error> {
    let path = dir.join("cgroup.events");
    let text = read_capped(&path)?;
    let mut found = text.lines().filter_map(|l| l.strip_prefix("populated "));
    match (found.next(), found.next()) {
        (Some("0"), None) => Ok(false),
        (Some("1"), None) => Ok(true),
        _ => Err(unreadable(&path, "expected one populated 0|1 line")),
    }
}

/// Ends a dead holder's scope through `cgroup.kill` with no SIGTERM
/// grace, since no owner is left to flush anything, then removes it.
/// `false` when the scope was already gone. Never call it while
/// holding the fence.
pub(crate) fn reclaim_scope(dir: &Path) -> Result<bool, Error> {
    if not_a_grant_scope(dir) {
        return Err(Error::Guard {
            path: dir.to_path_buf(),
        });
    }
    let failed = |why: String| Error::ScopeTeardown {
        path: dir.to_path_buf(),
        why,
    };
    if let Some(root) = legacy::root_of(dir) {
        return reclaim_legacy_scope(&root, dir).map_err(failed);
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(failed("not a cgroup directory".to_string())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(failed(e.to_string())),
    }
    fs::write(dir.join("cgroup.kill"), "1")
        .map_err(|e| failed(format!("writing cgroup.kill: {e}")))?;
    if !emptied_within(dir, KILL_SETTLE_MS)? {
        return Err(failed("processes outlived SIGKILL".to_string()));
    }
    remove_cgroup(dir).map_err(|e| failed(e.to_string()))?;
    Ok(true)
}

/// The same on a cgroup v1 host, where the scope's copies in the other
/// hierarchies are found by its name and ended with it. `false` when
/// no copy was left anywhere.
fn reclaim_legacy_scope(root: &Path, dir: &Path) -> Result<bool, String> {
    let name = dir
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "the scope has no name".to_string())?;
    let copies = legacy::find_copies(root, name)?;
    let here = match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => true,
        Ok(_) => return Err("not a cgroup directory".to_string()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e.to_string()),
    };
    if !here && copies.is_empty() {
        return Ok(false);
    }
    let copies: Vec<&Path> = copies.iter().map(PathBuf::as_path).collect();
    let mut dirs = copies.clone();
    if here {
        dirs.push(dir);
    }
    if !legacy::kill(&dirs)? {
        return Err("processes outlived SIGKILL".to_string());
    }
    legacy::remove(dir, &copies).map_err(|e| e.to_string())?;
    Ok(true)
}

/// True for every path that is not a grant scope directly under a
/// `webprobe.slice`; such a path is never removed.
pub fn not_a_grant_scope(dir: &Path) -> bool {
    let name = dir.file_name().and_then(|n| n.to_str());
    let parent = dir
        .parent()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str());
    let Some(stem) = name.and_then(|n| n.strip_suffix(".scope")) else {
        return true;
    };
    parent != Some(SLICE) || stem.parse::<Ulid>().is_err()
}

/// The crate's only cgroup removal. `rmdir` on a cgroup fails while it
/// holds processes or children, so nothing live is ever discarded.
pub(crate) fn remove_cgroup(dir: &Path) -> Result<(), Error> {
    if not_a_grant_scope(dir) {
        return Err(Error::Guard {
            path: dir.to_path_buf(),
        });
    }
    fs::remove_dir(dir).map_err(|why| Error::Io {
        path: dir.to_path_buf(),
        why,
    })
}

/// Darwin has no cgroups: admission alone governs, and a launched
/// browser is demoted to background QoS as a best-effort throttle.
#[cfg(target_os = "macos")]
pub fn background_qos(pid: i32) -> Result<(), Error> {
    // SAFETY: setpriority has no memory preconditions.
    let rc = unsafe {
        libc::setpriority(
            libc::PRIO_DARWIN_PROCESS,
            pid as libc::id_t,
            libc::PRIO_DARWIN_BG,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(Error::ScopeCreate {
            path: PathBuf::from(format!("pid {pid}")),
            why: io::Error::last_os_error().to_string(),
        })
    }
}
